import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { inventory } from "../src/inventory.js";
import { loadRules, scanRules } from "../src/rules.js";
import { RULES_DIR, cleanup, makeTempDir, writeFile } from "./helpers.js";

// The Python hotspot rules a reviewer reads most of: what they must leave out
// (a constant cannot be an injection) and what they must still report.

const temp = makeTempDir("rules-python-hotspots");
const ruleSet = loadRules(RULES_DIR);
let counter = 0;

afterAll(() => cleanup(temp));

/** Scan one file and return "line:ruleId" for the rules of interest. */
function scan(lines: string[], ruleIds: string[], relPath = "app.py"): string[] {
  counter += 1;
  const root = path.join(temp, `case-${counter}`);
  writeFile(root, relPath, `${lines.join("\n")}\n`);
  const result = scanRules(inventory(root).files, ruleSet);
  return result.hits
    .filter((hit) => ruleIds.includes(hit.rule.id))
    .map((hit) => `${hit.line}:${hit.rule.id}`)
    .sort();
}

const SQL = ["py-sql-api", "py-sql-dynamic", "py-sql-injection"];

describe("py-sql-api: SQL text that is a plain string literal", () => {
  it("does not report a literal, whatever its quoting or layout", () => {
    expect(
      scan(
        [
          "def run(conn, cur, ticket, rows):",
          '    conn.execute("SELECT 1")',
          "    conn.execute('DELETE FROM t WHERE id = ?', (ticket,))",
          '    cur.executemany("INSERT INTO t (a, b) VALUES (?, ?)", rows)',
          '    cur.executescript("""',
          "        CREATE TABLE IF NOT EXISTS t (a TEXT);",
          "        CREATE INDEX IF NOT EXISTS i ON t (a);",
          '    """)',
          "    conn.execute(",
          '        "INSERT OR IGNORE INTO t "',
          '        "(a, b) "',
          '        "VALUES (?, ?)",',
          "        (1, 2),",
          "    )",
          "    conn.execute('''",
          "        SELECT a FROM t WHERE b = ? AND c = 'it''s'",
          "    ''', (ticket,)).fetchone()",
          '    conn.execute(r"SELECT \'a\\\\b\'")',
          '    conn.execute("")',
          '    conn.execute("SELECT \\"a\\" FROM t")',
        ],
        SQL,
      ),
    ).toEqual([]);
  });

  it("still reports SQL text that is a variable, a call or an attribute", () => {
    expect(
      scan(
        [
          "def run(conn, sql, params, stmts, q):",
          "    conn.execute(sql, params)",
          "    for s in stmts:",
          "        conn.execute(s)",
          "    conn.execute(build_query(q))",
          "    conn.execute(self.SQL)",
          "    conn.execute(",
          "        sql,",
          "    )",
        ],
        SQL,
      ),
    ).toEqual(["2:py-sql-api", "4:py-sql-api", "5:py-sql-api", "6:py-sql-api", "7:py-sql-api"]);
  });

  it("does not take a literal followed by an operator for a constant", () => {
    const hits = scan(
      [
        "def run(conn, name, table):",
        '    conn.execute("SELECT * FROM " + table)',
        '    conn.execute("SELECT * FROM %s" % table)',
        '    conn.execute("SELECT * FROM {}".format(table))',
        '    conn.execute("SELECT * FROM t WHERE n = \'%s\'" % name)',
      ],
      SQL,
    );
    expect(hits.map((hit) => hit.split(":")[0])).toEqual(["2", "3", "4", "5"]);
    expect(hits).not.toContain("2:py-sql-api");
  });
});

describe("py-sql-dynamic: f-strings written over several lines", () => {
  it("reports a triple-quoted f-string whose placeholder is on a later line", () => {
    expect(
      scan(
        [
          "def run(conn, df, sf, df_p):",
          '    row = conn.execute(f"""',
          "        SELECT COUNT(*) AS total",
          "        FROM trades",
          "        WHERE status = 'CLOSED' {df} {sf}",
          '    """, (*df_p,)).fetchone()',
          "    other = conn.execute(f'''",
          "        SELECT a FROM t {df}''').fetchone()",
          "    return row, other",
        ],
        SQL,
      ),
    ).toEqual(["2:py-sql-dynamic", "7:py-sql-dynamic"]);
  });

  it("reports adjacent f-string pieces when a later piece has the placeholder", () => {
    expect(
      scan(
        [
          "def run(conn, cols, ticket):",
          "    return conn.execute(",
          '        f"SELECT ticket, symbol FROM trades "',
          '        f"WHERE {cols} IS NOT NULL AND ticket = ?", (ticket,)',
          "    ).fetchall()",
        ],
        SQL,
      ),
    ).toEqual(["2:py-sql-dynamic"]);
  });

  it("reads a list of bound-parameter marks as a hotspot, not as an injected value", () => {
    expect(
      scan(
        [
          "def run(conn, tickets, kinds, key):",
          "    a = conn.execute(",
          '        f"SELECT ticket FROM trades WHERE ticket IN "',
          "        f\"({','.join('?' * len(tickets))})\", tickets",
          "    ).fetchall()",
          "    b = conn.execute(",
          "        f\"SELECT MAX(sent_at) FROM log WHERE kind IN ({', '.join('?' for _ in kinds)}) AND k=?\",",
          "        (*kinds, key),",
          "    ).fetchone()",
          "    return a, b",
        ],
        SQL,
      ),
    ).toEqual(["2:py-sql-dynamic", "6:py-sql-dynamic"]);
  });

  it("keeps a value formatted into the SQL text a finding", () => {
    expect(
      scan(
        [
          "def run(conn, name, ids):",
          "    conn.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
          '    conn.execute(f"SELECT * FROM users WHERE id IN ({ids})")',
          '    conn.execute(f"SELECT * FROM users WHERE id = {name}")',
        ],
        SQL,
      ),
    ).toEqual(["2:py-sql-injection", "3:py-sql-injection", "4:py-sql-injection"]);
  });
});

describe("py-path-api: joins whose later segments are constants", () => {
  const PATH = ["py-path-api"];

  it("does not report literal segments, ALL_CAPS constants or a nested base directory", () => {
    expect(
      scan(
        [
          "import os",
          '_DATA_SUBPATH = os.path.join("data", "historical")',
          "def find(cur, here):",
          "    cand = os.path.join(cur, _DATA_SUBPATH)",
          '    back = os.path.join(here, "..", "..", _DATA_SUBPATH)',
          "    sessions = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), 'auth_sessions.json')",
          '    conf = os.path.join(BASE_DIR, "conf", SETTINGS_FILE)',
          "    return cand, back, sessions, conf",
        ],
        PATH,
      ),
    ).toEqual([]);
  });

  it("still reports a segment that is a variable, an f-string or a call", () => {
    expect(
      scan(
        [
          "import os",
          "def find(base, symbol, name, Name):",
          '    a = os.path.join(base, f"{symbol}_M5.parquet")',
          "    b = os.path.join(UPLOAD_DIR, name)",
          '    c = os.path.join("/data", name)',
          "    d = os.path.join(base, name.lower())",
          "    e = os.path.join(base, Name)",
          "    return a, b, c, d, e",
        ],
        PATH,
      ),
    ).toEqual(["3:py-path-api", "4:py-path-api", "5:py-path-api", "6:py-path-api", "7:py-path-api"]);
  });
});

describe("py-timing-unsafe-compare: `sig` and `_mac` in files without signing", () => {
  const TIMING = ["py-timing-unsafe-compare"];

  it("does not report signal and MACD comparisons in a file that never signs or hashes", () => {
    expect(
      scan(
        [
          "import numpy as np",
          "import pandas as pd",
          "def gate(sig, trend, hist_sig, cross_sig, cfg):",
          "    if sig == trend:",
          "        return np.sign(sig)",
          "    agree = (hist_sig == cross_sig) & (hist_sig != 0)",
          "    weight = float(cfg.get('weight_mac', 1.0))",
          "    return agree, weight",
        ],
        TIMING,
      ),
    ).toEqual([]);
  });

  it("still reports a signature compared in a file that signs", () => {
    expect(
      scan(
        [
          "import hmac",
          "def check(sig, expected, body, key):",
          "    if sig == expected:",
          "        return True",
          "    return False",
        ],
        TIMING,
      ),
    ).toEqual(["3:py-timing-unsafe-compare"]);
  });

  it("still reports the unambiguous names without any other signal in the file", () => {
    expect(
      scan(
        [
          "def check(req, expected):",
          "    if req.signature == expected:",
          "        return 1",
          "    if req.api_key != expected:",
          "        return 2",
          "    if req.csrf_token == expected:",
          "        return 3",
          "    return 0",
        ],
        TIMING,
      ),
    ).toEqual([
      "2:py-timing-unsafe-compare",
      "4:py-timing-unsafe-compare",
      "6:py-timing-unsafe-compare",
    ]);
  });
});

describe("review of the hotspot changes", () => {
  it("matches many adjacent empty literals in linear time and keeps the rest of the file", () => {
    const started = Date.now();
    const hits = scan(
      [
        "import os",
        "def run(conn, x, request):",
        `    conn.execute(${'"" '.repeat(40)}+ x)`,
        '    os.system(request.args["c"])',
        '    conn.execute("SELECT " + request.args["q"])',
      ],
      [...SQL, "py-command-injection"],
    );
    expect(Date.now() - started).toBeLessThan(2000);
    expect(hits.map((hit) => hit.split(":")[0])).toEqual(["3", "4", "5"]);
  });

  it("keeps a value a finding when its expression merely holds a question mark", () => {
    expect(
      scan(
        [
          "def run(conn, x, d):",
          "    conn.execute(f\"SELECT * FROM t WHERE a = '{x or '?'}'\")",
          "    conn.execute(f\"SELECT * FROM t WHERE a = {x if x != '?' else 1}\")",
          "    conn.execute(f\"SELECT * FROM t WHERE a = {d['?']}\")",
          "    conn.execute(f\"SELECT * FROM t WHERE a = {x} AND b IN ({','.join('?' * 3)})\")",
        ],
        SQL,
      ),
    ).toEqual(["2:py-sql-injection", "3:py-sql-injection", "4:py-sql-injection", "5:py-sql-injection"]);
  });

  it("judges each os.path.join of a statement on its own", () => {
    expect(
      scan(
        [
          "import os",
          "def find(base, user, name):",
          "    a = os.path.join(base, user) if user else os.path.join(base, DEFAULT)",
          '    b = os.path.join(base, name) or os.path.join("data", "x")',
          '    c = os.path.join("a", "b") + os.path.join(base, name)',
          '    d = os.path.join(base, "a") + os.path.join("b", "c")',
          "    return a, b, c, d",
        ],
        ["py-path-api"],
      ),
    ).toEqual(["3:py-path-api", "4:py-path-api", "5:py-path-api"]);
  });

  it("reports a first segment built from a literal and a variable", () => {
    expect(
      scan(
        [
          "import os",
          "def find(user):",
          '    a = os.path.join("/srv/" + user, "index.html")',
          '    b = os.path.join("/srv/%s" % user, "index.html")',
          '    c = os.path.join(f"/srv/{user}", "index.html")',
          "    return a, b, c",
        ],
        ["py-path-api"],
      ),
    ).toEqual(["3:py-path-api", "4:py-path-api", "5:py-path-api"]);
  });

  it("reports a `sig` taken from request headers or checked with a signing library", () => {
    const TIMING = ["py-timing-unsafe-compare"];
    expect(
      scan(
        [
          "def hook(request, compute):",
          '    sig = request.headers.get("X-Hub-Sig")',
          "    if sig != compute(request.data):",
          "        return 403",
        ],
        TIMING,
      ),
    ).toEqual(["3:py-timing-unsafe-compare"]);
    expect(
      scan(["import nacl.bindings", "def check(their_sig, good_sig):", "    return their_sig == good_sig"], TIMING),
    ).toEqual(["3:py-timing-unsafe-compare"]);
  });

  it("sees f-strings over several lines in the rules of python-extra.yml too", () => {
    expect(
      scan(
        [
          "import paramiko",
          "def run(client, x):",
          '    client.exec_command(f"""',
          "        rm -rf {x}",
          '    """)',
          "    client.exec_command(",
          '        f"ls "',
          '        f"{x}")',
        ],
        ["py-paramiko-exec-dynamic"],
      ).map((hit) => hit.split(":")[0]),
    ).toEqual(["3", "6"]);
  });
});
