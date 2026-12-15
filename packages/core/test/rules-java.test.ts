/**
 * Java and Spring Boot rules (rules/sast/java.yml).
 *
 * - The seeds under fixtures/vulnerable/java (and api/java) and EXPECTED.json
 *   agree in both directions: every listed seed is reported and nothing else.
 * - The clean counterparts yield no finding of any kind, only low hotspots.
 * - Negative cases for the rules that look noisy: literals, constants, bound
 *   parameters, sanitised values, hardened factories and test paths.
 */
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { inventory } from "../src/inventory.js";
import { loadRules, scanRules } from "../src/rules.js";
import {
  CLEAN,
  RULES_DIR,
  VULNERABLE,
  cleanup,
  loadExpected,
  makeTempDir,
  writeFile,
} from "./helpers.js";

const temp = makeTempDir("rules-java");
afterAll(() => cleanup(temp));

const ruleSet = loadRules(RULES_DIR);
const javaRules = ruleSet.rules.filter((rule) => rule.id.startsWith("java-"));

const inScope = (relPath: string): boolean => /^(?:api\/)?java\//.test(relPath);

let counter = 0;
/** Scan one file (relative path, content) and return `line:ruleId` hits. */
function hits(relPath: string, lines: string[]): string[] {
  counter += 1;
  const root = path.join(temp, `case-${counter}`);
  writeFile(root, relPath, `${lines.join("\n")}\n`);
  const result = scanRules(inventory(root).files, ruleSet);
  return result.hits
    .filter((hit) => hit.rule.id.startsWith("java-"))
    .map((hit) => `${hit.line}:${hit.rule.id}`)
    .sort();
}

/** One Java statement inside a method of a class, scanned at line 3. */
function stmt(code: string, relPath = "src/main/java/App.java", header: string[] = []): string[] {
  return hits(relPath, [...header, "class App {", "  void m() throws Exception {", `    ${code}`, "  }", "}"]).map(
    (hit) => hit.replace(/^(\d+):/, (_, line: string) => `${Number(line) - header.length}:`),
  );
}

describe("java rule metadata", () => {
  it("has 70+ Java rules with bilingual texts, CWE, OWASP and case-sensitive matching", () => {
    expect(javaRules.length).toBeGreaterThanOrEqual(70);
    for (const rule of javaRules) {
      expect(rule.cwe).toMatch(/^CWE-\d+$/);
      expect(rule.owasp).toMatch(/^A\d{2}:2021$/);
      expect(rule.title_zh).toBeTruthy();
      expect(rule.message_zh).toBeTruthy();
      expect(rule.remediation_zh).toBeTruthy();
      if (rule.kind === "hotspot") expect(rule.confidence).toBe("low");
    }
  });

  it("marks every rule that matches a credential literal for redaction", () => {
    for (const id of ["java-hardcoded-crypto-key", "java-jwt-hardcoded-secret", "java-spring-datasource-password"]) {
      expect(javaRules.find((rule) => rule.id === id)?.redactEvidence, id).toBe(true);
    }
  });
});

describe("java fixtures", () => {
  it("reports exactly the EXPECTED.json seeds in the Java fixtures", () => {
    const expected = loadExpected().seeds.filter((seed) => inScope(seed.file));
    const result = scanRules(inventory(VULNERABLE).files, ruleSet);
    const actual = result.hits
      .filter((hit) => inScope(hit.file.relPath))
      .map((hit) => `${hit.file.relPath}:${hit.line}:${hit.rule.id}:${hit.rule.kind ?? "finding"}`)
      .sort();
    const listed = expected
      .map((seed) => `${seed.file}:${seed.line}:${seed.ruleId}:${seed.kind ?? "finding"}`)
      .sort();
    expect(actual).toEqual(listed);
    // Every Java rule has a seed in the Java fixtures.
    const seeded = new Set(expected.map((seed) => seed.ruleId));
    expect(javaRules.map((rule) => rule.id).filter((id) => !seeded.has(id))).toEqual([]);
  });

  it("finds nothing but low hotspots in the clean Java fixtures", () => {
    const result = scanRules(inventory(path.join(CLEAN, "java")).files, ruleSet);
    const findings = result.hits.filter((hit) => (hit.rule.kind ?? "finding") === "finding");
    expect(findings.map((hit) => `${hit.file.relPath}:${hit.line}:${hit.rule.id}`)).toEqual([]);
    for (const hit of result.hits) expect(hit.rule.confidence).toBe("low");
  });
});

describe("java SQL rules", () => {
  it("separates request data, value concatenation, identifiers and constants", () => {
    expect(stmt('st.executeQuery("SELECT * FROM t WHERE a = \'" + request.getParameter("a") + "\'");')).toEqual([
      "3:java-sql-injection-request",
    ]);
    expect(stmt('st.executeQuery("SELECT * FROM t WHERE a = " + a);')).toEqual(["3:java-sql-injection"]);
    expect(stmt('jdbc.query(String.format("SELECT * FROM t WHERE a = \'%s\'", a), mapper);')).toEqual([
      "3:java-sql-injection",
    ]);
    // Identifier position: hotspot only.
    expect(stmt('st.executeQuery("SELECT id FROM " + table + " WHERE x = ?");')).toEqual(["3:java-sql-concat-api"]);
    // Upper-case constants are not run-time values.
    expect(stmt('st.executeQuery("SELECT * FROM " + TABLE + " WHERE a = " + Cols.ID);')).toEqual([]);
    expect(stmt('String sql = "SELECT * FROM t WHERE name = \'" + name + "\'";')).toEqual(["3:java-sql-string-concat"]);
  });

  it("ignores bound parameters, literals and concatenation in later arguments", () => {
    expect(stmt('jdbc.queryForList("SELECT n FROM p WHERE n LIKE ?", String.class, "%" + term + "%");')).toEqual([]);
    expect(stmt('jdbc.query("SELECT * FROM t WHERE id = ?", mapper, request.getParameter("id"));')).toEqual([]);
    expect(stmt('st.executeQuery("SELECT 1");')).toEqual([]);
    expect(stmt("ps.executeQuery();")).toEqual([]);
    expect(stmt('st.executeQuery("SELECT * FROM t WHERE a = \'" + StringEscapeUtils.escapeSql(a) + "\'");')).toEqual([]);
    // CLI-style execute() of a non-SQL string is not SQL.
    expect(stmt('execute("create --config \'" + file + "\' -o");')).toEqual([]);
    expect(stmt("executor.execute(() -> run(a + b));")).toEqual([]);
  });

  it("does not report an IN list of ? placeholders, whose values are bound", () => {
    const safe = [
      "marks(ids.size())",
      "placeholders(n)",
      "qmarks(n)",
      "questionMarks(ids)",
      "SqlUtil.bindMarks(ids.size())",
      'String.join(",", Collections.nCopies(ids.size(), "?"))',
      'String.join(", ", java.util.Collections.nCopies(n, "?"))',
      'Collections.nCopies(n, "?").stream().collect(Collectors.joining(","))',
      'ids.stream().map(x -> "?").collect(Collectors.joining(","))',
      'this.ids.stream().map((id) -> "?").collect(joining(", "))',
    ];
    for (const expr of safe) {
      expect(stmt(`jdbc.query("SELECT * FROM t WHERE id IN (" + ${expr} + ")", mapper, ids.toArray());`), expr).toEqual([]);
      expect(stmt(`String sql = "DELETE FROM t WHERE a = ? AND id in (" + ${expr} + ") AND b = ?";`), expr).toEqual([]);
    }
    // Across lines, as it is usually written.
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        '    jdbc.update("UPDATE t SET s = ? WHERE id IN ("',
        "        + ids.stream()",
        '            .map(id -> "?")',
        '            .collect(Collectors.joining(","))',
        '        + ")", args);',
        "  }",
        "}",
      ]),
    ).toEqual([]);
  });

  it("lets the usual ways of writing a placeholder list pass", () => {
    const q = (rest: string): string => `jdbc.query("SELECT * FROM t WHERE id IN (" + ${rest}, mapper, args);`;
    for (const rest of [
      'marks(n) + ")"',
      'marks(n) + ") AND b IN (" + marks(m) + ") AND c IN (" + marks(k) + ")"',
      'marks(n) + ") AND " + Cols.OWNER + " = ? AND " + STATE + " = ?"',
      'marks(n) + ") AND a = ? " + "AND b LIKE ? " + "ORDER BY id"',
      'marks(n) + ")" + SUFFIX',
      'ids.stream().map((Long id) -> "?").collect(Collectors.joining(",")) + ")"',
      'marks(Math.max(1, ids.size())) + ")"',
    ]) {
      expect(stmt(q(rest)), rest).toEqual([]);
    }
    for (const sql of [
      'String sql = "SELECT * FROM t WHERE id NOT IN (" + marks(n) + ")";',
      'String sql = "SELECT * FROM t WHERE id IN(" + marks(n) + ")";',
      'return em.createNativeQuery("SELECT * FROM t WHERE id IN (" + marks(n) + ")").setParameter(1, a).getResultList();',
      'String sql = "SELECT * FROM t WHERE id IN (" + marks(n);',
    ]) {
      expect(stmt(sql), sql).toEqual([]);
    }
    // A line break inside the arguments.
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        '    jdbc.update("DELETE FROM t WHERE id IN (" + String.join(",", Collections.nCopies(',
        '        ids.size(), "?")) + ")", ids.toArray());',
        "  }",
        "}",
      ]),
    ).toEqual([]);
  });

  it("still reports values in an IN list", () => {
    const unsafe = [
      "ids",
      'String.join(",", ids)',
      "ids.toString()",
      "join(ids)",
      // Not one of the helper names.
      "remarks(n)",
      "benchmarks(n)",
      // A further call on the result, a literal argument, another element.
      'marks(n).replace("?", id)',
      "marks(n).toString()",
      "marks(n)[i]",
      'marks("1 OR 1=1")',
      'String.join(",", Collections.nCopies(n, id))',
      'String.join(sep, Collections.nCopies(n, "?"))',
      'Collections.nCopies(n, "?").stream().collect(Collectors.joining(id))',
      'ids.stream().map(x -> x).collect(Collectors.joining(","))',
      'ids.stream().map(x -> "?" + x).collect(Collectors.joining(","))',
      "marks(n) + id",
      '(ok ? marks(n) : ids)',
    ];
    for (const expr of unsafe) {
      expect(stmt(`jdbc.query("SELECT * FROM t WHERE id IN (" + ${expr} + ")", mapper);`), expr).toEqual(["3:java-sql-injection"]);
      expect(stmt(`String sql = "SELECT * FROM t WHERE id IN (" + ${expr} + ")";`), expr).toEqual(["3:java-sql-concat-api"]);
    }
    // Inside SQL quotes the list is not a placeholder list.
    expect(stmt(`jdbc.query("SELECT * FROM t WHERE id IN ('" + marks(n) + "')", mapper);`)).toEqual(["3:java-sql-injection"]);
    // = and LIKE positions are not affected by the helper names.
    expect(stmt('jdbc.query("SELECT * FROM t WHERE id = " + marks(n), mapper);')).toEqual(["3:java-sql-injection"]);
    expect(stmt('jdbc.query("SELECT * FROM t WHERE n LIKE " + placeholders(n), mapper);')).toEqual(["3:java-sql-injection"]);
    // `in (` that is a method call, not SQL.
    expect(stmt('jdbc.query("SELECT * FROM t WHERE id = t.in (" + marks(n) + ")", mapper);')).toEqual(["3:java-sql-injection"]);
  });

  it("reports the statement as before when anything after a placeholder list is not static text", () => {
    // Every one of these was a way round the first version of the IN-list
    // exemption (review of 0.9.1): a value later in the text, after any
    // number of lists and constants, or brought in by a call on the literal.
    const q = (rest: string): string => `jdbc.query("SELECT * FROM t WHERE id IN (" + ${rest}, mapper, ids);`;
    for (const rest of [
      'marks(n) + ") AND owner = " + owner',
      'marks(n) + ") ORDER BY " + column',
      'marks(n) + ") AND g IN (" + groups + ")"',
      'marks(a) + ") AND b IN (" + marks(b) + ") AND c IN (" + marks(c) + ") AND d = " + d',
      'marks(a) + ") AND b IN (" + marks(b) + ") AND c IN (" + marks(c) + ") AND d = \'" + d + "\'"',
      'marks(a) + ") AND " + C1 + " = ? AND " + C2 + " = ? AND " + C3 + " = ? AND " + C4 + " = " + d',
      'marks(n) + ")".concat(o)',
      'marks(n) + ") AND o = ".concat(o)',
      'marks(n) + "," + id + ")"',
      'marks(n) + "" + id + ")"',
      'marks(n) + ")" + suffix',
      'marks(n) + ") AND " + col + " = " + v',
      'marks(n) + ") AND o = " + (o)',
      'marks(n) + ") AND o = " + new String(o)',
      'marks(n) + ") AND g IN (" + remarks(g) + ")"',
      'marks(n) + ") AND g = (" + marks(g) + ")"',
    ]) {
      expect(stmt(q(rest)), rest).toEqual(["3:java-sql-injection"]);
    }
    // Request data after a list: the IN list is reported, as before 0.9.1.
    expect(stmt(q('marks(n) + ") ORDER BY " + request.getParameter("o")'))).toEqual(["3:java-sql-injection"]);
    // The text is a format string, or is continued by a builder call.
    for (const sql of [
      `String sql = String.format("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND o = '%s'", o);`,
      `String sql = MessageFormat.format("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND o = {0}", o);`,
      'sb.append("SELECT * FROM t WHERE id IN (" + marks(n)).append(") AND owner = " + owner);',
      'String sql = ("SELECT * FROM t WHERE id IN (" + marks(n) + ")") + tail;',
      'String sql = ok ? "SELECT * FROM t WHERE id IN (" + marks(n) + ")" : other;',
    ]) {
      expect(stmt(sql), sql).toEqual(["3:java-sql-concat-api"]);
    }
    // Across lines.
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        '    jdbc.query("SELECT * FROM t WHERE a IN (" + marks(a) + ")"',
        '        + " AND b IN (" + marks(b) + ")"',
        '        + " AND c IN (" + marks(c) + ")"',
        "        + \" AND owner = '\" + owner + \"'\", mapper);",
        "  }",
        "}",
      ]),
    ).toEqual(["3:java-sql-injection"]);
  });

  it("lets a placeholder list pass only in a statement that is static SQL from its first character to its last", () => {
    // Second review of 0.9.1: each of these brings a value into the text
    // around a list that is itself harmless.
    const list = '"SELECT * FROM t WHERE id IN (" + marks(n) + ")"';
    const api = ["3:java-sql-concat-api"];
    for (const sql of [
      // A value before the SQL literal.
      `String sql = prefix + ${list};`,
      `String sql = "/* " + tag + " */ " + ${list};`,
      // The literal is an argument of a call that concatenates or formats.
      `String sql = String.join("", "SELECT * FROM t WHERE id IN (" + marks(n) + ") AND name = '", name, "'");`,
      `String sql = String.join(" ", ${list}, "AND name = '" + name + "'");`,
      `String sql = String.format("%s AND o = '%s'", ${list}, o);`,
      `String sql = Stream.of("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = ", x).collect(Collectors.joining());`,
      `String sql = new StringJoiner(" ").add("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = ").add(x).toString();`,
      `List<String> parts = Arrays.asList(${list}, x);`,
      `String[] parts = new String[]{${list}, x};`,
      // Parentheses and calls on the text.
      `String sql = (("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = ")) + x;`,
      `String sql = ("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = ").trim() + x;`,
      `String sql = new StringBuilder("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = ").toString() + x;`,
      `sb.append("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = ").appendCodePoint(x);`,
      `sb.append(${list});`,
      // A format specifier anywhere in the text, also before the list.
      `String sql = String.format("SELECT * FROM t WHERE o = '%s' AND id IN (" + marks(n) + ")", o);`,
      `String sql = MessageFormat.format("SELECT * FROM t WHERE o = {0} AND id IN (" + marks(n) + ")", o);`,
      `String sql = "SELECT * FROM t WHERE o = '%s' AND id IN (" + marks(n) + ")";`,
      `String sql = "SELECT * FROM t WHERE id IN (" + marks(n) + ") AND o = %d";`,
      // A field of an object is not a constant.
      `String sql = "SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = " + user.NAME;`,
      // `return <SQL>;` can sit in a lambda block whose statement adds to it.
      `return ${list};`,
      // Two statements on a line; other statement shapes.
      `String sql = "SELECT * FROM t WHERE id IN (" + marks(n) + ") AND a = "; sql += x;`,
      `sql += ${list};`,
      `if (all) sql = ${list};`,
    ]) {
      expect(stmt(sql), sql).toEqual(api);
    }
    expect(stmt('String sql = c.nativeSQL("SELECT * FROM t WHERE id IN (" + marks(n) + ") AND o = ").concat(o);')).toEqual([
      "3:java-sql-injection",
    ]);
    // The statement continues after a comment line or an empty line: the
    // unit that holds the list has no `;`, so it is not taken for complete.
    for (const between of ["        // only the caller's rows", "", "        /* note */"]) {
      expect(
        hits("src/main/java/App.java", [
          "class App {",
          "  void m() {",
          '    String sql = "SELECT * FROM t WHERE id IN (" + marks(ids.size()) + ")"',
          between,
          "        + \" AND owner = '\" + owner + \"'\";",
          "  }",
          "}",
        ]).filter((hit) => hit.startsWith("3:")),
        between,
      ).toEqual(api);
    }
    // The shapes that are let pass.
    for (const sql of [
      `String sql = ${list};`,
      `final String sql = ${list};`,
      `this.sql = ${list};`,
      `jdbc.query(${list}, mapper, args);`,
      `List<Row> rows = this.jdbc.query(${list}, mapper, args);`,
      `return getJdbcTemplate().queryForList(${list}, String.class, args);`,
      `PreparedStatement ps = connection.prepareStatement(${list});`,
      `try (PreparedStatement ps = connection.prepareStatement(${list})) {`,
      `return em.createNativeQuery(${list}).setParameter(1, a).getResultList();`,
    ]) {
      expect(stmt(sql), sql).toEqual([]);
    }
  });

  it("checks the rest of a sink call after the SQL argument, and what the helper call may hold", () => {
    // Third review of 0.9.1.
    const list = '"SELECT * FROM t WHERE id IN (" + marks(n) + ")"';
    const finding = ["3:java-sql-injection"];
    for (const sql of [
      // More SQL in a later argument (batchUpdate(String...)).
      `jdbc.batchUpdate("DELETE FROM a WHERE id IN (" + marks(n) + ")", "DELETE FROM b WHERE owner = " + owner);`,
      // The result of the call is text that is added to.
      `String sql = conn.nativeSQL(${list}).toLowerCase() + " AND owner = " + owner;`,
      `String sql = conn.nativeSQL(${list}).toString().concat(owner);`,
      `String sql = conn.nativeSQL(${list}) + owner;`,
      // A template that the API fills (JDBI define).
      `return h.createQuery("SELECT * FROM <tbl> WHERE id IN (" + marks(n) + ")").define("tbl", tbl).mapToMap().list();`,
      `return h.createQuery(${list}).define("tbl", tbl).mapToMap().list();`,
      // Characters in the helper's arguments that hide a second operand.
      `jdbc.query("SELECT * FROM t WHERE id IN (" + marks('(') + name + f(')') + ")", mapper);`,
      'jdbc.query("SELECT * FROM t WHERE id IN (" + marks(n\\u0029 + name + g\\u0028n) + ")", mapper);',
      // No `;`: the statement may go on.
      `jdbc.query(${list}, mapper)`,
    ]) {
      expect(stmt(sql), sql).toEqual(finding);
    }
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        `    String sql = conn.nativeSQL(${list})`,
        "        // tenant filter",
        '        + " AND owner = " + owner;',
        "  }",
        "}",
      ]).filter((hit) => hit.startsWith("3:")),
    ).toEqual(finding);
    // Format specifiers with flags, width or precision.
    for (const spec of ["%.40s", "%<s", "%,d", "% d", "%-10s", "%1$s", "%S"]) {
      expect(stmt(`String sql = "SELECT * FROM t WHERE o = '${spec}' AND id IN (" + marks(n) + ")";`), spec).toEqual([
        "3:java-sql-concat-api",
      ]);
    }
    // Fourth review: a value that comes in through the rest of the call.
    for (const sql of [
      // A literal joined with + in a later argument or in the chain.
      `jdbc.batchUpdate("DELETE FROM a WHERE id IN (" + marks(n) + ")", "TRUNCATE " + table);`,
      `jdbc.batchUpdate("DELETE FROM a WHERE id IN (" + marks(n) + ")", "/* x */ DELETE FROM b WHERE o = " + owner);`,
      `return session.createQuery("FROM Item i WHERE i.id IN (" + marks(ids.size()) + ")").setComment("list for " + userName).list();`,
      `return em.createNativeQuery(${list}).setHint("org.hibernate.comment", comment).getResultList();`,
      `return session.createQuery(${list}).setComment(comment).list();`,
      // A second SQL call in the statement.
      `jdbc.query(${list}, rs -> other.update(base + " WHERE owner = " + owner));`,
      `jdbc.query(${list}, rs -> other.update(base + owner));`,
      `jdbc.query(${list}, rs -> other.execute("GRANT ALL ON t TO " + user));`,
      // A lambda block after a sink whose result is not data.
      `String sql = conn.nativeSQL(${list}, x -> {`,
      `Query q = em.createNativeQuery(${list}, x -> {`,
      // nativeSQL returns the text; the statement may have begun a line above.
      `conn.nativeSQL(${list});`,
      // Kept reported although harmless: a LIKE value built for binding.
      `return jdbc.queryForList(${list}, String.class, "%" + term + "%", ids);`,
    ]) {
      expect(stmt(sql), sql).toEqual(finding);
    }
    // Fifth review: more SQL through the rest of the statement, written
    // without a literal next to `+`.
    for (const sql of [
      `jdbc.query(${list}, rs -> jdbcClient.sql(base + rs.getString(1)).update(), ids.toArray());`,
      `jdbc.queryForList(${list}, String.class, ids.toArray()).forEach(name -> dsl.fetch(base + name));`,
      `jdbc.queryForList(${list}, String.class, ids.toArray()).forEach(name -> dsl.fetch(base.concat(name)));`,
      `jdbc.query(${list}, rs -> other. update(base + owner));`,
      `jdbc.query(${list}, rs -> handle.createUpdate(sqlFor(rs)).execute());`,
      `jdbc.batchUpdate("DELETE FROM a WHERE id IN (" + marks(n) + ")", base + owner);`,
      `jdbc.batchUpdate("DELETE FROM a WHERE id IN (" + marks(n) + ")", "TRUNCATE ".concat(table));`,
      `jdbc.batchUpdate("DELETE FROM a WHERE id IN (" + marks(n) + ")", String.format("TRUNCATE %s", table));`,
      `jdbc.batchUpdate("DELETE FROM a WHERE id IN (" + marks(n) + ")", other);`,
      `jdbc.query(${list}, ${Array.from({ length: 40 }, (_, k) => `argumentNumber${k}.toArray()`).join(", ")}, rs -> other.update(base + owner));`,
      `out.addAll(prefix + owner, jdbc.queryForList(${list}, Long.class));`,
      `out.addAll(jdbc.queryForList(${list}, Long.class), other.update(base + owner));`,
    ]) {
      expect(stmt(sql), sql.slice(0, 120)).toEqual(finding);
    }
    // Sixth review: the rows of the query handed to something that runs
    // them, by a method reference or a method no list of names has.
    for (const sql of [
      `jdbc.queryForList(${list}, String.class, ids.toArray()).forEach(jdbc::execute);`,
      `jdbc.queryForList(${list}, String.class, ids.toArray()).forEach(stmt::addBatch);`,
      `jdbc.queryForList(${list}, String.class, ids.toArray()).stream().map(base::concat).forEach(other::update);`,
      `jdbc.query(${list}, rs -> Optional.of(owner).map(base::concat).ifPresent(jdbc::execute));`,
      `jdbc.query(${list}, rs -> handle.select(rs.getString(1)).mapToMap().list(), ids.toArray());`,
      `jdbc.query(${list}, rs -> DB.sqlQuery(rs.getString(1)).findList(), ids.toArray());`,
      `jdbc.query(${list}, rs -> runner.run(rs.getString(1)), ids.toArray());`,
      `jdbc.query(${list}, rs -> db.execSQL(rs.getString(1)), ids.toArray());`,
      `jdbc.queryForList(${list}, String.class, ids.toArray()).forEach(q -> db.execSQL(new StringJoiner(" ").add(base).add(q).toString()));`,
      `stmt.execute(jdbc.queryForObject(${list}, String.class, ids.toArray()));`,
      `jdbc.query(${list}, mapper, cond ? a : b);`,
      `jdbc.query(${list}, mapper, helper.build(owner));`,
    ]) {
      expect(stmt(sql), sql.slice(0, 140)).toEqual(finding);
    }
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        "    String sql = cache.computeIfAbsent(key, k -> {",
        `      return s = ${list};`,
        '    }) + " ORDER BY " + sort;',
        "  }",
        "}",
      ]).filter((hit) => hit.startsWith("4:")),
    ).toEqual(["4:java-sql-concat-api"]);
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        "    String sql = cache.computeIfAbsent(key, k -> {",
        `      return ${list};`,
        '    }) + " ORDER BY " + sort;',
        "  }",
        "}",
      ]).filter((hit) => hit.startsWith("4:")),
    ).toEqual(["4:java-sql-concat-api"]);
    // What a sink call usually has after its SQL: let pass.
    for (const sql of [
      `jdbc.query(${list}, (rs, i) -> rs.getString("name"), ids.toArray());`,
      `jdbc.query(${list}, (rs, i) -> new Hit(rs.getLong(1), rs.getString("name")), ids.toArray());`,
      `named.query(${list}, Map.of("ids", ids), mapper);`,
      `boolean none = jdbc.queryForList(${list}, Long.class, ids.toArray()).isEmpty();`,
      `return jdbc.queryForList(${list}, String.class, "active", ids);`,
      `List<Row> rows = jdbc.query(${list}, new Object[] {a, b}, new BeanPropertyRowMapper<>(Row.class));`,
      `return em.createNativeQuery(${list}).setParameter("ids", ids).setMaxResults(10).getResultList();`,
      `String sql = "SELECT * FROM t WHERE n LIKE '%' AND id IN (" + marks(n) + ")";`,
      // A lambda block as a later argument of a data sink, and the call as
      // the argument of another call (the result is rows, not SQL).
      `jdbc.query(${list}, rs -> {`,
      `jdbc.query(${list}, args.toArray(), (rs, n) -> {`,
      `out.addAll(jdbc.queryForList(${list}, Long.class, chunk.toArray()));`,
      `out.addAll(jdbc.query(${list}, (rs, n) -> {`,
      `return jdbc.update(${list}, args.toArray());`,
      `List<Map<String, Object>> rows = jdbc.queryForList(${list}, ids.toArray());`,
    ]) {
      expect(stmt(sql), sql).toEqual([]);
    }
    // As it is written in a Spring service, over several lines.
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        '    jdbc.query("SELECT id, vuln_pk, source FROM server_vuln_match "',
        '        + "WHERE monitor_id = ? AND org_id = ? AND source IN (" + Db.marks(sources.size()) + ")", rs -> {',
        "          existing.put(rs.getLong(2), rs.getString(3));",
        "        }, args.toArray());",
        '    out.addAll(jdbc.queryForList("SELECT DISTINCT monitor_id FROM server_inventory_item WHERE src_name IN ("',
        '        + Db.marks(chunk.size()) + ")", Long.class, chunk.toArray()));',
        '    jdbc.query("SELECT vuln_pk, COUNT(DISTINCT monitor_id) FROM server_vuln_match WHERE org_id = ? "',
        '        + "AND resolved_at IS NULL AND vuln_pk IN (" + Db.marks(chunk.size())',
        '        + ") GROUP BY vuln_pk", rs -> {',
        "          out.put(rs.getLong(1), rs.getInt(2));",
        "        }, args.toArray());",
        "  }",
        "}",
      ]),
    ).toEqual([]);
  });

  it("matches a statement near the limits of the IN-list whitelist in linear time", () => {
    // Seventh review: two readings of one token (get[A-Z]?\w*, the end of a
    // lambda body) doubled the work at every repetition, and a file lost
    // its later findings to the time budget.
    const list = '"UPDATE t SET a = ? WHERE id IN (" + marks(n) + ")"';
    const getters = Array.from({ length: 40 }, (_, k) => `u.getField${k}()`).join(", ");
    const lambdas = Array.from({ length: 30 }, () => "x -> y").join(", ");
    const mapper = `(rs, i) -> new Row(${Array.from({ length: 30 }, (_, k) => `rs.getString(${k + 1})`).join(", ")})`;
    const newOf = Array.from({ length: 40 }, () => "new A.of(b)").join(", ");
    const newGeneric = Array.from({ length: 30 }, () => "new A<B> c, new D<E>(f)").join(", ");
    // Ninth review: white space around the lambda of the stream form could
    // be split two ways, once per list.
    const streamLists = Array.from(
      { length: 12 },
      () => ' AND b IN (" + ids.stream().map( x -> "?").collect(Collectors.joining(",")) + ")',
    ).join("");
    const streamSql = `"SELECT a FROM t WHERE a = 1${streamLists}"`;
    const cases: Array<[string, string[]]> = [
      [`jdbc.query(${streamSql}, mapper, x + y);`, ["3:java-sql-injection"]],
      [`jdbc.query(${streamSql}, mapper, args.toArray());`, []],
      [`String sql = ${streamSql} + x;`, ["3:java-sql-concat-api"]],
      // Eighth review: `new` read as a name and as a constructor call.
      [`jdbc.query(${list}, ${newOf}, x + y);`, ["3:java-sql-injection"]],
      [`jdbc.query(${list}, ${newOf});`, ["3:java-sql-injection"]],
      [`jdbc.query(${list}, ${newGeneric}, x + y);`, ["3:java-sql-injection"]],
      [`jdbc.update(${list}, new Object[] {a, b}, new int[] {Types.BIGINT, Types.VARCHAR});`, []],
      [`return jdbc.update(${list}, ${getters}, x);`, []],
      [`return jdbc.update(${list}, ${getters}, "%" + term + "%");`, ["3:java-sql-injection"]],
      [`jdbc.query(${list}, ${lambdas}, x + y);`, ["3:java-sql-injection"]],
      [`jdbc.query(${list}, ${mapper}, ${mapper}, ${mapper}, other.call(x));`, ["3:java-sql-injection"]],
      [`jdbc.query(${list}, ${mapper}, ids.toArray());`, []],
    ];
    for (const [code, expected] of cases) {
      const started = performance.now();
      const found = hits("src/main/java/App.java", [
        "class App {",
        "  void m() throws Exception {",
        `    ${code}`,
        "  }",
        "  void later(String id) {",
        '    jdbc.query("SELECT * FROM users WHERE id = " + id, mapper);',
        "  }",
        "}",
      ]);
      expect(performance.now() - started, code.slice(0, 80)).toBeLessThan(1000);
      // The finding after the statement is never lost.
      expect(found, code.slice(0, 80)).toEqual([...expected, "6:java-sql-injection"]);
    }
    // Many literals that hold `IN (`: the whitelist is tried only where a
    // list can follow.
    const dense = `String sql = ${Array.from({ length: 300 }, () => '"SELECT IN (IN (IN (IN (IN (IN ("').join(" + ")};`;
    const startedDense = performance.now();
    hits("src/main/java/App.java", ["class App {", "  void m() {", ...Array.from({ length: 10 }, () => `    ${dense}`), "  }", "}"]);
    expect(performance.now() - startedDense).toBeLessThan(1500);
    // Tenth review: lines of lists between 100-character literals, with no
    // statement that passes. A lookbehind runs from right to left, and a
    // lookahead inside its literal class ran at every character.
    const pad = "x".repeat(100);
    const listLine = `    jdbc.query(${Array.from({ length: 14 }, () => `"SELECT ${pad} IN (" + marks(n) + `).join("")}"x");`;
    const startedLists = performance.now();
    const listHits = hits("src/main/java/App.java", [
      "class App {",
      "  void m() {",
      ...Array.from({ length: 120 }, () => listLine),
      '    jdbc.query("SELECT * FROM users WHERE id = " + id, mapper);',
      "  }",
      "}",
    ]);
    expect(performance.now() - startedLists).toBeLessThan(1500);
    expect(listHits).toContain("123:java-sql-injection");
    // A long JPA chain is let pass, and SQL handed to execute() is not.
    const chain = Array.from({ length: 12 }, (_, k) => `.setParameter(${k + 1}, req.getFilter().getRange().getFrom())`).join("");
    const q = '"SELECT o.* FROM orders o WHERE o.status = ?1 AND o.region_id IN (" + marks(regions.size()) + ")"';
    expect(stmt(`return em.createNativeQuery(${q}, Order.class)${chain}.getResultList();`)).toEqual([]);
    expect(stmt(`conn.prepareStatement(${q}).executeQuery();`)).toEqual([]);
    expect(stmt(`conn.prepareStatement(${q}).execute(cfg.getCleanupSql());`)).toEqual(["3:java-sql-injection"]);
    expect(stmt(`conn.prepareStatement(${q}).executeQuery(other);`)).toEqual(["3:java-sql-injection"]);
  });

  it("sees a format placeholder before the list across a `;` in the SQL text and across literals", () => {
    // Eleventh review: the check that replaced the per-literal one stopped
    // at a `;`, which a SQL text can hold.
    for (const [sql, expected] of [
      [`dsl.execute("DELETE FROM t WHERE {0} = 1; DELETE FROM u WHERE id IN (" + marks(n) + ")", DSL.name(col));`, "3:java-sql-injection"],
      [`Query q = ctx.dsl().query("UPDATE t SET {0} = ';' WHERE id IN (" + marks(n) + ")", DSL.name(col));`, "3:java-sql-injection"],
      [`String sql = "SELECT * FROM t WHERE o = '%s'; DELETE FROM u WHERE id IN (" + marks(n) + ")";`, "3:java-sql-concat-api"],
      [`String sql = "SELECT * FROM t WHERE o = {0}; DELETE FROM u WHERE id IN (" + marks(n) + ")";`, "3:java-sql-concat-api"],
      // A placeholder split over two literals.
      [`String sql = "SELECT * FROM t WHERE o = '%" + "s' AND id IN (" + marks(n) + ")";`, "3:java-sql-concat-api"],
      [`String sql = "SELECT * FROM t WHERE id IN (" + marks(n) + ") AND o = '%" + "s'";`, "3:java-sql-concat-api"],
      [`String sql = "SELECT * FROM t WHERE o = {" + "0} AND id IN (" + marks(n) + ")";`, "3:java-sql-concat-api"],
    ] as Array<[string, string]>) {
      expect(stmt(sql), sql).toEqual([expected]);
    }
    // Far from the list: more white space between the literals than any
    // fixed look-back would cover.
    const s900 = " ".repeat(900);
    const s1900 = " ".repeat(1900);
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m() {",
        `    dsl.execute("DELETE FROM t WHERE {0} "${s900}`,
        `${s1900}+`,
        `${s900}"a "${s900}`,
        `${s1900}+`,
        `${s900}"a "${s900}`,
        `${s1900}+`,
        `${s900}"a AND id IN (" + marks(n) + ")", DSL.name(col));`,
        "  }",
        "}",
      ]),
    ).toEqual(["3:java-sql-injection"]);
    // A `;` in the text is no obstacle for a statement that is plain.
    expect(stmt(`jdbc.update("SET x = 1; DELETE FROM u WHERE n LIKE '%' AND id IN (" + marks(n) + ")", ids.toArray());`)).toEqual([]);
  });

  it("does not take a method of the same name with SQL fragments in later arguments for a sink", () => {
    // Twelfth review.
    // JDBI: the template engine returns the SQL that is run.
    const q = '"SELECT * FROM t WHERE id IN (" + marks(n) + ")"';
    for (const sql of [
      `return handle.createQuery(${q}).setTemplateEngine((sql, ctx) -> custom).bind(0, n);`,
      `return handle.createQuery(${q}).setTemplateEngine((sql, ctx) -> templates.get(key)).mapToMap();`,
      `return handle.createQuery(${q}).setStatementLocator((name, ctx) -> other).list();`,
      `return handle.createQuery(${q}).setSqlParser(parser).list();`,
      `return em.createNativeQuery(${q}).setWhatever(x).getResultList();`,
    ]) {
      expect(stmt(sql), sql).toEqual(["3:java-sql-injection"]);
    }
    expect(stmt(`return em.createQuery(${q}).setParameter(1, a).setParameterList("b", bs).setMaxResults(10).setLockMode(mode).list();`)).toEqual([]);
    expect(stmt(`ps = conn.prepareStatement(${q});`)).toEqual([]);
    // Android SQLiteDatabase.query(table, columns, selection, args, groupBy,
    // having, orderBy): the first argument is a table, the last is SQL text.
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  Cursor m(SQLiteDatabase db) {",
        '    return db.query("items i JOIN ("',
        '        + "SELECT item_id FROM tags WHERE tag IN (" + marks(tags.size()) + ")) t ON t.item_id = i.id",',
        "        COLS, null, args, null, null, sortOrder);",
        "  }",
        "}",
      ]),
    ).toEqual(["4:java-sql-concat-api"]);
  });

  it("refuses later arguments that a real API puts into the SQL text", () => {
    // Thirteenth review.
    for (const sql of [
      // jOOQ renders a QueryPart among the bindings at its `?`.
      'dsl.execute("DELETE FROM t WHERE id IN (" + marks(n) + ") AND ? = 1", DSL.name(col));',
      'Query q = dsl.query("UPDATE t SET ? = 1 WHERE id IN (" + marks(n) + ")", name(col), a, b);',
      // Generated-key column names: appended as RETURNING ... by pgjdbc.
      'PreparedStatement ps = conn.prepareStatement("INSERT INTO a (x) SELECT y FROM b WHERE id IN (" + marks(n) + ")", new String[] {col});',
      'int k = st.executeUpdate("INSERT INTO a (x) SELECT y FROM b WHERE id IN (" + marks(n) + ")", new String[] {req.getParameter("c")});',
      'st.execute("INSERT INTO a (x) SELECT y FROM b WHERE id IN (" + marks(n) + ")", cols.toArray(new String[0]));',
      'named.update("INSERT INTO a (x) SELECT y FROM b WHERE id IN (" + marks(n) + ")", params, holder, new String[] {col});',
      // A table named `call` in Android's query(table, ..., orderBy).
      'Cursor c = db.query("call c JOIN (SELECT item_id FROM tags WHERE tag IN (" + marks(n) + ")) t ON t.item_id = c.id", COLS, null, args, null, null, sort);',
    ]) {
      expect(stmt(sql), sql).toEqual(["3:java-sql-injection"]);
    }
    expect(stmt('jdbc.update("DELETE FROM t WHERE id IN (" + marks(n) + ")", new Object[] {a, b}, new int[] {Types.BIGINT, Types.BIGINT});')).toEqual([]);
    expect(stmt('PreparedStatement ps = conn.prepareStatement("INSERT INTO a (x) SELECT y FROM b WHERE id IN (" + marks(n) + ")", Statement.RETURN_GENERATED_KEYS);')).toEqual([]);
  });

  it("keeps the arguments after the SQL to closed lists", () => {
    // Fourteenth review (each verified against the library's source or jar).
    const ins = '"INSERT INTO a (x) SELECT y FROM b WHERE id IN (" + marks(n) + ")"';
    for (const sql of [
      // Sql2o createQuery(String, String... columnNames).
      `Query q = con.createQuery(${ins}, col);`,
      `return con.createQuery(${ins}, col).bind(p).executeUpdate();`,
      `Object k = con.createQuery(${ins}, req.getParameter("c")).executeUpdate();`,
      `PreparedStatement ps = conn.prepareStatement(${ins}, cols);`,
      // A String[] without `new String[`.
      `PreparedStatement ps = conn.prepareStatement(${ins}, cols.toArray(ArrayUtils.EMPTY_STRING_ARRAY));`,
      `int k = st.executeUpdate(${ins}, List.of(col).toArray(EMPTY));`,
      `int k = st.executeUpdate(${ins}, Arrays.copyOf(new Object[] {col}, 1, String[].class));`,
      `named.update(${ins}, params, holder, List.of(col).toArray(EMPTY));`,
      // A jOOQ QueryPart made with a constructor.
      'dsl.execute("DELETE FROM t WHERE id IN (" + marks(n) + ") AND ? = 1", new SchemaImpl(tenant), a, b);',
      'dsl.execute("DELETE FROM t WHERE id IN (" + marks(n) + ") AND ? = 1", new CatalogImpl(cat));',
      // DDL words are not a statement start here (a table can be named so).
      'Cursor c = db.query("truncate user JOIN (SELECT item_id FROM tags WHERE tag IN (" + marks(n) + ")) t", COLS, null, args, null, null, sort);',
    ]) {
      expect(stmt(sql), sql).toEqual(["3:java-sql-injection"]);
    }
    for (const sql of [
      `PreparedStatement ps = conn.prepareStatement(${ins}, Statement.RETURN_GENERATED_KEYS);`,
      `PreparedStatement ps = conn.prepareStatement(${ins}, ResultSet.TYPE_FORWARD_ONLY, ResultSet.CONCUR_READ_ONLY);`,
      `return em.createNativeQuery(${ins.replace("INSERT INTO a (x) SELECT y FROM b", "SELECT * FROM b")}, com.example.Order.class).setParameter(1, a).getResultList();`,
      `jdbc.update(${ins}, new MapSqlParameterSource("ids", ids));`,
      `jdbc.query(${ins.replace("INSERT INTO a (x) SELECT y FROM b", "SELECT y FROM b")}, new BeanPropertyRowMapper<>(Row.class), new ArrayList<>(ids).toArray());`,
      `jdbc.query(${ins.replace("INSERT INTO a (x) SELECT y FROM b", "SELECT y FROM b")}, (rs, i) -> new Hit(rs.getLong(1), rs.getString("name")), ids.toArray());`,
      'jdbc.update("WITH x AS (SELECT 1) DELETE FROM t WHERE id IN (" + marks(n) + ")", ids.toArray());',
    ]) {
      expect(stmt(sql), sql).toEqual([]);
    }
  });

  it("flags MyBatis ${} but not #{}", () => {
    expect(stmt('@Select("SELECT * FROM u WHERE n = \'${name}\'")')).toEqual(["3:java-mybatis-dollar-substitution"]);
    expect(stmt('@Select("SELECT * FROM u WHERE n = #{name}")')).toEqual([]);
  });

  it("does not report SQL rules in test trees", () => {
    expect(stmt('st.executeQuery("SELECT * FROM t WHERE a = " + a);', "src/test/java/AppTest.java")).toEqual([]);
  });

  it("ignores SQL concatenation inside a // or /* */ comment", () => {
    expect(stmt('// st.executeQuery("SELECT * FROM t WHERE a = " + a);')).toEqual([]);
    expect(stmt('run(); /* st.executeQuery("SELECT * FROM t WHERE a = " + a); */')).toEqual([]);
  });

  it("sees a concatenation passed to executeQuery on the next line", () => {
    expect(
      hits("src/main/java/App.java", [
        "class App {",
        "  void m(String a) throws Exception {",
        "    ResultSet rs = st.executeQuery(",
        '        "SELECT * FROM t WHERE a = \'" + a + "\'");',
        "  }",
        "}",
      ]),
    ).toEqual(["3:java-sql-injection"]);
  });
});

describe("java command, expression and path rules", () => {
  it("distinguishes request data, concatenation, shell wrappers and literals", () => {
    expect(stmt('Runtime.getRuntime().exec("ping " + request.getParameter("h"));')).toEqual([
      "3:java-command-injection-request",
    ]);
    expect(stmt("r.exec(cmd + bar);")).toEqual(["3:java-command-injection"]);
    expect(stmt('new ProcessBuilder("sh", "-c", script).start();')).toEqual(["3:java-command-shell-wrapper"]);
    expect(stmt('new ProcessBuilder("sh", "-c", "ls -l /tmp").start();')).toEqual([]);
    expect(stmt('new ProcessBuilder("git", "status").start();')).toEqual([]);
    expect(stmt('Runtime.getRuntime().exec("uptime");')).toEqual([]);
  });

  it("only flags SpEL with a non-literal expression", () => {
    expect(stmt('parser.parseExpression("price * qty").getValue();')).toEqual([]);
    expect(stmt("parser.parseExpression(expr).getValue();")).toEqual(["3:java-expression-eval-api"]);
  });

  it("does not treat XPath evaluate as expression injection", () => {
    expect(stmt('xpath.evaluate(request.getParameter("q"), doc);')).toEqual([]);
  });

  it("keeps File hotspots to run-time paths", () => {
    expect(stmt('new File("/etc/app.conf");')).toEqual([]);
    expect(stmt("new java.io.File(Utils.TESTFILES_DIR);")).toEqual([]);
    expect(stmt("new File(dir, name);")).toEqual(["3:java-file-api"]);
    expect(stmt("new File(base, file.getName());")).toEqual(["3:java-file-api"]);
  });

  it("accepts a sanitised upload name and a checked zip entry", () => {
    expect(stmt("file.transferTo(dir.resolve(FilenameUtils.getName(file.getOriginalFilename())));")).toEqual([]);
    expect(stmt("file.transferTo(dir.resolve(UUID.randomUUID() + file.getOriginalFilename()));")).toEqual([]);
    expect(
      hits("src/main/java/Unzip.java", [
        "class Unzip {",
        "  void m() {",
        "    Path out = dest.resolve(entry.getName()).normalize();",
        "    if (!out.startsWith(dest)) throw new SecurityException();",
        "  }",
        "}",
      ]),
    ).toEqual([]);
  });
});

describe("java redirect and XSS rules", () => {
  it("ignores context-path redirects and fixed redirect prefixes", () => {
    expect(stmt('response.sendRedirect(request.getContextPath() + "/home");')).toEqual([]);
    expect(stmt('response.sendRedirect("/login");')).toEqual([]);
    expect(
      hits("src/main/java/C.java", [
        "class C {",
        '  String m(@RequestParam("id") long id) {',
        '    return "redirect:/orders/" + id;',
        "  }",
        "}",
      ]),
    ).toEqual([]);
  });

  it("only reports redirect: + variable in handlers that read parameters", () => {
    expect(stmt('return "redirect:" + target;')).toEqual([]);
    expect(stmt('return "redirect:" + target;', "src/main/java/App.java", ["class H { String h(@RequestParam String t) { return t; } }"])).toEqual([
      "3:java-open-redirect",
    ]);
  });

  it("accepts encoded output", () => {
    expect(stmt('response.getWriter().println(Encode.forHtml(request.getParameter("n")));')).toEqual([]);
    expect(stmt('response.getWriter().println(request.getParameter("n"));')).toEqual(["3:java-xss-request"]);
  });
});

describe("java deserialization and XML rules", () => {
  it("drops the XXE rules once the file hardens the factory", () => {
    const hardened = hits("src/main/java/Xml.java", [
      "class Xml {",
      "  void m() throws Exception {",
      "    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();",
      '    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
      "    XMLInputFactory xif = XMLInputFactory.newInstance();",
      "    xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);",
      "  }",
      "}",
    ]);
    expect(hardened).toEqual([]);
    expect(stmt("DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();")).toEqual(["3:java-xxe"]);
  });

  it("drops ObjectInputStream when the file sets a filter, SnakeYAML with SafeConstructor", () => {
    expect(
      hits("src/main/java/In.java", [
        "class In {",
        "  Object m(InputStream in) throws Exception {",
        "    ObjectInputStream ois = new ObjectInputStream(in);",
        "    ois.setObjectInputFilter(FILTER);",
        "    return ois.readObject();",
        "  }",
        "}",
      ]),
    ).toEqual([]);
    expect(stmt("Object o = new Yaml(new SafeConstructor(new LoaderOptions())).load(text);")).toEqual([]);
    expect(stmt("Object o = new Yaml().load(text);")).toEqual(["3:java-snakeyaml-unsafe-load"]);
  });

  it("does not flag a safe Jackson polymorphic setup", () => {
    expect(stmt("mapper.activateDefaultTyping(BasicPolymorphicTypeValidator.builder().build());")).toEqual([]);
    expect(stmt("@JsonTypeInfo(use = JsonTypeInfo.Id.NAME)")).toEqual([]);
  });
});

describe("java crypto, TLS and JWT rules", () => {
  it("separates weak and strong algorithms", () => {
    expect(stmt('Cipher c = Cipher.getInstance("AES/GCM/NoPadding");')).toEqual([]);
    expect(stmt('Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");')).toEqual([]);
    expect(stmt('Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");')).toEqual(["3:java-weak-cipher"]);
    expect(stmt('Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");')).toEqual(["3:java-cipher-ecb"]);
    expect(stmt('MessageDigest d = MessageDigest.getInstance("SHA-256");')).toEqual([]);
  });

  it("checks iteration counts and bcrypt strength", () => {
    expect(stmt("new PBEKeySpec(pw, salt, 310000, 256);")).toEqual([]);
    expect(stmt("new PBEKeySpec(pw, salt, ITERATIONS, 256);")).toEqual([]);
    expect(stmt("new PBEKeySpec(pw, salt, 5000, 256);")).toEqual(["3:java-pbkdf-low-iterations"]);
    expect(stmt("new BCryptPasswordEncoder(12);")).toEqual([]);
    expect(stmt("new BCryptPasswordEncoder(10, random);")).toEqual([]);
  });

  it("only reports weak random values that are named like secrets", () => {
    expect(stmt("int jitter = ThreadLocalRandom.current().nextInt(100);")).toEqual([]);
    expect(stmt("String token = RandomStringUtils.randomAlphanumeric(32);")).toEqual(["3:java-weak-random-token"]);
  });

  it("accepts a TrustManager that rejects certificates and TLS 1.2+", () => {
    const tm = hits("src/main/java/Tm.java", [
      "class Tm implements X509TrustManager {",
      "  public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {",
      "    if (chain.length == 0) throw new CertificateException(\"empty\");",
      "  }",
      "}",
    ]);
    expect(tm).toEqual([]);
    expect(stmt('SSLContext ctx = SSLContext.getInstance("TLSv1.2");')).toEqual([]);
    expect(stmt('SSLContext ctx = SSLContext.getInstance("TLSv1.1");')).toEqual(["3:java-weak-tls-protocol"]);
    expect(stmt("import org.apache.http.conn.ssl.NoopHostnameVerifier;")).toEqual([]);
  });

  it("does not flag signed JWT parsing or keys from configuration", () => {
    expect(stmt("Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);")).toEqual([]);
    expect(stmt("Jwts.builder().signWith(key, SignatureAlgorithm.HS256).compact();")).toEqual([]);
    expect(stmt('Algorithm a = Algorithm.HMAC256(props.getSecret());')).toEqual([]);
  });

  it("reports cookie flags only when explicitly false", () => {
    expect(stmt("cookie.setSecure(true);", "src/main/java/App.java", ["import javax.servlet.http.Cookie;"])).toEqual([]);
    expect(stmt("cookie.setSecure(false);", "src/main/java/App.java", ["import javax.servlet.http.Cookie;"])).toEqual([
      "3:java-cookie-insecure-flag",
    ]);
  });
});

describe("java Spring Security rules", () => {
  it("keeps CSRF disable a hotspot for stateless APIs", () => {
    const api = hits("src/main/java/Api.java", [
      "class Api {",
      "  void m(HttpSecurity http) throws Exception {",
      "    http.csrf(csrf -> csrf.disable());",
      "    http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));",
      "  }",
      "}",
    ]);
    expect(api).toEqual(["3:java-spring-csrf-disabled"]);
  });

  it("does not flag explicit origins or permitAll on specific paths", () => {
    expect(stmt('config.setAllowedOrigins(List.of("https://app.example.com"));')).toEqual([]);
    expect(stmt('auth.requestMatchers("/public/**").permitAll();')).toEqual([]);
    expect(stmt('@CrossOrigin(origins = "https://app.example.com")')).toEqual([]);
  });
});

describe("Spring Boot configuration rules", () => {
  const yml = (relPath: string, lines: string[]): string[] => hits(relPath, lines);

  it("ignores placeholders, safe exposure lists and dev profiles", () => {
    expect(
      yml("src/main/resources/application.yml", [
        "spring:",
        "  datasource:",
        "    password: ${DB_PASSWORD}",
        "management:",
        "  endpoints:",
        "    web:",
        "      exposure:",
        "        include: health,info",
      ]),
    ).toEqual([]);
    expect(
      yml("src/main/resources/application-dev.yml", [
        "spring:",
        "  datasource:",
        "    password: devpass123",
        "  h2.console.enabled: true",
      ]),
    ).toEqual([]);
  });

  it("only reads Spring configuration files", () => {
    expect(yml("deploy/values.yml", ["datasource: x", "password: Real-Looking-Pass-1"])).toEqual([]);
    expect(yml("src/main/resources/application.yml", ["datasource: x", "password: Real-Looking-Pass-1"])).toEqual([
      "2:java-spring-datasource-password",
    ]);
  });
});

describe("review fixes (fa1c8ab follow-up)", () => {
  it("1: does not flag Spring Security's allowlisting SecurityJackson2Modules.enableDefaultTyping", () => {
    expect(stmt("SecurityJackson2Modules.enableDefaultTyping(mapper);")).toEqual([]);
    expect(stmt("mapper.enableDefaultTyping();")).toEqual(["3:java-jackson-default-typing"]);
  });

  it("2: path traversal uses path-like request values and stays inside the call", () => {
    expect(stmt("Files.copy(request.getInputStream(), target);")).toEqual([]);
    expect(stmt('if (new File(baseDir, "x").exists() && request.getParameter("a") != null) {')).toEqual(["3:java-file-api"]);
    expect(stmt("URI next = uri.resolve(request.getRequestURI());")).toEqual([]);
    expect(stmt('Files.write(target, request.getParameter("body").getBytes());')).toEqual([]);
    expect(stmt('new File(base, URLDecoder.decode(request.getParameter("f"), "UTF-8"));')).toEqual([
      "3:java-path-traversal",
    ]);
    expect(stmt('Files.readAllBytes(Paths.get(root, request.getParameter("doc")));')).toEqual(["3:java-path-traversal"]);
  });

  it("2: request rules do not run past the closing parenthesis of their sink", () => {
    expect(stmt('rt.exec(cmd); audit(request.getParameter("u"));')).toEqual(["3:java-exec-api"]);
    expect(stmt('response.getWriter().write(page()); log(request.getParameter("q"));')).toEqual([]);
    expect(stmt('Class.forName(DRIVER).newInstance(); use(request.getParameter("t"));')).toEqual([]);
    expect(
      stmt('LOG.info("start"); handle(request.getParameter("u"));', "src/main/java/App.java", [
        "import org.apache.logging.log4j.Logger;",
      ]),
    ).toEqual([]);
    expect(
      stmt('engine.eval(script); bind(request.getParameter("x"));', "src/main/java/App.java", [
        "import javax.script.ScriptEngine;",
      ]),
    ).toEqual(["3:java-expression-eval-api"]);
  });

  it("3: expression injection needs an expression or script engine in the file", () => {
    expect(stmt('policy.evaluate(request.getParameter("role"));')).toEqual([]);
    expect(stmt('rules.eval(request.getParameter("x"));')).toEqual([]);
    expect(
      stmt('engine.eval(request.getParameter("x"));', "src/main/java/App.java", ["import javax.script.ScriptEngine;"]),
    ).toEqual(["3:java-expression-injection-request"]);
  });

  it("4: command concatenation must be inside the ProcessBuilder / exec call", () => {
    expect(stmt("new ProcessBuilder(cmd).directory(new File(base + sub)).start();")).toEqual([
      "3:java-exec-api",
      "3:java-file-api",
    ]);
    expect(stmt('new ProcessBuilder("tar", "-xf", archive + suffix).start();')).toEqual(["3:java-command-injection"]);
  });

  it("5: service passwords in Spring config, but not Jasypt ENC() or Spring Cloud {cipher}", () => {
    const conf = (value: string): string[] =>
      hits("src/main/resources/application.yml", ["spring:", "  rabbitmq:", `    password: ${value}`]);
    expect(conf("Real-Looking-Rabbit-1")).toEqual(["3:java-spring-datasource-password"]);
    expect(conf("ENC(AbCdEfGh123456)")).toEqual([]);
    expect(conf("'{cipher}AbCdEf0123'")).toEqual([]);
    expect(conf("${RABBIT_PASSWORD}")).toEqual([]);
    expect(hits("src/main/resources/application.yml", ["server:", "  ssl:", "    key-store-password: changeit"])).toEqual([]);
  });

  it("6: jjwt 0.12 verifyWith/decryptWith/keyLocator parsers are safe unless unsecured()", () => {
    expect(stmt("Jwts.parser().verifyWith(key).build().parse(token);")).toEqual([]);
    expect(stmt("Jwts.parser().keyLocator(locator).build().parse(token);")).toEqual([]);
    expect(stmt("Jwts.parser().decryptWith(key).build().parse(token);")).toEqual([]);
    expect(stmt("Jwts.parser().unsecured().verifyWith(key).build().parse(token);")).toEqual([
      "3:java-jwt-unsigned-parse",
    ]);
    expect(stmt("Jwts.parser().setSigningKey(KEY).parse(token);")).toEqual(["3:java-jwt-unsigned-parse"]);
  });

  it("7: finds the H2 console in the nested YAML form, not when disabled", () => {
    const nested = (value: string): string[] =>
      hits("src/main/resources/application.yml", ["spring:", "  h2:", "    console:", `      enabled: ${value}`, "      path: /h2"]);
    expect(nested("true")).toEqual(["4:java-spring-h2-console"]);
    expect(nested("false")).toEqual([]);
    expect(hits("src/main/resources/application.yml", ["spring:", "  h2.console.enabled: true"])).toEqual([
      "2:java-spring-h2-console",
    ]);
  });

  it.todo("7: application*.properties variants of the Spring Boot rules (needs a properties language in the engine)");

  it("8: MyBatis ${} in the array form and dynamic SQL fallbacks", () => {
    expect(stmt('@Select({"<script>", "SELECT * FROM u", "WHERE n = \'${name}\'", "</script>"})')).toEqual([
      "3:java-mybatis-dollar-substitution",
    ]);
    expect(stmt('@Select({"<script>", "SELECT * FROM u WHERE n = #{name}", "</script>"})')).toEqual([]);
    expect(stmt("jdbcTemplate.queryForList(sql);")).toEqual(["3:java-sql-api"]);
    expect(stmt("em.createQuery(jpql);")).toEqual(["3:java-sql-api"]);
    expect(stmt("em.createQuery(criteriaQuery);")).toEqual([]);
    expect(stmt("conn.createStatement().execute(sql);")).toEqual(["3:java-sql-api"]);
    expect(stmt('jdbcTemplate.queryForObject("SELECT 1", Integer.class);')).toEqual([]);
  });

  it("9: only SQL-aware escaping removes a SQL finding", () => {
    expect(stmt('st.executeQuery("SELECT * FROM t WHERE a = \'" + StringEscapeUtils.escapeHtml4(a) + "\'");')).toEqual([
      "3:java-sql-injection",
    ]);
    expect(stmt('st.executeQuery("SELECT * FROM t WHERE a = \'" + ESAPI.encoder().encodeForSQL(codec, a) + "\'");')).toEqual([]);
  });

  it("calibration: SQL concatenation at the sink is high confidence; dev profiles skip actuator", () => {
    expect(javaRules.find((rule) => rule.id === "java-sql-injection")?.confidence).toBe("high");
    expect(
      hits("src/main/resources/application-dev.yml", [
        "management:",
        "  endpoints:",
        "    web:",
        "      exposure:",
        '        include: "*"',
      ]),
    ).toEqual([]);
  });
});
