import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createAuditServer } from "../src/index.js";

// F11 review HIGH-1 over MCP: no fragment of a TruffleHog secret in
// audit_findings or audit_read. A fake `trufflehog` replays hand-made output;
// every value is synthetic and built at run time.

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");
const temp = fs.mkdtempSync(path.join(repoRoot, ".tmp-test-mcp-trufflehog-"));
const project = path.join(temp, "project");
const originalPath = process.env.PATH;
let client: Client;

const KEYID = ["AKIA", "ZQ7RM2XW9PLK4TN3"].join("");
const SECRET = ["zq8Fk2Lm", "Vx9Wc3Rt", "Bn6Hy1Ju", "Ki7Ol4Pe", "Ds5Ga0Qw"].join("");
const SID = ["AC", "7f3e9a1c5b2d8f4e6a0c9b3d7e1f5a2c"].join("");
const TWKEY = ["Rq7Tn", "2Wx9Lk", "4Vm8Bc", "1Zp6Hd3Ys5Ju"].join("");
const TOK_A = ["Zx9Qw", "2Er7Ty", "4Ui1Op", "8As3Df"].join("");
const TOK_B = ["Mn5Bv", "8Cx2Za", "6Lk9Jh", "3Gf7Ds"].join("");
const KEYID2 = ["AKIA", "YP3QN8VB2MC6XZ1L"].join("");
const SECRET2 = ["Hx4Tj9Ka", "Wq2Zm7Lp", "Ec5Rv0Nb", "Uy8Io3Gf", "Sd6Kj1Xa"].join("");
const SECRETS = [KEYID, SECRET, SID, TWKEY, TOK_A, TOK_B, KEYID2, SECRET2];

function fragments(): string[] {
  const out = new Set<string>();
  for (const value of SECRETS) for (let at = 0; at + 8 <= value.length; at += 1) out.add(value.slice(at, at + 8));
  return [...out];
}

function line(file: string, lineNumber: number, detector: string, raw: string, rawV2 = ""): string {
  return JSON.stringify({
    SourceMetadata: { Data: { Filesystem: { file, line: lineNumber } } },
    DetectorName: detector,
    DecoderName: "PLAIN",
    Verified: false,
    Raw: raw,
    RawV2: rawV2,
  });
}

async function call(name: string, args: Record<string, unknown>): Promise<{ text: string; json: Record<string, unknown> }> {
  const result = (await client.callTool({ name, arguments: args })) as { content: Array<{ text: string }>; isError?: boolean };
  const text = result.content[0]?.text ?? "{}";
  expect(result.isError, text.slice(0, 300)).toBeUndefined();
  return { text, json: JSON.parse(text) as Record<string, unknown> };
}

beforeAll(async () => {
  fs.mkdirSync(path.join(project, "config"), { recursive: true });
  fs.mkdirSync(path.join(project, "src"), { recursive: true });
  fs.writeFileSync(path.join(project, "config", "creds.csv"), `profile,key,secret\ndefault,${KEYID},${SECRET}\n`);
  // Line 2 holds the same values again; TruffleHog reports line 1 only.
  fs.writeFileSync(path.join(project, "src", "tw.txt"), `twilio ${SID} ${TWKEY}\nagain ${SID}${TWKEY}\n`);
  fs.writeFileSync(path.join(project, "src", "two.txt"), `k ${TOK_A} ${TOK_B}\n`);
  fs.writeFileSync(path.join(project, "config", "aws.json"), `{"id":"${KEYID2}","secret":"${SECRET2}"}\n`);
  const real = fs.realpathSync(project);
  const output = path.join(temp, "output.jsonl");
  fs.writeFileSync(
    output,
    `${[
      line(`${real}/config/creds.csv`, 2, "AWS", KEYID, `${KEYID}:${SECRET}`),
      line(`${real}/src/tw.txt`, 1, "Twilio", SID, `${SID}${TWKEY}`),
      line(`${real}/src/two.txt`, 1, "GenericToken", TOK_A),
      line(`${real}/src/two.txt`, 1, "GenericToken", TOK_B),
      line(`${real}/config/aws.json`, 1, "AWS", KEYID2, `${KEYID2}${SECRET2}`),
    ].join("\n")}\n`,
  );
  const bin = path.join(temp, "bin");
  fs.mkdirSync(bin, { recursive: true });
  const script = path.join(bin, "trufflehog.cjs");
  fs.writeFileSync(
    script,
    [
      "const fs = require('fs');",
      "const args = process.argv.slice(2);",
      "if (args[0] === '--version') { process.stdout.write('trufflehog 3.90.0\\n'); process.exit(0); }",
      "if (args[0] === '--help') { process.stdout.write('--[no-]no-ignore-tag\\n'); process.exit(0); }",
      `if (args[0] === 'filesystem') process.stdout.write(fs.readFileSync(${JSON.stringify(output)}, 'utf8'));`,
      "process.exit(0);",
    ].join("\n"),
  );
  fs.writeFileSync(path.join(bin, "trufflehog"), `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(script)} "$@"\n`);
  fs.chmodSync(path.join(bin, "trufflehog"), 0o755);
  // Only the fake (and git/node through the shims the core setup keeps).
  process.env.PATH = [bin, originalPath ?? ""].join(path.delimiter);
  const server = createAuditServer();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  client = new Client({ name: "trufflehog-test", version: "1.0.0" });
  await client.connect(clientTransport);
});

afterAll(async () => {
  await client.close();
  process.env.PATH = originalPath;
  fs.rmSync(temp, { recursive: true, force: true });
});

describe("TruffleHog secrets over MCP", () => {
  it("audit_findings and audit_read carry no 8-character fragment of any secret", async () => {
    const started = await call("audit_start", { root: project, engines: ["builtin", "trufflehog"], offline: true });
    const runId = started.json.run_id as string;
    for (let attempt = 0; attempt < 400; attempt += 1) {
      const status = await call("audit_status", { run_id: runId });
      if (status.json.phase !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const texts: string[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 20; page += 1) {
      const listing = await call("audit_findings", { run_id: runId, limit: 20, ...(cursor ? { cursor } : {}) });
      texts.push(listing.text);
      cursor = listing.json.next_cursor as string | undefined;
      if (!cursor) break;
    }
    const all = texts.join("\n");
    expect(all).toContain("trufflehog");
    expect(fragments().filter((fragment) => all.includes(fragment)), "audit_findings").toEqual([]);
    for (const file of ["config/creds.csv", "src/tw.txt", "src/two.txt", "config/aws.json"]) {
      texts.push((await call("audit_read", { run_id: runId, file })).text);
    }
    const text = texts.join("\n");
    const leaked = fragments().filter((fragment) => text.includes(fragment));
    expect(leaked).toEqual([]);
  }, 60_000);
});
