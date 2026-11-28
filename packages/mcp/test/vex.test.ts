import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createAuditServer } from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");
const temp = fs.mkdtempSync(path.join(repoRoot, ".tmp-test-mcp-vex-"));
const project = path.join(temp, "project");
const originalPath = process.env.PATH;
let client: Client;

interface ToolResult {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
}

async function raw(name: string, args: Record<string, unknown>): Promise<ToolResult> {
  return (await client.callTool({ name, arguments: args })) as ToolResult;
}

async function call(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  const result = await raw(name, args);
  expect(result.isError, JSON.stringify(result.content).slice(0, 300)).toBeUndefined();
  return JSON.parse(result.content[0]?.text ?? "{}") as Record<string, unknown>;
}

beforeAll(async () => {
  const bin = path.join(temp, "empty-bin");
  fs.mkdirSync(bin, { recursive: true });
  process.env.PATH = bin;
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(path.join(project, "app.py"), "import hashlib\n\n\ndef key(name):\n    return hashlib.md5(name.encode()).hexdigest()\n");
  fs.writeFileSync(
    path.join(project, ".code-audit-ignore"),
    'version: 1\nignore:\n  - paths: ["app.py"]\n    reason: "cache keys only, token=ghp_' + "Ab1Cd2Ef3Gh4".repeat(3) + '"\n',
  );
  fs.writeFileSync(path.join(temp, "outside.json"), "{}");
  const server = createAuditServer({ base: temp });
  client = new Client({ name: "vex-test", version: "0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
});

afterAll(async () => {
  await client.close();
  process.env.PATH = originalPath;
  fs.rmSync(temp, { recursive: true, force: true });
});

describe("MCP and VEX", () => {
  it("refuses a vex path outside the root", async () => {
    const result = await raw("audit_start", { root: project, offline: true, vex: [path.join(temp, "outside.json")] });
    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toMatch(/PATH_OUTSIDE_ROOT|outside/);
  });

  it("audit_findings shows why a finding is suppressed (source, origin, wrapped redacted reason)", async () => {
    const started = await call("audit_start", { root: project, offline: true, engines: ["builtin"] });
    for (let attempt = 0; attempt < 400; attempt += 1) {
      const status = await call("audit_status", { run_id: started.run_id, root: project });
      if (status.phase !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const page = await call("audit_findings", { run_id: started.run_id, root: project, status: "suppressed" });
    const items = page.items as Array<{ status: string; suppression?: { source: string; origin: string; justification: string } }>;
    expect(items.length).toBeGreaterThan(0);
    const item = items[0];
    expect(item?.suppression?.source).toBe("ignore-file");
    expect(item?.suppression?.origin).toBe("unknown");
    expect(item?.suppression?.justification).toMatch(/UNTRUSTED_REPOSITORY_CONTENT/);
    expect(item?.suppression?.justification).toMatch(/cache keys only/);
    expect(item?.suppression?.justification).not.toMatch(/Ab1Cd2Ef3Gh4Ab1Cd2/);
  });
});
