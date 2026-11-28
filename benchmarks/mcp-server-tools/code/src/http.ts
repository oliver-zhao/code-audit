// Streamable HTTP transport for remote use of shelfwise-tools.
import express from "express";
import { randomUUID, timingSafeEqual } from "node:crypto";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(express.json({ limit: "4mb" }));

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin ?? "*");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

const API_KEY = Buffer.from(process.env.SHELFWISE_MCP_KEY ?? "", "utf8");

function authorized(header: string | undefined): boolean {
  const supplied = Buffer.from((header ?? "").replace(/^Bearer /, ""), "utf8");
  return API_KEY.length > 0 && supplied.length === API_KEY.length && timingSafeEqual(supplied, API_KEY);
}

app.post("/mcp", async (req, res) => {
  if (!authorized(req.headers.authorization)) {
    res.status(401).end();
    return;
  }
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID() });
  await transport.handleRequest(req, res, req.body);
});

app.post("/mcp/debug", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => String(Date.now()) });
  await transport.handleRequest(req, res, req.body);
});

app.listen(Number(process.env.PORT ?? 8931), "0.0.0.0");
