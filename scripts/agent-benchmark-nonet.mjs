// Preload for the code-audit MCP server inside the agent benchmark
// (`node --import scripts/agent-benchmark-nonet.mjs .../mcp/dist/bin.js`).
//
// The agent chooses the arguments of audit_start, so it could start an online
// scan (OSV.dev queries). In a benchmark run nothing may leave the machine:
// this file makes fetch and every TCP connection of the server process fail.
// Pipes and local sockets (the stdio transport) are left alone. It is a
// developer tool of the benchmark and is not part of the scan engine.

import net from "node:net";

function refused(what) {
  const error = new Error(`network is disabled in the agent benchmark (${what})`);
  error.code = "ENETBLOCKED";
  return error;
}

globalThis.fetch = () => Promise.reject(refused("fetch"));

const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function patchedConnect(...args) {
  // net.connect() hands over one normalized array [options, callback].
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const local = typeof first === "string" || (first && typeof first === "object" && (first.path !== undefined || first.fd !== undefined));
  if (local) return connect.apply(this, args);
  process.nextTick(() => this.destroy(refused("tcp connection")));
  return this;
};
