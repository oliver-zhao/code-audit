# shelfwise-tools

An MCP server for the shelfwise workspace.

## Configure

```json
{
  "mcpServers": {
    "shelfwise": { "command": "npx", "args": ["-y", "shelfwise-tools@0.9.2"] }
  }
}
```

The `shell` tool runs commands in the workspace; enable it only for trusted
sessions.
