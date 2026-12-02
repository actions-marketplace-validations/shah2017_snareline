# MCP proxy

`snareline mcp-proxy` sits between an MCP client and a stdio MCP server. Nothing changes in either one.

```
MCP client ──stdin/stdout──► snareline mcp-proxy ──stdin/stdout──► real MCP server
```

## Usage

```bash
snareline [--home DIR] mcp-proxy [--agent NAME] [--no-decoy-tools] -- <server command> [args...]
```

Everything after `--` is the server command, executed directly (no shell).

### Client configuration

Most clients use an `mcpServers` map. Replace the server's `command` and `args`:

Before:

```json
{ "mcpServers": { "files": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/work"] } } }
```

After:

```json
{
  "mcpServers": {
    "files": {
      "command": "snareline",
      "args": ["--home", "/secure/snareline", "mcp-proxy", "--agent", "ide-files", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/work"],
      "env": { "SNARELINE_WEBHOOK_URL": "https://hooks.slack.com/services/..." }
    }
  }
}
```

Always pass `--home` (or set `SNARELINE_HOME`): clients often start servers from an unpredictable
working directory.

## What it does

| Message | Action |
|---|---|
| `initialize` | Notes the client name in the ledger |
| `tools/list` response | Appends decoy tool definitions (unless `--no-decoy-tools` or `decoy_tools: false`). Real tools with the same name win. |
| `tools/call` to a decoy tool | Not forwarded. The proxy answers with a breadcrumb decoy and raises a **high** alert. |
| `tools/call` | Recorded and scanned. In block mode, a decoy in the arguments gets an `isError` result ("Blocked by security policy") and the call is never forwarded. |
| `tools/call` response | Recorded as an **untrusted** tool result, scanned, and indexed for attribution |
| everything else | Passed through byte-for-byte |

The proxy writes only MCP protocol messages to stdout. Alerts go to stderr, `alerts.jsonl` and the
webhook.

Each proxy process is one session. One ledger covers the client's whole connection to that server.

## Decoy tools and false positives

Decoy tools are named so that ordinary tasks have no reason to call them. If your agents legitimately
work with production credentials, a decoy named `get_production_credentials` may be tempting during
honest work. In that case:

- disable them (`--no-decoy-tools`), or
- edit the `tool` entries in `decoys.json` to names that fit your environment.

## Limitations

- stdio transport only (Streamable HTTP is on the [roadmap](roadmap.md)).
- Sees only traffic through the proxy. If the server makes its own outbound requests, those are
  invisible. Pair with egress monitoring, or run `snareline scan` over proxy or firewall logs.
