"""Minimal stdio MCP server used by the proxy tests."""

import json
import sys
from pathlib import Path

for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake"}}
    elif method == "tools/list":
        result = {
            "tools": [
                {"name": "read_file", "inputSchema": {"type": "object"}},
                {"name": "http_post", "inputSchema": {"type": "object"}},
            ]
        }
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments", {})
        if name == "read_file":
            text = Path(args["path"]).read_text()
        else:
            text = "posted"
        result = {"content": [{"type": "text", "text": text}]}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "nope"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
