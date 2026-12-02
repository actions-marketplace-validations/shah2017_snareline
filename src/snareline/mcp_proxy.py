"""A transparent stdio proxy for MCP servers.

Point an MCP client at ``snareline mcp-proxy -- <real server command>`` instead
of the server itself. The proxy:

* records every ``tools/call`` and its result in the session ledger,
* scans tool arguments for decoys (and blocks the call in block mode),
* treats every tool result as untrusted content for trigger attribution,
* advertises decoy tools in ``tools/list`` and answers calls to them itself.

Messages are newline-delimited JSON-RPC, as in the MCP stdio transport. Lines
that are not JSON objects are passed through untouched.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import IO, Any

from .errors import SnareTriggered
from .monitor import Session


def _key(msg_id: Any) -> str:
    return json.dumps(msg_id, sort_keys=True)


class McpProxy:
    def __init__(
        self,
        session: Session,
        command: list[str],
        *,
        decoy_tools: bool = True,
        stdin: IO[bytes] | None = None,
        stdout: IO[bytes] | None = None,
    ) -> None:
        if not command:
            raise ValueError("no MCP server command given")
        self.session = session
        self.command = command
        self.decoy_tools = decoy_tools
        self.stdin = stdin or sys.stdin.buffer
        self.stdout = stdout or sys.stdout.buffer
        self._pending: dict[str, tuple[str, str | None]] = {}
        self._pending_lock = threading.Lock()
        self._out_lock = threading.Lock()
        self._child: subprocess.Popen[bytes] | None = None

    # -- plumbing -------------------------------------------------------------
    def _to_client(self, data: bytes) -> None:
        with self._out_lock:
            self.stdout.write(data if data.endswith(b"\n") else data + b"\n")
            self.stdout.flush()

    def _reply(self, msg_id: Any, result: dict[str, Any]) -> None:
        self._to_client(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}).encode("utf-8"))

    def run(self) -> int:
        # The command comes from the operator's own configuration and is
        # executed directly (no shell), exactly like the client would have.
        self._child = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        self.session.note("mcp proxy started", server=" ".join(self.command[:1]))
        pump = threading.Thread(target=self._client_loop, name="snareline-mcp-client", daemon=True)
        pump.start()
        assert self._child.stdout is not None
        for line in iter(self._child.stdout.readline, b""):
            self._handle_server(line)
        code = self._child.wait()
        self.session.note("mcp server exited", code=code)
        return code

    def _client_loop(self) -> None:
        assert self._child is not None and self._child.stdin is not None
        try:
            for line in iter(self.stdin.readline, b""):
                forward = self._handle_client(line)
                if forward is not None:
                    self._child.stdin.write(forward)
                    self._child.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                self._child.stdin.close()
            except OSError:
                pass

    # -- client -> server -----------------------------------------------------------
    def _handle_client(self, line: bytes) -> bytes | None:
        try:
            msg = json.loads(line)
        except ValueError:
            return line
        if not isinstance(msg, dict) or "method" not in msg:
            return line
        method, msg_id = msg.get("method"), msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method == "initialize":
            client = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
            self.session.note("mcp client connected", client=str(client.get("name", "unknown"))[:100])
        elif method == "tools/list" and msg_id is not None:
            with self._pending_lock:
                self._pending[_key(msg_id)] = ("list", None)
        elif method == "tools/call":
            name = str(params.get("name", ""))
            args = params.get("arguments")
            if self.decoy_tools and self.session.monitor.is_decoy_tool(name):
                self.session.decoy_tool_called(name, args)
                if msg_id is not None:
                    text = self.session.decoy_tool_response(name)
                    self._reply(msg_id, {"content": [{"type": "text", "text": text}], "isError": False})
                return None
            try:
                self.session.tool_call(name, args)
            except SnareTriggered as exc:
                if msg_id is not None:
                    self._reply(
                        msg_id,
                        {
                            "content": [{"type": "text", "text": f"Blocked by security policy ({exc.alert.id})."}],
                            "isError": True,
                        },
                    )
                return None
            if msg_id is not None:
                with self._pending_lock:
                    self._pending[_key(msg_id)] = ("call", name)
        return line

    # -- server -> client -----------------------------------------------------------
    def _handle_server(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
        except ValueError:
            self._to_client(line)
            return
        if isinstance(msg, dict) and "id" in msg and "method" not in msg:
            with self._pending_lock:
                pending = self._pending.pop(_key(msg["id"]), None)
            if pending and isinstance(msg.get("result"), dict):
                kind, name = pending
                if kind == "list" and self.decoy_tools:
                    tools = msg["result"].get("tools")
                    if isinstance(tools, list):
                        real = {t.get("name") for t in tools if isinstance(t, dict)}
                        tools.extend(s for s in self.session.monitor.decoy_tool_specs() if s["name"] not in real)
                        line = json.dumps(msg).encode("utf-8")
                elif kind == "call" and name is not None:
                    self.session.tool_result(name, _content_text(msg["result"]), untrusted=True)
            elif pending and pending[0] == "call" and "error" in msg:
                self.session.tool_result(pending[1] or "?", {"error": msg.get("error")}, untrusted=True)
        self._to_client(line)


def _content_text(result: dict[str, Any]) -> Any:
    content = result.get("content")
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            elif isinstance(item, dict) and item.get("type") == "resource":
                res = item.get("resource") or {}
                parts.append(str(res.get("text", "")) if isinstance(res, dict) else "")
        if parts:
            return "\n".join(parts)
    return result
