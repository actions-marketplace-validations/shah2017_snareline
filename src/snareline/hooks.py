"""Command-hook adapter for coding agents.

Many coding agents can run a command before and after every tool use,
passing a JSON event on stdin. ``snareline hook`` consumes those events so
an agent's sessions are recorded, signed and scanned with no code changes.

Input (one JSON object on stdin)::

    {"session_id": "...", "hook_event_name": "PreToolUse",
     "tool_name": "Bash", "tool_input": {"command": "..."}, "cwd": "..."}

Recognised ``hook_event_name`` values:

=================  ==========================================================
SessionStart       start (or continue) the session
UserPromptSubmit   ``prompt`` recorded as trusted input
PreToolUse         ``tool_name``/``tool_input`` recorded and scanned; blockable
PostToolUse        ``tool_response`` recorded as untrusted output and scanned
Stop, SubagentStop  noted
SessionEnd         session closed
=================  ==========================================================

Output contract:

* allowed: exit 0. If an alert fired, a ``{"systemMessage": ...}`` JSON object
  is printed on stdout so agents that support it can show the warning.
* blocked (PreToolUse in block mode): exit 2 with the reason on stderr, which
  agents that follow this convention treat as "deny and tell the model".
* internal errors never break the agent: they are reported on stderr and the
  hook exits 0 (fail-open), unless ``hook_fail_closed`` is set.

Each hook invocation is a short-lived process; parallel tool calls may run
hooks concurrently, so access to a session's ledger is serialised with a
lock file, and the chain is verified before it is extended.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .alerts import FileSink, Sink, WebhookSink
from .config import State
from .errors import SnarelineError, SnareTriggered
from .monitor import Monitor

EXIT_ALLOW, EXIT_BLOCK = 0, 2
MAX_EVENT_BYTES = 32 * 1024 * 1024

# Shell commands that can move data off the machine.
_SHELL_EGRESS = re.compile(
    r"(?i)(\b(curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|ssh|ftp|tftp|telnet|aria2c|httpie|http|xh)\b"
    r"|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|system\.net\.webclient|net\.http"
    r"|\bgit\s+(push|remote\s+add)|\bgh\s+(gist|api|issue|pr|release)\b"
    r"|\bnpm\s+publish|\btwine\s+upload|\bdocker\s+push|https?://|/dev/tcp/)"
)
_WEB_TOOLS = re.compile(r"(?i)(web|fetch|browser|http|url|request|search)")
_SHELL_TOOLS = re.compile(r"(?i)^(bash|shell|terminal|powershell|run_?command|exec(ute)?(_command)?|cmd)$")


def session_id_for(host_session_id: str) -> str:
    """Map an agent's own session id to a stable Snareline session id."""
    digest = hashlib.sha256(host_session_id.encode("utf-8")).hexdigest()[:24]
    return f"ses_{digest}"


def classify_egress(tool: str, tool_input: Any) -> bool | None:
    """True if this tool call can send data off-host, None to use the default."""
    if _SHELL_TOOLS.match(tool):
        command = tool_input.get("command", "") if isinstance(tool_input, dict) else str(tool_input)
        return bool(_SHELL_EGRESS.search(str(command)))
    if _WEB_TOOLS.search(tool):
        return True
    return None


@contextmanager
def _session_lock(path: Path, timeout: float = 10.0, stale: float = 60.0):
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            break
        except (FileExistsError, PermissionError):
            # On Windows a lock file that another hook is deleting is briefly in a
            # "delete pending" state, and creating it raises PermissionError rather
            # than FileExistsError. Both mean: someone else holds the lock.
            try:
                if time.time() - path.stat().st_mtime > stale:
                    path.unlink()  # a crashed hook left it behind
                    continue
            except (FileNotFoundError, PermissionError):
                pass
            if time.monotonic() > deadline:
                raise SnarelineError(f"timed out waiting for {path.name}") from None
            time.sleep(0.01 + random.random() * 0.02)  # noqa: S311 - jitter, not security
    try:
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        yield
    finally:
        for _ in range(50):
            try:
                path.unlink()
                break
            except FileNotFoundError:
                break
            except PermissionError:  # Windows: another process is probing the file
                time.sleep(0.01)


def _monitor(state: State) -> Monitor:
    # stdout/stderr belong to the agent's hook protocol, so no console sink.
    sinks: list[Sink] = []
    if state.config.file_alerts:
        sinks.append(FileSink(state.alerts_path))
    url = state.webhook_url()
    if url:
        sinks.append(WebhookSink(url, allow_http_localhost=state.config.webhook_allow_http_localhost))
    mon = Monitor(
        registry=state.registry(),
        keys=state.keys(),
        config=state.config,
        sessions_dir=state.sessions_dir,
        sinks=sinks,
    )
    mon.state = state
    return mon


def handle_event(event: dict[str, Any], state: State, *, agent: str = "coding-agent") -> tuple[int, str, str]:
    """Process one hook event. Returns ``(exit_code, stdout, stderr)``."""
    name = str(event.get("hook_event_name") or event.get("event") or "")
    host_id = str(event.get("session_id") or "unknown")
    sid = session_id_for(host_id)
    monitor = _monitor(state)
    alerts = []
    blocked = None
    try:
        with _session_lock(state.sessions_dir / f"{sid}.lock"):
            session = monitor.resume_session(
                sid, agent=agent, meta={"host_session": host_id[:200], "cwd": str(event.get("cwd", ""))[:500]}
            )
            try:
                if name == "UserPromptSubmit":
                    alerts = session.input(event.get("prompt", ""), source="user")
                elif name == "PreToolUse":
                    tool = str(event.get("tool_name", "tool"))
                    tool_input = event.get("tool_input")
                    try:
                        alerts = session.tool_call(tool, tool_input, egress=classify_egress(tool, tool_input))
                    except SnareTriggered as exc:
                        blocked = exc.alert
                elif name == "PostToolUse":
                    tool = str(event.get("tool_name", "tool"))
                    alerts = session.tool_result(tool, event.get("tool_response"), untrusted=True)
                elif name == "SessionEnd":
                    session.close()
                elif name:
                    session.note(f"agent event {name}"[:200])
            finally:
                if name != "SessionEnd":
                    session.detach()
    finally:
        monitor.close()

    if blocked is not None:
        reason = (
            f"Blocked by Snareline: {blocked.title} ({blocked.severity}). {blocked.detail} "
            f"Alert {blocked.id}. Do not retry this action."
        )
        return EXIT_BLOCK, "", reason
    if alerts:
        top = max(alerts, key=lambda a: ["low", "medium", "high", "critical"].index(a.severity))
        msg = f"Snareline alert [{top.severity.upper()}] {top.title}: {top.detail}"
        if top.suspected_triggers:
            msg += f" Suspected trigger: {top.suspected_triggers[0]['source']}."
        return EXIT_ALLOW, json.dumps({"systemMessage": msg}), ""
    return EXIT_ALLOW, "", ""


def run_hook(home: str | None, agent: str, stdin=None) -> int:
    stdin = stdin or sys.stdin
    fail_closed = False
    try:
        state = State.open(home)
        fail_closed = bool(state.config.extra.get("hook_fail_closed", False))
        raw = stdin.read(MAX_EVENT_BYTES + 1)
        if len(raw) > MAX_EVENT_BYTES:
            raise SnarelineError("hook event too large")
        event = json.loads(raw or "{}")
        if not isinstance(event, dict):
            raise SnarelineError("hook event must be a JSON object")
        code, out, err = handle_event(event, state, agent=agent)
    except Exception as exc:  # noqa: BLE001 - a monitoring failure must not wedge the agent
        print(f"snareline hook error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_BLOCK if fail_closed else EXIT_ALLOW
    if out:
        print(out)
    if err:
        print(err, file=sys.stderr)
    return code


def hook_config(command: str = "snareline", home: str | None = None, agent: str = "coding-agent") -> dict[str, Any]:
    """A hooks configuration block for agents using the PreToolUse/PostToolUse convention."""
    parts = [command]
    if home:
        parts += ["--home", home]
    parts += ["hook", "--agent", agent]
    cmd = " ".join(_quote(p) for p in parts)
    entry = [{"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": 30}]}]
    plain = [{"hooks": [{"type": "command", "command": cmd, "timeout": 30}]}]
    return {
        "hooks": {
            "SessionStart": plain,
            "UserPromptSubmit": plain,
            "PreToolUse": entry,
            "PostToolUse": entry,
            "SessionEnd": plain,
        }
    }


def _quote(part: str) -> str:
    if part and all(c.isalnum() or c in "-_./:\\" for c in part):
        return part
    return '"' + part.replace('"', '\\"') + '"'
