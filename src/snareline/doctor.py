"""``snareline doctor``: a diagnostics block that is safe to paste into an issue.

Everything printed is de-identified: the home directory becomes ``~``, the
user name is replaced, secret-looking values are redacted, and settings such
as the webhook URL are reported only as set or not set. Decoy values, keys
and ledger contents are never printed.
"""

from __future__ import annotations

import getpass
import json
import os
import platform
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Any

from ._version import __version__
from .config import ENV_HOME, ENV_WEBHOOK, State, resolve_home
from .errors import SnarelineError
from .keys import ENV_SIGNING_KEY
from .ledger import verify
from .redact import Redactor

_REDACTOR = Redactor(lambda _s: False)


def scrub(text: str) -> str:
    """Remove the home path, the user name and anything secret-looking."""
    home = str(Path.home())
    variants = {home, home.replace("\\", "/"), home.replace("/", "\\")}
    for v in sorted(variants, key=len, reverse=True):
        if v and len(v) > 3:
            text = text.replace(v, "~")
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001 - no user name available
        user = ""
    if user and len(user) > 2:
        text = re.sub(re.escape(user), "<user>", text, flags=re.IGNORECASE)
    return _REDACTOR.text(text)


def _dist_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not installed"


def collect(home: str | None = None) -> dict[str, Any]:
    info: dict[str, Any] = {
        "tool": "snareline",
        "version": __version__,
        "python": f"{platform.python_version()} ({platform.python_implementation()})",
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "dependencies": {"cryptography": _dist_version("cryptography")},
        "environment": {name: "set" for name in (ENV_HOME, ENV_WEBHOOK, ENV_SIGNING_KEY) if os.environ.get(name)},
    }
    root = resolve_home(home)
    state_info: dict[str, Any] = {"path": scrub(str(root))}
    try:
        state = State.open(home)
    except SnarelineError as exc:
        state_info["status"] = f"not usable: {scrub(str(exc))}"
        info["state"] = state_info
        return info
    cfg = state.config
    state_info["status"] = "ok"
    state_info["config"] = {
        "mode": cfg.mode,
        "block_severity": cfg.block_severity,
        "capture_limit": cfg.capture_limit,
        "redact": cfg.redact,
        "console_alerts": cfg.console_alerts,
        "file_alerts": cfg.file_alerts,
        "webhook": "set" if state.webhook_url() else "not set",
        "decoy_tools": cfg.decoy_tools,
        "fsync": cfg.fsync,
    }
    try:
        reg = state.registry()
        kinds: dict[str, int] = {}
        for d in reg:
            kinds[d.kind] = kinds.get(d.kind, 0) + 1
        state_info["decoys"] = kinds
    except SnarelineError as exc:
        state_info["decoys"] = f"unreadable: {scrub(str(exc))}"
    try:
        keys = state.keys()
        state_info["signing_key"] = "from environment" if os.environ.get(ENV_SIGNING_KEY) else "present"
    except SnarelineError:
        keys = None
        state_info["signing_key"] = "missing"
    sessions = state.session_files()
    state_info["sessions"] = len(sessions)
    if keys and sessions:
        recent = sessions[:20]
        failed = sum(1 for p in recent if not verify(p, keys.public).ok)
        state_info["ledger_check"] = f"{len(recent) - failed}/{len(recent)} most recent ledgers verify"
    alerts = 0
    if state.alerts_path.exists():
        with open(state.alerts_path, encoding="utf-8", errors="replace") as fh:
            alerts = sum(1 for _ in fh)
    state_info["alerts_logged"] = alerts
    info["state"] = state_info
    return info


def render(info: dict[str, Any]) -> str:
    lines = [f"### {info['tool']} doctor", "", "```"]

    def walk(obj: Any, indent: int = 0) -> None:
        pad = "  " * indent
        for key, value in obj.items():
            if isinstance(value, dict):
                if not value:
                    lines.append(f"{pad}{key}: none")
                    continue
                lines.append(f"{pad}{key}:")
                walk(value, indent + 1)
            else:
                lines.append(f"{pad}{key}: {value}")

    walk({k: v for k, v in info.items() if k != "tool"})
    lines += ["```", "", "_Paths, user name and secrets are removed automatically. Review before posting._"]
    return scrub("\n".join(lines))


def run(home: str | None, as_json: bool) -> int:
    info = collect(home)
    if as_json:
        print(scrub(json.dumps(info, indent=2)))
    else:
        print(render(info))
    return 0


def _main() -> None:  # pragma: no cover - manual use
    sys.exit(run(None, False))
