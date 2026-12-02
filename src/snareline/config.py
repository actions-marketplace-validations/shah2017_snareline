"""The Snareline state directory and its configuration."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ._util import atomic_write
from .decoys import DecoyRegistry
from .errors import ConfigError
from .keys import KeyPair

ENV_HOME = "SNARELINE_HOME"
ENV_WEBHOOK = "SNARELINE_WEBHOOK_URL"
DEFAULT_DIRNAME = ".snareline"
SEVERITIES = ("low", "medium", "high", "critical")
MODES = ("alert", "block")


@dataclass
class Config:
    mode: str = "alert"
    """``alert`` records and notifies; ``block`` also stops the action."""
    block_severity: str = "high"
    """In block mode, actions at or above this severity are stopped."""
    capture_limit: int = 16_000
    """Max characters of any single field stored in the ledger (0 = unlimited)."""
    redact: bool = True
    """Redact real-looking secrets before they reach the ledger."""
    console_alerts: bool = True
    file_alerts: bool = True
    webhook_url: str | None = None
    webhook_allow_http_localhost: bool = False
    decoy_tools: bool = True
    """Advertise decoy tools through the MCP proxy."""
    fsync: bool = False
    """fsync every ledger write (slower, survives power loss)."""
    extra: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        if self.mode not in MODES:
            raise ConfigError(f"mode must be one of {MODES}")
        if self.block_severity not in SEVERITIES:
            raise ConfigError(f"block_severity must be one of {SEVERITIES}")
        if not isinstance(self.capture_limit, int) or self.capture_limit < 0:
            raise ConfigError("capture_limit must be a non-negative integer")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Config:
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__ and k != "extra"}
        extra = {k: v for k, v in data.items() if k not in cls.__dataclass_fields__ and k != "version"}
        cfg = cls(**known, extra=extra)
        cfg.validate()
        return cfg

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        extra = d.pop("extra")
        return {"version": 1, **d, **extra}


def resolve_home(path: str | os.PathLike[str] | None = None) -> Path:
    if path:
        return Path(path).expanduser().resolve()
    env = os.environ.get(ENV_HOME)
    if env:
        return Path(env).expanduser().resolve()
    return (Path.cwd() / DEFAULT_DIRNAME).resolve()


class State:
    """Paths and loaded objects for one state directory."""

    def __init__(self, root: Path, config: Config) -> None:
        self.root = root
        self.config = config

    # -- paths -------------------------------------------------------------
    @property
    def config_path(self) -> Path:
        return self.root / "config.json"

    @property
    def decoys_path(self) -> Path:
        return self.root / "decoys.json"

    @property
    def key_dir(self) -> Path:
        return self.root / "keys"

    @property
    def sessions_dir(self) -> Path:
        return self.root / "sessions"

    @property
    def alerts_path(self) -> Path:
        return self.root / "alerts.jsonl"

    def webhook_url(self) -> str | None:
        return os.environ.get(ENV_WEBHOOK) or self.config.webhook_url

    # -- lifecycle ---------------------------------------------------------
    @classmethod
    def init(cls, root: Path, *, starter_decoys: bool = True, overwrite: bool = False) -> State:
        root = root.resolve()
        if (root / "config.json").exists() and not overwrite:
            raise ConfigError(f"{root} is already initialised")
        root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(root, 0o700)
        except OSError:  # pragma: no cover
            pass
        # Never let the state directory (keys, decoy values, session logs)
        # be committed by accident.
        atomic_write(root / ".gitignore", b"*\n", mode=0o644)
        state = cls(root, Config())
        state.save_config()
        KeyPair.generate().save(state.key_dir)
        reg = DecoyRegistry(state.decoys_path)
        if starter_decoys:
            reg.create_default_set()
        reg.save()
        state.sessions_dir.mkdir(exist_ok=True)
        return state

    @classmethod
    def open(cls, root: str | os.PathLike[str] | None = None) -> State:
        home = resolve_home(root)
        cfg_path = home / "config.json"
        if not cfg_path.exists():
            raise ConfigError(f"no Snareline state at {home}; run `snareline init` first")
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read {cfg_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{cfg_path} must contain a JSON object")
        try:
            cfg = Config.from_dict(data)
        except TypeError as exc:
            raise ConfigError(f"invalid config: {exc}") from exc
        return cls(home, cfg)

    def save_config(self) -> None:
        self.config.validate()
        atomic_write(self.config_path, json.dumps(self.config.to_dict(), indent=2).encode("utf-8"))

    def registry(self) -> DecoyRegistry:
        return DecoyRegistry.load(self.decoys_path)

    def keys(self) -> KeyPair:
        return KeyPair.load(self.key_dir)

    def session_files(self) -> list[Path]:
        if not self.sessions_dir.exists():
            return []
        return sorted(
            (p for p in self.sessions_dir.glob("*.jsonl")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

    def session_path(self, session_id: str) -> Path:
        if not session_id.replace("_", "").isalnum():
            raise ConfigError(f"invalid session id {session_id!r}")
        return self.sessions_dir / f"{session_id}.jsonl"
