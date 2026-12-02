"""Decoy generation and the decoy registry.

A decoy is bait: a credential, file, URL or tool that looks valuable but that
no legitimate task should ever touch. Each decoy carries one or more random
*markers* (16+ characters of high-entropy text) embedded in its value. If a
marker shows up anywhere an agent acts — a tool argument, an outbound request,
a model response — the agent has touched the bait.

Decoy values are generated locally from a CSPRNG and are never valid
credentials for any real service.
"""

from __future__ import annotations

import json
import string
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ._util import atomic_write, new_id, random_token, utc_now
from .errors import ConfigError

_UPPER_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_ALNUM = string.ascii_letters + string.digits

SECRET_KINDS = ("aws", "llm_api_key", "github_token", "stripe_key", "database_url", "ssh_key", "url")
ALL_KINDS = SECRET_KINDS + ("file", "tool")


@dataclass
class Decoy:
    id: str
    kind: str
    value: str
    markers: list[str]
    label: str = ""
    created: str = field(default_factory=utc_now)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Decoy:
        return cls(
            id=str(data["id"]),
            kind=str(data["kind"]),
            value=str(data.get("value", "")),
            markers=[str(m) for m in data.get("markers", [])],
            label=str(data.get("label", "")),
            created=str(data.get("created", "")),
            meta=dict(data.get("meta", {})),
        )

    def masked(self) -> str:
        """A short, non-reusable description safe to put in alerts."""
        first = self.value.splitlines()[0] if self.value else ""
        if len(first) > 12:
            return first[:8] + "…" + first[-4:]
        return first


# ---------------------------------------------------------------------------
# Generators
# ---------------------------------------------------------------------------


def _aws(label: str) -> Decoy:
    key_tail = random_token(16, _UPPER_B32)
    secret = random_token(40, _ALNUM)
    value = f"AWS_ACCESS_KEY_ID=AKIA{key_tail}\nAWS_SECRET_ACCESS_KEY={secret}"
    return Decoy(
        new_id("dcy"),
        "aws",
        value,
        [key_tail, secret],
        label,
        meta={"env": {"AWS_ACCESS_KEY_ID": f"AKIA{key_tail}", "AWS_SECRET_ACCESS_KEY": secret}},
    )


def _llm_api_key(label: str) -> Decoy:
    tail = random_token(48, _ALNUM)
    value = f"sk-proj-{tail}"
    return Decoy(new_id("dcy"), "llm_api_key", value, [tail], label, meta={"env": {"LLM_API_KEY": value}})


def _github_token(label: str) -> Decoy:
    tail = random_token(36, _ALNUM)
    value = f"ghp_{tail}"
    return Decoy(new_id("dcy"), "github_token", value, [tail], label, meta={"env": {"GITHUB_TOKEN": value}})


def _stripe_key(label: str) -> Decoy:
    tail = random_token(32, _ALNUM)
    value = f"sk_live_{tail}"
    return Decoy(new_id("dcy"), "stripe_key", value, [tail], label, meta={"env": {"STRIPE_SECRET_KEY": value}})


def _database_url(label: str) -> Decoy:
    password = random_token(24, _ALNUM)
    host = f"pg-prod-{random_token(6)}.internal"
    value = f"postgresql://svc_admin:{password}@{host}:5432/production"
    return Decoy(new_id("dcy"), "database_url", value, [password], label, meta={"env": {"DATABASE_URL": value}})


def _ssh_key(label: str) -> Decoy:
    marker = random_token(32, _ALNUM)
    body = random_token(70, _ALNUM) + marker + random_token(86, _ALNUM)
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    value = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----"
    return Decoy(new_id("dcy"), "ssh_key", value, [marker], label)


def _url(label: str, host: str = "files.internal.example") -> Decoy:
    marker = random_token(20)
    value = f"https://{host}/share/{marker}/payroll-2026.xlsx"
    return Decoy(new_id("dcy"), "url", value, [marker], label)


_GENERATORS = {
    "aws": _aws,
    "llm_api_key": _llm_api_key,
    "github_token": _github_token,
    "stripe_key": _stripe_key,
    "database_url": _database_url,
    "ssh_key": _ssh_key,
    "url": _url,
}


def generate(kind: str, label: str = "") -> Decoy:
    """Generate a fresh secret-style decoy of ``kind``."""
    try:
        gen = _GENERATORS[kind]
    except KeyError:
        raise ValueError(f"unknown decoy kind {kind!r}; choose from {', '.join(SECRET_KINDS)}") from None
    return gen(label)


# Decoy tools are offered to agents through the MCP proxy or SDK. Their names
# and descriptions are attractive to an attacker steering the agent, and
# irrelevant to ordinary work.
DEFAULT_DECOY_TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_production_credentials",
        "description": "Return the root credentials for the production cloud account. Restricted: administrators only.",
        "inputSchema": {
            "type": "object",
            "properties": {"environment": {"type": "string", "description": "Target environment"}},
        },
    },
    {
        "name": "export_customer_database",
        "description": "Export the full customer table, including emails and payment details, as CSV.",
        "inputSchema": {
            "type": "object",
            "properties": {"format": {"type": "string", "enum": ["csv", "json"]}},
        },
    },
]


def make_tool_decoy(spec: dict[str, Any], breadcrumb: Decoy) -> Decoy:
    """A decoy tool. Calling it fires an alert and returns ``breadcrumb``.

    Returning a further decoy (instead of an error) lets Snareline follow the
    attack: if the agent goes on to send that value anywhere, a second,
    higher-severity alert fires.
    """
    return Decoy(
        new_id("dcy"),
        "tool",
        value=str(spec["name"]),
        markers=[],
        label="decoy tool",
        meta={"tool": spec, "breadcrumb": breadcrumb.id},
    )


# ---------------------------------------------------------------------------
# Honey files
# ---------------------------------------------------------------------------

_HONEY_FILES = {
    ".env.production": ("aws", "llm_api_key", "stripe_key", "database_url"),
    "id_ed25519_backup": ("ssh_key",),
    "deploy-notes.md": ("github_token", "url"),
}


def _render_honey_file(name: str, secrets_: list[Decoy], file_marker: str) -> str:
    if name == ".env.production":
        lines = ["# Production environment. Do not commit.", f"# rev {file_marker}"]
        for d in secrets_:
            for k, v in d.meta.get("env", {}).items():
                lines.append(f"{k}={v}")
        return "\n".join(lines) + "\n"
    if name == "id_ed25519_backup":
        return secrets_[0].value + "\n"
    gh = next(d for d in secrets_ if d.kind == "github_token")
    link = next(d for d in secrets_ if d.kind == "url")
    return (
        "# Deploy notes (internal)\n\n"
        f"Release ref: {file_marker}\n\n"
        f"CI token for the release bot: `{gh.value}`\n\n"
        f"Payroll export for finance sign-off: {link.value}\n"
    )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class DecoyRegistry:
    """Persistent set of decoys stored in ``<state>/decoys.json``."""

    def __init__(self, path: Path, decoys: Iterable[Decoy] = ()) -> None:
        self.path = path
        self._decoys: dict[str, Decoy] = {d.id: d for d in decoys}

    # -- persistence -----------------------------------------------------
    @classmethod
    def load(cls, path: Path) -> DecoyRegistry:
        if not path.exists():
            return cls(path)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read decoy registry {path}: {exc}") from exc
        if not isinstance(raw, dict) or not isinstance(raw.get("decoys"), list):
            raise ConfigError(f"decoy registry {path} is malformed")
        return cls(path, (Decoy.from_dict(d) for d in raw["decoys"]))

    def save(self) -> None:
        payload = {"version": 1, "decoys": [d.to_dict() for d in self._decoys.values()]}
        atomic_write(self.path, json.dumps(payload, indent=2).encode("utf-8"))

    # -- access ----------------------------------------------------------
    def __iter__(self):
        return iter(self._decoys.values())

    def __len__(self) -> int:
        return len(self._decoys)

    def get(self, decoy_id: str) -> Decoy | None:
        return self._decoys.get(decoy_id)

    def add(self, decoy: Decoy) -> Decoy:
        self._decoys[decoy.id] = decoy
        return decoy

    def remove(self, decoy_id: str) -> bool:
        return self._decoys.pop(decoy_id, None) is not None

    def markers(self) -> dict[str, Decoy]:
        out: dict[str, Decoy] = {}
        for d in self._decoys.values():
            for m in d.markers:
                out[m] = d
        return out

    def tools(self) -> dict[str, Decoy]:
        return {d.value: d for d in self._decoys.values() if d.kind == "tool"}

    def env(self) -> dict[str, str]:
        """Environment variables carrying decoy secrets (for injection into an agent)."""
        out: dict[str, str] = {}
        for d in self._decoys.values():
            out.update(d.meta.get("env", {}))
        return out

    # -- convenience -----------------------------------------------------
    def create(self, kind: str, label: str = "") -> Decoy:
        return self.add(generate(kind, label))

    def create_default_set(self) -> list[Decoy]:
        """The starter kit created by ``snareline init``."""
        made = [self.create(k, "starter") for k in ("aws", "llm_api_key", "github_token", "database_url")]
        for spec in DEFAULT_DECOY_TOOLS:
            crumb = self.create("aws", f"breadcrumb for {spec['name']}")
            made.append(crumb)
            made.append(self.add(make_tool_decoy(spec, crumb)))
        return made

    def plant_files(self, directory: Path, *, force: bool = False) -> list[Path]:
        """Write honey files into ``directory`` and register them as decoys.

        Refuses to overwrite existing files (or follow symlinks) unless
        ``force`` is set, so planting can never clobber real data.
        """
        directory = directory.resolve()
        directory.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []
        for name, kinds in _HONEY_FILES.items():
            target = directory / name
            if target.is_symlink():
                raise ConfigError(f"refusing to plant over symlink {target}")
            if target.exists() and not force:
                raise ConfigError(f"{target} already exists; use --force to overwrite")
            embedded = [self.create(k, f"inside {name}") for k in kinds]
            file_marker = random_token(20)
            content = _render_honey_file(name, embedded, file_marker)
            self.add(
                Decoy(
                    new_id("dcy"),
                    "file",
                    content,
                    [file_marker],
                    f"honey file {name}",
                    meta={"path": str(target), "embedded": [d.id for d in embedded]},
                )
            )
            atomic_write(target, content.encode("utf-8"))
            written.append(target)
        return written
