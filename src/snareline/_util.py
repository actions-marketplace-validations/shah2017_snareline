"""Small internal helpers shared across modules."""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Crockford-style base32 without ambiguous characters. Used for decoy markers
# and identifiers so they survive case changes and are easy to read aloud.
_ALPHABET = "abcdefghjkmnpqrstvwxyz23456789"


def random_token(length: int, alphabet: str = _ALPHABET) -> str:
    """Return a cryptographically random token drawn from ``alphabet``."""
    return "".join(secrets.choice(alphabet) for _ in range(length))


def new_id(prefix: str, length: int = 12) -> str:
    return f"{prefix}_{random_token(length)}"


def utc_now() -> str:
    """ISO-8601 UTC timestamp with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def to_jsonable(value: Any, max_depth: int = 8) -> Any:
    """Convert arbitrary Python values into JSON-safe structures.

    Unknown objects are converted with ``repr`` so recording never fails just
    because a tool returned something exotic.
    """
    if max_depth <= 0:
        return repr(value)
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else repr(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return {str(k): to_jsonable(v, max_depth - 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_jsonable(v, max_depth - 1) for v in value]
    return repr(value)


def flatten_text(value: Any) -> str:
    """Flatten any JSON-like value into one string for scanning."""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(to_jsonable(value), ensure_ascii=False)
    except (TypeError, ValueError):
        return repr(value)


def _replace_with_retry(src: str, dst: Path, attempts: int = 50) -> None:
    """``os.replace`` that tolerates Windows sharing violations.

    On Windows, replacing a file that another process has open for a moment
    (for example a concurrent ``snareline verify`` reading a head checkpoint)
    raises PermissionError. Retry briefly instead of failing the write.
    """
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(0.01)


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write ``data`` to ``path`` atomically with restrictive permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:  # pragma: no cover - permissions are advisory on Windows
            pass
        _replace_with_retry(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def safe_term(value: object, limit: int = 500) -> str:
    """Neutralise control characters before printing attacker-influenced text.

    Without this, a tool name or source containing ANSI escape sequences could
    rewrite or hide lines in the operator's terminal (including our alerts),
    and bidi overrides could make text read differently from what it is.
    """
    text = str(value).replace(chr(10), " ")
    text = _CONTROL.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)
    return truncate(text, limit)


def truncate(text: str, limit: int) -> str:
    if limit <= 0 or len(text) <= limit:
        return text
    return text[:limit] + f"... [truncated {len(text) - limit} chars]"
