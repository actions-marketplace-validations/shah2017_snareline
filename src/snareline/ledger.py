"""Append-only, hash-chained, signed event ledger.

Every event an agent session produces becomes one JSON line::

    {"v":1,"seq":7,"ts":"...","session":"ses_...","type":"tool_call",
     "data":{...},"prev":"<hash of record 6>","key":"ed25519:...",
     "hash":"<sha256 of the fields above>","sig":"<ed25519 over the hash>"}

* ``hash`` covers every field except ``hash`` and ``sig``, including ``prev``,
  so editing, inserting, deleting or reordering any record breaks the chain.
* ``sig`` makes the chain unforgeable without the signing key.
* A signed *head* file (``<session>.head.json``) records the latest sequence
  number and hash, so cutting records off the end is detected too.

What it cannot do on its own: an attacker holding the signing key can rewrite
history, and one with write access can roll back both the ledger and its head
to an earlier, validly signed state. Keep the key out of the agent's reach
(``SNARELINE_SIGNING_KEY``) and forward alerts off-box as they happen.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._util import atomic_write, canonical_json, utc_now
from .errors import LedgerError
from .keys import KeyPair, fingerprint, verify_sig

FORMAT_VERSION = 1
GENESIS = "0" * 64
_RECORD_DOMAIN = b"snareline-record-v1:"
_HEAD_DOMAIN = b"snareline-head-v1:"
_HASHED_FIELDS = ("v", "seq", "ts", "session", "type", "data", "prev", "key")
MAX_LINE_BYTES = 8 * 1024 * 1024


def record_hash(rec: dict[str, Any]) -> str:
    body = {k: rec[k] for k in _HASHED_FIELDS}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def head_path(ledger_path: Path) -> Path:
    return ledger_path.with_name(ledger_path.stem + ".head.json")


class LedgerWriter:
    """Thread-safe writer for one session's ledger file."""

    def __init__(self, path: Path, session: str, keys: KeyPair, *, fsync: bool = False, resume: bool = False) -> None:
        self.path = path
        self.session = session
        self.keys = keys
        self.fsync = fsync
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS
        self.resumed = False
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > 0:
            if not resume:
                raise LedgerError(f"ledger {path} already exists; sessions are never appended to twice")
            last = _checked_tail(path, session, keys)
            self._seq = last["seq"] + 1
            self._prev = last["hash"]
            self.resumed = True
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
        self._fh = os.fdopen(os.open(path, flags, 0o600), "ab")

    def append(self, type_: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._fh.closed:
                raise LedgerError("ledger is closed")
            rec: dict[str, Any] = {
                "v": FORMAT_VERSION,
                "seq": self._seq,
                "ts": utc_now(),
                "session": self.session,
                "type": type_,
                "data": data,
                "prev": self._prev,
                "key": self.keys.fingerprint,
            }
            try:
                rec["hash"] = record_hash(rec)
            except (TypeError, ValueError) as exc:
                raise LedgerError(f"event is not serialisable: {exc}") from exc
            rec["sig"] = self.keys.sign(_RECORD_DOMAIN + rec["hash"].encode("ascii"))
            self._fh.write(canonical_json(rec) + b"\n")
            self._fh.flush()
            if self.fsync:
                os.fsync(self._fh.fileno())
            self._prev = rec["hash"]
            self._seq += 1
            self._write_head(rec)
            return rec

    def _write_head(self, rec: dict[str, Any]) -> None:
        body = {"session": self.session, "seq": rec["seq"], "hash": rec["hash"], "key": self.keys.fingerprint}
        body["sig"] = self.keys.sign(
            _HEAD_DOMAIN + canonical_json({k: body[k] for k in ("session", "seq", "hash", "key")})
        )
        atomic_write(head_path(self.path), canonical_json(body))

    @property
    def count(self) -> int:
        return self._seq

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


def _last_line(path: Path, window: int = 1024 * 1024) -> bytes:
    size = path.stat().st_size
    with open(path, "rb") as fh:
        fh.seek(max(0, size - window))
        chunk = fh.read()
    lines = [ln for ln in chunk.splitlines() if ln.strip()]
    if not lines or (size > window and len(lines) == 1):
        # The final record is larger than the window: fall back to a full read.
        with open(path, "rb") as fh:
            lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    if not lines:
        raise LedgerError(f"{path} has no records")
    return lines[-1]


def _checked_tail(path: Path, session: str, keys: KeyPair) -> dict[str, Any]:
    """Validate the newest record and the head before continuing a chain.

    Resuming is used by short-lived hook processes. Continuing a chain whose
    tail was altered or truncated would launder the tampering, so refuse.
    """
    try:
        last = json.loads(_last_line(path))
        hashed = record_hash(last)
    except (ValueError, KeyError, TypeError) as exc:
        raise LedgerError(f"cannot resume {path}: last record unreadable ({exc})") from exc
    if (
        last.get("session") != session
        or hashed != last.get("hash")
        or last.get("key") != keys.fingerprint
        or not verify_sig(keys.public, str(last.get("sig", "")), _RECORD_DOMAIN + hashed.encode("ascii"))
    ):
        raise LedgerError(f"cannot resume {path}: last record failed verification")
    hp = head_path(path)
    try:
        head = json.loads(hp.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LedgerError(f"cannot resume {path}: head checkpoint unreadable ({exc})") from exc
    if head.get("seq") != last["seq"] or head.get("hash") != last["hash"]:
        raise LedgerError(f"cannot resume {path}: ledger does not match its head checkpoint")
    return last


def read_records(path: Path) -> Iterator[dict[str, Any]]:
    """Yield raw records. Malformed lines raise :class:`LedgerError`."""
    with open(path, "rb") as fh:
        for lineno, line in enumerate(fh, 1):
            if len(line) > MAX_LINE_BYTES:
                raise LedgerError(f"line {lineno}: record exceeds {MAX_LINE_BYTES} bytes")
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError as exc:
                raise LedgerError(f"line {lineno}: not valid JSON ({exc})") from exc
            if not isinstance(rec, dict):
                raise LedgerError(f"line {lineno}: record is not an object")
            yield rec


@dataclass
class VerifyResult:
    path: Path
    records: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def verify(path: Path, public: Ed25519PublicKey) -> VerifyResult:
    """Check chain integrity, signatures and the head checkpoint."""
    result = VerifyResult(path)
    expected_key = fingerprint(public)
    prev = GENESIS
    session = None
    last: dict[str, Any] | None = None
    try:
        for i, rec in enumerate(read_records(path)):
            where = f"record {i}"
            missing = [k for k in (*_HASHED_FIELDS, "hash", "sig") if k not in rec]
            if missing:
                result.errors.append(f"{where}: missing fields {missing}")
                break
            if rec["v"] != FORMAT_VERSION:
                result.errors.append(f"{where}: unsupported format version {rec['v']!r}")
                break
            if rec["seq"] != i:
                result.errors.append(
                    f"{where}: sequence {rec['seq']} out of order (records deleted, inserted or reordered)"
                )
            if session is None:
                session = rec["session"]
            elif rec["session"] != session:
                result.errors.append(f"{where}: belongs to a different session")
            if rec["prev"] != prev:
                result.errors.append(f"{where}: chain broken (prev hash does not match record {i - 1})")
            actual = record_hash(rec)
            if actual != rec["hash"]:
                result.errors.append(f"{where}: content was modified (hash mismatch)")
            if rec["key"] != expected_key:
                result.errors.append(f"{where}: signed by unknown key {rec['key']}")
            elif not verify_sig(public, rec["sig"], _RECORD_DOMAIN + str(rec["hash"]).encode("ascii")):
                result.errors.append(f"{where}: invalid signature")
            prev = rec["hash"]
            last = rec
            result.records += 1
    except LedgerError as exc:
        result.errors.append(str(exc))
        return result

    hp = head_path(path)
    if not hp.exists():
        result.warnings.append("head checkpoint missing: truncation of the newest records cannot be ruled out")
        return result
    try:
        head = json.loads(hp.read_text(encoding="utf-8"))
        signed = canonical_json({k: head[k] for k in ("session", "seq", "hash", "key")})
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result.errors.append(f"head checkpoint unreadable: {exc}")
        return result
    if head["key"] != expected_key or not verify_sig(public, head.get("sig", ""), _HEAD_DOMAIN + signed):
        result.errors.append("head checkpoint signature invalid")
    elif last is None or head["seq"] != last["seq"] or head["hash"] != last["hash"]:
        result.errors.append(
            f"head checkpoint says the ledger ends at record {head['seq']}, "
            f"but the file ends at {last['seq'] if last else 'nothing'} (records removed from the end)"
        )
    return result
