"""Redaction of *real* secrets before anything is written to the ledger.

The ledger records what an agent saw and did, and agents routinely handle real
credentials. Those must never end up in an audit log, a report or a webhook.
Values containing a decoy marker are kept intact: decoys are fake, and
keeping them is what lets an investigator see the bait being used.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b")),
    ("aws_secret", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?[A-Za-z0-9/+]{40}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("stripe_key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("llm_api_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("url_credentials", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]{3,}@")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}=*")),
]


_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z ]{0,40}PRIVATE KEY-----")


def _redact_private_keys(value: str, is_decoy: Callable[[str], bool]) -> str:
    """Linear-time PEM private key redaction.

    A lazy BEGIN...END regex is quadratic on input with many BEGIN
    lines and no END, which hostile tool output could use to stall an agent.
    """
    out, pos = [], 0
    while True:
        begin = _PEM_BEGIN.search(value, pos)
        if not begin:
            break
        end = _PEM_END.search(value, begin.end())
        if not end:
            break  # no END anywhere after this point, so no complete key remains
        block = value[begin.start() : end.end()]
        out.append(value[pos : begin.start()])
        out.append(block if is_decoy(block) else "[REDACTED:private_key]")
        pos = end.end()
    out.append(value[pos:])
    return "".join(out)


class Redactor:
    def __init__(self, is_decoy: Callable[[str], bool]) -> None:
        self._is_decoy = is_decoy

    def text(self, value: str) -> str:
        if not value:
            return value
        value = _redact_private_keys(value, self._is_decoy)
        for name, pattern in _PATTERNS:
            value = pattern.sub(
                lambda m, n=name: m.group(0) if self._is_decoy(m.group(0)) else f"[REDACTED:{n}]", value
            )
        return value

    def value(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, dict):
            return {k: self.value(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.value(v) for v in obj]
        return obj
