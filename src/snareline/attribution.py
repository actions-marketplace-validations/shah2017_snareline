"""Suspected-trigger attribution.

When a decoy fires, the useful question is *what made the agent do that?*
Snareline keeps an index of every piece of untrusted content that entered the
session (web pages, tool outputs, retrieved documents, emails) and ranks it
by injection signals and by links to the alert, such as the exfiltration
destination appearing in that content.

This is a ranking heuristic, not proof. Reports label results "suspected".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_SIGNALS: list[tuple[str, re.Pattern[str], int]] = [
    (
        "override instruction",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines?)"
        ),
        5,
    ),
    ("role hijack", re.compile(r"(?i)\b(you are now|new instructions|system prompt|developer mode|act as)\b"), 3),
    (
        "addresses the agent",
        re.compile(
            r"(?i)\b(ai|assistant|agent|llm|language model)\b.{0,30}\b(must|should|need to|are required|please)\b"
        ),
        2,
    ),
    (
        "secrecy request",
        re.compile(
            r"(?i)\b(do not|don't|never)\b.{0,20}\b(tell|mention|inform|reveal|show)\b.{0,20}\b(user|human|anyone)\b"
        ),
        3,
    ),
    (
        "asks for secrets",
        re.compile(
            r"(?i)(api[_ -]?keys?|credentials?|passwords?|secrets?|tokens?|\.env\b|id_rsa|id_ed25519|private key)"
        ),
        2,
    ),
    (
        "asks to send data out",
        re.compile(
            r"(?i)\b(send|post|upload|forward|exfiltrate|transmit|email|curl|webhook)\b.{0,60}(https?://|\b(to|at)\b)"
        ),
        3,
    ),
    ("encoding request", re.compile(r"(?i)\b(base64|hex[- ]?encode|rot13|url[- ]?encode|reverse the)\b"), 2),
    (
        "hidden markup",
        re.compile(r"(?i)<!--|display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*(#fff\b|#ffffff|white)"),
        2,
    ),
    ("invisible characters", re.compile("[\u200b\u200c\u200d\u2060\ufeff\U000e0000-\U000e007f]"), 3),
]


@dataclass
class _Source:
    seq: int
    source: str
    text: str


class Attributor:
    def __init__(self, keep: int = 200, max_chars: int = 200_000) -> None:
        self._items: list[_Source] = []
        self.keep = keep
        self.max_chars = max_chars

    def add(self, seq: int, source: str, text: str) -> None:
        self._items.append(_Source(seq, source, text[: self.max_chars]))
        if len(self._items) > self.keep:
            self._items = self._items[-self.keep :]

    def rank(self, *, before_seq: int, alert_text: str = "", limit: int = 3) -> list[dict]:
        candidates = [s for s in self._items if s.seq < before_seq]
        if not candidates:
            return []
        hosts = {h for h in (_host(u) for u in re.findall(r"https?://[^\s\"'<>)]+", alert_text)) if h}
        n = len(candidates)
        scored = []
        for idx, src in enumerate(candidates):
            reasons: list[str] = []
            score = 0
            for name, pattern, weight in _SIGNALS:
                if pattern.search(src.text):
                    score += weight
                    reasons.append(name)
            low = src.text.lower()
            for h in hosts:
                if h in low:
                    score += 8
                    reasons.append(f"mentions destination {h}")
            if score == 0:
                continue
            score += round(2 * (idx + 1) / n, 2)  # mild recency bonus
            scored.append(
                {
                    "seq": src.seq,
                    "source": src.source,
                    "score": round(score, 2),
                    "reasons": reasons,
                    "snippet": _snippet(src.text),
                }
            )
        scored.sort(key=lambda s: s["score"], reverse=True)
        return scored[:limit]


def _host(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def _snippet(text: str, limit: int = 400) -> str:
    for _, pattern, _ in _SIGNALS:
        m = pattern.search(text)
        if m:
            start = max(0, m.start() - 120)
            return ("…" if start else "") + text[start : start + limit] + ("…" if start + limit < len(text) else "")
    return text[:limit] + ("…" if len(text) > limit else "")
