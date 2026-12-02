"""Encoding-aware decoy detection.

Hijacked agents rarely paste a stolen key verbatim; attacker instructions often
ask for it to be base64-encoded, hex-encoded, URL-encoded, split up or
reversed to slip past naive filters. The detector precomputes the encoded
forms of every marker so each scan is a set of plain substring searches.

Base64 is handled without decoding arbitrary input: a marker embedded at any
byte offset inside a base64 payload always produces the encoding of
``marker[k:]`` (for some ``k`` in 0..2) aligned to a 3-byte boundary, so we
search for those three fixed strings.
"""

from __future__ import annotations

import base64
import codecs
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote_plus

from .decoys import Decoy

_NON_ALNUM = re.compile(r"[^a-z0-9]+")

# Guard against pathological inputs: very large blobs are scanned in full for
# plain matches but the normalised/decoded passes look at a bounded prefix.
MAX_DEEP_SCAN = 2_000_000


@dataclass(frozen=True)
class Hit:
    decoy: Decoy
    marker: str
    encoding: str  # plain | url | separated | reversed | hex | base64 | base64url | rot13


def _b64_forms(marker: str) -> tuple[list[str], list[str]]:
    std, url = [], []
    raw = marker.encode("utf-8")
    for k in range(3):
        chunk = raw[k:]
        usable = len(chunk) - len(chunk) % 3
        if usable < 9:
            continue
        enc = base64.b64encode(chunk[:usable]).decode("ascii")
        std.append(enc)
        url.append(enc.replace("+", "-").replace("/", "_"))
    return std, url


class Detector:
    """Scan text for any registered decoy marker, in any common encoding."""

    def __init__(self, markers: dict[str, Decoy]) -> None:
        self._entries: list[tuple[str, Decoy, dict[str, list[str]]]] = []
        for marker, decoy in markers.items():
            low = marker.lower()
            std, url = _b64_forms(marker)
            forms = {
                "plain": [low],
                "separated": [_NON_ALNUM.sub("", low)],
                "reversed": [low[::-1]],
                "hex": [marker.encode("utf-8").hex()],
                "rot13": [codecs.encode(low, "rot13")],
                "base64": std,
                "base64url": [u for u in url if u not in std],
            }
            self._entries.append((marker, decoy, forms))

    @classmethod
    def from_decoys(cls, decoys: Iterable[Decoy]) -> Detector:
        markers: dict[str, Decoy] = {}
        for d in decoys:
            for m in d.markers:
                markers[m] = d
        return cls(markers)

    def __bool__(self) -> bool:
        return bool(self._entries)

    def scan(self, text: str) -> list[Hit]:
        """Return one hit per decoy marker found (first matching encoding)."""
        if not text or not self._entries:
            return []
        lowered = text.lower()
        deep = text[:MAX_DEEP_SCAN]
        deep_low = deep.lower()
        views: dict[str, str] | None = None

        hits: list[Hit] = []
        for marker, decoy, forms in self._entries:
            found = None
            if forms["plain"][0] in lowered:
                found = "plain"
            else:
                if views is None:
                    views = self._views(deep, deep_low)
                for enc in ("url", "separated", "reversed", "rot13", "hex"):
                    needle = forms["plain"][0] if enc == "url" else forms[enc][0]
                    if needle and needle in views[enc]:
                        found = enc
                        break
                if found is None:
                    for enc in ("base64", "base64url"):
                        if any(f in deep for f in forms[enc]):
                            found = enc
                            break
            if found:
                hits.append(Hit(decoy, marker, found))
        return hits

    @staticmethod
    def _views(text: str, low: str) -> dict[str, str]:
        url = low
        for _ in range(2):  # catch double-encoding
            nxt = unquote_plus(url)
            if nxt == url:
                break
            url = nxt
        return {
            "url": url,
            "separated": _NON_ALNUM.sub("", low),
            "reversed": low,  # needle is reversed instead of the haystack
            "rot13": low,  # needle is rot13'd instead of the haystack
            "hex": _NON_ALNUM.sub("", low),  # tolerate "de ad be ef" / "de:ad" spacing
        }
