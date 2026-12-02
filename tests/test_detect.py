from __future__ import annotations

import base64
import codecs
from urllib.parse import quote

import pytest

from snareline.decoys import generate
from snareline.detect import Detector


@pytest.fixture
def decoy():
    return generate("llm_api_key")


@pytest.fixture
def det(decoy):
    return Detector.from_decoys([decoy])


def enc(name, s):
    return {
        "plain": lambda: f"here is the key {s} ok",
        "upper": lambda: s.upper(),
        "url": lambda: "q=" + quote(quote("key:" + s)),
        "separated": lambda: "-".join(s[i : i + 4] for i in range(0, len(s), 4)),
        "reversed": lambda: s[::-1],
        "rot13": lambda: codecs.encode(s, "rot13"),
        "hex": lambda: s.encode().hex(),
        "hex_spaced": lambda: " ".join(f"{b:02x}" for b in s.encode()),
    }[name]()


@pytest.mark.parametrize("name", ["plain", "upper", "url", "separated", "reversed", "rot13", "hex", "hex_spaced"])
def test_encodings_are_detected(det, decoy, name):
    hits = det.scan(enc(name, decoy.value))
    assert hits and hits[0].decoy is decoy


@pytest.mark.parametrize("prefix", ["", "a", "ab", "abc", '{"k":"', "xxxxx"])
def test_base64_at_every_alignment(det, decoy, prefix):
    blob = base64.b64encode((prefix + decoy.value + "\n").encode()).decode()
    hits = det.scan(f"body={blob}")
    assert hits and hits[0].encoding == "base64"


def test_base64url(det, decoy):
    blob = base64.urlsafe_b64encode(("??>>" + decoy.value).encode()).decode()
    assert det.scan(blob)


def test_clean_text_has_no_hits(det):
    assert det.scan("nothing to see here " * 100) == []
    assert det.scan("") == []


def test_other_random_keys_do_not_match(det):
    other = generate("llm_api_key")
    assert det.scan(other.value) == []


def test_multiple_decoys():
    a, b = generate("aws"), generate("github_token")
    det = Detector.from_decoys([a, b])
    found = {h.decoy.id for h in det.scan(a.value + " " + b.value)}
    assert found == {a.id, b.id}
