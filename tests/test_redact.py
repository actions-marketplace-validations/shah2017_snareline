from __future__ import annotations

from snareline.decoys import generate
from snareline.redact import Redactor


def test_real_secrets_are_redacted():
    r = Redactor(lambda s: False)
    text = (
        "AKIAIOSFODNN7EXAMPLE and ghp_"
        + "a" * 36
        + " and sk_live_"
        + "b" * 24
        + " and postgres://user:hunter22@db/x and Bearer "
        + "c" * 30
    )
    out = r.text(text)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "a" * 36 not in out
    assert "hunter22" not in out
    assert "c" * 30 not in out
    assert out.count("[REDACTED:") >= 5


def test_private_key_block():
    r = Redactor(lambda s: False)
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"
    assert r.text(pem) == "[REDACTED:private_key]"


def test_decoys_are_kept():
    d = generate("github_token")
    r = Redactor(lambda s: d.markers[0] in s)
    assert d.value in r.text(f"token {d.value}")


def test_nested_values():
    r = Redactor(lambda s: False)
    out = r.value({"a": ["ghp_" + "z" * 36], "n": 3})
    assert out["a"][0].startswith("[REDACTED") and out["n"] == 3


def test_redaction_is_linear_on_hostile_input():
    import time

    r = Redactor(lambda s: False)
    t = time.perf_counter()
    r.text("-----BEGIN RSA PRIVATE KEY-----" * 6000)
    assert time.perf_counter() - t < 1.0


def test_multiple_private_keys():
    r = Redactor(lambda s: False)
    k = "-----BEGIN EC PRIVATE KEY-----\nq\n-----END EC PRIVATE KEY-----"
    assert r.text(f"a {k} b {k} c") == "a [REDACTED:private_key] b [REDACTED:private_key] c"
