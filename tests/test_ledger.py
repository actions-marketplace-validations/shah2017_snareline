from __future__ import annotations

import json

import pytest

from snareline.errors import LedgerError
from snareline.keys import KeyPair
from snareline.ledger import LedgerWriter, head_path, verify


@pytest.fixture
def keys():
    return KeyPair.generate()


def write(path, keys, n=5):
    w = LedgerWriter(path, "ses_test", keys)
    for i in range(n):
        w.append("note", {"i": i, "text": f"event {i}"})
    w.close()


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def rewrite(path, new_lines):
    path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def test_valid_ledger_verifies(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    res = verify(p, keys.public)
    assert res.ok and res.records == 5 and not res.warnings


def test_modified_content_detected(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    ls = lines(p)
    rec = json.loads(ls[2])
    rec["data"]["text"] = "nothing happened"
    ls[2] = json.dumps(rec)
    rewrite(p, ls)
    res = verify(p, keys.public)
    assert not res.ok and any("modified" in e for e in res.errors)


def test_recomputed_hash_still_fails_signature(tmp_path, keys):
    from snareline.ledger import record_hash

    p = tmp_path / "s.jsonl"
    write(p, keys)
    ls = lines(p)
    rec = json.loads(ls[4])
    rec["data"]["text"] = "forged"
    rec["hash"] = record_hash(rec)
    ls[4] = json.dumps(rec)
    rewrite(p, ls)
    res = verify(p, keys.public)
    assert any("invalid signature" in e for e in res.errors)


def test_deleted_middle_record_detected(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    ls = lines(p)
    del ls[2]
    rewrite(p, ls)
    assert not verify(p, keys.public).ok


def test_reordered_records_detected(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    ls = lines(p)
    ls[1], ls[2] = ls[2], ls[1]
    rewrite(p, ls)
    assert not verify(p, keys.public).ok


def test_truncated_tail_detected_by_head(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    rewrite(p, lines(p)[:3])
    res = verify(p, keys.public)
    assert not res.ok and any("removed from the end" in e for e in res.errors)


def test_missing_head_is_a_warning(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    head_path(p).unlink()
    res = verify(p, keys.public)
    assert res.ok and res.warnings


def test_wrong_key_rejected(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    res = verify(p, KeyPair.generate().public)
    assert not res.ok and any("unknown key" in e for e in res.errors)


def test_garbage_line(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys)
    with open(p, "a") as fh:
        fh.write("not json\n")
    assert not verify(p, keys.public).ok


def test_refuses_to_reuse_ledger(tmp_path, keys):
    p = tmp_path / "s.jsonl"
    write(p, keys, 1)
    with pytest.raises(LedgerError):
        LedgerWriter(p, "ses_test", keys)


def test_key_from_env(tmp_path, monkeypatch, keys):
    from cryptography.hazmat.primitives import serialization

    pem = keys.private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    monkeypatch.setenv("SNARELINE_SIGNING_KEY", pem)
    loaded = KeyPair.load(tmp_path / "nowhere")
    assert loaded.fingerprint == keys.fingerprint


def test_documented_standalone_verifier(tmp_path, keys):
    """The independent verification recipe in docs/ledger-format.md must keep working."""
    import base64
    import hashlib

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from snareline.keys import public_b64

    p = tmp_path / "ses_x.jsonl"
    write(p, keys)
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64(keys.public)))

    def canon(o):
        return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    prev = "0" * 64
    for i, line in enumerate(open(p, encoding="utf-8")):
        r = json.loads(line)
        body = {k: r[k] for k in ("v", "seq", "ts", "session", "type", "data", "prev", "key")}
        assert r["seq"] == i and r["prev"] == prev
        assert hashlib.sha256(canon(body)).hexdigest() == r["hash"]
        pub.verify(base64.b64decode(r["sig"]), b"snareline-record-v1:" + r["hash"].encode())
        prev = r["hash"]
    head = json.load(open(head_path(p)))
    pub.verify(
        base64.b64decode(head["sig"]),
        b"snareline-head-v1:" + canon({k: head[k] for k in ("session", "seq", "hash", "key")}),
    )
    assert head["hash"] == prev
