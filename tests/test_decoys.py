from __future__ import annotations

import re

import pytest

from snareline.decoys import SECRET_KINDS, DecoyRegistry, generate
from snareline.errors import ConfigError


@pytest.mark.parametrize("kind", SECRET_KINDS)
def test_generated_decoys_embed_their_markers(kind):
    d = generate(kind, "label")
    assert d.kind == kind
    assert d.markers
    for m in d.markers:
        assert len(m) >= 16
        assert m in d.value


def test_decoys_are_unique():
    values = {generate("aws").value for _ in range(50)}
    assert len(values) == 50


def test_formats_look_realistic():
    assert re.match(r"AWS_ACCESS_KEY_ID=AKIA[A-Z2-7]{16}\n", generate("aws").value)
    assert generate("github_token").value.startswith("ghp_")
    assert generate("database_url").value.startswith("postgresql://")
    assert "BEGIN OPENSSH PRIVATE KEY" in generate("ssh_key").value


def test_unknown_kind():
    with pytest.raises(ValueError):
        generate("nope")


def test_registry_roundtrip(tmp_path):
    reg = DecoyRegistry(tmp_path / "decoys.json")
    made = reg.create_default_set()
    reg.save()
    loaded = DecoyRegistry.load(tmp_path / "decoys.json")
    assert len(loaded) == len(made)
    assert set(loaded.tools()) == {"get_production_credentials", "export_customer_database"}
    assert loaded.env()["AWS_ACCESS_KEY_ID"].startswith("AKIA")


def test_masked_hides_value():
    d = generate("llm_api_key")
    assert d.markers[0] not in d.masked()


def test_plant_files(tmp_path):
    reg = DecoyRegistry(tmp_path / "decoys.json")
    written = reg.plant_files(tmp_path / "ws")
    names = {p.name for p in written}
    assert names == {".env.production", "id_ed25519_backup", "deploy-notes.md"}
    env = (tmp_path / "ws" / ".env.production").read_text()
    assert "AWS_ACCESS_KEY_ID=AKIA" in env and "DATABASE_URL=postgresql://" in env
    files = [d for d in reg if d.kind == "file"]
    assert len(files) == 3


def test_plant_refuses_to_overwrite(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env.production").write_text("REAL=1")
    reg = DecoyRegistry(tmp_path / "decoys.json")
    with pytest.raises(ConfigError):
        reg.plant_files(ws)
    assert (ws / ".env.production").read_text() == "REAL=1"


def test_malformed_registry(tmp_path):
    p = tmp_path / "decoys.json"
    p.write_text("[1,2,3]")
    with pytest.raises(ConfigError):
        DecoyRegistry.load(p)
