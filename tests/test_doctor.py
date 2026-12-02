from __future__ import annotations

import json
from pathlib import Path

from snareline.cli import EXIT_OK, main
from snareline.doctor import collect, render, scrub


def test_doctor_without_state(tmp_path, capsys):
    assert main(["--home", str(tmp_path / "none"), "doctor"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "snareline doctor" in out and "not usable" in out


def test_doctor_never_leaks_secrets_or_decoys(tmp_path, monkeypatch, capsys):
    home = tmp_path / "h"
    main(["--home", str(home), "init"])
    secret_hook = "https://hooks.slack.com/services/T00000000/B00000000/" + "s" * 24
    main(["--home", str(home), "config", "set", "webhook_url", secret_hook])
    capsys.readouterr()
    decoys = json.loads((home / "decoys.json").read_text())["decoys"]
    assert main(["--home", str(home), "doctor"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "webhook: set" in out and secret_hook not in out
    for d in decoys:
        for marker in d["markers"]:
            assert marker not in out
    assert "decoys:" in out and "signing_key: present" in out
    assert main(["--home", str(home), "doctor", "--json"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["state"]["status"] == "ok"


def test_scrub_removes_home_and_tokens():
    text = f"{Path.home()}/proj ghp_{'a' * 36}"
    out = scrub(text)
    assert str(Path.home()) not in out and "ghp_" not in out and out.startswith("~")


def test_render_is_markdown_block(tmp_path):
    out = render(collect(str(tmp_path / "x")))
    assert out.startswith("### snareline doctor") and "```" in out
