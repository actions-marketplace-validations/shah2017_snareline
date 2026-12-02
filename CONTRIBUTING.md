# Contributing

Thanks for helping make agents safer.

## Development setup

```bash
git clone https://github.com/shah2017/snareline.git
cd snareline
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Checks

All of these run in CI and must pass:

```bash
ruff check src tests
ruff format --check src tests
pytest
pip-audit
```

## Guidelines

- **Security first.** Anything derived from the ledger, from tool output or from web content is
  attacker-controlled. Escape it for HTML, sanitise it for terminals, and never `eval` or deserialize it
  unsafely.
- **Linear time on untrusted input.** New regexes over agent content need a regression test with an
  adversarial input (see `tests/test_redact.py`).
- **No new runtime dependencies** without discussion. The supply chain is part of the threat model.
- **Ledger format changes** need a version bump and must keep verifying old ledgers.
- Add tests for every behaviour change. Keep the public API typed.
- Write invisible or control characters in source as escapes (for example `\u200b` for a zero-width space), never raw.

## Reporting bugs

Use the issue forms and paste the output of `snareline doctor`. It is de-identified automatically.

## Pull requests

1. Open an issue first for larger changes.
2. Keep PRs focused; update `CHANGELOG.md` and the docs.
3. Describe how you tested the change.

Report security issues privately, as described in [SECURITY.md](SECURITY.md).

By contributing you agree that your contributions are licensed under the Apache License 2.0.
