# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-02

### Added

- `snareline doctor`: prints de-identified diagnostics (versions, platform, configuration shape, health
  checks) ready to paste into an issue. Paths become `~`, the user name and secrets are removed, and
  settings such as webhook URLs or allow/deny lists are reported only as set or as counts.
- Structured GitHub issue forms: bug report, a wrong-result form (false positive or missed detection),
  and feature request, each asking for the `doctor` output and a privacy confirmation.

## [0.1.0] - 2026-12-02

### Added

- Decoy secrets (`aws`, `llm_api_key`, `github_token`, `stripe_key`, `database_url`, `ssh_key`, `url`),
  honey files and decoy tools with breadcrumb responses.
- Encoding-aware detector: plain, URL (including double), separated, reversed, rot13, hex, base64 and
  base64url at any alignment.
- Hash-chained, Ed25519-signed session ledger with signed head checkpoints and a verifier.
- Suspected-trigger attribution for alerts.
- Alert and block modes with severity thresholds.
- Python SDK (`Monitor`, `Session`, `guard` for sync and async tools).
- stdio MCP proxy with decoy tool injection.
- Self-contained HTML replay report.
- Console, JSONL file and webhook alert sinks (Slack-formatted when applicable).
- Redaction of real secrets before storage.
- CLI: `init`, `status`, `decoys`, `scan`, `sessions`, `verify`, `report`, `alerts`, `mcp-proxy`, `demo`,
  `keys`, `config`.
- Vulnerable demo agent.
- `snareline hook`: automatic protection for coding agents with command hooks (PreToolUse/PostToolUse
  convention), with shell egress classification, exit-2 blocking, fail-open default, per-session locking
  and `--print-config`.
- Verified session resume (`Monitor.resume_session`): the chain tail and head are checked before a
  ledger is extended.
- Agent skill (`skills/snareline/SKILL.md`).
