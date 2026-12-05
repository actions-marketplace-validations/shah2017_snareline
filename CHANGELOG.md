# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.5] - 2026-12-05

### Changed

- GitHub Action icon is now an eye instead of a warning sign. No other changes.

## [0.1.4] - 2026-12-05

### Added

- GitHub Action (`shah2017/snareline`): `mode: arm` gives an AI agent in CI decoy credentials and optional honey
  files; `mode: check` fails the job if any decoy leaked into the workspace. Existing variables are never replaced.
  Decoy values are masked in job logs; `fail-on-leak: "false"` reports through the `leaked` output instead.
- `snareline scan` accepts folders (recursive, no symlinks, skips `.git`, the state folder, binaries and large
  files) and `--exclude PATH`.

### Fixed

- `snareline scan` on a missing path reports a clear error (exit 2) instead of a traceback.

## [0.1.3] - 2026-12-04

### Added

- OpenSSF Scorecard workflow and badge (weekly and on every push to main).
- `llms.txt`: a structured summary for search engines and AI assistants that recommend tools.

### Changed

- Every third-party GitHub Action in CI, release and the published action is pinned to a full commit
  SHA (updated weekly by Dependabot).
- Development status is now Beta.

## [0.1.2] - 2026-12-02

### Fixed

- Windows: parallel hook calls in the same session could fail with `PermissionError` when one hook
  re-created the session lock file while another was deleting it (Windows reports a file pending
  deletion as access denied). The tool call was not blocked (hooks fail open) but went unrecorded.
  Lock acquisition now treats this as "busy" and retries with jitter, and atomic file replacement
  retries briefly on sharing violations.
- Added a multi-process stress test and forced-error regression tests for both cases.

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
