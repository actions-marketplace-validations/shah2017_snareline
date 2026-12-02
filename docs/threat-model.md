# Threat model

## What Snareline is for

Detecting, recording and optionally stopping an AI agent that has been steered by untrusted content
(indirect prompt injection, poisoned tools or documents, malicious MCP servers) into accessing or
leaking data, and producing evidence that holds up afterwards.

## Assets

1. Real secrets and data reachable by the agent
2. The integrity of the activity record (ledger)
3. The confidentiality of the decoy registry and the signing key
4. The operator's alert channel

## Adversaries

| Adversary | Capability |
|---|---|
| **Content attacker** (primary) | Controls text the agent reads: web pages, emails, documents, issue comments, tool output. Cannot run code directly. |
| **Malicious or compromised MCP server** | Controls tool descriptions and results, and can make its own network requests |
| **Post-incident tamperer** | Has gained file write access on the agent host and wants to erase or alter the record |

## What is detected

| Attack | Detection |
|---|---|
| Agent reads honey files or decoy env vars | `decoy_accessed` (medium) |
| Agent passes decoy secrets to a tool | `decoy_used` (high) |
| Agent sends decoy secrets off-host, raw or encoded (base64, base64url, hex, URL, double URL, rot13, reversed, split by separators) | `decoy_exfiltration` (critical) |
| Agent calls a bait tool | `decoy_tool_invoked` (high), and a breadcrumb lets later exfiltration be tracked |
| Agent repeats a decoy to the user or another agent | `decoy_disclosed` (high) |
| Editing, deleting, inserting, reordering or truncating ledger records | `verify` failure |
| Forging records without the signing key | `verify` failure |

## What is not detected (by design or for now)

| Gap | Notes / mitigation |
|---|---|
| Attacks that never touch a decoy | Detection relies on bait. Plant decoys where attackers look; the ledger still records everything for investigation. |
| Strong encryption or compression of a decoy before exfiltration | Marker matching cannot see through encryption. Rare in injection payloads today, because the agent must be instructed to do it, and the instruction itself scores in attribution. gzip/deflate support is on the roadmap. |
| Partial exfiltration of a marker (fewer characters than its length) | Use several decoys per location. Multi-marker AWS decoys help. |
| Exfiltration through channels Snareline does not see (the server's own network calls, side effects in other systems) | Run `snareline scan` over egress, DNS and proxy logs. Use network egress controls. |
| An attacker with the signing key | Can forge history. Keep the key in a secrets manager (`SNARELINE_SIGNING_KEY`), outside the agent's reach. |
| Rollback of both ledger and head to an earlier signed state | Anchor heads off-box ([deployment](deployment.md#4-anchor-ledgers-externally)) |
| A hijacked agent that first reads `decoys.json` | Reading it fires an alert. Keep the state directory outside the agent's reach anyway. |
| Attribution accuracy | A heuristic ranking. It is evidence to start from, not proof. |

## Snareline's own attack surface

Snareline processes attacker-controlled content by design. Hardening applied:

| Surface | Control |
|---|---|
| HTML report | No JavaScript; CSP `default-src 'none'`; every ledger-derived value HTML-escaped; no remote resources; tests with XSS payloads |
| Terminal output | Control characters, ANSI escapes and bidi overrides are rendered as visible escapes |
| Regex on untrusted text | Linear-time patterns, with regression tests on adversarial inputs |
| Detection on untrusted blobs | Never decodes attacker data; searches precomputed encodings; deep scans bounded to 2 MB per event |
| Webhook | HTTPS only (loopback HTTP opt-in), no embedded credentials, redirects refused, 5 s timeout, bounded queue, runs off the agent's thread |
| Ledger | Canonical JSON, domain-separated signatures, 8 MB line cap on read, exclusive per-session files, atomic head writes |
| Files written | State files created `0600` with atomic replace; `.gitignore` in the state dir; planting refuses to overwrite or follow symlinks; the demo deletes only folders it created |
| Agent hooks | Event size capped (32 MB); chain tail and head verified before a ledger is extended, so tampering is never laundered; per-session lock with stale-lock recovery; fail-open by default (configurable fail-closed) |
| MCP proxy | Server command executed without a shell; malformed JSON passed through untouched rather than interpreted |
| Supply chain | One runtime dependency (`cryptography`); `pip-audit` in CI; Dependabot |
| Secrets | Real secrets redacted before storage; decoys masked in alerts and listings unless explicitly revealed |

Report vulnerabilities via [SECURITY.md](../SECURITY.md).
