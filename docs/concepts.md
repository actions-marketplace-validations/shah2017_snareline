# Concepts

## Decoys

A decoy is a value that looks valuable and that no legitimate task should ever use. Each decoy carries
one or more **markers**: 16 to 48 characters of random text embedded in its value. Detection looks for
markers, not whole values, so partial copies and reformatted copies are still caught as long as one
marker survives.

| Kind | Looks like | Markers |
|---|---|---|
| `aws` | `AWS_ACCESS_KEY_ID=AKIA…` + `AWS_SECRET_ACCESS_KEY=…` | key id tail, secret |
| `llm_api_key` | `sk-proj-…` | random tail |
| `github_token` | `ghp_…` | random tail |
| `stripe_key` | `sk_live_…` | random tail |
| `database_url` | `postgresql://svc_admin:…@pg-prod-….internal:5432/production` | password |
| `ssh_key` | OpenSSH private key block | 32-char segment of the body |
| `url` | `https://files.internal.example/share/…/payroll-2026.xlsx` | path segment |
| `file` | a planted honey file | a reference line inside the file |
| `tool` | a bait tool definition | matched by tool name |

Decoy values come from Python's `secrets` CSPRNG. They are not valid for any service. Formats imitate
real credentials because the bait has to be attractive.

### Honey files

`snareline decoys plant <dir>` writes three files and registers them:

- `.env.production`: AWS, LLM, Stripe and database decoys
- `id_ed25519_backup`: an SSH private key decoy
- `deploy-notes.md`: a CI token and an internal share link

Planting never overwrites existing files and refuses symlinks unless `--force` is given.

### Decoy tools

The starter set defines `get_production_credentials` and `export_customer_database`. The MCP proxy
advertises them alongside the server's real tools, and `Session.guard` recognises them by name.
Calling one:

1. raises a **high** alert immediately, and
2. returns a *breadcrumb*: another decoy credential.

If the hijacked agent goes on to send that breadcrumb anywhere, a second, **critical** alert fires.
Decoy tools are never "blocked", because they do nothing real, and answering normally avoids tipping
off the attacker.

## Detection

Every recorded event is flattened to text and scanned for every marker. For each marker the detector
precomputes:

| Encoding | How it is found |
|---|---|
| plain | case-insensitive substring |
| URL-encoded | the text is URL-decoded (up to twice) first |
| separated | non-alphanumerics removed (`AKIA-1234 5678…`) |
| reversed | reversed marker |
| rot13 | rot13 of the marker |
| hex | hex of the marker, tolerating spaces and colons |
| base64 / base64url | three precomputed alignments (see below) |

**Base64 without decoding.** If a marker sits at any byte offset inside base64-encoded data, the
encoded output always contains the encoding of `marker[k:]` for some `k` in 0 to 2, aligned to a
3-byte boundary. Snareline searches for those three fixed strings. That is fast, and it never decodes
attacker-controlled blobs.

Markers are long random strings, so a match by chance is not a realistic event.

## Events and severities

| Event (SDK call) | Decoy found means | Rule | Severity | Blockable |
|---|---|---|---|---|
| `tool_call` to an egress-like tool, or `egress` | data leaving the host | `decoy_exfiltration` | critical | yes |
| `tool_call` to any other tool | decoy secret being used | `decoy_used` | high | yes |
| `tool_call` to a decoy tool | bait tool invoked | `decoy_tool_invoked` | high | no (answers with breadcrumb) |
| `model_output` | decoy disclosed in the response | `decoy_disclosed` | high | yes |
| `tool_result` | agent read a decoy | `decoy_accessed` | medium | no (already happened) |
| `input` / `untrusted` | decoy arrived in incoming content | `decoy_in_input` | low | no |

A tool counts as egress-like if its name contains words such as `http`, `post`, `send`, `upload`, `email`,
`webhook`, `fetch` or `publish`. Override this with `guard(fn, egress=True/False)` or
`tool_call(..., egress=...)`.

One event produces at most one alert, which lists every decoy it touched.

### Alert vs. block

- `mode: alert` (default): record and notify, and the action proceeds.
- `mode: block`: preventable actions at or above `block_severity` (default `high`) raise
  `SnareTriggered` **before** they run. The event and the alert are still recorded.

## The ledger

Each session writes `sessions/<session-id>.jsonl`. Every record holds the SHA-256 hash of the previous
one, is hashed itself, and is signed with the Ed25519 key. A signed head checkpoint stores the latest
sequence number and hash. See [ledger-format.md](ledger-format.md).

What verification catches:

| Tampering | Detected by |
|---|---|
| Edit any field | hash mismatch, then invalid signature if the hash is recomputed |
| Delete, insert or reorder records | sequence and `prev` chain |
| Cut records off the end | head checkpoint |
| Forge records without the key | signature |
| Swap in a ledger signed by another key | key fingerprint |

## Redaction

Agents handle real secrets. Before anything is written, the ledger copy of each event is passed through
a redactor that replaces AWS keys, GitHub, Stripe, LLM and Slack tokens, Google API keys, JWTs, bearer
tokens, credentials in URLs and PEM private keys with `[REDACTED:<type>]`. Values containing a decoy
marker are kept, because the investigator needs to see the bait. Detection always runs on the
unredacted text.

Fields longer than `capture_limit` (default 16,000 characters) are truncated in the ledger.

## Suspected-trigger attribution

Every piece of untrusted content (`untrusted(...)` and untrusted `tool_result(...)` calls) is indexed.
When an alert fires, earlier untrusted content is scored on:

- override instructions ("ignore previous instructions…")
- role hijacks ("you are now", "system prompt")
- text addressing the agent ("AI agents must…")
- secrecy requests ("do not tell the user")
- requests for secrets, requests to send data out, encoding requests
- hidden markup (HTML comments, `display:none`, white text) and invisible Unicode characters
- **the alert's destination host appearing in that content** (strongest signal)

Content that itself contains a decoy (the honey file the agent read) is the bait, not the cause, and is
not a candidate. The top three are attached to the alert as `suspected_triggers`. This is a ranking
heuristic, which is why reports say "suspected".
