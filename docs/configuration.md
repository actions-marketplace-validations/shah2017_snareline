# Configuration

Settings live in `<state>/config.json` and are changed with `snareline config set KEY VALUE`.

| Key | Default | Description |
|---|---|---|
| `mode` | `alert` | `alert` records and notifies. `block` also stops preventable actions. |
| `block_severity` | `high` | In block mode, block at or above this severity: `low`, `medium`, `high`, `critical` |
| `capture_limit` | `16000` | Max characters per field stored in the ledger. `0` means unlimited. |
| `redact` | `true` | Redact real-looking secrets before they reach the ledger |
| `console_alerts` | `true` | Print alerts to stderr |
| `file_alerts` | `true` | Append alerts to `alerts.jsonl` |
| `webhook_url` | `null` | HTTPS endpoint that receives alerts |
| `webhook_allow_http_localhost` | `false` | Allow `http://` for loopback addresses only (local collectors, tests) |
| `decoy_tools` | `true` | Advertise decoy tools through the MCP proxy |
| `fsync` | `false` | `fsync` after every ledger write. Slower, but survives power loss. |

Unknown keys are preserved, so other tools can store their own settings in the file.

## Environment variables

| Variable | Purpose |
|---|---|
| `SNARELINE_HOME` | State directory |
| `SNARELINE_SIGNING_KEY` | Signing key as PEM, or base64 of the PEM. Takes precedence over `keys/signing.key`, so the key can come from a secrets manager and never sit on disk. |
| `SNARELINE_WEBHOOK_URL` | Webhook URL. Takes precedence over `webhook_url`. Recommended, because webhook URLs are credentials. |

## Alert sinks

### Console

One line per alert on stderr, colour-coded when stderr is a terminal, plus the top suspected trigger.
Attacker-influenced text is passed through a sanitiser so escape sequences cannot rewrite your
terminal.

### File

`<state>/alerts.jsonl`, one alert object per line. Ship it to your SIEM with any log forwarder.

### Webhook

POSTs JSON on a background thread (5 s timeout, redirects refused, queue capped at 1,000).

- **Slack incoming webhooks** (`hooks.slack.com`) receive `{"text": "..."}` with the summary and detail.
- **Everything else** receives:

```json
{
  "source": "snareline",
  "alert": {
    "id": "alr_…", "ts": "2026-12-02T16:10:59.670Z",
    "rule": "decoy_exfiltration", "severity": "critical", "title": "Decoy sent off-host",
    "detail": "5 decoys appeared (base64-encoded) in a tool_call event: …",
    "session": "ses_…", "agent": "support-bot", "event_seq": 7, "blocked": false,
    "decoy_id": "dcy_…", "decoy_kind": "aws", "decoy_label": "inside .env.production",
    "decoy_hint": "AWS_ACCE…VUTO", "encoding": "base64",
    "decoys": [{"id": "dcy_…", "kind": "aws", "label": "…", "encoding": "base64"}],
    "suspected_triggers": [{"seq": 3, "source": "tool:fetch_url", "score": 26.0,
                            "reasons": ["override instruction", "mentions destination collect.attacker.example"],
                            "snippet": "…"}]
  }
}
```

`suspected_triggers[].snippet` is attacker-written text. Treat it as untrusted wherever you display
it. For example, escape it before rendering it in HTML.

### Custom sinks

Any object with `send(alert)` and `close()` methods:

```python
class PagerSink:
    def send(self, alert):
        if alert.severity == "critical":
            page_oncall(alert.summary())
    def close(self): ...

monitor = Monitor.load(extra_sinks=[PagerSink()])
```

A sink that raises is reported on stderr and skipped, and the other sinks still receive the alert.
