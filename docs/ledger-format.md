# Ledger format (v1)

Each session writes two files in `<state>/sessions/`:

- `<session-id>.jsonl`: one record per line
- `<session-id>.head.json`: the signed head checkpoint

## Record

```json
{"data":{...},"hash":"9f2c…","key":"ed25519:4b1e…","prev":"0000…","seq":0,
 "session":"ses_…","sig":"base64…","ts":"2026-12-02T16:10:59.652Z","type":"session_start","v":1}
```

| Field | Description |
|---|---|
| `v` | Format version, `1` |
| `seq` | 0-based position, contiguous |
| `ts` | UTC timestamp, millisecond precision |
| `session` | Session id, the same in every record |
| `type` | `session_start`, `input`, `untrusted_input`, `tool_call`, `tool_result`, `egress`, `model_output`, `alert`, `note`, `session_end` |
| `data` | Event payload (redacted and length-limited) |
| `prev` | `hash` of the previous record. For `seq` 0 it is 64 zeros. |
| `key` | `ed25519:` + first 32 hex chars of SHA-256 of the raw public key |
| `hash` | Hex SHA-256 of the canonical JSON of `{v, seq, ts, session, type, data, prev, key}` |
| `sig` | Base64 Ed25519 signature over `"snareline-record-v1:" + hash` (ASCII) |

**Canonical JSON** is: keys sorted, separators `,` and `:` with no spaces, UTF-8 without `\u`
escaping of non-ASCII characters, and NaN and Infinity forbidden. In Python:
`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()`.

Records are written exactly as canonical JSON, one per line.

### Common `data` fields

| Type | Fields |
|---|---|
| `session_start` | `agent`, `meta`, `snareline` (version), `mode`, `decoys` (count), `public_key` (base64) |
| `input`, `untrusted_input` | `source`, `content` |
| `tool_call` | `tool`, `args`, `egress`, optional `decoy_tool` |
| `tool_result` | `tool`, `result`, `untrusted` |
| `egress` | `url`, `method`, `body` |
| `model_output` | `content` |
| `alert` | the full alert object (see [configuration](configuration.md#webhook)) |
| `session_end` | `alerts`, `max_severity`, `error` |
| any event | optional `decoy_hits` (`[{decoy, encoding}]`) and `blocked: true` |

## Head checkpoint

```json
{"hash":"…","key":"ed25519:…","seq":12,"session":"ses_…","sig":"base64…"}
```

`sig` is an Ed25519 signature over `"snareline-head-v1:"` followed by the canonical JSON of
`{session, seq, hash, key}`. It is rewritten atomically after every record.

## Verifying without Snareline

```python
import base64, hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(open("signing.pub").read()))
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
prev = "0" * 64
for i, line in enumerate(open("ses_x.jsonl", encoding="utf-8")):
    r = json.loads(line)
    body = {k: r[k] for k in ("v", "seq", "ts", "session", "type", "data", "prev", "key")}
    assert r["seq"] == i and r["prev"] == prev
    assert hashlib.sha256(canon(body)).hexdigest() == r["hash"]
    pub.verify(base64.b64decode(r["sig"]), b"snareline-record-v1:" + r["hash"].encode())
    prev = r["hash"]
head = json.load(open("ses_x.head.json"))
pub.verify(base64.b64decode(head["sig"]),
           b"snareline-head-v1:" + canon({k: head[k] for k in ("session", "seq", "hash", "key")}))
assert head["hash"] == prev
```

## Guarantees and limits

The format proves that the records were written by the holder of the signing key, in this order, and
have not been changed since. It cannot prove that the key holder wrote the whole truth, and it cannot
by itself prevent rolling back both the ledger and its head to an earlier signed state. See the
[threat model](threat-model.md) and the anchoring advice in [deployment](deployment.md).
