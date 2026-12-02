# Production deployment

The demo keeps everything in one folder. Production should not: an attacker who controls the agent
should never be able to read the decoy registry or the signing key.

## 1. Keep Snareline's state out of the agent's reach

| Asset | Why it matters | Where it should live |
|---|---|---|
| `decoys.json` | Lists every decoy. A hijacked agent that reads it learns which values to avoid. | A directory the agent's tools cannot read |
| `keys/signing.key` | Anyone holding it can forge or rewrite ledgers | A secrets manager, injected as `SNARELINE_SIGNING_KEY`. Remove `keys/signing.key` from disk afterwards. |
| `sessions/` | The evidence | Write-only for the agent process if possible, and shipped off-box regularly |

Practical layouts:

- **Containers:** mount the state directory into the Snareline-wrapped process, not into the sandbox
  where agent tools run. Give the agent's file tools a separate workspace volume containing the honey
  files.
- **MCP proxy:** run the proxy as a different OS user from the server it wraps, or at least point the
  server's file access away from `--home`.
- **Windows:** POSIX permission bits are advisory on Windows. Restrict the state directory with NTFS
  ACLs (`icacls <dir> /inheritance:r /grant:r "%USERNAME%":F`).

Even if a hijacked agent does read `decoys.json`, every decoy marker in it is in the tool result, so the
read itself raises an alert.

## 2. Place decoys where an attacker would look

- Honey files in the agent's working directory, home directory and any mounted repositories
  (`snareline decoys plant`)
- Decoy secrets in the agent's environment (`snareline decoys env`), next to the real ones
- Decoy rows or documents in the data stores the agent can query: a fake customer record whose email
  or notes field contains a decoy URL or key
- Decoy tools in the tool list (MCP proxy, or guarded stubs in the SDK)

Use `--label` so alerts say exactly where the touched bait was planted.

## 3. Route alerts off the machine immediately

The ledger is evidence, but evidence on a compromised host can be destroyed. Set
`SNARELINE_WEBHOOK_URL` so every alert leaves the host the moment it fires. Also ship `alerts.jsonl`
and `sessions/` to central storage with your usual log forwarder.

## 4. Anchor ledgers externally

Head checkpoints detect truncation, but an attacker with write access could roll back both a ledger
and its head to an earlier, validly signed state. To close that gap, copy each session's
`.head.json` off-box regularly (or forward `session_end` events). A later head can then never be
older than one you hold. Object storage with write-once (object lock) retention is a good fit.

## 5. Choose alert or block per environment

| Environment | Suggested |
|---|---|
| Development, evaluation | `alert`. Learn what your agents touch. |
| Production, read-mostly agents | `block`, `block_severity: high` |
| Production, agents that move money or data | `block`, `block_severity: medium` *plus* human approval for egress tools |

In block mode, return a normal tool error to the model (see the [SDK guide](sdk.md#handling-snaretriggered)).

## 6. Verify continuously

```bash
snareline verify --all || alert-oncall "ledger integrity failure"
snareline scan /var/log/egress-proxy/*.log || alert-oncall "decoy seen in egress logs"
```

Run `scan` over egress proxy, DNS and firewall logs too. It catches decoys that left through paths the
SDK or proxy did not see.

## 7. Rotate

Decoys never expire, but once one has fired, the attacker knows it. After an incident, remove fired
decoys (`snareline decoys remove`) and plant fresh ones. Rotate the signing key with `init --force` in
a new state directory, and keep the old public key to verify old ledgers.
