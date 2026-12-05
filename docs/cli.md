# CLI reference

```
snareline [--home DIR] <command> [options]
```

`--home` selects the state directory. The default is `$SNARELINE_HOME`, else `./.snareline`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, nothing found |
| 2 | Error (bad arguments, missing state, unreadable files) |
| 2 | (`hook` only) block the tool call |
| 3 | Finding: `scan` found a decoy, `verify` found tampering, or `report` rendered a ledger that failed verification |

Exit code 3 makes `scan` and `verify` usable directly as CI gates.

## Commands

### `init`

Create the state directory, an Ed25519 signing key and starter decoys (4 secrets + 2 decoy tools with
breadcrumbs).

| Option | |
|---|---|
| `--no-starter` | Create no decoys |
| `--force` | Re-initialise an existing directory. Generates a **new key**: old ledgers then need the old public key to verify. |

### `status`

Mode, key fingerprint, counts and whether a webhook is configured.

### `decoys`

| Subcommand | |
|---|---|
| `list [--reveal] [--json]` | List decoys. Values are masked unless `--reveal` is given. |
| `add KIND [--label TEXT]` | Create a decoy. Prints its id and full value so you can plant it. Kinds: `aws`, `llm_api_key`, `github_token`, `stripe_key`, `database_url`, `ssh_key`, `url` |
| `remove ID` | Delete a decoy |
| `plant DIR [--force]` | Write honey files into `DIR` |
| `env [--format dotenv\|shell\|json]` | Print decoy secrets as environment variables |

### `scan [PATH ...] [--exclude PATH] [-q]`

Scan files, folders (recursively) or stdin (`-` or no arguments) for decoys in any supported encoding. Exits 3 if
any are found. Useful for proxy logs, packet captures exported as text, CI artifacts, an agent's workspace and
support tickets. Folder scans never follow symlinks and skip `.git`, Snareline's own state folder, binaries and
files over 5 MB. `--exclude` (repeatable) skips a file or folder, such as planted honey files.

```bash
kubectl logs deploy/agent | snareline scan -
```

### `sessions [--limit N]`

Recorded sessions, newest first, with event and alert counts.

### `verify [SESSION ...] [--all] [--pubkey FILE]`

Check hash chains, signatures and head checkpoints. `SESSION` is a session id, a path to a `.jsonl` file,
or `latest`. With no sessions given, every session is verified. `--pubkey` takes a file containing the
base64 public key (as in `keys/signing.pub`). Use it to verify on a different machine from the one
that wrote the ledger.

### `report SESSION [-o FILE] [--pubkey FILE]`

Render an HTML replay. The default output is `<session-id>.html` in the current directory. The report
shows the integrity result, and its exit code is 3 if verification failed.

### `alerts [--tail N] [--json]`

The last N alerts from `alerts.jsonl`.

### `mcp-proxy [--agent NAME] [--no-decoy-tools] -- COMMAND...`

See [mcp-proxy.md](mcp-proxy.md).

### `hook [--agent NAME] [--print-config]`

Process one coding-agent hook event (JSON on stdin). Exit 0 allows (printing a `systemMessage`
JSON object if an alert fired), and exit 2 blocks (reason on stderr). `--print-config` prints a hooks
configuration block for the current `--home`. See [agent-hooks.md](agent-hooks.md).

### `demo [--out DIR] [--block] [--force]`

Run the vulnerable demo agent into `DIR` (default `./snareline-demo`). `--force` replaces a previous
demo folder; folders not created by the demo are never deleted.

### `doctor [--json]`

De-identified diagnostics for bug reports: versions, platform, settings (webhook shown only as set or
not set), decoy counts by kind, and whether recent ledgers verify. Never prints decoy values, keys or
ledger contents.

### `keys`

Print the signing key fingerprint and base64 public key.

### `config show` / `config set KEY VALUE`

Show or change settings. See [configuration.md](configuration.md). `show` masks the webhook URL.

```bash
snareline config set mode block
snareline config set block_severity critical
snareline config set webhook_url none
```
