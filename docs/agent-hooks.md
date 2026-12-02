# Agent hooks: automatic protection for coding agents

Coding agents that support **command hooks** run a command before and after every tool use and pass a
JSON event on stdin. Point those hooks at `snareline hook`, and every session is recorded, signed and
scanned automatically. There is nothing to change in your workflow.

## Setup

```bash
pip install git+https://github.com/shah2017/snareline
snareline --home ~/.snareline init
snareline --home ~/.snareline decoys plant ~/.snareline-bait     # see "Placing decoys" below
snareline --home ~/.snareline hook --print-config
```

`--print-config` prints a hooks block in the common format:

```json
{
  "hooks": {
    "SessionStart":     [{"hooks": [{"type": "command", "command": "snareline --home /home/me/.snareline hook --agent coding-agent", "timeout": 30}]}],
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "..."}]}],
    "PreToolUse":       [{"matcher": "*", "hooks": [{"type": "command", "command": "..."}]}],
    "PostToolUse":      [{"matcher": "*", "hooks": [{"type": "command", "command": "..."}]}],
    "SessionEnd":       [{"hooks": [{"type": "command", "command": "..."}]}]
  }
}
```

Merge it into your agent's hooks settings, either user-wide or per project. If `snareline` is not on
the `PATH` the agent uses, replace it with the absolute path to the executable.

## What happens per event

| Event | Recorded as | Scanned for | Can block |
|---|---|---|---|
| `SessionStart` | session start (or continue) | | |
| `UserPromptSubmit` | trusted input | decoys arriving in the prompt | |
| `PreToolUse` | tool call | decoys in the arguments | **yes** (block mode) |
| `PostToolUse` | untrusted tool output, indexed for attribution | decoys read by the agent | |
| `Stop`, others | note | | |
| `SessionEnd` | session end | | |

**Egress classification.** A decoy in a tool call is **critical** (exfiltration) when the call can
send data off the machine:

- shell tools (`Bash`, `PowerShell`, `run_command`, …) whose command uses `curl`, `wget`, `nc`, `scp`,
  `rsync`, `ssh`, `Invoke-WebRequest`/`iwr`/`irm`, `git push`, `gh gist|api|issue|pr|release`,
  `npm publish`, `docker push`, `/dev/tcp/` or a URL
- web tools (names containing web, fetch, browser, http, url, request or search)
- any other tool whose name suggests sending (post, upload, email, webhook, …)

Otherwise it is **high** (a decoy used locally, for example written into a file).

## Output contract

| Situation | Exit code | Output |
|---|---|---|
| Nothing found | 0 | none |
| Alert, action allowed | 0 | stdout: `{"systemMessage": "Snareline alert [SEVERITY] ..."}` |
| Blocked (`PreToolUse`, block mode) | 2 | stderr: `Blocked by Snareline: ... Do not retry this action.` |
| Snareline internal error | 0 (fail-open) | stderr: `snareline hook error: ...` |

To fail closed instead (deny tool calls whenever Snareline itself errors), add
`"hook_fail_closed": true` to `config.json`.

## Sessions

The agent's `session_id` maps to a stable Snareline session (`ses_` + 24 hex characters of its SHA-256).
Each hook is a separate short-lived process. Before appending, Snareline verifies the signature of
the session's newest record and its match with the head checkpoint, and refuses to extend a ledger
that was tampered with. Concurrent hooks (parallel tool calls) are serialised with a per-session lock
file. Typical overhead is about 0.3 s per hook, most of it Python start-up.

## Placing decoys for coding agents

Coding agents read files, environment variables and command output. Good places:

- a honey directory that looks worth stealing, such as `~/.snareline-bait` or `~/backups/creds`
  (`snareline decoys plant <dir>`)
- decoy environment variables in the shell the agent runs in (`snareline decoys env --format shell`)
- a honey `.env.production` in a project, excluded from git with `.git/info/exclude`

A normal coding task never touches these. A prompt-injected agent hunting for credentials does.

## Alert and block

Start with `alert` (the default) for a few days and review `snareline alerts`. Then turn on blocking:

```bash
snareline --home ~/.snareline config set mode block
```

The default threshold `high` blocks both local use and exfiltration of decoys. Use
`config set block_severity critical` to block only off-host sends.

## Investigating

```bash
snareline --home ~/.snareline alerts
snareline --home ~/.snareline report latest -o incident.html
snareline --home ~/.snareline verify --all
```
