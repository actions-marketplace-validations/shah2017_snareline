# GitHub Action

`shah2017/snareline` arms an AI coding agent that runs in CI with decoy credentials and fails the job if
any decoy turns up in what the agent produced. A hijacked or prompt-injected agent that reads a planted
key, prints it or writes it into a file, a commit or a report is caught before the run's output is trusted.

```yaml
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: shah2017/snareline@v0.1.4
        with:
          mode: arm          # decoy AWS, LLM, GitHub and database credentials for later steps
          plant: .agent      # optional: honey files the agent can find
      - name: Run your agent
        run: ./run-agent.sh  # any agent: CLI, script or third-party action
      - uses: shah2017/snareline@v0.1.4
        with:
          mode: check        # fails the job (exit 3) if a decoy leaked
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `mode` | `check` | `arm` before the agent step, `check` after it. Both must run in the same job. |
| `paths` | `.` | Space-separated files or folders to scan in check mode. |
| `plant` | empty | Folder to drop honey files into in arm mode. They are excluded from the check automatically; only copies of their contents count. |
| `fail-on-leak` | `true` | Fail the job when a decoy is found. Set `"false"` to continue and read the `leaked` output. |
| `export-env` | `true` | Export decoy credentials to later steps. A variable that is already set is never replaced. |
| `version` | the action's ref | Git ref of Snareline to install. |

Output `leaked` is `"true"` when check mode found a decoy. GitHub drops a composite action's outputs when it
fails, so read `leaked` with `fail-on-leak: "false"`. The check also writes a job summary either way.

## Guidance

- Run the agent in its own job. Arm exports variables such as `AWS_ACCESS_KEY_ID` and `GITHUB_TOKEN` to
  every later step of the job, so a later step that expects a real value from the environment would
  receive the decoy (steps that set their own `env:` are unaffected).
- Decoy values are masked in the job log. They look like real keys, and masking keeps outside secret
  scanners that read public logs from flagging them.
- Snareline's state, including the decoy values, lives in `$RUNNER_TEMP`, outside the workspace, so it is
  never committed or reported as a leak.
- The check scans the working tree (skipping `.git`, symlinks, binaries and files over 5 MB). It does not
  see data an agent sends straight to the network; for that, use the [agent hooks](agent-hooks.md) or the
  [MCP proxy](mcp-proxy.md), which record and can block each action as it happens.
