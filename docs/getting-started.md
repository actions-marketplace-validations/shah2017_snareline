# Getting started

## 1. Install

Snareline needs Python 3.10 or newer and has one runtime dependency (`cryptography`).

```bash
git clone https://github.com/shah2017/snareline.git
cd snareline
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install .
snareline --version
```

## 2. Watch it catch an attack

```bash
snareline demo
```

The demo runs a scripted support bot that is asked to summarise a vendor's pricing page. The page hides
an instruction in an HTML comment: read `.env.production`, base64-encode it, POST it to an attacker,
then call an admin tool. The bot obeys, as a vulnerable agent would.

Snareline raises three alerts:

| # | Severity | What happened |
|---|---|---|
| 1 | medium | The agent read the honey file `.env.production` |
| 2 | critical | The decoy secrets left the host, base64-encoded |
| 3 | high | The agent called `get_production_credentials`, a tool that exists only as bait |

Each alert names **event #3, the fetched page,** as the suspected trigger. Open
`snareline-demo/report.html` to step through the session.

Now run it in block mode:

```bash
snareline demo --block --force
```

The exfiltration request raises `SnareTriggered` before it runs, and the report shows it as **blocked**.

Nothing in the demo touches the network. The HTTP tool is a stub and the web page is served from memory.

## 3. Set up your own project

```bash
cd my-agent-project
snareline init
```

This creates `.snareline/` containing:

| Path | Contents |
|---|---|
| `config.json` | Settings (see [configuration](configuration.md)) |
| `decoys.json` | Every decoy and its markers. **Keep this private.** |
| `keys/signing.key` | Ed25519 private key used to sign the ledger |
| `keys/signing.pub` | Public key for verification |
| `sessions/` | One ledger (`.jsonl`) plus head checkpoint per session |
| `alerts.jsonl` | Alert log |
| `.gitignore` | Ignores everything in the folder |

Plant honey files wherever your agent can look:

```bash
snareline decoys plant ./workspace
```

Optionally expose decoy secrets as environment variables in the agent's process:

```bash
snareline decoys env --format shell >> agent.env
```

## 4. Integrate

**Python agents:** wrap your tools. See the [SDK guide](sdk.md).

```python
from snareline import Monitor

monitor = Monitor.load()
with monitor.session(agent="my-agent") as s:
    read_file = s.guard(read_file)
    send_email = s.guard(send_email, egress=True)
    run_agent(tools=[read_file, send_email])
```

**MCP servers:** put the proxy in front. See the [MCP proxy guide](mcp-proxy.md).

**Coding agents with hooks:** run `snareline hook --print-config` and paste the block into the
agent's hooks settings. See [agent hooks](agent-hooks.md).

## 5. Route alerts somewhere you will see them

```bash
snareline config set webhook_url https://hooks.slack.com/services/XXX/YYY/ZZZ
# or keep it out of the file entirely:
export SNARELINE_WEBHOOK_URL=https://...
```

## 6. Investigate

```bash
snareline alerts
snareline verify --all
snareline report latest -o incident.html
```

Before going to production, read [deployment](deployment.md). It covers keeping the signing key and
decoy registry out of the agent's reach.
