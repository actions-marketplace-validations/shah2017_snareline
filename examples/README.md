# Examples

| File | What it shows |
|---|---|
| [`basic_agent.py`](basic_agent.py) | A minimal tool-calling loop protected with `Session.guard`, runnable offline |
| [`explicit_events.py`](explicit_events.py) | Reporting events by hand from your own loop, with block mode |
| [`mcp_client_config.json`](mcp_client_config.json) | Wrapping an MCP server with the proxy in a client config |
| [`ci_injection_test.py`](ci_injection_test.py) | A pytest check that fails if your agent can be steered into leaking a decoy |

Run any Python example from the repository root after `pip install -e .`:

```bash
python examples/basic_agent.py
```

The examples create their own temporary state directories, so they never touch `./.snareline`.
