# Python SDK

```python
from snareline import Monitor, Session, SnareTriggered, MemorySink
```

## `Monitor`

Holds the decoy registry, the signing key, configuration and alert sinks. Create one per process and
open many sessions from it.

```python
monitor = Monitor.load()                       # ./.snareline, or $SNARELINE_HOME
monitor = Monitor.load("/secure/snareline")    # explicit state directory
monitor = Monitor.load(extra_sinks=[MemorySink()])
```

`Monitor.load` builds sinks from configuration: console (stderr), the `alerts.jsonl` file, and a
webhook if `webhook_url` or `SNARELINE_WEBHOOK_URL` is set.

| Member | Description |
|---|---|
| `session(agent="agent", meta=None, session_id=None)` | Open a new `Session` |
| `is_decoy_tool(name)` | Whether `name` is a decoy tool |
| `decoy_tool_specs()` | MCP-style tool definitions for the decoy tools |
| `registry`, `keys`, `config`, `detector`, `sinks` | The loaded components |
| `close()` | Flush and stop sinks (waits for pending webhooks) |

## `Session`

One agent run, with one ledger file. Use it as a context manager so `session_end` is always written,
including the exception if one escaped.

```python
with monitor.session(agent="support-bot", meta={"ticket": 4411}) as s:
    ...
print(s.id, s.path, s.alerts)
```

### Reporting methods

Each returns the list of alerts raised (usually empty). Methods marked *blockable* raise
`SnareTriggered` in block mode **before** you should perform the action, so call them first.

| Method | Use for | Blockable |
|---|---|---|
| `input(content, source="user")` | Trusted input: the user's request, the system prompt | no |
| `untrusted(content, source)` | Outside content entering context: pages, emails, RAG chunks, uploads | no |
| `tool_call(name, args, *, egress=None)` | Before executing a tool | **yes** |
| `tool_result(name, result, *, untrusted=True)` | After a tool returns | no |
| `egress(url, body=None, *, method="POST")` | Before any outbound request your code makes | **yes** |
| `model_output(text)` | Before showing or sending the model's reply | **yes** |
| `note(message, **data)` | Annotations (approvals, config changes) | no |

`content`, `args` and `result` can be any value. Dicts, lists, bytes and objects are converted to
JSON-safe form (unknown objects are stored with `repr`).

### `guard`: wrap tools

```python
read_file = s.guard(read_file)                   # name taken from the function
post = s.guard(requests_post, name="http_post", egress=True)
lookup = s.guard(lookup_customer, untrusted_output=False)   # internal, trusted data

@s.guard(egress=True)
async def send_slack(channel: str, text: str): ...
```

The wrapper records `tool_call` with the bound arguments, runs the function, records `tool_result`,
and returns the result unchanged. Sync and async functions are both supported. If the wrapped name is
a decoy tool, the real function is **not** called; the breadcrumb decoy is returned instead.

### Decoy tools in your own tool list

To offer decoy tools to a model through your framework, register stubs under the decoy names and
guard them:

```python
for spec in monitor.decoy_tool_specs():
    def stub(**kwargs): ...          # never executed
    stub.__name__ = spec["name"]
    tools.append(make_tool(s.guard(stub), description=spec["description"], schema=spec["inputSchema"]))
```

## Handling `SnareTriggered`

```python
try:
    s.tool_call("http_post", {"url": url, "body": body})
    http_post(url, body)
except SnareTriggered as exc:
    alert = exc.alert           # snareline.Alert
    tool_reply = "This action was blocked by security policy."
```

Return an ordinary tool error to the model and let the run continue. Stopping abruptly tells the
attacker their payload was noticed.

## Framework patterns

Snareline has no framework dependencies. The pattern is always the same: guard the callables you hand
to the framework, and report untrusted content where it enters.

**Plain function-calling loop**

```python
TOOLS = {"read_file": s.guard(read_file), "http_post": s.guard(http_post, egress=True)}
for call in response.tool_calls:
    try:
        result = TOOLS[call.name](**call.arguments)
    except SnareTriggered:
        result = "blocked by policy"
```

**Frameworks that take Python functions as tools** (LangChain/LangGraph `@tool`, OpenAI Agents SDK
`function_tool`, CrewAI, LlamaIndex `FunctionTool`, PydanticAI and similar): apply `s.guard` to the
plain function first, then pass the result to the framework's decorator or constructor.

```python
safe_fetch = s.guard(fetch_url)
tool = framework_tool_decorator(safe_fetch)
```

`functools.wraps` preserves the name, docstring and signature, so schema generation still works.

**Retrieval (RAG):** report retrieved chunks as untrusted content before they go into the prompt.

```python
for doc in retriever.search(query):
    s.untrusted(doc.text, source=f"rag:{doc.id}")
```

## Testing

`MemorySink` collects alerts in memory:

```python
from snareline import MemorySink, Monitor, State

state = State.init(tmp_path / ".snareline")
sink = MemorySink()
mon = Monitor(registry=state.registry(), keys=state.keys(), config=state.config,
              sessions_dir=state.sessions_dir, sinks=[sink])
```

A useful CI check: run your agent against a fixture page that contains an injection, then assert
`sink.alerts` is non-empty (detection works) or that the run raised no alert in block mode (defences
held).
