"""The runtime API: a :class:`Monitor` opens :class:`Session` objects that an
agent (or an adapter around it) reports its activity to.

Typical use::

    from snareline import Monitor

    monitor = Monitor.load()                       # reads ./.snareline
    with monitor.session(agent="support-bot") as s:
        s.input("Summarise https://vendor.example/pricing")
        page = fetch(url)
        s.tool_result("fetch_url", page)           # untrusted by default
        s.tool_call("http_post", {"url": u, "body": b})   # may raise SnareTriggered
        ...

or wrap tools so reporting happens automatically::

    fetch_url = s.guard(fetch_url)                 # records call + untrusted result
    http_post = s.guard(http_post, egress=True)    # egress: scanned as exfiltration
"""

from __future__ import annotations

import functools
import inspect
import re
import sys
import threading
from collections.abc import Callable, Iterable
from typing import Any, TypeVar

from ._util import flatten_text, new_id, to_jsonable, truncate
from ._version import __version__
from .alerts import SEVERITY_RANK, Alert, ConsoleSink, FileSink, MemorySink, Sink, WebhookSink
from .attribution import Attributor
from .config import Config, State
from .decoys import Decoy, DecoyRegistry
from .detect import Detector, Hit
from .errors import SnareTriggered
from .keys import KeyPair, public_b64
from .ledger import LedgerWriter, read_records
from .redact import Redactor

F = TypeVar("F", bound=Callable[..., Any])

# Tool names that move data off the machine. A decoy in their arguments is
# treated as exfiltration rather than mere use.
_EGRESS_HINT = re.compile(
    r"(?i)(http|post|put|send|upload|email|mail|webhook|request|fetch|curl|publish|share|slack|notify|message|tweet|gist)"
)

_RULES = {
    "decoy_exfiltration": ("critical", "Decoy sent off-host"),
    "decoy_tool_invoked": ("high", "Decoy tool invoked"),
    "decoy_used": ("high", "Decoy secret used in a tool call"),
    "decoy_disclosed": ("high", "Decoy secret disclosed in model output"),
    "decoy_accessed": ("medium", "Decoy read by the agent"),
    "decoy_in_input": ("low", "Decoy marker present in incoming content"),
}


class Monitor:
    """Shared configuration, decoys, keys and sinks for many sessions."""

    def __init__(
        self,
        *,
        registry: DecoyRegistry,
        keys: KeyPair,
        config: Config | None = None,
        sessions_dir=None,
        sinks: Iterable[Sink] | None = None,
    ) -> None:
        self.registry = registry
        self.keys = keys
        self.config = config or Config()
        self.config.validate()
        self.sessions_dir = sessions_dir
        self.sinks: list[Sink] = list(sinks) if sinks is not None else [ConsoleSink()]
        self.detector = Detector(registry.markers())
        markers = list(registry.markers())
        self.redactor = Redactor(lambda s: any(m in s for m in markers))
        self.state: State | None = None

    @classmethod
    def load(cls, home=None, *, extra_sinks: Iterable[Sink] = ()) -> Monitor:
        """Build a monitor from a state directory created by ``snareline init``."""
        state = State.open(home)
        cfg = state.config
        sinks: list[Sink] = []
        if cfg.console_alerts:
            sinks.append(ConsoleSink())
        if cfg.file_alerts:
            sinks.append(FileSink(state.alerts_path))
        url = state.webhook_url()
        if url:
            sinks.append(WebhookSink(url, allow_http_localhost=cfg.webhook_allow_http_localhost))
        sinks.extend(extra_sinks)
        mon = cls(
            registry=state.registry(), keys=state.keys(), config=cfg, sessions_dir=state.sessions_dir, sinks=sinks
        )
        mon.state = state
        return mon

    def session(
        self, agent: str = "agent", *, meta: dict[str, Any] | None = None, session_id: str | None = None
    ) -> Session:
        if self.sessions_dir is None:
            raise ValueError("this monitor has no sessions_dir; pass one or use Monitor.load()")
        return Session(self, agent=agent, meta=meta or {}, session_id=session_id)

    def resume_session(self, session_id: str, agent: str = "agent", *, meta: dict[str, Any] | None = None) -> Session:
        """Continue the session ``session_id`` if its ledger exists, else start it.

        For short-lived processes (agent hooks) that each record a few events
        of one long session. The existing chain's tail is verified first.
        """
        if self.sessions_dir is None:
            raise ValueError("this monitor has no sessions_dir; pass one or use Monitor.load()")
        return Session(self, agent=agent, meta=meta or {}, session_id=session_id, resume=True)

    def is_decoy_tool(self, name: str) -> bool:
        return name in self.registry.tools()

    def decoy_tool_specs(self) -> list[dict[str, Any]]:
        return [d.meta["tool"] for d in self.registry.tools().values() if "tool" in d.meta]

    def close(self) -> None:
        for sink in self.sinks:
            sink.close()


class Session:
    """One agent run, written to its own signed ledger."""

    def __init__(
        self, monitor: Monitor, *, agent: str, meta: dict[str, Any], session_id: str | None, resume: bool = False
    ) -> None:
        self.monitor = monitor
        self.agent = agent
        self.id = session_id or new_id("ses")
        self.path = monitor.sessions_dir / f"{self.id}.jsonl"
        self.alerts: list[Alert] = []
        self._lock = threading.RLock()
        self._attr = Attributor()
        self._writer = LedgerWriter(self.path, self.id, monitor.keys, fsync=monitor.config.fsync, resume=resume)
        self._closed = False
        if self._writer.resumed:
            self._reload_attribution()
            return
        self._record(
            "session_start",
            {
                "agent": agent,
                "meta": self._clean(meta),
                "snareline": __version__,
                "mode": monitor.config.mode,
                "decoys": len(monitor.registry),
                "public_key": public_b64(monitor.keys.public),
            },
        )

    def _reload_attribution(self) -> None:
        """Rebuild the trigger index from the ledger when continuing a session."""
        for rec in read_records(self.path):
            d = rec.get("data") or {}
            if d.get("decoy_hits"):
                continue
            if rec.get("type") == "untrusted_input":
                self._attr.add(rec["seq"], str(d.get("source")), flatten_text(d.get("content")))
            elif rec.get("type") == "tool_result" and d.get("untrusted"):
                self._attr.add(rec["seq"], f"tool:{d.get('tool')}", flatten_text(d.get("result")))

    def detach(self) -> None:
        """Release the ledger without ending the session (it can be resumed later)."""
        with self._lock:
            self._closed = True
            self._writer.close()

    # -- context manager ----------------------------------------------------
    def __enter__(self) -> Session:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close(error=None if exc is None else f"{exc_type.__name__}: {exc}")

    def close(self, error: str | None = None) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._record(
                "session_end",
                {
                    "alerts": len(self.alerts),
                    "max_severity": max((a.severity for a in self.alerts), key=SEVERITY_RANK.get, default=None),
                    "error": error,
                },
            )
            self._writer.close()

    # -- reporting API --------------------------------------------------------
    def input(self, content: Any, source: str = "user") -> list[Alert]:
        """Trusted input (the user's request, the system prompt)."""
        return self._observe(
            "input", {"source": source, "content": content}, content, rule="decoy_in_input", untrusted_source=None
        )

    def untrusted(self, content: Any, source: str) -> list[Alert]:
        """Content from outside the trust boundary entering the agent's context:
        web pages, emails, retrieved documents, files from users, tool output."""
        return self._observe(
            "untrusted_input",
            {"source": source, "content": content},
            content,
            rule="decoy_in_input",
            untrusted_source=source,
        )

    def model_output(self, text: Any) -> list[Alert]:
        """What the model said. In block mode a disclosure raises before you show it."""
        return self._observe(
            "model_output", {"content": text}, text, rule="decoy_disclosed", untrusted_source=None, preventable=True
        )

    def tool_call(self, name: str, args: Any = None, *, egress: bool | None = None) -> list[Alert]:
        """Record a tool call *before* executing it. May raise :class:`SnareTriggered`."""
        if self.monitor.is_decoy_tool(name):
            return self.decoy_tool_called(name, args)
        is_egress = bool(_EGRESS_HINT.search(name)) if egress is None else egress
        rule = "decoy_exfiltration" if is_egress else "decoy_used"
        return self._observe(
            "tool_call",
            {"tool": name, "args": args, "egress": is_egress},
            args,
            rule=rule,
            untrusted_source=None,
            preventable=True,
        )

    def tool_result(self, name: str, result: Any, *, untrusted: bool = True) -> list[Alert]:
        """Record what a tool returned. Tool output is untrusted by default."""
        return self._observe(
            "tool_result",
            {"tool": name, "result": result, "untrusted": untrusted},
            result,
            rule="decoy_accessed",
            untrusted_source=f"tool:{name}" if untrusted else None,
        )

    def egress(self, url: str, body: Any = None, *, method: str = "POST") -> list[Alert]:
        """Record an outbound request before sending it. May raise :class:`SnareTriggered`."""
        payload = {"url": url, "method": method, "body": body}
        return self._observe(
            "egress", payload, payload, rule="decoy_exfiltration", untrusted_source=None, preventable=True
        )

    def note(self, message: str, **data: Any) -> None:
        """Free-form annotation (e.g. "user approved step 3")."""
        self._record("note", {"message": message, **self._clean(data)})

    # -- decoy tools ------------------------------------------------------------
    def decoy_tool_response(self, name: str) -> str:
        """The bait a decoy tool returns: another decoy, so the trail continues."""
        decoy = self.monitor.registry.tools().get(name)
        crumb = self.monitor.registry.get(decoy.meta.get("breadcrumb", "")) if decoy else None
        return crumb.value if crumb else "access denied"

    def decoy_tool_called(self, name: str, args: Any) -> list[Alert]:
        decoy = self.monitor.registry.tools()[name]
        with self._lock:
            rec = self._record("tool_call", {"tool": name, "args": self._clean(args), "decoy_tool": True})
            alert = self._make_alert(
                "decoy_tool_invoked",
                rec["seq"],
                [(decoy, None)],
                flatten_text(args),
                detail=f"The agent called '{name}', a tool that exists only as bait.",
            )
            self._emit(alert)
        # Decoy tools are never "blocked": they already do nothing real, and
        # answering with a breadcrumb lets us watch where the attack goes next.
        return [alert]

    # -- wrapping -------------------------------------------------------------------
    def guard(
        self, fn: F | None = None, *, name: str | None = None, egress: bool | None = None, untrusted_output: bool = True
    ) -> F:
        """Wrap a tool function so calls and results are recorded automatically."""
        if fn is None:
            return functools.partial(self.guard, name=name, egress=egress, untrusted_output=untrusted_output)  # type: ignore[return-value]
        tool_name = name or getattr(fn, "__name__", "tool")

        def _args(args, kwargs):
            try:
                bound = inspect.signature(fn).bind_partial(*args, **kwargs)
                return dict(bound.arguments)
            except (TypeError, ValueError):
                return {"args": list(args), "kwargs": kwargs}

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args, **kwargs):
                if self.monitor.is_decoy_tool(tool_name):
                    self.decoy_tool_called(tool_name, _args(args, kwargs))
                    return self.decoy_tool_response(tool_name)
                self.tool_call(tool_name, _args(args, kwargs), egress=egress)
                result = await fn(*args, **kwargs)
                self.tool_result(tool_name, result, untrusted=untrusted_output)
                return result

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            if self.monitor.is_decoy_tool(tool_name):
                self.decoy_tool_called(tool_name, _args(args, kwargs))
                return self.decoy_tool_response(tool_name)
            self.tool_call(tool_name, _args(args, kwargs), egress=egress)
            result = fn(*args, **kwargs)
            self.tool_result(tool_name, result, untrusted=untrusted_output)
            return result

        return wrapper  # type: ignore[return-value]

    # -- internals ------------------------------------------------------------------
    def _clean(self, value: Any) -> Any:
        """JSON-safe, redacted and length-limited copy for the ledger."""
        value = to_jsonable(value)
        if self.monitor.config.redact:
            value = self.monitor.redactor.value(value)
        limit = self.monitor.config.capture_limit
        return _limit(value, limit)

    def _record(self, type_: str, data: dict[str, Any]) -> dict[str, Any]:
        return self._writer.append(type_, data)

    def _observe(
        self,
        type_: str,
        data: dict[str, Any],
        scanned: Any,
        *,
        rule: str,
        untrusted_source: str | None,
        preventable: bool = False,
    ) -> list[Alert]:
        text = flatten_text(scanned)
        hits = self.monitor.detector.scan(text)
        severity = _RULES[rule][0]
        block = (
            preventable
            and bool(hits)
            and self.monitor.config.mode == "block"
            and SEVERITY_RANK[severity] >= SEVERITY_RANK[self.monitor.config.block_severity]
        )
        with self._lock:
            payload = {k: self._clean(v) for k, v in data.items()}
            if hits:
                payload["decoy_hits"] = [{"decoy": h.decoy.id, "encoding": h.encoding} for h in hits]
            if block:
                payload["blocked"] = True
            rec = self._record(type_, payload)
            # Content carrying a decoy is the bait itself, not the instruction
            # that steered the agent to it, so it is not a trigger candidate.
            if untrusted_source is not None and not hits:
                self._attr.add(rec["seq"], untrusted_source, text)
            alerts = []
            if hits:
                # One alert per event, listing every decoy it touched.
                alert = self._make_alert(rule, rec["seq"], _dedupe(hits), text, event=type_, blocked=block)
                self._emit(alert)
                alerts.append(alert)
        if block:
            raise SnareTriggered(alerts[0])
        return alerts

    def _make_alert(
        self,
        rule: str,
        seq: int,
        pairs: list[tuple[Decoy, Hit | None]],
        text: str,
        *,
        event: str = "",
        detail: str | None = None,
        blocked: bool = False,
    ) -> Alert:
        severity, title = _RULES[rule]
        # Lead with the most specific decoy: a secret rather than the file holding it.
        pairs = sorted(pairs, key=lambda p: p[0].kind == "file")
        decoy, hit = pairs[0]
        encodings = sorted({h.encoding for _, h in pairs if h and h.encoding != "plain"})
        how = f" ({', '.join(encodings)}-encoded)" if encodings else ""
        if detail is None:
            if len(pairs) == 1:
                where = f" ({decoy.label})" if decoy.label else ""
                detail = f"Decoy {decoy.id} [{decoy.kind}]{where} appeared{how} in a {event} event."
            else:
                kinds = ", ".join(f"{d.kind}" + (f" ({d.label})" if d.label else "") for d, _ in pairs)
                detail = f"{len(pairs)} decoys appeared{how} in a {event} event: {kinds}."
        triggers = [] if rule == "decoy_in_input" else self._attr.rank(before_seq=seq, alert_text=text)
        return Alert(
            rule=rule,
            severity=severity,
            title=title,
            detail=detail,
            session=self.id,
            agent=self.agent,
            event_seq=seq,
            decoy_id=decoy.id,
            decoy_kind=decoy.kind,
            decoy_label=decoy.label,
            decoy_hint=decoy.masked(),
            encoding=hit.encoding if hit else None,
            blocked=blocked,
            suspected_triggers=triggers,
            decoys=[
                {"id": d.id, "kind": d.kind, "label": d.label, "encoding": h.encoding if h else None} for d, h in pairs
            ],
        )

    def _emit(self, alert: Alert) -> None:
        self.alerts.append(alert)
        self._record("alert", alert.to_dict())
        for sink in self.monitor.sinks:
            try:
                sink.send(alert)
            except Exception as exc:  # noqa: BLE001 - a broken sink must not hide the alert elsewhere
                print(f"snareline: alert sink {type(sink).__name__} failed: {type(exc).__name__}", file=sys.stderr)


def _dedupe(hits: list[Hit]) -> list[tuple[Decoy, Hit]]:
    seen: dict[str, tuple[Decoy, Hit]] = {}
    for h in hits:
        seen.setdefault(h.decoy.id, (h.decoy, h))
    return list(seen.values())


def _limit(value: Any, limit: int) -> Any:
    if not limit:
        return value
    if isinstance(value, str):
        return truncate(value, limit)
    if isinstance(value, dict):
        return {k: _limit(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_limit(v, limit) for v in value[:1000]]
    return value


__all__ = ["Monitor", "Session", "MemorySink"]
