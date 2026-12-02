"""Alerts and the sinks that deliver them."""

from __future__ import annotations

import ipaddress
import json
import queue
import sys
import threading
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from ._util import new_id, safe_term, utc_now
from .config import SEVERITIES
from .errors import ConfigError

SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Alert:
    rule: str
    severity: str
    title: str
    detail: str
    session: str
    agent: str
    event_seq: int
    decoy_id: str | None = None
    decoy_kind: str | None = None
    decoy_label: str | None = None
    decoy_hint: str | None = None
    encoding: str | None = None
    blocked: bool = False
    suspected_triggers: list[dict[str, Any]] = field(default_factory=list)
    decoys: list[dict[str, Any]] = field(default_factory=list)
    id: str = field(default_factory=lambda: new_id("alr"))
    ts: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def summary(self) -> str:
        action = "BLOCKED" if self.blocked else "detected"
        return f"[{self.severity.upper()}] {self.title} ({action}; agent={self.agent}, session={self.session}, event #{self.event_seq})"


class Sink(Protocol):
    def send(self, alert: Alert) -> None: ...
    def close(self) -> None: ...


class ConsoleSink:
    _COLORS = {"low": "36", "medium": "33", "high": "31", "critical": "1;37;41"}

    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stderr

    def send(self, alert: Alert) -> None:
        line = "snareline: " + safe_term(alert.summary())
        if getattr(self.stream, "isatty", lambda: False)():
            line = f"\x1b[{self._COLORS.get(alert.severity, '0')}m{line}\x1b[0m"
        print(line, file=self.stream)
        if alert.suspected_triggers:
            top = alert.suspected_triggers[0]
            print(
                f"snareline:   suspected trigger: event #{top['seq']} from {safe_term(top['source'], 120)}",
                file=self.stream,
            )
        self.stream.flush()

    def close(self) -> None:
        pass


class FileSink:
    """Append-only JSONL alert log (``alerts.jsonl``)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def send(self, alert: Alert) -> None:
        line = json.dumps(alert.to_dict(), ensure_ascii=False) + "\n"
        with self._lock, open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)

    def close(self) -> None:
        pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - urllib hook
        return None


def validate_webhook_url(url: str, *, allow_http_localhost: bool = False) -> str:
    parts = urlsplit(url)
    if parts.username or parts.password:
        raise ConfigError("webhook URL must not embed credentials")
    if parts.scheme == "https" and parts.hostname:
        return url
    if parts.scheme == "http" and allow_http_localhost and parts.hostname:
        host = parts.hostname
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if loopback:
            return url
    raise ConfigError("webhook URL must use https:// (http is only allowed for localhost when enabled)")


class WebhookSink:
    """POST alerts as JSON to a webhook, off the agent's critical path.

    Slack incoming-webhook URLs get a Slack-formatted message; everything
    else receives the alert object. Redirects are refused and requests time
    out after a few seconds so a slow receiver cannot stall the agent.
    """

    def __init__(self, url: str, *, allow_http_localhost: bool = False, timeout: float = 5.0) -> None:
        self.url = validate_webhook_url(url, allow_http_localhost=allow_http_localhost)
        self.timeout = timeout
        self._slack = (urlsplit(url).hostname or "").endswith("hooks.slack.com")
        self._opener = urllib.request.build_opener(_NoRedirect)
        self._q: queue.Queue[Alert | None] = queue.Queue(maxsize=1000)
        self._thread = threading.Thread(target=self._run, name="snareline-webhook", daemon=True)
        self.failures = 0
        self._thread.start()

    def send(self, alert: Alert) -> None:
        try:
            self._q.put_nowait(alert)
        except queue.Full:  # an alert storm must not exhaust memory
            self.failures += 1

    def _payload(self, alert: Alert) -> bytes:
        if self._slack:
            text = f":rotating_light: *Snareline* {alert.summary()}\n{alert.detail}"
            return json.dumps({"text": text}).encode("utf-8")
        return json.dumps({"source": "snareline", "alert": alert.to_dict()}).encode("utf-8")

    def _run(self) -> None:
        while True:
            alert = self._q.get()
            if alert is None:
                return
            # Scheme is restricted to https (or loopback http) by validate_webhook_url.
            req = urllib.request.Request(  # noqa: S310
                self.url,
                data=self._payload(alert),
                headers={"Content-Type": "application/json", "User-Agent": "snareline-alerts"},
                method="POST",
            )
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    resp.read(1024)
            except Exception as exc:  # noqa: BLE001 - never crash the agent over a webhook
                self.failures += 1
                print(f"snareline: webhook delivery failed: {type(exc).__name__}", file=sys.stderr)

    def close(self, timeout: float = 10.0) -> None:
        self._q.put(None)
        self._thread.join(timeout)


class MemorySink:
    """Collects alerts in memory. Handy in tests and notebooks."""

    def __init__(self) -> None:
        self.alerts: list[Alert] = []

    def send(self, alert: Alert) -> None:
        self.alerts.append(alert)

    def close(self) -> None:
        pass
