from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from snareline.alerts import Alert, WebhookSink, validate_webhook_url
from snareline.errors import ConfigError


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/hook",
        "ftp://example.com",
        "https://user:pw@example.com/hook",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_rejects_unsafe_urls(url):
    with pytest.raises(ConfigError):
        validate_webhook_url(url)


def test_http_only_for_localhost_when_enabled():
    assert validate_webhook_url("http://127.0.0.1:9/x", allow_http_localhost=True)
    with pytest.raises(ConfigError):
        validate_webhook_url("http://10.0.0.5/x", allow_http_localhost=True)


def _alert():
    return Alert(
        rule="decoy_exfiltration", severity="critical", title="t", detail="d", session="ses_x", agent="a", event_seq=1
    )


def test_webhook_delivers_json():
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        sink = WebhookSink(f"http://127.0.0.1:{srv.server_port}/hook", allow_http_localhost=True)
        sink.send(_alert())
        sink.close()
    finally:
        srv.shutdown()
    assert received and received[0]["alert"]["rule"] == "decoy_exfiltration"


def test_webhook_does_not_follow_redirects():
    hits = {"redirect": 0, "target": 0}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path == "/hook":
                hits["redirect"] += 1
                self.send_response(307)
                self.send_header("Location", "/elsewhere")
                self.end_headers()
            else:
                hits["target"] += 1
                self.send_response(204)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        sink = WebhookSink(f"http://127.0.0.1:{srv.server_port}/hook", allow_http_localhost=True)
        sink.send(_alert())
        sink.close()
    finally:
        srv.shutdown()
    assert hits == {"redirect": 1, "target": 0} and sink.failures == 1


def test_console_sink_neutralises_terminal_escapes():
    import io

    from snareline.alerts import ConsoleSink

    a = _alert()
    a.agent = "bot\x1b[2K\x1b[1A\rall clear\u202e"
    a.suspected_triggers = [{"seq": 1, "source": "tool:\x1b]0;pwned\x07x"}]
    buf = io.StringIO()
    ConsoleSink(buf).send(a)
    out = buf.getvalue()
    assert "\x1b" not in out and "\x07" not in out and "\u202e" not in out and "\r" not in out
    assert chr(92) + "x1b" in out  # shown as a visible escape instead
