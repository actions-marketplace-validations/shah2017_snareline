"""Self-contained HTML replay report for one session.

The report is a single static file: no JavaScript, no external requests, and
a Content-Security-Policy that forbids both. Everything taken from the ledger
is HTML-escaped, because ledger content is attacker-influenced by design
(it records the very injection payloads we are investigating).
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._version import __version__
from .ledger import VerifyResult, read_records, verify

_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'"

_CSS = """
:root{--bg:#f6f7f9;--panel:#fff;--ink:#15181d;--muted:#5d6673;--line:#e2e5ea;--accent:#2b5fd9;
--crit:#b3132b;--high:#d12f45;--med:#a86a00;--low:#2b6cb0;--ok:#1f7a4d;--code:#f0f2f5}
@media (prefers-color-scheme:dark){:root{--bg:#0d1014;--panel:#151a21;--ink:#e6e9ee;--muted:#93a0b0;
--line:#252c36;--accent:#7aa2ff;--crit:#ff5a6e;--high:#ff7a8a;--med:#e0a63a;--low:#6fb0ff;--ok:#4cc38a;--code:#0f1318}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 20px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:28px 0 10px}
.meta{color:var(--muted);font-size:13px}.meta code{color:var(--ink)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:16px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.stat b{display:block;font-size:20px}.stat span{color:var(--muted);font-size:12px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid currentColor}
.ok{color:var(--ok)}.bad{color:var(--crit)}.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}
.card{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:10px}
.card.s-critical{border-left-color:var(--crit)}.card.s-high{border-left-color:var(--high)}.card.s-medium{border-left-color:var(--med)}.card.s-low{border-left-color:var(--low)}
.card h3{margin:0 0 4px;font-size:15px;color:var(--ink)}.card p{margin:4px 0}
.trig{margin:8px 0 0;padding:8px 10px;background:var(--code);border-radius:6px;font-size:13px}
.trig q{display:block;margin-top:4px;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Consolas,monospace;font-size:12px;quotes:none}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden}
td{border-top:1px solid var(--line);padding:6px 10px;vertical-align:top}tr:first-child td{border-top:0}
td.n{width:48px;color:var(--muted);font-variant-numeric:tabular-nums}td.t{width:120px;font-family:ui-monospace,Consolas,monospace;font-size:12px}
tr.hit{background:color-mix(in srgb,var(--crit) 8%,transparent)}tr:target{outline:2px solid var(--accent);outline-offset:-2px}
summary{cursor:pointer}pre{margin:6px 0 0;padding:8px;background:var(--code);border-radius:6px;overflow:auto;max-height:420px;
font:12px/1.45 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
a{color:var(--accent)}ul{margin:6px 0;padding-left:18px}footer{margin-top:32px;color:var(--muted);font-size:12px}
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _summary(rec: dict[str, Any]) -> str:
    d = rec.get("data") or {}
    t = rec.get("type")
    if t == "session_start":
        return (
            f"agent <b>{_e(d.get('agent'))}</b> started · mode {_e(d.get('mode'))} · {_e(d.get('decoys'))} decoys armed"
        )
    if t == "session_end":
        return f"session ended · {_e(d.get('alerts'))} alert(s)" + (
            f" · error: {_e(d.get('error'))}" if d.get("error") else ""
        )
    if t in ("tool_call", "tool_result"):
        extra = " · <b>decoy tool</b>" if d.get("decoy_tool") else ""
        extra += " · egress" if d.get("egress") else ""
        return f"<b>{_e(d.get('tool'))}</b>{extra}"
    if t in ("input", "untrusted_input"):
        return f"from <b>{_e(d.get('source'))}</b>"
    if t == "egress":
        return f"{_e(d.get('method'))} <b>{_e(d.get('url'))}</b>"
    if t == "alert":
        return f"<span class='{_e(d.get('severity'))}'>{_e(d.get('title'))}</span> → event #{_e(d.get('event_seq'))}"
    if t == "note":
        return _e(d.get("message"))
    return ""


def render(records: list[dict[str, Any]], result: VerifyResult) -> str:
    start = next((r for r in records if r.get("type") == "session_start"), {})
    end = next((r for r in reversed(records) if r.get("type") == "session_end"), None)
    alerts = [r["data"] for r in records if r.get("type") == "alert" and isinstance(r.get("data"), dict)]
    session = start.get("session") or (records[0].get("session") if records else "unknown")
    agent = (start.get("data") or {}).get("agent", "unknown")
    blocked = sum(1 for a in alerts if a.get("blocked"))

    if result.ok:
        badge = "<span class='badge ok'>✓ integrity verified</span>"
    else:
        badge = "<span class='badge bad'>✗ integrity check FAILED</span>"
    out = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        f"<meta http-equiv='Content-Security-Policy' content=\"{_CSP}\">",
        "<meta name='viewport' content='width=device-width,initial-scale=1'><meta name='referrer' content='no-referrer'>",
        f"<title>Snareline · {_e(session)}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>Session replay: {_e(agent)}</h1>",
        f"<div class='meta'>session <code>{_e(session)}</code> · started {_e(start.get('ts'))}"
        + (f" · ended {_e(end.get('ts'))}" if end else " · <b>no end record</b>")
        + f" · {badge}</div>",
        "<div class='grid'>",
        f"<div class='stat'><b>{len(records)}</b><span>events recorded</span></div>",
        f"<div class='stat'><b class='{'critical' if alerts else 'ok'}'>{len(alerts)}</b><span>alerts</span></div>",
        f"<div class='stat'><b>{blocked}</b><span>actions blocked</span></div>",
        f"<div class='stat'><b>{sum(1 for r in records if r.get('type') == 'untrusted_input' or (r.get('type') == 'tool_result' and (r.get('data') or {}).get('untrusted')))}</b><span>untrusted inputs</span></div>",
        "</div>",
    ]

    if result.errors or result.warnings:
        out.append("<h2>Integrity</h2><div class='card " + ("s-critical" if result.errors else "s-medium") + "'><ul>")
        out += [f"<li class='bad'>{_e(e)}</li>" for e in result.errors]
        out += [f"<li>{_e(w)}</li>" for w in result.warnings]
        out.append("</ul></div>")

    out.append("<h2>Alerts</h2>")
    if not alerts:
        out.append("<div class='card'><p>No decoy was touched in this session.</p></div>")
    for a in alerts:
        sev = a.get("severity", "low")
        sev_cls = sev if sev in ("low", "medium", "high", "critical") else "low"
        out.append(
            f"<div class='card s-{sev_cls}'><h3><span class='{sev_cls}'>{_e(sev.upper())}</span> · {_e(a.get('title'))}"
            + (" · <span class='badge bad'>blocked</span>" if a.get("blocked") else "")
            + "</h3>"
        )
        out.append(f"<p>{_e(a.get('detail'))}</p>")
        out.append(
            f"<p class='meta'>decoy <code>{_e(a.get('decoy_id'))}</code> ({_e(a.get('decoy_kind'))}, {_e(a.get('decoy_hint'))})"
            + (f" · encoding <b>{_e(a.get('encoding'))}</b>" if a.get("encoding") else "")
            + f" · <a href='#ev-{_e(a.get('event_seq'))}'>event #{_e(a.get('event_seq'))}</a></p>"
        )
        for t in a.get("suspected_triggers") or []:
            out.append(
                f"<div class='trig'>Suspected trigger: <a href='#ev-{_e(t.get('seq'))}'>event #{_e(t.get('seq'))}</a> "
                f"from <b>{_e(t.get('source'))}</b> · score {_e(t.get('score'))} · {_e(', '.join(map(str, t.get('reasons') or [])))}"
                f"<q>{_e(t.get('snippet'))}</q></div>"
            )
        out.append("</div>")

    out.append("<h2>Timeline</h2><table>")
    for r in records:
        d = r.get("data") or {}
        hit = bool(d.get("decoy_hits")) or r.get("type") == "alert" or d.get("decoy_tool")
        body = json.dumps(d, indent=2, ensure_ascii=False)
        out.append(
            f"<tr id='ev-{_e(r.get('seq'))}' class='{'hit' if hit else ''}'><td class='n'>#{_e(r.get('seq'))}</td>"
            f"<td class='t'>{_e(r.get('type'))}<br><span class='meta'>{_e(str(r.get('ts', ''))[11:23])}</span></td>"
            f"<td><details><summary>{_summary(r)}</summary><pre>{_e(body)}</pre></details></td></tr>"
        )
    out.append("</table>")
    out.append(
        f"<footer>Generated by Snareline {_e(__version__)} · {result.records} records checked against key "
        f"<code>{_e(start.get('key'))}</code></footer></main></body></html>"
    )
    return "\n".join(out)


def build_report(ledger_path: Path, public: Ed25519PublicKey) -> tuple[str, VerifyResult]:
    result = verify(ledger_path, public)
    try:
        records = list(read_records(ledger_path))
    except Exception:  # noqa: BLE001 - still render whatever verify could explain
        records = []
    return render(records, result), result
