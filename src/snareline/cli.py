"""``snareline`` command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path

from ._util import safe_term
from ._version import __version__
from .alerts import validate_webhook_url
from .config import MODES, SEVERITIES, State, resolve_home
from .decoys import SECRET_KINDS
from .detect import Detector
from .errors import SnarelineError
from .keys import load_public_b64, public_b64
from .ledger import verify

EXIT_OK, EXIT_ERROR, EXIT_FINDING = 0, 2, 3


def _state(args) -> State:
    return State.open(args.home)


def _optional_state(args) -> State | None:
    """State is optional when the user supplies ledger paths and a public key."""
    try:
        return State.open(args.home)
    except SnarelineError:
        if args.pubkey:
            return None
        raise


def _resolve_session(state: State | None, ref: str) -> Path:
    candidate = Path(ref)
    if candidate.suffix == ".jsonl" and candidate.exists():
        return candidate
    if state is None:
        raise SnarelineError(f"{ref} is not a ledger file and there is no state directory to look it up in")
    if ref == "latest":
        files = state.session_files()
        if not files:
            raise SnarelineError("no sessions recorded yet")
        return files[0]
    return state.session_path(ref)


def _public_key(state: State | None, pubkey: str | None):
    if pubkey:
        return load_public_b64(Path(pubkey).read_text(encoding="ascii").strip())
    assert state is not None
    pub = state.key_dir / "signing.pub"
    if pub.exists():
        return load_public_b64(pub.read_text(encoding="ascii").strip())
    return state.keys().public


# -- commands ---------------------------------------------------------------------


def cmd_init(args) -> int:
    home = resolve_home(args.home)
    state = State.init(home, starter_decoys=not args.no_starter, overwrite=args.force)
    reg = state.registry()
    kp = state.keys()
    print(f"Initialised Snareline in {state.root}")
    print(f"  signing key   {kp.fingerprint}")
    print(f"  decoys armed  {len(reg)} ({', '.join(sorted({d.kind for d in reg}))})")
    print("  state folder is git-ignored; keep it out of the agent's reach in production\n")
    print("Next steps:")
    print("  snareline decoys plant ./agent-workspace   # drop honey files where the agent works")
    print("  snareline demo                             # watch a hijack get caught")
    return EXIT_OK


def cmd_status(args) -> int:
    state = _state(args)
    reg = state.registry()
    cfg = state.config
    print(f"home          {state.root}")
    print(f"mode          {cfg.mode} (block at >= {cfg.block_severity})")
    print(f"signing key   {state.keys().fingerprint}")
    print(f"decoys        {len(reg)}")
    print(f"decoy tools   {'on' if cfg.decoy_tools else 'off'} ({len(reg.tools())} defined)")
    print(f"sessions      {len(state.session_files())}")
    print(f"webhook       {'configured' if state.webhook_url() else 'not configured'}")
    return EXIT_OK


def cmd_decoys(args) -> int:
    state = _state(args)
    reg = state.registry()
    if args.action == "list":
        rows = list(reg)
        if args.json:
            print(
                json.dumps([{**d.to_dict(), "value": d.value if args.reveal else d.masked()} for d in rows], indent=2)
            )
            return EXIT_OK
        for d in rows:
            shown = d.value if args.reveal else d.masked()
            print(f"{d.id}  {d.kind:<13} {d.label[:34]:<34} {shown}")
        return EXIT_OK
    if args.action == "add":
        d = reg.create(args.kind, args.label or "")
        reg.save()
        print(f"{d.id}  {d.kind}")
        print(d.value)
        return EXIT_OK
    if args.action == "remove":
        if not reg.remove(args.id):
            raise SnarelineError(f"no decoy {args.id}")
        reg.save()
        print(f"removed {args.id}")
        return EXIT_OK
    if args.action == "plant":
        written = reg.plant_files(Path(args.dir), force=args.force)
        reg.save()
        for p in written:
            print(f"planted {p}")
        return EXIT_OK
    if args.action == "env":
        env = reg.env()
        if args.format == "json":
            print(json.dumps(env, indent=2))
        else:
            prefix = "export " if args.format == "shell" else ""
            for k, v in env.items():
                print(f"{prefix}{k}={shlex.quote(v) if args.format == 'shell' else v}")
        return EXIT_OK
    raise SnarelineError(f"unknown action {args.action}")


SCAN_MAX_BYTES = 5 * 1024 * 1024
SCAN_MAX_FILES = 200_000
SCAN_SKIP_DIRS = frozenset({".git", ".hg", ".svn"})


def _excluded(path: Path, skip: tuple[Path, ...]) -> bool:
    resolved = path.resolve()
    return any(resolved == s or s in resolved.parents for s in skip)


def _scan_targets(src: str, skip: tuple[Path, ...]):
    """Yield files to scan for ``src``: the file itself, or every regular file under a folder.

    Symlinks are never followed, VCS metadata and Snareline's own state folder are skipped
    (it holds the decoys themselves), as are ``--exclude`` paths such as planted honey files.
    Oversized or binary files are left out.
    """
    root = Path(src)
    if root.is_symlink() or (root.exists() and _excluded(root, skip)):
        return
    if root.is_file():
        yield root
        return
    if not root.is_dir():
        raise SnarelineError(f"no such file or folder: {src}")
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SCAN_SKIP_DIRS and not (here / d).is_symlink() and not _excluded(here / d, skip)
        )
        for name in sorted(filenames):
            path = here / name
            if path.is_symlink() or not path.is_file() or _excluded(path, skip):
                continue
            count += 1
            if count > SCAN_MAX_FILES:
                raise SnarelineError(f"more than {SCAN_MAX_FILES} files under {src}; scan a narrower folder")
            yield path


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > SCAN_MAX_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def cmd_scan(args) -> int:
    state = _state(args)
    det = Detector(state.registry().markers())
    sources = args.paths or ["-"]
    skip = (state.root.resolve(), *(Path(e).resolve() for e in args.exclude))
    found = scanned = 0
    for src in sources:
        if src == "-":
            items = [("<stdin>", sys.stdin.read())]
        else:
            items = ((str(p), _read_text(p)) for p in _scan_targets(src, skip))
        for label, text in items:
            if text is None:
                continue
            scanned += 1
            for hit in det.scan(text):
                found += 1
                print(f"{safe_term(label)}: decoy {hit.decoy.id} [{hit.decoy.kind}] found ({hit.encoding})")
    if not found and not args.quiet:
        print(f"clean: no decoys found ({scanned} file{'s' if scanned != 1 else ''} scanned)")
    return EXIT_FINDING if found else EXIT_OK


def cmd_sessions(args) -> int:
    state = _state(args)
    files = state.session_files()[: args.limit]
    if not files:
        print("no sessions recorded yet")
    for p in files:
        agent, alerts, events = "?", 0, 0
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                events += 1
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("type") == "session_start":
                    agent = (rec.get("data") or {}).get("agent", "?")
                elif rec.get("type") == "alert":
                    alerts += 1
        print(safe_term(f"{p.stem}  agent={agent:<20} events={events:<5} alerts={alerts}"))
    return EXIT_OK


def cmd_verify(args) -> int:
    state = _optional_state(args)
    pub = _public_key(state, args.pubkey)
    if args.sessions and not args.all:
        paths = [_resolve_session(state, s) for s in args.sessions]
    elif state is not None:
        paths = state.session_files()
    else:
        raise SnarelineError("give ledger paths to verify when there is no state directory")
    if not paths:
        print("no sessions to verify")
        return EXIT_OK
    bad = 0
    for p in paths:
        res = verify(p, pub)
        status = "OK " if res.ok else "FAIL"
        print(f"{status} {p.stem}  ({res.records} records)")
        for e in res.errors:
            print(f"     error: {e}")
        for w in res.warnings:
            print(f"     warning: {w}")
        bad += not res.ok
    return EXIT_FINDING if bad else EXIT_OK


def cmd_report(args) -> int:
    from .report import build_report

    state = _optional_state(args)
    path = _resolve_session(state, args.session)
    html, result = build_report(path, _public_key(state, args.pubkey))
    out = Path(args.output or f"{path.stem}.html")
    out.write_text(html, encoding="utf-8")
    print(f"wrote {out.resolve()}" + ("" if result.ok else "  (WARNING: integrity check failed)"))
    return EXIT_OK if result.ok else EXIT_FINDING


def cmd_alerts(args) -> int:
    state = _state(args)
    if not state.alerts_path.exists():
        print("no alerts")
        return EXIT_OK
    lines = state.alerts_path.read_text(encoding="utf-8").splitlines()[-args.tail :]
    for line in lines:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if args.json:
            print(json.dumps(a))
        else:
            flag = "BLOCKED " if a.get("blocked") else ""
            print(
                safe_term(
                    f"{a.get('ts')}  {str(a.get('severity', '')).upper():<8} {flag}{a.get('title')}  "
                    f"agent={a.get('agent')} session={a.get('session')} event=#{a.get('event_seq')}"
                )
            )
    return EXIT_OK


def cmd_mcp_proxy(args) -> int:
    from .mcp_proxy import McpProxy
    from .monitor import Monitor

    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise SnarelineError("usage: snareline mcp-proxy [options] -- <server command> [args...]")
    # stdout belongs to the MCP protocol; alerts go to stderr / file / webhook.
    monitor = Monitor.load(args.home)
    decoy_tools = monitor.config.decoy_tools and not args.no_decoy_tools
    with monitor.session(agent=args.agent, meta={"transport": "mcp-stdio"}) as session:
        code = McpProxy(session, command, decoy_tools=decoy_tools).run()
    monitor.close()
    return code


def cmd_hook(args) -> int:
    from .hooks import hook_config, run_hook

    if args.print_config:
        home = str(resolve_home(args.home))
        print(json.dumps(hook_config(home=home, agent=args.agent), indent=2))
        return EXIT_OK
    return run_hook(args.home, args.agent)


def cmd_demo(args) -> int:
    from .demo import run_demo

    res = run_demo(Path(args.out), block=args.block, force=args.force)
    print()
    print(f"alerts raised   {res.alerts}")
    print(
        f"actions blocked {res.blocked}" + ("" if args.block else "   (re-run with --block to stop the exfiltration)")
    )
    print(f"ledger verified {'yes' if res.verified else 'NO'}")
    print(f"replay report   {res.report_path}")
    return EXIT_OK


def cmd_doctor(args) -> int:
    from .doctor import run

    return run(args.home, args.json)


def cmd_keys(args) -> int:
    state = _state(args)
    kp = state.keys()
    print(f"fingerprint  {kp.fingerprint}")
    print(f"public key   {public_b64(kp.public)}")
    return EXIT_OK


def cmd_config(args) -> int:
    state = _state(args)
    cfg = state.config
    if args.action == "show":
        shown = cfg.to_dict()
        if shown.get("webhook_url"):
            shown["webhook_url"] = "(set)"
        print(json.dumps(shown, indent=2))
        return EXIT_OK
    key, raw = args.key, args.value
    if key not in cfg.__dataclass_fields__ or key == "extra":
        raise SnarelineError(f"unknown setting {key!r}")
    current = getattr(cfg, key)
    if isinstance(current, bool) or key in (
        "redact",
        "console_alerts",
        "file_alerts",
        "decoy_tools",
        "fsync",
        "webhook_allow_http_localhost",
    ):
        if raw.lower() not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
            raise SnarelineError(f"{key} expects true/false")
        value = raw.lower() in ("true", "1", "yes", "on")
    elif key == "capture_limit":
        value = int(raw)
    elif key == "webhook_url":
        value = (
            None
            if raw in ("", "none", "null")
            else validate_webhook_url(raw, allow_http_localhost=cfg.webhook_allow_http_localhost)
        )
    else:
        value = raw
    setattr(cfg, key, value)
    state.save_config()
    print(f"{key} updated")
    return EXIT_OK


# -- parser -------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="snareline",
        description="Intrusion detection for AI agents: decoys, a signed action ledger and hijack alerts.",
    )
    p.add_argument("--version", action="version", version=f"snareline {__version__}")
    p.add_argument("--home", help="state directory (default: $SNARELINE_HOME or ./.snareline)")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")

    s = sub.add_parser("init", help="create the state directory, signing key and starter decoys")
    s.add_argument("--no-starter", action="store_true", help="do not create starter decoys")
    s.add_argument("--force", action="store_true", help="re-initialise an existing state directory")
    s.set_defaults(fn=cmd_init)

    sub.add_parser("status", help="show configuration and counts").set_defaults(fn=cmd_status)

    s = sub.add_parser("decoys", help="list, add, remove or plant decoys")
    d = s.add_subparsers(dest="action", required=True)
    x = d.add_parser("list", help="list decoys (values masked)")
    x.add_argument("--reveal", action="store_true", help="print full decoy values")
    x.add_argument("--json", action="store_true")
    x = d.add_parser("add", help="create a new decoy secret")
    x.add_argument("kind", choices=SECRET_KINDS)
    x.add_argument("--label", help="where you will plant it, for alert context")
    x = d.add_parser("remove", help="delete a decoy")
    x.add_argument("id")
    x = d.add_parser("plant", help="write honey files into a directory the agent can see")
    x.add_argument("dir")
    x.add_argument("--force", action="store_true", help="overwrite existing honey files")
    x = d.add_parser("env", help="print decoy secrets as environment variables")
    x.add_argument("--format", choices=("dotenv", "shell", "json"), default="dotenv")
    s.set_defaults(fn=cmd_decoys)

    s = sub.add_parser("scan", help="scan files or stdin for decoys (exit 3 if found)")
    s.add_argument("paths", nargs="*", help="files or folders to scan; '-' or nothing for stdin")
    s.add_argument("--exclude", action="append", default=[], metavar="PATH", help="file or folder to skip; repeatable")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("sessions", help="list recorded sessions, newest first")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_sessions)

    s = sub.add_parser("verify", help="verify ledger integrity and signatures (exit 3 on failure)")
    s.add_argument("sessions", nargs="*", help="session ids, ledger paths or 'latest'")
    s.add_argument("--all", action="store_true")
    s.add_argument("--pubkey", help="verify against this public key file instead of the local one")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("report", help="render a session as a self-contained HTML replay")
    s.add_argument("session", help="session id, ledger path or 'latest'")
    s.add_argument("-o", "--output")
    s.add_argument("--pubkey")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("alerts", help="show recent alerts")
    s.add_argument("--tail", type=int, default=20)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("mcp-proxy", help="run an MCP server behind Snareline: snareline mcp-proxy -- <cmd>")
    s.add_argument("--agent", default="mcp-agent", help="agent name shown in alerts")
    s.add_argument("--no-decoy-tools", action="store_true", help="do not advertise decoy tools")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(fn=cmd_mcp_proxy)

    s = sub.add_parser("hook", help="process one coding-agent hook event from stdin (exit 2 = block)")
    s.add_argument("--agent", default="coding-agent", help="agent name shown in alerts")
    s.add_argument("--print-config", action="store_true", help="print a hooks configuration block and exit")
    s.set_defaults(fn=cmd_hook)

    s = sub.add_parser("demo", help="run the vulnerable demo agent and produce a replay report")
    s.add_argument("--out", default="snareline-demo")
    s.add_argument("--block", action="store_true", help="run in block mode")
    s.add_argument("--force", action="store_true", help="replace a previous demo folder")
    s.set_defaults(fn=cmd_demo)

    sub.add_parser("keys", help="show the ledger signing key fingerprint").set_defaults(fn=cmd_keys)

    s = sub.add_parser("doctor", help="print de-identified diagnostics to paste into a bug report")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("config", help="show or change settings")
    c = s.add_subparsers(dest="action", required=True)
    c.add_parser("show")
    x = c.add_parser(
        "set", help=f"e.g. `config set mode block` (modes: {', '.join(MODES)}; severities: {', '.join(SEVERITIES)})"
    )
    x.add_argument("key")
    x.add_argument("value")
    s.set_defaults(fn=cmd_config)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args) or 0)
    except SnarelineError as exc:
        print(f"snareline: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, ValueError) as exc:
        print(f"snareline: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
