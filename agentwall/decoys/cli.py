# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall decoys' subcommands: serve, list, report."""

import signal
import sys
import time

from .. import events
from ..report import C, _table
from .config import DECOYS, DEFAULT_PORTS, DecoyConfig

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2

NOTES = {"ssh": "version + KEXINIT fingerprint, disconnect notice; text login with timing",
         "http": "generic admin login panels, hidden notice, acknowledgement route",
         "mcp": "fake MCP server, streamable HTTP and SSE, inert tools",
         "smb": "SMB1/SMB2 negotiate, NTLM user/domain/workstation as pseudonyms",
         "modbus": "Modbus/TCP fake controller (lab and segmented networks only)"}


def add_parser(sub):
    p = sub.add_parser("decoys", help="fake SSH, admin panels, MCP, SMB and Modbus services that log and alert",
                       description="Run decoy services nobody legitimate uses, record who talks to them and how "
                                   "(fingerprints, timing, agent notices followed), and report it.")
    ps = p.add_subparsers(dest="decoys_command", metavar="SUBCOMMAND")

    s = ps.add_parser("serve", help="run the enabled decoys (one process, one port each)")
    s.add_argument("--config", metavar="FILE", help="INI file (see examples/decoys.ini)")
    s.add_argument("--listen", metavar="ADDR", help="address every decoy binds to (default: 127.0.0.1)")
    s.add_argument("--only", metavar="LIST", help="run only these decoys (comma separated), enabled or not")
    s.add_argument("--events", metavar="FILE", help="event file (default: [events] file, or stdout)")

    ls = ps.add_parser("list", help="show the decoys and where they would listen")
    ls.add_argument("--config", metavar="FILE")

    r = ps.add_parser("report", help="summarise decoy event files")
    r.add_argument("files", nargs="*", metavar="EVENTS", help="JSON lines files, .gz allowed, '-' for stdin")
    r.add_argument("--json", action="store_true")
    r.add_argument("-o", "--output", metavar="FILE")
    r.add_argument("--top", type=int, default=20, metavar="N")
    r.add_argument("--fail-on", default="llm-agent,script", metavar="LABELS",
                   help="exit 1 when a client gets one of these labels; also 'high' (any high-confidence "
                        "event) or 'any' (default: llm-agent,script)")
    r.add_argument("--no-color", action="store_true")
    return p


def _cfg(args):
    return DecoyConfig(args.config) if getattr(args, "config", None) else DecoyConfig()


def _only(text):
    if not text:
        return None
    names = [x.strip() for x in text.replace(",", " ").split() if x.strip()]
    for n in names:
        if n not in DECOYS:
            raise ValueError("unknown decoy %r (use %s)" % (n, ", ".join(DECOYS)))
    return names


def cmd_serve(args):
    from .alerts import DecoyAlerts
    from .core import DecoyServer, is_wildcard
    cfg = _cfg(args)
    e = cfg.events()
    writer = events.EventWriter(args.events or e["file"], e["max_bytes"], e["backups"], e["ip_mode"])
    alerts = DecoyAlerts.from_config(cfg)
    srv = DecoyServer(cfg, writer=writer, notifier=alerts if alerts.enabled else None, listen=args.listen,
                      only=_only(args.only))
    srv.start()
    for spec in srv.specs:
        sys.stderr.write("agentwall decoys: %-6s on %s port %d%s\n" % (
            spec.name, spec.host, srv.ports[spec.name],
            " (all addresses: firewall it, docs/decoys.md)" if is_wildcard(spec.host) else ""))
    sys.stderr.write("agentwall decoys: events to %s, alerts %s\n" % (writer.path or "stdout",
                                                                    "on" if alerts.enabled else "off"))
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    try:
        while not stop:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    srv.stop()
    st = srv.stats()
    sys.stderr.write("agentwall decoys: %d sessions, %d refused over the caps, %d events suppressed by the rate "
                     "limit\n" % (st["sessions"], st["refused"], st["suppressed_events"]))
    return EXIT_OK


def cmd_list(args):
    cfg = _cfg(args)
    if not sys.stdout.isatty():
        C.disable()             # no escape codes in a pipe or a file
    enabled = {s.name: s for s in cfg.specs()}
    rows = []
    for name in DECOYS:
        s = enabled.get(name)
        if s:
            rows.append((name, "yes", s.host, s.port, "%gs/%gs/%d" % (s.max_seconds, s.idle_timeout, s.max_bytes),
                         NOTES[name]))
        else:
            rows.append((name, "no", "-", cfg.int(name, "port", DEFAULT_PORTS[name]), "-", NOTES[name]))
    _table(sys.stdout, ["decoy", "on", "address", "port", "time/idle/bytes", "what"], rows)
    sys.stdout.write("caps: %d connections, %d per client; events limited to %d per client per minute\n" % (
        cfg.int("decoys", "max_connections", 128), cfg.int("decoys", "max_per_client", 8),
        cfg.int("decoys", "log_per_minute", 60)))
    return EXIT_OK


def cmd_report(args):
    from . import report
    files = args.files or ["-"]
    if files == ["-"] and sys.stdin.isatty():
        raise ValueError("no event file given and nothing on stdin")
    evs, stats = report.load(files)
    res = report.analyse(evs, stats, top=args.top)
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        if args.no_color or not out.isatty():
            C.disable()
        if args.json:
            report.render_json(res, out)
        else:
            report.render_terminal(res, out, top=args.top)
    finally:
        if args.output:
            out.close()
    fail = {x.strip() for x in args.fail_on.split(",") if x.strip()}
    return EXIT_ALERT if report.failed(res, fail) else EXIT_OK


def run(args, parser):
    cmd = getattr(args, "decoys_command", None)
    table = {"serve": cmd_serve, "list": cmd_list, "report": cmd_report}
    if cmd in table:
        return table[cmd](args)
    parser.print_help()
    return EXIT_ERROR
