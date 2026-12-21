# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall traps' subcommands: serve, report, list, snippet."""

import signal
import sys
import time

from .. import events
from ..dconfig import Config
from ..report import C, _table

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2


def add_parser(sub):
    p = sub.add_parser("traps", help="bait paths, agent notices, link maze, challenge and tarpit",
                       description="Serve decoys that only automated clients ask for, tell people, scripts "
                                   "and language model agents apart, and report what was seen.")
    ps = p.add_subparsers(dest="traps_command", metavar="SUBCOMMAND")

    s = ps.add_parser("serve", help="run the trap server (behind your reverse proxy)")
    s.add_argument("--config", metavar="FILE", help="INI file (see examples/traps.ini)")
    s.add_argument("--listen", metavar="ADDR", help="address (default: [traps] listen or 127.0.0.1:8085)")
    s.add_argument("--events", metavar="FILE", help="event file (default: [events] file, or stdout)")

    r = ps.add_parser("report", help="summarise trap and canary event files")
    r.add_argument("files", nargs="*", metavar="EVENTS", help="JSON lines files, .gz allowed, '-' for stdin")
    r.add_argument("--json", action="store_true")
    r.add_argument("-o", "--output", metavar="FILE")
    r.add_argument("--top", type=int, default=20, metavar="N")
    r.add_argument("--fail-on", default="llm-agent,script", metavar="LABELS",
                   help="exit 1 when a client gets one of these labels or a canary is used (default: llm-agent,script)")
    r.add_argument("--no-color", action="store_true")

    ls = ps.add_parser("list", help="list the trap catalogue")
    ls.add_argument("--config", metavar="FILE")
    ls.add_argument("--families", metavar="LIST", help="comma separated, or all")

    sn = ps.add_parser("snippet", help="print the hidden link snippet and its robots.txt line")
    sn.add_argument("--config", metavar="FILE")
    sn.add_argument("--text", default="Archive", help="link text (seen only in text browsers)")
    return p


def _cfg(args):
    return Config(args.config) if getattr(args, "config", None) else Config()


def signals_from(paths, bcfg):
    from .report import score_signals
    evs = list(events.read(paths))
    return score_signals(evs, bcfg.w)


def cmd_serve(args):
    from .server import TrapService
    cfg = _cfg(args)
    e = cfg.events()
    writer = events.EventWriter(args.events or e["file"], e["max_bytes"], e["backups"], e["ip_mode"])
    svc = TrapService(cfg, writer=writer)
    addr = None
    if args.listen:
        from ..httpbase import parse_listen
        addr = parse_listen(args.listen, 8085)
    svc.start(addr)
    sys.stderr.write("agentwall traps: listening on %s:%d, prefix %s, %d traps, events to %s\n"
                     % (svc.http.server_address[0], svc.http.port, svc.prefix, len(svc.catalogue.traps),
                        writer.path or "stdout"))
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    try:
        while not stop:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    svc.stop()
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
    if res["canary_uses"] or any(c["label"] in fail for c in res["clients"]):
        return EXIT_ALERT
    return EXIT_OK


def cmd_list(args):
    from . import catalogue
    cfg = _cfg(args)
    fams = [f for f in (args.families or "").replace(",", " ").split() if f] or cfg.list("traps", "families") or None
    cat = catalogue.load(cfg.path_value("traps", "catalogue", catalogue.DEFAULT_CATALOGUE), fams)
    rows = [(t.family, t.name, t.notice, " ".join(t.paths)) for t in cat.traps]
    _table(sys.stdout, ["family", "trap", "notice", "paths"], rows)
    sys.stdout.write("%d traps, %d path patterns\n" % (len(cat.traps), len(cat.patterns())))
    return EXIT_OK


def cmd_snippet(args):
    from . import hidden
    from .server import DEFAULT_PREFIX
    cfg = _cfg(args)
    prefix = "/" + (cfg.get("traps", "prefix", DEFAULT_PREFIX).strip("/") or DEFAULT_PREFIX.strip("/"))
    sys.stdout.write("<!-- agentwall hidden link: put it once in a site-wide template (footer). -->\n")
    sys.stdout.write(hidden.snippet(prefix, args.text) + "\n\n")
    sys.stdout.write("# robots.txt, in every group ('policy build --traps' adds it for you):\n")
    for line in hidden.robots_lines(prefix):
        sys.stdout.write(line + "\n")
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "traps_command", None)
    table = {"serve": cmd_serve, "report": cmd_report, "list": cmd_list, "snippet": cmd_snippet}
    if cmd in table:
        return table[cmd](args)
    parser.print_help()
    return EXIT_ERROR
