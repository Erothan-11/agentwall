# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall netwatch': scan, watch, explain, ingest.

Read only: firewall, flow and honeypot logs are read from files or stdin;
no device is contacted, no rule is changed. The only writes are agentwall's
own event files and reports.
"""

import os
import sys
import time

from .. import logparse
from ..report import C
from . import detect, flows, honeypots, output
from .config import LEVELS, Config

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
DEFAULT_CONFIG = "/etc/agentwall/netwatch.ini"


def add_parser(sub):
    p = sub.add_parser("netwatch", help="internal scans and lateral movement from firewall and flow logs; "
                                        "Cowrie and OpenCanary (report only)",
                       description="Find horizontal, vertical, block and slow scans, management and OT port "
                                   "sweeps, lateral movement and reaches into OT zones in firewall and flow logs "
                                   "(netfilter, pfSense/OPNsense, FortiGate, Palo Alto, Stormshield, Check Point, "
                                   "CEF/LEEF, Zeek, NetFlow v5/v9/IPFIX, nfdump CSV, AWS, Azure and GCP flow "
                                   "logs), and turn Cowrie and OpenCanary logs into events. It reports; it never "
                                   "contacts a device or changes a rule.")
    ps = p.add_subparsers(dest="netwatch_command", metavar="SUBCOMMAND")

    def common(x):
        x.add_argument("-c", "--config", metavar="FILE",
                       help="netwatch.ini (default: $AGENTWALL_NETWATCH_CONFIG, then %s if present)" % DEFAULT_CONFIG)
        x.add_argument("--signatures", metavar="FILE", help="override [netwatch] signatures")
        x.add_argument("--no-color", action="store_true")

    def inputs(x, honeypot=True):
        x.add_argument("logs", nargs="*", metavar="LOG",
                       help="firewall or flow logs, globs and .gz allowed, '-' for stdin (default: [sources] logs)")
        x.add_argument("--format", choices=("auto",) + flows.FORMATS, help="log format (default: per line)")
        x.add_argument("--since", help="ignore input before this time (2026-12-01, 24h, 7d)")
        x.add_argument("--until", help="ignore input from this time on")
        x.add_argument("--year", type=int, help="year for syslog lines without one")
        if honeypot:
            x.add_argument("--honeypot", metavar="FILE", action="append",
                           help="Cowrie or OpenCanary JSON log, repeatable (default: [sources] honeypot_logs)")

    def report(x):
        x.add_argument("--json", action="store_true")
        x.add_argument("-o", "--output", metavar="FILE")
        x.add_argument("--emit", metavar="FILE",
                       help="append netwatch-* and honeypot-* events (JSON lines); default: [netwatch] events_out")
        x.add_argument("--fail-on", choices=LEVELS, help="exit 1 at this level or above (default: [netwatch] fail_on)")
        x.add_argument("--no-alert", action="store_true", help="do not send [alerts] messages")
        x.add_argument("-v", "--verbose", action="store_true")

    s = ps.add_parser("scan", help="analyse logs once (for cron and CI)")
    common(s)
    inputs(s)
    report(s)

    w = ps.add_parser("watch", help="follow logs and report findings as they appear")
    common(w)
    w.add_argument("logs", nargs="*", metavar="LOG", help="files to follow (default: [sources] logs)")
    w.add_argument("--format", choices=("auto",) + flows.FORMATS)
    w.add_argument("--year", type=int)
    w.add_argument("--honeypot", metavar="FILE", action="append")
    w.add_argument("--interval", type=float, default=60.0, metavar="SEC", help="analyse every SEC (default 60)")
    w.add_argument("--from-start", action="store_true", help="read the files from the top, not from the end")
    w.add_argument("--once", action="store_true", help="read what is there, analyse once and exit")
    w.add_argument("--emit", metavar="FILE")
    w.add_argument("--no-alert", action="store_true")
    w.add_argument("-q", "--quiet", action="store_true", help="no lines on stderr")

    e = ps.add_parser("explain", help="everything netwatch knows about one address")
    common(e)
    e.add_argument("address", help="source address")
    inputs(e)
    e.add_argument("--json", action="store_true")

    i = ps.add_parser("ingest", help="Cowrie and OpenCanary logs to honeypot-* findings and events")
    common(i)
    i.add_argument("files", nargs="+", metavar="FILE", help="cowrie.json or opencanary.log (.gz, '-' for stdin)")
    i.add_argument("--since")
    i.add_argument("--until")
    report(i)

    f = ps.add_parser("formats", help="the log formats read and how to recognise them")
    common(f)
    return p


# --- helpers ------------------------------------------------------------------------

def _cfg(args):
    path = args.config or os.environ.get("AGENTWALL_NETWATCH_CONFIG") or \
        (DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG) else None)
    cfg = Config(path)
    if getattr(args, "signatures", None):
        cfg.signatures_path = args.signatures
    return cfg


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _times(args):
    s = logparse.parse_time_arg(args.since) if getattr(args, "since", None) else None
    u = logparse.parse_time_arg(args.until) if getattr(args, "until", None) else None
    return (s.timestamp() if s else None), (u.timestamp() if u else None)


def _notifier(cfg, args):
    if getattr(args, "no_alert", False):
        return None
    a = "alerts"
    if not (cfg.get(a, "ntfy") or cfg.get(a, "webhook") or cfg.get(a, "mail_to")):
        return None
    from ..respond.alerts import RespondNotifier
    return RespondNotifier(ntfy=cfg.get(a, "ntfy"), webhook=cfg.get(a, "webhook"), ntfy_token=cfg.get(a, "ntfy_token"),
                           mail_to=cfg.words(a, "mail_to"), mail_from=cfg.get(a, "mail_from"),
                           smtp_host=cfg.get(a, "smtp_host"), smtp_port=int(cfg.num(a, "smtp_port", 25, int)),
                           smtp_password=os.environ.get("AGENTWALL_SMTP_PASSWORD", ""), on=("netwatch",),
                           min_interval=cfg.num(a, "min_interval", 300),
                           max_per_hour=int(cfg.num(a, "max_per_hour", 20, int)))


def _inputs(args, cfg):
    logs = logparse.expand_inputs(args.logs) if args.logs else cfg.logs
    hp = getattr(args, "honeypot", None)
    hp = logparse.expand_inputs(hp) if hp else list(cfg.honeypot_logs)
    flow_logs = []
    for p in logs:
        if p != "-" and _honeypot_file(p):
            if p not in hp:
                hp.append(p)
        else:
            flow_logs.append(p)
    return flow_logs, hp


def _honeypot_file(path):
    """True when the first record of a file is Cowrie or OpenCanary JSON."""
    try:
        f = flows._open_binary(path)
        try:
            head = f.read(65536)
        finally:
            f.close()
    except OSError:
        return False
    for line in head.decode("utf-8", "replace").splitlines():
        if line.strip():
            return honeypots.kind_of(_json(line.strip())) is not None
    return False


def _analyse(args, cfg, sigs, logs, hp, stats, notes):
    since, until = _times(args)
    an = detect.Analyser(cfg, sigs)
    findings = []
    if logs:
        fst = {}
        an.add_all(flows.iter_flows(logs, args.format or cfg.format, fst, since, until, args.year or cfg.year))
        stats["files"] = fst.get("files", [])
        notes.extend(fst.get("notes", []))
        stats.update({k: v for k, v in an.stats.items() if v})
        if an.allowlisted:
            stats["allowlisted sources"] = len(an.allowlisted)
        if an.full:
            notes.append("max_flows reached: later sources were not kept")
        if an.stats.get("kept", 0) == 0:
            notes.append("no flow kept from the input: check --format and the allowlists")
    hpst = {}
    col = None
    if hp:
        col = honeypots.Collector(cfg, sigs)
        for kind, doc in honeypots.read(hp, hpst, since, until):
            col.add(kind, doc)
        stats["honeypot records"] = {k: v for k, v in hpst.items()}
    return an, col


def _finish(args, cfg, findings, stats, notes):
    emit = getattr(args, "emit", None) or cfg.events_out
    if emit:
        stats["events written"] = output.write_events(findings, emit, cfg.hostname)
    notifier = _notifier(cfg, args)
    if notifier is not None:
        stats["alerts queued"] = output.alert(findings, notifier, cfg.alert_level, cfg.hostname)
        notifier.close(wait=10.0)
    shown = findings if args.verbose or args.json else [f for f in findings if f["level"] != "low"]
    if len(shown) < len(findings):
        notes = list(notes) + ["%d low finding(s) hidden; --verbose or --json shows them"
                               % (len(findings) - len(shown))]
    if any(f.get("kind") == "ot" for f in findings):
        notes = list(notes) + ["OT: confirm with the plant owner before acting; never block OT hosts automatically"]
    result = output.result_dict(shown, stats, notes)
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        _color(args, out)
        if args.json:
            output.render_json(result, out)
        else:
            output.render_terminal(result, out, args.verbose)
    finally:
        if args.output:
            out.close()
    return EXIT_ALERT if cfg.failing(findings, args.fail_on) else EXIT_OK


# --- commands ---------------------------------------------------------------------------

def cmd_scan(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    logs, hp = _inputs(args, cfg)
    if not logs and not hp:
        raise ValueError("no input: name log files (or '-') or set [sources] logs / honeypot_logs")
    if logs == ["-"] and sys.stdin.isatty():
        raise ValueError("no log file given and nothing on stdin")
    stats, notes = {}, []
    an, col = _analyse(args, cfg, sigs, logs, hp, stats, notes)
    findings = an.findings() + (col.findings() if col else [])
    findings.sort(key=lambda f: (-f["score"], str(f.get("client"))))
    return _finish(args, cfg, findings, stats, notes)


def cmd_ingest(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    files = logparse.expand_inputs(args.files)
    since, until = _times(args)
    stats = {}
    col = honeypots.Collector(cfg, sigs)
    for kind, doc in honeypots.read(files, stats, since, until):
        col.add(kind, doc)
    notes = []
    if not stats.get("cowrie") and not stats.get("opencanary"):
        notes.append("no Cowrie or OpenCanary record in the input")
    return _finish(args, cfg, col.findings(), {"honeypot records": stats}, notes)


def cmd_explain(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    logs, hp = _inputs(args, cfg)
    target = flows.ip(args.address)
    if not target:
        raise ValueError("not an address: %r" % args.address)
    stats, notes = {}, []
    an, col = _analyse(args, cfg, sigs, logs, hp, stats, notes)
    ex = an.explain(target) or {"client": target, "findings": [], "metrics": None}
    if ex["metrics"] is None:
        reason = "no flow from this address"
        if target in an.allowlisted:
            reason = "allowlisted as a scanner or monitoring host ([allow] scanners/monitoring): %d flows ignored" \
                     % an.allowlisted[target]
        notes.append(reason)
    if col:
        ex["findings"] += [f for f in col.findings() if f.get("client") == target]
    ex["notes"] = notes
    if args.json:
        output.render_json(ex, sys.stdout)
    else:
        _color(args, sys.stdout)
        output.render_explain(ex, sys.stdout)
    return EXIT_ALERT if cfg.failing(ex["findings"]) else EXIT_OK


def cmd_formats(args):
    rows = [
        ("netfilter", "kernel/syslog/journal lines with IN= OUT= SRC= DST= PROTO= (iptables or nftables 'log')"),
        ("filterlog", "pfSense and OPNsense 'filterlog:' CSV"),
        ("fortigate", "FortiGate key=value with type=\"traffic\" srcip= dstip="),
        ("paloalto", "PAN-OS TRAFFIC syslog CSV, or a CSV export with a header row"),
        ("stormshield", "Stormshield SNS key=value with logtype=filter|connection|alarm"),
        ("checkpoint", "Check Point Log Exporter syslog [key:\"value\"; ...], key=value, CEF or LEEF"),
        ("cef", "generic CEF:0|... and LEEF:1.0|/2.0|..."),
        ("zeek", "Zeek conn.log, TSV with #fields or JSON lines"),
        ("aws-vpc", "AWS VPC Flow Logs, default v2 or a custom format with header line"),
        ("gcp-vpc", "GCP VPC flow logs and firewall rule logs (JSON lines, jsonPayload.connection)"),
        ("azure-nsg", "Azure NSG flow logs v1/v2 and VNet flow logs (JSON documents)"),
        ("nfdump-csv", "'nfdump -o csv' output"),
        ("netflow", "NetFlow v5, v9 and IPFIX datagrams in a pcap or a raw datagram dump"),
    ]
    for name, what in rows:
        print("%-12s %s" % (name, what))
    print("\nHoneypots ('netwatch ingest' or --honeypot): Cowrie cowrie.json, OpenCanary JSON log.")
    return EXIT_OK


def cmd_watch(args):
    from ..respond.sources import Follower
    from .. import events as evmod
    cfg = _cfg(args)
    sigs = cfg.signatures()
    logs = logparse.expand_inputs(args.logs) if args.logs else cfg.logs
    hp = logparse.expand_inputs(args.honeypot) if args.honeypot else cfg.honeypot_logs
    if not logs and not hp:
        raise ValueError("nothing to follow: name log files or set [sources] logs / honeypot_logs")
    from_start = args.from_start or args.once
    fl = [(Follower(p, "raw", from_start=from_start), flows.Reader(p, args.format or cfg.format,
                                                                   args.year or cfg.year)) for p in logs]
    hf = [Follower(p, "raw", from_start=from_start) for p in hp]
    emit = args.emit or cfg.events_out
    writer = evmod.EventWriter(emit) if emit else None
    notifier = _notifier(cfg, args)
    log = (lambda s: None) if args.quiet else (lambda s: sys.stderr.write(s + "\n"))
    log("agentwall netwatch watch: %d log(s), %d honeypot log(s), every %.0fs" % (len(fl), len(hf), args.interval))
    keep = max(cfg.t["window"], cfg.t["slow_window"])
    buf = []
    col = honeypots.Collector(cfg, sigs)
    seen = {}
    total = 0
    last = 0.0
    try:
        while True:
            for f, rd in fl:
                for line in f.poll():
                    got = rd.line(line)
                    if got:
                        buf.extend(got)
            for f in hf:
                for line in f.poll():
                    doc = _json(line)
                    k = honeypots.kind_of(doc)
                    if k:
                        doc["_t"] = honeypots._t(doc.get("timestamp") if k == "cowrie" else doc.get("utc_time"))
                        col.add(k, doc)
            now = time.time()
            if args.once or now - last >= args.interval:
                last = now
                newest = max((x.t for x in buf if x.t is not None), default=None)
                if newest is not None:
                    buf = [x for x in buf if x.t is None or x.t >= newest - keep]
                if len(buf) > cfg.max_flows:
                    buf = buf[-cfg.max_flows:]
                an = detect.Analyser(cfg, sigs)
                an.add_all(buf)
                fresh = []
                for fd in an.findings() + col.findings():
                    k = fd["key"]
                    if k in seen and fd["score"] < seen[k] + 10:
                        continue
                    seen[k] = fd["score"]
                    fresh.append(fd)
                for fd in fresh:
                    total += 1
                    log("%s %d %s" % (fd["level"], fd["score"], output.headline(fd)))
                    if writer is not None:
                        writer.write(output.to_event(fd, cfg.hostname))
                if fresh and notifier is not None:
                    output.alert(fresh, notifier, cfg.alert_level, cfg.hostname)
                if len(seen) > 100000:
                    seen.clear()
            if args.once:
                break
            time.sleep(min(1.0, args.interval))
    except KeyboardInterrupt:
        pass
    finally:
        for f, _rd in fl:
            f.close()
        for f in hf:
            f.close()
        if writer is not None:
            writer.close()
        if notifier is not None:
            notifier.close()
    return EXIT_ALERT if total else EXIT_OK


def _json(line):
    import json
    try:
        return json.loads(line)
    except ValueError:
        return None


def run(args, parser):
    fn = {"scan": cmd_scan, "watch": cmd_watch, "explain": cmd_explain, "ingest": cmd_ingest,
          "formats": cmd_formats}.get(getattr(args, "netwatch_command", None))
    if fn is None:
        parser.print_help()
        return EXIT_ERROR
    return fn(args)
