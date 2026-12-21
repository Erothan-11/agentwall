# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall respond' subcommands: run, status, bans, ban, unban, explain,
replay, sync, resume."""

import json
import os
import signal
import sys
import threading
import time

from .. import events as evmod
from .. import behaviour, logparse, report, signatures, verify
from ..report import C, _cut, _section, _table
from .config import Config, fmt_duration, parse_duration

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
DEFAULT_CONFIG = "/etc/agentwall/respond.ini"


def add_parser(sub):
    p = sub.add_parser("respond", help="turn signals into bans that expire (daemon, replay, ban, unban)",
                       description="Follow access logs and trap/canary events, decide with rules and safety "
                                   "rails, and apply reversible bans through nftables, ipset, fail2ban, "
                                   "CrowdSec, nginx, WordPress, Cloudflare or a webhook. Starts in report-only "
                                   "mode. See docs/respond.md.")
    ps = p.add_subparsers(dest="respond_command", metavar="SUBCOMMAND")

    def cfg_arg(x):
        x.add_argument("--config", "-c", metavar="FILE",
                       help="respond.ini (default: $AGENTWALL_RESPOND_CONFIG or %s)" % DEFAULT_CONFIG)
        x.add_argument("--state", metavar="DB", help="state database (default: [respond] state)")

    r = ps.add_parser("run", help="run the daemon")
    cfg_arg(r)
    r.add_argument("--mode", choices=("report-only", "enforce"), help="override [respond] mode")
    r.add_argument("--from-start", action="store_true", help="read files from the beginning instead of the end")
    r.add_argument("--stdin", action="store_true", help="also read log lines and events from stdin")
    r.add_argument("--dry-run", action="store_true", help="print backend commands instead of running them")
    r.add_argument("--quiet", "-q", action="store_true", help="do not print decisions")
    r.add_argument("--no-sync", action="store_true", help="do not re-apply the active bans at start")

    s = ps.add_parser("status", help="mode, sources, throughput, bans, breaker")
    cfg_arg(s)
    s.add_argument("--json", action="store_true")

    b = ps.add_parser("bans", help="list bans")
    cfg_arg(b)
    b.add_argument("--active", action="store_true", help="only active bans")
    b.add_argument("--json", action="store_true")
    b.add_argument("--limit", type=int, default=100)

    ba = ps.add_parser("ban", help="ban an address or network by hand")
    cfg_arg(ba)
    ba.add_argument("target", metavar="IP")
    ba.add_argument("--ttl", default="1h", help="duration (default: 1h)")
    ba.add_argument("--reason", default="", help="why, stored with the ban")
    ba.add_argument("--force", action="store_true", help="ignore allowlist, private, verified and width checks")
    ba.add_argument("--apply", action="store_true", help="apply even in report-only mode")
    ba.add_argument("--dry-run", action="store_true", help="print the backend commands and change nothing")

    u = ps.add_parser("unban", help="lift a ban now")
    cfg_arg(u)
    u.add_argument("target", metavar="IP")
    u.add_argument("--pardon", default="1h", help="do not ban it again automatically for this long (default: 1h, "
                                                   "0 for none)")
    u.add_argument("--dry-run", action="store_true")

    e = ps.add_parser("explain", help="timeline of evidence and decisions for an address")
    cfg_arg(e)
    e.add_argument("target", metavar="IP")
    e.add_argument("--json", action="store_true")

    rp = ps.add_parser("replay", help="run the whole engine over historical logs and events, offline",
                       description="What would have been banned, when and for how long, and which "
                                   "human-likely clients would have been hit. Nothing is applied.")
    rp.add_argument("logs", nargs="*", metavar="LOG")
    rp.add_argument("--events", metavar="FILE", action="append", help="trap/canary event file, repeatable")
    rp.add_argument("--config", "-c", metavar="FILE", help="respond.ini (rules, rails); default rules otherwise")
    rp.add_argument("--policy", metavar="FILE", help="override [engine] policy")
    rp.add_argument("--cache-dir", metavar="DIR", help="override [engine] cache_dir")
    rp.add_argument("--format", default="auto", choices=("auto",) + logparse.FORMATS)
    rp.add_argument("--explain", metavar="IP", action="append", help="also print the timeline of this address")
    rp.add_argument("--json", action="store_true")
    rp.add_argument("-o", "--output", metavar="FILE")
    rp.add_argument("--max-human", type=int, default=0, metavar="N",
                    help="exit 1 when more than N human-likely clients would be banned (default: 0)")
    rp.add_argument("--no-color", action="store_true")

    sy = ps.add_parser("sync", help="re-apply active bans to every backend (after a reboot or flush)")
    cfg_arg(sy)
    sy.add_argument("--dry-run", action="store_true", help="show the difference per backend, change nothing")

    rs = ps.add_parser("resume", help="close the circuit breaker and apply bans again")
    cfg_arg(rs)
    return p


def _config(args, need_file=True):
    path = args.config or os.environ.get("AGENTWALL_RESPOND_CONFIG") or (DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG)
                                                                        else None)
    if path is None and need_file:
        raise ValueError("no configuration: pass --config FILE (see examples/respond.ini)")
    cfg = Config(path) if path else Config()
    for w in cfg.warnings:
        sys.stderr.write("agentwall respond: %s\n" % w)
    if getattr(args, "state", None):
        cfg.state = args.state
    return cfg


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) if t else "-"


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _service(cfg, dry_run=False, out=None, state=None):
    from . import backends as bk
    from .service import Service
    runner = bk.Runner(dry_run=dry_run or cfg.dry_run, out=out or sys.stdout)
    return Service(cfg, state=state, runner=runner)


# --- run -------------------------------------------------------------------------

def cmd_run(args):
    from . import sources as srcmod
    from .service import Service
    from . import backends as bk
    cfg = _config(args)
    if args.mode:
        cfg.mode = args.mode
    if args.dry_run:
        cfg.dry_run = True
    from .state import State
    state = State(cfg.state)
    resume = state.get_meta("positions", {}) or {}
    sources = srcmod.build(cfg, stdin=args.stdin, from_start=True if args.from_start else None,
                           resume=None if args.from_start else resume)
    if not sources.followers and not sources.streams:
        raise ValueError("no sources: set [sources] access_logs or events, or use --stdin")
    runner = bk.Runner(dry_run=cfg.dry_run, out=sys.stderr)
    svc = Service(cfg, state=state, runner=runner)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *a: svc.decider.reload())
    err = sys.stderr
    err.write("agentwall respond: mode %s%s, %d source(s), %d backend(s) (%s), state %s\n"
              % (cfg.mode, " (dry run)" if cfg.dry_run else "", len(sources.followers) + len(sources.streams),
                 len(svc.backends), ", ".join(b.name for b in svc.backends) or "none", cfg.state))
    if state.breaker().get("state") == "open":
        err.write("agentwall respond: circuit breaker is open (%s); run 'agentwall respond resume'\n"
                  % state.breaker().get("reason"))
    if not args.quiet:
        orig = svc._after

        def show(d, now):
            orig(d, now)
            if d.outcome not in ("insufficient-evidence", "already-active"):
                err.write("%s %-16s %-15s %-9s %-16s %s\n" % (_iso(now), d.outcome, d.target, d.action, d.rule,
                                                             d.detail))
                err.flush()
        svc._after = show
    if cfg.mode == "enforce" and svc.backends and not args.no_sync:
        # After a reboot or a firewall reload the kernel sets are empty: put the active bans back first.
        if sync_backends(svc, time.time(), cfg.dry_run, err, quiet=True):
            svc.notifier("backend-failure", "agentwall respond: sync at start failed",
                               "see 'agentwall respond status' and the daemon log")
    try:
        svc.run(sources, stop)
    except KeyboardInterrupt:
        stop.set()
    return EXIT_OK


# --- status, bans ----------------------------------------------------------------

def cmd_status(args):
    from .state import State
    _color(args, sys.stdout)
    cfg = _config(args)
    st = State(cfg.state)
    s = st.get_meta("status", {}) or {}
    br = st.breaker()
    data = {"config": cfg.path, "state": cfg.state, "mode": cfg.mode, "breaker": br, "status": s,
            "active_bans": st.count_active("enforce"), "active_report": st.count_active("report")}
    if args.json:
        json.dump(data, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
        return EXIT_OK
    age = time.time() - s.get("updated", 0) if s else None
    running = bool(s) and s.get("running") and age is not None and age < max(30, cfg.status_interval * 3)
    out = sys.stdout
    out.write("agentwall respond\n")
    out.write("  config:   %s\n  state:    %s\n" % (cfg.path, cfg.state))
    out.write("  daemon:   %s\n" % (("running, pid %s, updated %ds ago" % (s.get("pid"), age)) if running
                                   else ("not running (last status %s)" % _iso(s.get("updated")) if s else
                                         "never ran")))
    out.write("  mode:     %s%s\n" % (cfg.mode, " (dry run)" if cfg.dry_run else ""))
    out.write("  breaker:  %s%s\n" % (br.get("state"), (" since %s: %s" % (_iso(br.get("since")), br.get("reason")))
                                      if br.get("since") else ""))
    out.write("  bans:     %d active, %d recorded in report-only\n" % (data["active_bans"], data["active_report"]))
    if s:
        out.write("  input:    %s lines/s, %s processed, queue %s\n" % (s.get("lines_per_second"), s.get("processed"),
                                                                       s.get("queue")))
        e = s.get("engine", {})
        out.write("  memory:   %s clients, %s networks tracked (%s evicted)\n"
                  % (e.get("clients"), e.get("networks"), e.get("evicted_clients")))
        if s.get("decisions"):
            out.write("  decisions: %s\n" % ", ".join("%s %d" % kv for kv in sorted(s["decisions"].items())))
        for src in s.get("sources", []):
            out.write("  source:   %s (%s) %d lines, %d parsed, %d rotations, %d truncations%s\n"
                      % (src["name"], src["kind"], src["lines"], src["parsed"], src.get("rotations", 0),
                         src.get("truncations", 0), ("  error: " + src["error"]) if src.get("error") else ""))
        for name, h in sorted((s.get("backends") or {}).items()):
            out.write("  backend:  %-10s ok %d, failed %d%s\n" % (name, h.get("ok", 0), h.get("failed", 0),
                                                              ("  last error: %s" % h["last_error"][:120])
                                                              if h.get("last_error") else ""))
    return EXIT_OK


def _ban_rows(bans, now):
    rows = []
    for b in bans:
        left = fmt_duration(b.expires - now) if b.status == "active" and b.expires > now else "-"
        bstat = ", ".join("%s %s" % (k, v.get("status")) for k, v in sorted(b.backends.items())) or "-"
        rows.append((b.id, b.target, b.action, b.mode, b.status, b.rule or "-", fmt_duration(b.ttl), left,
                     b.level, b.hits, _cut(bstat, 40), _cut(b.reason or "", 60)))
    return rows


def cmd_bans(args):
    from .state import State
    _color(args, sys.stdout)
    cfg = _config(args)
    st = State(cfg.state)
    now = time.time()
    bans = st.active(now) if args.active else st.bans(args.limit)
    if args.json:
        json.dump([b.as_dict() for b in bans], sys.stdout, indent=2)
        sys.stdout.write("\n")
        return EXIT_OK
    if not bans:
        sys.stdout.write("no %sbans\n" % ("active " if args.active else ""))
        return EXIT_OK
    _table(sys.stdout, ["id", "target", "action", "mode", "status", "rule", "ttl", "left", "level", "hits",
                        "backends", "reason"], _ban_rows(bans, now),
           [">", "<", "<", "<", "<", "<", ">", ">", ">", ">", "<", "<"])
    return EXIT_OK


# --- ban, unban, sync, resume ---------------------------------------------------------

def _print_results(res, out):
    for name in sorted(res):
        for bid, (status, detail) in sorted(res[name].items(), key=lambda kv: str(kv[0])):
            out.write("  %-10s %-8s %s\n" % (name, status, detail))


def _merge(res, flushed):
    """Add flush results; a flush retry that fails like the apply did is not news."""
    for name, r in flushed.items():
        mine = res.setdefault(name, {})
        seen = any(st == "failed" for st, _d in mine.values())
        for bid, (status, detail) in (r or {}).items():
            if bid is None and status == "failed" and seen:
                continue
            mine[bid] = (status, detail)


def cmd_ban(args):
    from . import backends as bk
    from .state import State
    cfg = _config(args)
    ttl = parse_duration(args.ttl, "--ttl")
    now = time.time()
    state = State(":memory:") if args.dry_run else None
    svc = _service(cfg, dry_run=args.dry_run, state=state)
    d = svc.decider.manual(args.target, ttl, args.reason, now, force=args.force, apply=args.apply or args.dry_run)
    out = sys.stdout
    if d.mode != "enforce":
        out.write("report-only: recorded ban %d of %s for %s, not applied (mode = report-only; use --apply)\n"
                  % (d.ban_id, d.target, fmt_duration(ttl)))
        return EXIT_OK
    item = bk.Item.from_ban(svc.state.get_ban(d.ban_id), now)
    svc.preload(now)
    res = svc.act.run_now("apply", [item], timeout=60)
    _merge(res, svc.act.run_now("flush", None, timeout=60))
    for name, r in res.items():
        for bid, (status, detail) in r.items():
            if bid is not None and not args.dry_run:
                svc.state.set_backend(bid, name, status, detail, now)
    out.write("%s %s for %s (ban %d)\n" % ("would ban" if args.dry_run else "banned", d.target, fmt_duration(ttl),
                                           d.ban_id))
    _print_results(res, out)
    if not svc.backends:
        out.write("  no backend enabled: the ban is only recorded\n")
    failed = any(st == "failed" for r in res.values() for st, _d in r.values())
    return EXIT_ALERT if failed else EXIT_OK


def cmd_unban(args):
    from . import backends as bk
    from .decide import normalise
    from .state import State
    cfg = _config(args)
    now = time.time()
    pardon = parse_duration(args.pardon, "--pardon") if args.pardon not in ("0", "") else 0
    svc = _service(cfg, dry_run=args.dry_run)
    target = normalise(args.target)
    if args.dry_run:
        bans = [b for b in svc.state.active(target=target) if b.mode == "enforce"]
        items = [bk.Item.from_ban(b, now) for b in bans] or [bk.Item(None, target, "ban", 1, now)]
        sys.stdout.write("would unban %s (%d active ban(s))\n" % (target, len(bans)))
        _print_results(svc.act.run_now("remove", items), sys.stdout)
        svc.act.run_now("flush", None)
        return EXIT_OK
    ended = svc.decider.unban(target, now, pardon=pardon)
    items = [bk.Item.from_ban(b, now) for b in ended if b.mode == "enforce"]
    if not items:
        # Not in the state (or report-only): remove it from the backends anyway, it costs nothing.
        items = [bk.Item(None, target, "ban", 1, now)]
    svc.preload(now)
    res = svc.act.run_now("remove", items)
    _merge(res, svc.act.run_now("flush", None))
    for name, r in res.items():
        for bid, (status, detail) in r.items():
            if bid is not None:
                svc.state.set_backend(bid, name, "removed" if status == "applied" else status, detail, now)
    sys.stdout.write("unbanned %s (%d active ban(s) ended)%s\n" % (
        target, len(ended), (", not banned again automatically until %s" % _iso(now + pardon)) if pardon else ""))
    _print_results(res, sys.stdout)
    return EXIT_OK


def sync_backends(svc, now, dry_run, out, quiet=False):
    """Make every backend hold exactly the active enforce bans: add what is
    missing, remove what respond did not ban (or no longer bans). Returns
    True when a backend failed."""
    from . import backends as bk
    items = [bk.Item.from_ban(b, now) for b in svc.state.active(now, mode="enforce")]
    if not quiet:
        out.write("%d active ban(s) in %s\n" % (len(items), svc.cfg.state))
    failed = False
    for b in svc.backends:
        mine = [it for it in items if not b.refuse(it)]
        try:
            cur = b.current()
        except Exception as e:  # reading state is best effort
            cur = None
            out.write("  %s: cannot read current state: %s\n" % (b.name, e))
        want = {it.target for it in mine}
        if cur is None:
            add, stale = mine, []
            note = "current state unknown, re-sending all"
        else:
            add = [it for it in mine if it.target not in cur]
            stale = sorted(t for t in cur if t not in want)
            note = "%d present, %d missing, %d stale" % (len(want & cur), len(add), len(stale))
        if not quiet or add or stale:
            out.write("%s%s: %s\n" % ("agentwall respond: sync " if quiet else "", b.name, note))
        if dry_run:
            for it in add:
                out.write("  + %s %s for %s\n" % (it.target, it.action, fmt_duration(it.ttl)))
            for t in stale:
                out.write("  - %s\n" % t)
            continue
        b.load(mine)
        res = b.apply(mine) if mine else {}
        if stale:
            res.update(b.remove([bk.Item(None, t, "ban", 1, now) for t in stale]))
        res.update(b.flush(None) or {})
        errors = []
        for bid, (status, detail) in res.items():
            if bid is not None:
                svc.state.set_backend(bid, b.name, status, detail, now)
            if status == "failed" and detail not in errors:
                errors.append(detail)
        if errors:
            failed = True
            for detail in errors:
                out.write("  %s failed: %s\n" % (b.name, detail))
        elif not quiet:
            out.write("  applied %d, removed %d stale\n" % (len(mine), len(stale)))
    if not dry_run:
        svc.state.set_meta("last_sync", now)
    return failed


def cmd_sync(args):
    cfg = _config(args)
    svc = _service(cfg, dry_run=args.dry_run)
    failed = sync_backends(svc, time.time(), args.dry_run, sys.stdout)
    return EXIT_ALERT if failed else EXIT_OK


def cmd_resume(args):
    from .state import State
    cfg = _config(args)
    st = State(cfg.state)
    br = st.breaker()
    st.resume(time.time())
    sys.stdout.write("circuit breaker closed (was %s%s); mode is %s\n"
                     % (br.get("state"), (": " + br["reason"]) if br.get("reason") else "", cfg.mode))
    return EXIT_OK


# --- explain -----------------------------------------------------------------------

def timeline(state, target):
    from ..behaviour import network_key
    from .decide import normalise
    t = normalise(target)
    keys = [t]
    if "/" not in t:
        n = network_key(t)
        if n:
            keys.append(n)
    rows = []
    for e in state.evidence(keys):
        rows.append((e["ts"], "evidence", e["subject"], "%s %+g: %s" % (e["signal"], e["points"] or 0, e["detail"])))
    for d in state.decisions(t) + (state.decisions(keys[1]) if len(keys) > 1 else []):
        rows.append((d["ts"], "decision", d["target"] or d["subject"],
                     "%s %s (rule %s): %s" % (d["outcome"], d["action"] or "", d["rule"] or "-", d["detail"] or "")))
    for b in state.bans_for(keys):
        end = b.ended or (b.expires if b.status != "active" else None)
        bk = ", ".join("%s %s" % (k, v.get("status")) for k, v in sorted(b.backends.items()))
        rows.append((b.created, "ban", b.target, "ban %d %s %s for %s, level %d, %d hits%s%s" % (
            b.id, b.action, b.mode, fmt_duration(b.ttl), b.level, b.hits,
            ("; backends: " + bk) if bk else "", ("; %s %s" % (b.status, _iso(end))) if end else "; active")))
    order = {"evidence": 0, "decision": 1, "ban": 2}
    rows = sorted(set(rows), key=lambda r: (round(r[0], 3), order[r[1]]))
    return t, rows


def render_timeline(t, rows, out):
    out.write("%s\n" % t)
    if not rows:
        out.write("  nothing recorded (evidence is kept for [respond] evidence_retention)\n")
    for ts, kind, who, text in rows:
        out.write("  %s  %-8s %-18s %s\n" % (_iso(ts), kind, who, text))


def cmd_explain(args):
    from .state import State
    cfg = _config(args)
    st = State(cfg.state)
    t, rows = timeline(st, args.target)
    if args.json:
        json.dump({"target": t, "timeline": [{"ts": r[0], "kind": r[1], "subject": r[2], "text": r[3]}
                                             for r in rows]}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_timeline(t, rows, sys.stdout)
    return EXIT_OK


# --- replay ------------------------------------------------------------------------

def cmd_replay(args):
    from .service import replay
    cfg = _config(args, need_file=False)
    if args.policy:
        cfg.policy = args.policy
    if args.cache_dir:
        cfg.cache_dir = args.cache_dir
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    _color(args, out)
    inputs = logparse.expand_inputs(args.logs) if args.logs else []
    if not inputs and not args.events:
        raise ValueError("nothing to replay: give access logs and/or --events")
    stats = logparse.ParseStats()
    records = list(logparse.iter_records(inputs, args.format, stats=stats)) if inputs else []
    evs = list(evmod.read(logparse.expand_inputs(args.events))) if args.events else []
    sigs = signatures.load(cfg.signatures or None)
    bcfg = behaviour.load_config(cfg.behaviour or None)
    cache = verify.RangeCache(cfg.cache_dir or None)
    cl = report.classify(records, signatures.Matcher(sigs), verify.Verifier(cache), bcfg) if records else None
    res = replay(cfg, records, evs, cl)
    state = res.pop("_state")
    try:
        if args.json:
            json.dump(res, out, indent=2, default=str)
            out.write("\n")
        else:
            render_replay(res, out, cfg)
            for ip in args.explain or []:
                _section(out, "Timeline")
                t, rows = timeline(state, ip)
                render_timeline(t, rows, out)
            out.write("\n")
    finally:
        if args.output:
            out.close()
    return EXIT_ALERT if len(res["humans"]["affected_clients"]) > args.max_human else EXIT_OK


def render_replay(res, out, cfg):
    from .. import __version__
    out.write("%sagentwall respond replay%s %s\n" % (C.BOLD, C.NC, __version__))
    p = res["period"]
    out.write("  %d requests, %d events%s; engine %.0f lines/s\n" % (
        res["requests"], res["events"], (", %s -> %s" % (_iso(p[0]), _iso(p[1]))) if p else "",
        res["lines_per_second"] or 0))
    out.write("  rules: %s; min_signals %d, high-confidence %s, ladder %s\n" % (
        "default" if not cfg.path else cfg.path, cfg.min_signals, " ".join(sorted(cfg.high_confidence)),
        " ".join(fmt_duration(x) for x in cfg.ladder)))
    _section(out, "Would have been applied")
    rows = []
    for b in res["bans"]:
        if b["mode"] != "enforce":
            continue
        rows.append((_iso(b["created"])[11:19], b["target"], b["action"], fmt_duration(b["ttl"]), b["rule"],
                     ",".join(b["signals"]), b.get("blocked_requests", 0),
                     len(b.get("human_clients", [])), _cut(b["reason"].split(": ", 1)[-1], 58)))
    if rows:
        _table(out, ["time", "target", "action", "ttl", "rule", "signals", "requests", "humans", "evidence"], rows,
               ["<", "<", "<", ">", "<", "<", ">", ">", "<"])
    else:
        out.write("  nothing\n")
    _section(out, "Decisions")
    order = ["applied", "extended", "already-active", "insufficient-evidence", "protected", "pardoned",
             "breaker-tripped", "breaker-open", "alert"]
    oc = res["outcomes"]
    out.write("  %s\n" % (", ".join("%s %d" % (k, oc[k]) for k in order if oc.get(k)) or "none"))
    h = res["humans"]
    _section(out, "Estimated effect on human-likely clients")
    color = C.RED if h["affected_clients"] else C.GREEN
    out.write("  %s%d of %d human-likely clients banned%s, %d of their %d requests inside a ban\n" % (
        color, len(h["affected_clients"]), h["clients"], C.NC, h["blocked_requests"], h["requests"]))
    for ip in h["affected_clients"][:20]:
        out.write("    %s\n" % ip)
    br = res["breaker"]
    if br.get("state") == "open":
        out.write("  %s[WARN]%s the circuit breaker would have tripped: %s\n" % (C.YELLOW, C.NC, br.get("reason")))


def run(args, parser):
    cmds = {"run": cmd_run, "status": cmd_status, "bans": cmd_bans, "ban": cmd_ban, "unban": cmd_unban,
            "explain": cmd_explain, "replay": cmd_replay, "sync": cmd_sync, "resume": cmd_resume}
    fn = cmds.get(getattr(args, "respond_command", None))
    if fn is None:
        parser.print_help()
        return EXIT_ERROR
    return fn(args)
