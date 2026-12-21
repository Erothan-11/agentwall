# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall guard': init, analyse, watch, explain, status, purge, hash."""

import json
import os
import queue
import sys
import threading
import time

from .. import events as evmod
from .. import logparse
from ..dconfig import load_secret
from ..report import C, _section, _table
from ..respond.config import fmt_duration
from . import observe, output
from .config import Config
from .privacy import PURPOSES, Hasher, is_hash, network_of
from .state import State

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
DEFAULT_CONFIG = "/etc/agentwall/guard.ini"


def add_parser(sub):
    p = sub.add_parser("guard", help="score login, signup, reset and checkout abuse",
                       description="Account takeover, credential stuffing, fake signups, reset floods, card "
                                   "testing and coupon guessing, from access logs and the WordPress bridge "
                                   "events. Identifiers are only ever kept as keyed hashes.")
    ps = p.add_subparsers(dest="guard_command", metavar="SUBCOMMAND")

    def common(x):
        x.add_argument("-c", "--config", metavar="FILE",
                       help="guard.ini (default: $AGENTWALL_GUARD_CONFIG, then %s if present)" % DEFAULT_CONFIG)
        x.add_argument("--secret-file", metavar="FILE", help="override [guard] secret_file")
        x.add_argument("--no-color", action="store_true")

    def inputs(x):
        x.add_argument("logs", nargs="*", metavar="LOG", help="access logs (.gz allowed, '-' for stdin); "
                                                             "default: [sources] access_logs")
        x.add_argument("--events", metavar="FILE", action="append",
                       help="bridge event file (JSON lines), repeatable; default: [sources] events")
        x.add_argument("--format", choices=("auto",) + logparse.FORMATS)
        x.add_argument("--since", help="ignore input before this time (2026-12-01, 24h, 7d)")
        x.add_argument("--until", help="ignore input from this time on")
        x.add_argument("--state", metavar="FILE", help="read device history from this state file (not written)")

    i = ps.add_parser("init", help="create the shared secret and print what the bridge needs")
    common(i)

    a = ps.add_parser("analyse", aliases=["analyze"], help="score logs and events once (report only)")
    common(a)
    inputs(a)
    a.add_argument("--json", action="store_true")
    a.add_argument("-o", "--output", metavar="FILE")
    a.add_argument("--top", type=int, default=20, metavar="N")
    a.add_argument("--emit", metavar="FILE", help="append guard-* events (JSON lines) for the findings")
    a.add_argument("--decisions", metavar="FILE", help="write the decision file for the bridge")

    w = ps.add_parser("watch", help="follow logs and bridge events; write events, decisions and state")
    common(w)
    w.add_argument("--from-start", action="store_true", help="read the files from the top")
    w.add_argument("--once", action="store_true", help="read what is there now, write the outputs and exit")
    w.add_argument("--stdin", action="store_true", help="also read log lines and events from stdin")
    w.add_argument("-q", "--quiet", action="store_true")

    e = ps.add_parser("explain", help="one address, network or account: its finding and its timeline")
    common(e)
    e.add_argument("target", help="IP, network, account:LOGIN-OR-EMAIL, session:HASH or a 24-hex hash")
    inputs(e)
    e.add_argument("--limit", type=int, default=60, metavar="N", help="timeline lines (default 60)")

    s = ps.add_parser("status", help="configuration, secret, state and decision file")
    common(s)
    s.add_argument("--json", action="store_true")

    pg = ps.add_parser("purge", help="apply the retention to the state and decision files")
    common(pg)
    pg.add_argument("--all", action="store_true", help="forget every account in the state")

    h = ps.add_parser("hash", help="print the HMAC of an identifier (to find it in the output)")
    common(h)
    h.add_argument("value")
    h.add_argument("--purpose", default="account", choices=PURPOSES)
    return p


def _cfg(args):
    path = args.config or os.environ.get("AGENTWALL_GUARD_CONFIG") or \
        (DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG) else None)
    cfg = Config(path)
    if getattr(args, "secret_file", None):
        cfg.secret_file = os.path.expanduser(args.secret_file)
    if getattr(args, "format", None):
        cfg.log_format = args.format
    return cfg


def _hasher(cfg, create=True):
    existed = os.path.exists(cfg.secret_file)
    key = load_secret(cfg.secret_file, create=create)
    if not existed:
        sys.stderr.write("agentwall guard: created a new secret in %s; the WordPress bridge must use the same "
                         "file (see 'agentwall guard init')\n" % cfg.secret_file)
    return Hasher(key)


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _load_inputs(args, cfg, hasher):
    since = logparse.parse_time_arg(args.since) if args.since else None
    until = logparse.parse_time_arg(args.until) if args.until else None
    logs = args.logs if args.logs else cfg.access_logs
    evfiles = args.events if args.events else cfg.event_files
    if not logs and not evfiles:
        raise ValueError("nothing to read: give access logs or --events (or [sources] in guard.ini)")
    stats = {}
    records = []
    if logs:
        lstats = logparse.ParseStats()
        records = list(logparse.iter_records(logparse.expand_inputs(logs), cfg.log_format, since, until, lstats))
    evs = []
    if evfiles:
        for e in evmod.read([p for p in evfiles]):
            if since and e["_t"] < since.timestamp():
                continue
            if until and e["_t"] >= until.timestamp():
                continue
            evs.append(e)
    obs = output.observations(cfg, hasher, records, evs, stats)
    state = State(args.state) if getattr(args, "state", None) else State(None)
    return obs, stats, state


def cmd_init(args):
    cfg = _cfg(args)
    existed = os.path.exists(cfg.secret_file)
    h = Hasher(load_secret(cfg.secret_file, create=True))
    print("%s %s" % ("secret already present:" if existed else "secret created:", cfg.secret_file))
    print("secret id:        %s (the bridge shows the same id when it reads the same file)" % h.fingerprint())
    print("WordPress bridge: Settings > agentwall guard > Secret file = %s" % cfg.secret_file)
    print("                  or define('AGENTWALL_GUARD_SECRET_FILE', '%s') in wp-config.php" % cfg.secret_file)
    print("                  the web server user needs read access; keep it out of the web root")
    return EXIT_OK


def cmd_analyse(args):
    cfg = _cfg(args)
    hasher = _hasher(cfg)
    obs, stats, state = _load_inputs(args, cfg, hasher)
    sc, flagged, auth = output.analyse(cfg, hasher, obs, state)
    dec = None
    if args.decisions:
        dec = output.decisions(flagged, cfg, hasher)
        output.write_decisions(args.decisions, dec)
    if args.emit:
        w = evmod.EventWriter(args.emit)
        for f in flagged:
            w.write(output.to_event(f))
        w.close()
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        _color(args, out)
        if args.json:
            output.render_json(output.result_dict(cfg, sc, flagged, auth, stats, dec), out)
        else:
            output.render_terminal(cfg, sc, flagged, auth, stats, out, args.top, dec)
    finally:
        if args.output:
            out.close()
    return EXIT_ALERT if flagged else EXIT_OK


class Watcher:
    """The streaming form of analyse: same scorer, outputs written as it goes."""

    def __init__(self, cfg, hasher, writer=None, clock=time.time, log=None):
        self.cfg = cfg
        self.hasher = hasher
        self.clock = clock
        self.log = log or (lambda msg: None)
        self.state = State(cfg.state if cfg.state else None)
        from .score import Scorer
        self.scorer = Scorer(cfg, hasher, state=self.state)
        self.writer = writer
        self.actions = cfg.log_actions == "yes" or (cfg.log_actions == "auto" and not cfg.event_files)
        self.emitted = 0
        self.last_flush = 0.0

    def feed(self, kind, item):
        if kind == "log":
            o = observe.from_record(item, self.cfg, self.hasher, actions=self.actions)
        else:
            o = observe.from_event(item, self.cfg, self.hasher)
        if o is None:
            return []
        out = []
        for ent in self.scorer.feed(o):
            ev = self._emit(ent)
            if ev is not None:
                out.append(ev)
        return out

    def _emit(self, ent):
        """Write an event when a finding is new, changed kind, or rose by 10 points."""
        f = ent.finding
        if f is None or f.score < self.cfg.alert or f.redundant:
            return None
        prev = ent.emitted
        if prev is not None and prev[0] == f.kind and f.score < prev[1] + 10 and f.actionable == prev[2]:
            return None
        ent.emitted = (f.kind, f.score, f.actionable)
        ev = output.to_event(f)
        self.emitted += 1
        if self.writer is not None:
            self.writer.write(ev)
        self.log("%s %s %d %s: %s" % (f.etype, f.key, f.score, f.kind, f.reason_text(2)))
        return ev

    def finish(self):
        """Score what was not scored yet and emit what changed."""
        self.scorer.finish()
        out = []
        for ent in list(self.scorer.entities.values()):
            ev = self._emit(ent)
            if ev is not None:
                out.append(ev)
        return out

    def current(self):
        now = self.clock()
        out = []
        for ent in self.scorer.entities.values():
            f = ent.finding
            if f is not None and f.score >= self.cfg.alert and not f.authenticated and not f.redundant and \
                    f.last + self.cfg.decision_ttl > now:
                out.append(f)
        return out

    def flush(self):
        now = self.clock()
        self.last_flush = now
        if self.cfg.decisions:
            output.write_decisions(self.cfg.decisions, output.decisions(self.current(), self.cfg, self.hasher, now))
        self.state.purge(now, self.cfg.retention)
        self.state.meta["updated"] = int(now)
        self.state.save()


def cmd_watch(args):
    from ..respond.sources import EVENT, LOG, Follower, StreamSource
    cfg = _cfg(args)
    hasher = _hasher(cfg)
    if not (cfg.access_logs or cfg.event_files or args.stdin):
        raise ValueError("nothing to follow: set [sources] access_logs and/or events, or use --stdin")
    writer = evmod.EventWriter(cfg.events_out) if cfg.events_out else None
    quiet = args.quiet

    def log(msg):
        if not quiet:
            sys.stderr.write("agentwall guard: %s\n" % msg)

    w = Watcher(cfg, hasher, writer, log=log)
    from_start = args.from_start or args.once
    followers = [Follower(p, LOG, cfg.log_format, from_start) for p in cfg.access_logs]
    followers += [Follower(p, EVENT, "auto", from_start) for p in cfg.event_files]
    log("following %d file(s), mode %s, decisions %s, events %s" % (
        len(followers), cfg.mode, cfg.decisions or "off", cfg.events_out or "off"))
    q = queue.Queue(maxsize=10000)
    stream = None
    if args.stdin:
        stream = StreamSource(fmt=cfg.log_format)
        stop = threading.Event()
        threading.Thread(target=stream.run, args=(lambda it: q.put(it) or True, stop), daemon=True).start()
    try:
        while True:
            got = 0
            for fl in followers:
                for kind, item in fl.items():
                    got += 1
                    w.feed(kind, item)
            while True:
                try:
                    kind, item = q.get_nowait()
                except queue.Empty:
                    break
                got += 1
                w.feed(kind, item)
            if args.once:
                if not got and (stream is None or stream.done) and q.empty():
                    break
                if not got:
                    time.sleep(0.05)
                continue
            if time.time() - w.last_flush >= cfg.flush_interval:
                w.flush()
            if not got:
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        w.finish()
        w.flush()
        for fl in followers:
            fl.close()
        if writer is not None:
            writer.close()
    log("%d observations, %d events written" % (w.scorer.counts.get("observations", 0), w.emitted))
    return EXIT_OK


def _target(text, hasher):
    """(entity type or None, key) for explain."""
    t = text.strip()
    if ":" in t and t.split(":", 1)[0] in ("account", "session", "domain"):
        kind, v = t.split(":", 1)
        return kind, v if is_hash(v) else hasher.h(kind, v)
    if is_hash(t):
        return None, t
    try:
        import ipaddress
        if "/" in t:
            return "network", str(ipaddress.ip_network(t, strict=False))
        return "ip", str(ipaddress.ip_address(t))
    except ValueError:
        raise ValueError("cannot read target %r (IP, network, account:LOGIN, session:HASH or a hash)" % text)


def _matches(o, etype, key):
    if etype == "ip":
        return o.ip == key
    if etype == "network":
        return bool(o.ip) and network_of(o.ip) == key
    if etype == "account":
        return o.account == key or key in o.accounts
    if etype == "session":
        return o.session == key
    if etype == "domain":
        return o.domain == key
    return key in (o.account, o.session, o.domain, o.device) or key in o.accounts


def cmd_explain(args):
    cfg = _cfg(args)
    hasher = _hasher(cfg)
    _color(args, sys.stdout)
    etype, key = _target(args.target, hasher)
    obs, stats, state = _load_inputs(args, cfg, hasher)
    sc, flagged, auth = output.analyse(cfg, hasher, obs, state)
    out = sys.stdout
    ents = [e for (et, k), e in sc.entities.items() if k == key and (etype is None or et == etype)]
    out.write("%s%s%s\n" % (C.BOLD, args.target if etype in ("ip", "network", None) else "%s:%s" % (etype, key), C.NC))
    if not ents:
        out.write("  no finding\n")
    for e in ents:
        f = e.best
        if f is None:
            out.write("  %s: observations but no finding\n" % e.etype)
            continue
        out.write("  %s: score %d, %s, confidence %s, actionable %s%s\n" % (
            e.etype, f.score, f.kind, f.confidence, "yes" if f.actionable else "no",
            ", authenticated (never acted on)" if f.authenticated else ""))
        for r in f.reasons:
            out.write("    +%-5s %-16s %s\n" % (r["points"], r["signal"], r["detail"]))
        action, areas = output.action_for(f, cfg)
        if action:
            out.write("    bridge: %s on %s\n" % (action, ", ".join(areas)))
    mine = [o for o in obs if _matches(o, etype, key)]
    _section(out, "Timeline (%d observations%s)" % (len(mine), ", last %d" % args.limit if len(mine) > args.limit else ""))
    rows = []
    for o in mine[-args.limit:]:
        outcome = {True: "ok", False: "failed", None: ""}[o.ok] if o.kind not in ("checkout",) else (o.result or "")
        extra = []
        if o.account:
            extra.append("account %s" % o.account[:12])
        if o.reason and o.ok is False:
            extra.append(o.reason)
        if o.amount is not None:
            extra.append("%.2f %s" % (o.amount, o.currency or ""))
        if o.batch and o.batch > 1:
            extra.append("x%d" % o.batch)
        if o.staff:
            extra.append("staff")
        if o.what:
            extra.append(o.what)
        rows.append([evmod.iso(o.t)[:19] + "Z", o.ip, o.kind, o.via or ("log" if o.from_log else ""), outcome,
                     " ".join(extra)])
    if rows:
        _table(out, ["time", "client", "kind", "via", "outcome", "details"], rows)
    return EXIT_OK


def cmd_status(args):
    cfg = _cfg(args)
    info = {"config": cfg.path or "(defaults)", "mode": cfg.mode, "secret_file": cfg.secret_file,
            "secret": None, "state": cfg.state, "decisions": cfg.decisions or None,
            "events_out": cfg.events_out or None, "retention": cfg.retention,
            "sources": {"access_logs": cfg.access_logs, "events": cfg.event_files}}
    if os.path.exists(cfg.secret_file):
        info["secret"] = Hasher(load_secret(cfg.secret_file, create=False)).fingerprint()
    try:
        info["state_stats"] = State(cfg.state).stats() if cfg.state and os.path.exists(cfg.state) else None
    except (ValueError, OSError) as e:
        info["state_stats"] = {"error": str(e)}
    if cfg.decisions and os.path.exists(cfg.decisions):
        try:
            with open(cfg.decisions, encoding="utf-8") as f:
                d = json.load(f)
            now = time.time()
            active = {t: sum(1 for v in (d.get(t) or {}).values() if v.get("until", 0) > now)
                      for t in output.TABLES.values()}
            info["decision_file"] = {"generated": d.get("generated"), "age": int(now - (d.get("generated") or now)),
                                     "active": active, "secret_matches": d.get("secret_id") == info["secret"]}
        except (ValueError, OSError) as e:
            info["decision_file"] = {"error": str(e)}
    if args.json:
        json.dump(info, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
        return EXIT_OK
    _color(args, sys.stdout)
    print("agentwall guard")
    print("  config:     %s" % info["config"])
    print("  mode:       %s" % info["mode"])
    print("  secret:     %s%s" % (cfg.secret_file, " (id %s)" % info["secret"] if info["secret"] else " (missing: run 'agentwall guard init')"))
    st = info.get("state_stats")
    print("  state:      %s%s" % (cfg.state, ", %d accounts, %d devices, %d networks" % (
        st["accounts"], st["devices"], st["networks"]) if st and "accounts" in st else ""))
    print("  retention:  %s" % fmt_duration(cfg.retention))
    df = info.get("decision_file")
    if df and "active" in df:
        print("  decisions:  %s, written %ds ago, active %s%s" % (
            cfg.decisions, df["age"], ", ".join("%s %d" % kv for kv in df["active"].items()),
            "" if df["secret_matches"] else "; secret id differs from this secret"))
    else:
        print("  decisions:  %s" % (cfg.decisions or "off"))
    print("  events out: %s" % (cfg.events_out or "off"))
    print("  sources:    %d access log(s), %d event file(s)" % (len(cfg.access_logs), len(cfg.event_files)))
    return EXIT_OK


def cmd_purge(args):
    cfg = _cfg(args)
    now = time.time()
    st = State(cfg.state)
    removed = st.clear() if args.all else st.purge(now, cfg.retention)
    st.save()
    print("state %s: removed %d value(s), %d account(s) left" % (cfg.state, removed, len(st.accounts)))
    if cfg.decisions and os.path.exists(cfg.decisions):
        with open(cfg.decisions, encoding="utf-8") as f:
            d = json.load(f)
        dropped = 0
        for t in output.TABLES.values():
            tab = d.get(t) or {}
            for k in [k for k, v in tab.items() if v.get("until", 0) <= now or args.all]:
                del tab[k]
                dropped += 1
        output.write_decisions(cfg.decisions, d)
        print("decisions %s: removed %d entr%s" % (cfg.decisions, dropped, "y" if dropped == 1 else "ies"))
    return EXIT_OK


def cmd_hash(args):
    cfg = _cfg(args)
    print(_hasher(cfg, create=False).h(args.purpose, args.value))
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "guard_command", None)
    handlers = {"init": cmd_init, "analyse": cmd_analyse, "analyze": cmd_analyse, "watch": cmd_watch,
                "explain": cmd_explain, "status": cmd_status, "purge": cmd_purge, "hash": cmd_hash}
    if cmd not in handlers:
        parser.print_help()
        return EXIT_ERROR
    return handlers[cmd](args)
