# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall host': honey, rules, enum, agents, configs, scan.

Everything here reads and reports. The only writes are agentwall's own
files (manifest, baseline, events), planted honeytokens and an auditd rules
file, and those two need --apply.
"""

import os
import sys
import time

from .. import logparse
from ..report import C
from . import agents, audit, configs, honey, output, recon, rules
from .config import LEVELS, Config

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
DEFAULT_CONFIG = "/etc/agentwall/host.ini"


def add_parser(sub):
    p = sub.add_parser("host", help="honeytokens, shell enumeration and AI agents on servers (report only)",
                       description="Server-side detection: honeytoken files watched with auditd or inotify, "
                                   "bursts of recon commands on a shell, AI CLIs started with approvals off or by "
                                   "unexpected parents, AI API egress, and changes to agent and MCP configs. "
                                   "It reports; it never stops a process or changes the system.")
    ps = p.add_subparsers(dest="host_command", metavar="SUBCOMMAND")

    def common(x):
        x.add_argument("-c", "--config", metavar="FILE",
                       help="host.ini (default: $AGENTWALL_HOST_CONFIG, then %s if present)" % DEFAULT_CONFIG)
        x.add_argument("--signatures", metavar="FILE", help="override [host] signatures")
        x.add_argument("--no-color", action="store_true")

    def report(x):
        x.add_argument("--json", action="store_true")
        x.add_argument("-o", "--output", metavar="FILE")
        x.add_argument("--emit", metavar="FILE", help="append host-* events (JSON lines); default: [host] events_out")
        x.add_argument("--fail-on", choices=LEVELS, help="exit 1 at this level or above (default: [host] fail_on, "
                                                         "medium)")
        x.add_argument("--no-alert", action="store_true", help="do not send [alerts] messages")
        x.add_argument("-v", "--verbose", action="store_true")

    def times(x):
        x.add_argument("--since", help="ignore input before this time (2026-12-01, 24h, 7d)")
        x.add_argument("--until", help="ignore input from this time on")

    def audit_in(x):
        x.add_argument("--audit-log", metavar="FILE", action="append",
                       help="audit log (.gz, '-' for stdin), repeatable; default: [sources] audit_logs, then "
                            "/var/log/audit/audit.log*")

    def manifest(x):
        x.add_argument("--manifest", metavar="FILE", help="override [host] manifest")

    def dirs(x):
        x.add_argument("--home", metavar="DIR", action="append", help="home directory to look in, repeatable "
                                                                      "(default: [sources] homes, then /etc/passwd)")
        x.add_argument("--project", metavar="DIR", action="append", help="project directory, repeatable")
        x.add_argument("--root", metavar="DIR", help="prefix for absolute config paths (tests, mounted images)")
        x.add_argument("--passwd", metavar="FILE", help="passwd file for user names (default: /etc/passwd)")

    h = ps.add_parser("honey", help="plant, remove, check and watch honeytoken files")
    hs = h.add_subparsers(dest="honey_command", metavar="ACTION")
    hl = hs.add_parser("list", help="the decoys that can be planted")
    common(hl)
    hp = hs.add_parser("plant", help="plan (or with --apply create) decoy files in the directories named")
    common(hp)
    manifest(hp)
    hp.add_argument("dirs", nargs="*", metavar="DIR", help="directories to plant in (default: [honey] dirs)")
    hp.add_argument("--only", metavar="NAMES", help="comma-separated decoys (default: [honey] only, or all)")
    hp.add_argument("--style", choices=("placeholder", "canary"), help="values inside (default: [honey] style)")
    hp.add_argument("--apply", action="store_true", help="create the files (without it: only the plan)")
    hr = hs.add_parser("remove", help="plan (or with --apply delete) the files planting created")
    common(hr)
    manifest(hr)
    hr.add_argument("dirs", nargs="*", metavar="DIR", help="only below these directories")
    hr.add_argument("--apply", action="store_true")
    hc = hs.add_parser("check", help="reads, changes and removals of planted files (audit log and stat)")
    common(hc)
    manifest(hc)
    audit_in(hc)
    times(hc)
    report(hc)
    hc.add_argument("--no-stat", action="store_true", help="skip the access-time check")
    hc.add_argument("--ack", action="store_true", help="after reporting, take the current access times as normal")
    hw = hs.add_parser("watch", help="follow the planted files with inotify (or stat polling)")
    common(hw)
    manifest(hw)
    hw.add_argument("--mode", choices=("auto", "inotify", "poll"), default="auto")
    hw.add_argument("--interval", type=float, default=5.0, metavar="SEC", help="poll interval (default 5)")
    hw.add_argument("--quiet", type=float, default=60.0, metavar="SEC",
                    help="report a file at most once per SEC (default 60)")
    hw.add_argument("--once", action="store_true", help="one pass, then exit (poll mode)")
    hw.add_argument("--emit", metavar="FILE")
    hw.add_argument("--no-alert", action="store_true")
    hw.add_argument("-q", "--quiet-output", action="store_true")

    r = ps.add_parser("rules", help="auditd rules for honeytokens, agent configs and executions")
    common(r)
    manifest(r)
    dirs(r)
    r.add_argument("--exec", dest="exec_scope", choices=rules.EXEC_SCOPES, default="login",
                   help="execve auditing: none, login (sessions with a login uid, the default) or all (noisy)")
    r.add_argument("--exec-uid", metavar="UID", action="append", default=[],
                   help="also audit every exec of this uid (www-data is 33 on Debian), repeatable")
    r.add_argument("--no-configs", action="store_true", help="no watches on agent configs")
    r.add_argument("-o", "--output", metavar="FILE", help="write the rules here (needs --apply)")
    r.add_argument("--apply", action="store_true")
    r.add_argument("--allow-etc-audit", action="store_true", help="allow -o under /etc/audit")

    e = ps.add_parser("enum", help="bursts of recon commands from auditd, shell history or process accounting")
    common(e)
    audit_in(e)
    times(e)
    report(e)
    e.add_argument("--history", metavar="FILE", action="append", help="shell history with timestamps, repeatable")
    e.add_argument("--pacct", metavar="FILE", action="append", help="process accounting file (acct v3), repeatable")
    e.add_argument("--passwd", metavar="FILE")

    a = ps.add_parser("agents", help="AI CLIs with approvals off or unexpected parents, AI API egress")
    common(a)
    audit_in(a)
    times(a)
    report(a)
    a.add_argument("--proc", metavar="DIR", help="proc tree (default: [sources] proc, then /proc on Linux)")
    a.add_argument("--no-proc", action="store_true", help="do not read /proc")
    a.add_argument("--dns-log", metavar="FILE", action="append", help="DNS query log, repeatable")
    a.add_argument("--ss", metavar="FILE", action="append", help="saved 'ss -tnp' output ('-' for stdin)")
    a.add_argument("--passwd", metavar="FILE")
    a.add_argument("--resolve", action="store_true", help="look up the AI API hosts to match connections "
                                                          "(network lookups)")
    a.add_argument("--year", type=int, help="year for syslog lines without one")

    c = ps.add_parser("configs", help="baseline and changes of agent and MCP configs")
    cs = c.add_subparsers(dest="configs_command", metavar="ACTION")
    cb = cs.add_parser("baseline", help="record the current configs (replaces the baseline)")
    common(cb)
    dirs(cb)
    cb.add_argument("--baseline", metavar="FILE", help="override [host] baseline")
    cb.add_argument("--json", action="store_true")
    cc = cs.add_parser("check", help="what changed since the baseline")
    common(cc)
    dirs(cc)
    report(cc)
    cc.add_argument("--baseline", metavar="FILE")
    cc.add_argument("--update", action="store_true", help="accept the current state as the new baseline")

    s = ps.add_parser("scan", help="every check that has its inputs, for cron")
    common(s)
    manifest(s)
    audit_in(s)
    dirs(s)
    times(s)
    report(s)
    s.add_argument("--proc", metavar="DIR")
    s.add_argument("--no-proc", action="store_true")
    s.add_argument("--dns-log", metavar="FILE", action="append")
    s.add_argument("--ss", metavar="FILE", action="append")
    s.add_argument("--history", metavar="FILE", action="append")
    s.add_argument("--pacct", metavar="FILE", action="append")
    s.add_argument("--baseline", metavar="FILE")
    s.add_argument("--resolve", action="store_true")
    s.add_argument("--year", type=int)
    s.add_argument("--no-stat", action="store_true")
    return p


# --- helpers ---------------------------------------------------------------

def _cfg(args):
    path = args.config or os.environ.get("AGENTWALL_HOST_CONFIG") or \
        (DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG) else None)
    cfg = Config(path)
    if getattr(args, "signatures", None):
        cfg.signatures_path = args.signatures
    if getattr(args, "manifest", None):
        cfg.manifest = os.path.expanduser(args.manifest)
    if getattr(args, "baseline", None):
        cfg.baseline = os.path.expanduser(args.baseline)
    return cfg


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _times(args):
    s = logparse.parse_time_arg(args.since) if getattr(args, "since", None) else None
    u = logparse.parse_time_arg(args.until) if getattr(args, "until", None) else None
    return (s.timestamp() if s else None), (u.timestamp() if u else None)


def _audit_logs(args, cfg, notes):
    logs = getattr(args, "audit_log", None) or cfg.audit_logs
    if logs:
        return logs
    logs = audit.default_logs()
    if not logs:
        notes.append("no audit log given and none at /var/log/audit/audit.log")
    return logs


def _audit_events(args, cfg, stats, notes):
    logs = _audit_logs(args, cfg, notes)
    if not logs:
        return []
    since, until = _times(args)
    st = {}
    evs = list(audit.read(logs, since, until, st))
    stats["audit records"] = st.get("records", 0)
    stats["audit events"] = len(evs)
    if st.get("bad"):
        stats["audit lines not understood"] = st["bad"]
    return evs


def _users(args, cfg):
    path = getattr(args, "passwd", None) or cfg.passwd or ("/etc/passwd" if os.path.exists("/etc/passwd") else "")
    return agents.read_passwd(path)


def _proc_root(args, cfg):
    if getattr(args, "no_proc", False):
        return None
    root = getattr(args, "proc", None) or cfg.proc
    if root:
        return root
    return "/proc" if sys.platform.startswith("linux") and os.path.isdir("/proc/self") else None


def _homes(args, cfg):
    if getattr(args, "home", None):
        return [os.path.abspath(os.path.expanduser(h)) for h in args.home]
    if cfg.homes:
        return cfg.homes
    return configs.default_homes(getattr(args, "passwd", None) or cfg.passwd or "/etc/passwd")


def _projects(args, cfg):
    return [os.path.abspath(os.path.expanduser(p)) for p in (getattr(args, "project", None) or [])] or cfg.projects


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
                           smtp_password=os.environ.get("AGENTWALL_SMTP_PASSWORD", ""), on=("host",),
                           min_interval=cfg.num(a, "min_interval", 300), max_per_hour=int(cfg.num(a, "max_per_hour",
                                                                                                   20, int)))


def _finish(args, cfg, findings, stats, notes):
    """Events, alerts, the report and the exit code: the same for every check."""
    emit = getattr(args, "emit", None) or cfg.events_out
    if emit:
        n = output.write_events(findings, emit, cfg.hostname)
        stats["events written"] = n
    notifier = _notifier(cfg, args)
    if notifier is not None:
        stats["alerts queued"] = output.alert(findings, notifier, cfg.alert_level, cfg.hostname)
        notifier.close(wait=10.0)
    shown = findings if args.verbose or args.json else [f for f in findings if f["level"] != "low"]
    if len(shown) < len(findings):
        notes = list(notes) + ["%d low finding(s) hidden; --verbose or --json shows them" % (len(findings) - len(shown))]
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


# --- honey -----------------------------------------------------------------

def cmd_honey_list(args):
    for name, (rel, what) in honey.CATALOGUE.items():
        print("%-16s %-28s %s" % (name, rel, what))
    return EXIT_OK


def cmd_honey_plant(args):
    cfg = _cfg(args)
    dirs = args.dirs or cfg.honey_dirs
    if not dirs:
        raise ValueError("name the directories to plant in (DIR ... or [honey] dirs); nothing is chosen for you")
    names = [n.strip() for n in args.only.split(",")] if args.only else (cfg.honey_only or None)
    m = honey.Manifest(cfg.manifest)
    items = honey.plan(dirs, names, m)
    style = args.style or cfg.style
    if args.apply:
        material = honey.Material(style, cfg.canary_secret, cfg.canary_registry)
        honey.apply(items, material, m, cfg.age)
    for it in items:
        verb = it["action"] if args.apply else {"create": "would create"}.get(it["action"], it["action"])
        extra = (" (new directories: %s)" % ", ".join(it["mkdirs"])) if it.get("mkdirs") and \
            it["action"] in ("create", "created") else ""
        print("%-13s %-16s %s%s%s" % (verb, it["name"], it["path"], extra,
                                     (" - " + it["reason"]) if it.get("reason") else ""))
        if it.get("caution") and it["action"] in ("create", "created"):
            print("%-13s %-16s caution: %s" % ("", "", it["caution"]))
    made = [i for i in items if i["action"] == "created"]
    if not args.apply:
        print("\nPlan only (style %s). Run again with --apply to create the files. Nothing existing is ever "
              "overwritten." % style)
    else:
        print("\n%d file(s) planted, manifest %s" % (len(made), m.path))
        if made:
            print("Next: 'agentwall host rules -o agentwall.rules --apply' and install it, or run "
                  "'agentwall host honey watch'. Keep these paths out of backups, indexers and antivirus scans, "
                  "or allowlist them there: their reads count as alerts.")
    return EXIT_ERROR if any(i["action"] in ("refuse", "failed") for i in items) else EXIT_OK


def cmd_honey_remove(args):
    cfg = _cfg(args)
    m = honey.Manifest(cfg.manifest)
    res = honey.remove(m, args.apply, args.dirs)
    if not res:
        print("nothing planted in %s" % m.path)
        return EXIT_OK
    for r in res:
        verb = r["action"] if args.apply else {"delete": "would delete", "forget": "would forget"}.get(r["action"],
                                                                                                       r["action"])
        print("%-13s %-16s %s%s" % (verb, r["name"], r["path"], (" - " + r["reason"]) if r["reason"] else ""))
    if not args.apply:
        print("\nPlan only. Run again with --apply. Checking the content reads each file: if the auditd rules are "
              "still loaded, remove them first or expect one honeytoken event per file from this command.")
    return EXIT_OK


def cmd_honey_check(args):
    cfg = _cfg(args)
    m = honey.Manifest(cfg.manifest)
    stats, notes = {"planted": len(m.active())}, []
    if not m.active():
        notes.append("nothing planted in %s ('agentwall host honey plant')" % m.path)
    evs = _audit_events(args, cfg, stats, notes)
    hits = honey.audit_hits(evs, m)
    st = [] if args.no_stat else honey.stat_changes(m)
    if hits:
        st = [s for s in st if not (s["change"] == "read" and any(h["path"] == s["path"] for h in hits))]
    findings = output.honey_findings(hits, st, (), cfg)
    if args.ack:
        stats["access times acknowledged"] = honey.ack(m)
    return _finish(args, cfg, findings, stats, notes)


def cmd_honey_watch(args):
    cfg = _cfg(args)
    m = honey.Manifest(cfg.manifest)
    if not m.active():
        raise ValueError("nothing planted in %s ('agentwall host honey plant')" % m.path)
    mode = "poll" if args.once else args.mode
    w = honey.Watcher(m, mode=mode, quiet=args.quiet)
    emit = args.emit or cfg.events_out
    from .. import events as evmod
    writer = evmod.EventWriter(emit) if emit else None
    notifier = _notifier(cfg, args)
    log = (lambda s: None) if args.quiet_output else (lambda s: sys.stderr.write(s + "\n"))
    log("agentwall host honey watch: %d file(s), mode %s" % (len(m.active()), w.mode))
    found = 0
    try:
        while True:
            hits = w.step(timeout=args.interval)
            fs = output.honey_findings((), (), hits, cfg)
            for f in fs:
                found += 1
                log("%s %s %s (%s)" % (f["level"], f["change"], f["path"], f["how"]))
                if writer is not None:
                    writer.write(output.to_event(f, cfg.hostname))
            if fs and notifier is not None:
                output.alert(fs, notifier, cfg.alert_level, cfg.hostname)
            if args.once:
                break
            if w.mode == "poll":
                time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    finally:
        w.close()
        if writer is not None:
            writer.close()
        if notifier is not None:
            notifier.close()
    return EXIT_ALERT if found else EXIT_OK


# --- rules -----------------------------------------------------------------

def cmd_rules(args):
    cfg = _cfg(args)
    honey_paths = [e["path"] for e in honey.Manifest(cfg.manifest).active()] if os.path.exists(cfg.manifest) else []
    cfg_paths = []
    if not args.no_configs:
        sigs = cfg.signatures()
        cfg_paths = [p for _n, p in configs.discover(sigs, _homes(args, cfg), _projects(args, cfg), args.root or "",
                                                     cfg.ignore_paths)]
    text = rules.build(honey_paths, cfg_paths, args.exec_scope, args.exec_uid)
    if args.output and args.apply:
        rules.check_target(args.output, args.allow_etc_audit)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        sys.stderr.write("wrote %s (%d honeytoken, %d config watches). Load it with:\n  sudo install -m 0640 %s "
                         "/etc/audit/rules.d/50-agentwall.rules && sudo augenrules --load\n"
                         % (args.output, len(honey_paths), len(cfg_paths), args.output))
        return EXIT_OK
    if args.output:
        rules.check_target(args.output, args.allow_etc_audit)
        sys.stderr.write("plan only: would write %s; run again with --apply\n" % args.output)
    sys.stdout.write(text)
    return EXIT_OK


# --- enum, agents, configs, scan -----------------------------------------

def _enum(args, cfg, sigs, evs, stats, notes):
    execs = recon.from_audit(evs)
    since, until = _times(args)
    for p in getattr(args, "history", None) or cfg.history:
        execs += [e for e in recon.from_history(p, stats) if (since is None or e.ts >= since) and
                  (until is None or e.ts < until)]
    for p in getattr(args, "pacct", None) or cfg.pacct:
        execs += [e for e in recon.from_pacct(p, stats) if (since is None or e.ts >= since) and
                  (until is None or e.ts < until)]
    notes.extend(stats.pop("notes", []))
    users = _users(args, cfg)
    for e in execs:
        if e.user.isdigit():
            e.user = users.get(e.user, e.user)
    stats["commands"] = len(execs)
    return recon.analyse(execs, cfg, sigs)


def cmd_enum(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    stats, notes = {}, []
    evs = _audit_events(args, cfg, stats, notes)
    findings = _enum(args, cfg, sigs, evs, stats, notes)
    if not stats["commands"]:
        notes.append("no executed commands in the input: auditd needs execve rules ('agentwall host rules')")
    return _finish(args, cfg, findings, stats, notes)


def _agents(args, cfg, sigs, evs, stats, notes):
    findings = []
    users = _users(args, cfg)
    root = _proc_root(args, cfg)
    procs = {}
    if root:
        procs = agents.scan_proc(root, users)
        stats["processes"] = len(procs)
        findings += agents.exec_from_proc(procs, sigs, cfg)
    findings += agents.exec_from_audit(evs, sigs, cfg, users)
    resolved = {}
    queries = []
    year = getattr(args, "year", None) or cfg.year
    since, until = _times(args)
    for p in getattr(args, "dns_log", None) or cfg.dns_logs:
        with open(p, encoding="utf-8", errors="replace") as f:
            queries += [q for q in agents.dns_queries(f, sigs, year, resolved)
                        if q[0] is None or ((since is None or q[0] >= since) and (until is None or q[0] < until))]
    if queries:
        stats["AI API DNS queries"] = len(queries)
    findings += agents.egress_from_dns(queries, cfg)
    if getattr(args, "resolve", False) or cfg.egress_resolve:
        resolved.update(agents.resolve_endpoints(sigs))
    if root:
        conns = agents.proc_net_tcp(root)
        stats["tcp connections"] = len(conns)
        findings += agents.egress_from_sockets(conns, cfg, sigs, resolved, procs, agents.socket_owners(root), "proc",
                                               users)
    for p in getattr(args, "ss", None) or cfg.ss:
        lines = sys.stdin.readlines() if p == "-" else open(p, encoding="utf-8", errors="replace").readlines()
        findings += agents.egress_from_sockets(agents.ss_connections(lines), cfg, sigs, resolved, procs, None, "ss",
                                               users)
    if root is None and not evs:
        notes.append("no /proc and no audit events: exec detection had no input")
    return findings


def cmd_agents(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    stats, notes = {}, []
    evs = _audit_events(args, cfg, stats, notes)
    findings = _agents(args, cfg, sigs, evs, stats, notes)
    findings.sort(key=lambda f: -f["score"])
    return _finish(args, cfg, findings, stats, notes)


def _snapshot(args, cfg, sigs):
    files = configs.discover(sigs, _homes(args, cfg), _projects(args, cfg), getattr(args, "root", None) or "",
                             cfg.ignore_paths)
    return configs.snapshot(files, sigs, cfg.ignore_keys)


def cmd_configs_baseline(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    snap = _snapshot(args, cfg, sigs)
    prev = configs.load_baseline(cfg.baseline) if os.path.exists(cfg.baseline) else None
    configs.save_baseline(cfg.baseline, snap, prev)
    inv = configs.inventory(snap, sigs)
    if args.json:
        output.render_json({"baseline": cfg.baseline, "files": inv}, sys.stdout)
        return EXIT_OK
    print("baseline %s: %d config file(s)" % (cfg.baseline, len(snap)))
    for i in inv:
        print("  %s (%s): %d MCP server(s), %d command key(s)%s" % (
            i["path"], i["config"], len(i["servers"]), i["commands"], (" - " + i["error"]) if i["error"] else ""))
        for s in i["servers"]:
            print("      server %s" % s)
        for r in i["risky"]:
            print("      %s" % r)
    return EXIT_OK


def _configs(args, cfg, sigs, stats, notes):
    if not os.path.exists(cfg.baseline):
        notes.append("no baseline at %s ('agentwall host configs baseline')" % cfg.baseline)
        return []
    base = configs.load_baseline(cfg.baseline)
    snap = _snapshot(args, cfg, sigs)
    stats["config files"] = len(snap)
    findings = configs.compare(base.get("files", {}), snap, sigs, cfg)
    if getattr(args, "update", False):
        configs.save_baseline(cfg.baseline, snap, base)
        notes.append("baseline updated")
    return findings


def cmd_configs_check(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    stats, notes = {}, []
    findings = _configs(args, cfg, sigs, stats, notes)
    return _finish(args, cfg, findings, stats, notes)


def cmd_scan(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    stats, notes = {}, []
    evs = _audit_events(args, cfg, stats, notes)
    findings = []
    if os.path.exists(cfg.manifest):
        m = honey.Manifest(cfg.manifest)
        hits = honey.audit_hits(evs, m)
        st = [] if args.no_stat else honey.stat_changes(m)
        st = [s for s in st if not (s["change"] == "read" and any(h["path"] == s["path"] for h in hits))]
        findings += output.honey_findings(hits, st, (), cfg)
        stats["planted"] = len(m.active())
    else:
        notes.append("no honeytokens planted")
    findings += _enum(args, cfg, sigs, evs, stats, notes)
    findings += _agents(args, cfg, sigs, evs, stats, notes)
    findings += _configs(args, cfg, sigs, stats, notes)
    findings.sort(key=lambda f: (output.ORDER.index(f["kind"]), -f["score"]))
    return _finish(args, cfg, findings, stats, notes)


def run(args, parser):
    c = getattr(args, "host_command", None)
    if c == "honey":
        a = getattr(args, "honey_command", None)
        fn = {"list": cmd_honey_list, "plant": cmd_honey_plant, "remove": cmd_honey_remove,
              "check": cmd_honey_check, "watch": cmd_honey_watch}.get(a)
    elif c == "configs":
        fn = {"baseline": cmd_configs_baseline, "check": cmd_configs_check}.get(getattr(args, "configs_command", None))
    else:
        fn = {"rules": cmd_rules, "enum": cmd_enum, "agents": cmd_agents, "scan": cmd_scan}.get(c)
    if fn is None:
        parser.print_help()
        return EXIT_ERROR
    return fn(args)
