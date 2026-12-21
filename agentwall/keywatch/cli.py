# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall keywatch': scan, usage, logs, rules, digest.

scan and logs are local and offline. usage reads exported files, and asks
the providers' admin usage APIs only with --poll and a configured admin
key. scan --verify-own asks a provider about a key only when its digest is
listed as your own in [own] keys. Nothing here prints, logs or stores a key.
"""

import getpass
import os
import sys

from ..report import C
from . import output, usage
from .config import LEVELS, Config
from .detectors import Detector, Signatures, digest
from .logs import LogWatch, follow
from .scan import Scanner, Stats

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
DEFAULT_CONFIG = "/etc/agentwall/keywatch.ini"


def add_parser(sub):
    p = sub.add_parser("keywatch", help="leaked AI provider keys, and usage and spend alarms for your own",
                       description="Finds AI provider keys in files, git history, container image tars and "
                                   "logs (redacted, offline), and raises usage and spend alarms from exported "
                                   "usage files or the providers' admin usage APIs.")
    ps = p.add_subparsers(dest="keywatch_command", metavar="SUBCOMMAND")

    def common(x):
        x.add_argument("-c", "--config", metavar="FILE",
                       help="keywatch.ini (default: $AGENTWALL_KEYWATCH_CONFIG, then %s if present)" % DEFAULT_CONFIG)
        x.add_argument("--signatures", metavar="FILE", help="override [keywatch] signatures")
        x.add_argument("--no-color", action="store_true")

    def report(x, sarif=False):
        fmt = x.add_mutually_exclusive_group()
        fmt.add_argument("--json", action="store_true", help="JSON output")
        if sarif:
            fmt.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 output, for code scanning in CI")
        x.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
        x.add_argument("--emit", metavar="FILE", help="append keywatch-* events (JSON lines); default: "
                                                      "[keywatch] events_out")
        x.add_argument("--fail-on", choices=LEVELS, help="exit 1 at this level or above (default: [keywatch] "
                                                         "fail_on, medium)")
        x.add_argument("--no-alert", action="store_true", help="do not send [alerts] messages")
        x.add_argument("-v", "--verbose", action="store_true", help="also low findings and the redacted lines")

    s = ps.add_parser("scan", help="find AI provider keys in files, directories, git history and image tars",
                      description="Local and offline. Prints only redacted keys (prefix, last four characters, "
                                  "SHA-256 digest).")
    common(s)
    report(s, sarif=True)
    s.add_argument("paths", nargs="*", metavar="PATH",
                   help="files, directories, image or archive tars, logs (.gz allowed), '-' for stdin")
    s.add_argument("--git", action="store_true", help="also scan the git history (git log -p --all) of each PATH")
    s.add_argument("--git-since", metavar="DATE", help="only history since DATE (passed to git log --since)")
    s.add_argument("--staged", action="store_true", help="scan only the staged changes of the repository at PATH "
                                                         "(default .), for a pre-commit hook")
    s.add_argument("--baseline", metavar="FILE", help="accepted findings (default: [keywatch] baseline)")
    s.add_argument("--update-baseline", action="store_true",
                   help="write every current finding into the baseline as accepted, then exit 0")
    s.add_argument("--exclude", metavar="GLOB", action="append", default=[], help="skip paths matching, repeatable")
    s.add_argument("--verify-own", action="store_true",
                   help="ask the provider whether keys listed in [own] keys still work (network; see the docs)")
    s.add_argument("--demo", action="store_true", help="also accept the AWFAKE- demo keys of examples/ and tests")

    u = ps.add_parser("usage", help="usage and spend alarms from exported files or the admin usage APIs")
    common(u)
    report(u)
    u.add_argument("--import", dest="imports", metavar="FILE", action="append", default=[],
                   help="exported usage or cost file (CSV, or saved API JSON), repeatable")
    u.add_argument("--provider", choices=("openai", "anthropic", "google"), help="provider of the --import files "
                                                                                 "(default: guessed)")
    u.add_argument("--poll", action="store_true", help="read the admin usage and cost APIs (needs an admin key in "
                                                       "the environment or a file, see the docs)")
    u.add_argument("--state", metavar="FILE", help="sqlite state (default: [keywatch] state)")
    u.add_argument("--as-of", metavar="DATE", help="evaluate as if today were DATE (YYYY-MM-DD, UTC)")
    u.add_argument("--repeat-alerts", action="store_true", help="alert again for alarms already alerted")

    lg = ps.add_parser("logs", help="AI keys in access logs and agentwall event files")
    common(lg)
    report(lg)
    lg.add_argument("logs", nargs="+", metavar="LOG", help="access logs or event files (.gz allowed, '-' for stdin)")
    lg.add_argument("--follow", action="store_true", help="keep reading new lines (like tail -F)")
    lg.add_argument("--interval", type=float, default=2.0, metavar="SEC")
    lg.add_argument("--demo", action="store_true")

    r = ps.add_parser("rules", help="list the key detectors")
    common(r)

    d = ps.add_parser("digest", help="digest of a key for [own] keys; reads the key from stdin without echo")
    d.add_argument("--no-color", action="store_true")
    return p


def _cfg(args):
    path = getattr(args, "config", None) or os.environ.get("AGENTWALL_KEYWATCH_CONFIG") or \
        (DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG) else None)
    cfg = Config(path)
    if getattr(args, "signatures", None):
        cfg.signatures_path = args.signatures
    return cfg


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _finish(args, cfg, findings, stats, notes, title, sigs=None, state=None):
    emit = getattr(args, "emit", None) or cfg.events_out
    if emit and findings:
        stats["events written"] = output.write_events(findings, emit, cfg.hostname)
    notif = output.notifier(cfg, args)
    if notif is not None:
        skip = None
        if state is not None and not getattr(args, "repeat_alerts", False):
            skip = state.alerted
        sent = output.alert(findings, notif, cfg.alert_level, cfg.hostname, skip)
        stats["alerts queued"] = len(sent)
        notif.close(wait=10.0)
        if state is not None and sent:
            state.mark_alerted(sent)
    shown = findings if args.verbose or args.json or getattr(args, "sarif", False) else \
        [f for f in findings if f["level"] != "low"]
    if len(shown) < len(findings):
        hidden = len(findings) - len(shown)
        notes = list(notes) + ["%d low finding(s) hidden; --verbose or --json shows them" % hidden]
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        _color(args, out)
        if getattr(args, "sarif", False):
            output.render_json(output.sarif(shown, sigs), out)
        elif args.json:
            output.render_json(output.result_dict(shown, stats, notes, title), out)
        else:
            output.render_terminal(output.result_dict(shown, stats, notes, title), out, args.verbose)
    finally:
        if args.output:
            out.close()
    return EXIT_ALERT if cfg.failing(findings, args.fail_on) else EXIT_OK


def cmd_scan(args):
    cfg = _cfg(args)
    sigs = Signatures(cfg.signatures_path)
    det = Detector(sigs, demo=args.demo)
    notes = []
    hook = verifier = None
    if args.verify_own:
        if not cfg.own:
            raise ValueError("--verify-own needs [own] keys in keywatch.ini (digests from 'agentwall keywatch digest')")
        from .verify import Verifier
        verifier = hook = Verifier(cfg.own, timeout=cfg.verify_timeout)
    stats = Stats()
    sc = Scanner(det, hook, cfg.max_bytes, cfg.exclude + args.exclude, stats)
    hits = []
    if args.staged:
        for repo in args.paths or ["."]:
            hits.extend(sc.git_staged(repo))
    else:
        if not args.paths:
            raise ValueError("no PATH given (use '-' for stdin)")
        for p in args.paths:
            hits.extend(sc.path(p))
            if args.git:
                if not os.path.isdir(p):
                    raise ValueError("--git: %s is not a directory" % p)
                hits.extend(sc.git_history(p, since=args.git_since))
    findings = []
    allowed = 0
    for f in hits:
        if f.pop("allowed", False):
            allowed += 1
            continue
        findings.append(output.leak_finding(f))
    # the same key in the same place is one finding (a key in several commits shows once per file)
    uniq = {}
    for f in findings:
        k = (f["key"], f.get("source"), f.get("line") if f.get("source") != "git" else None)
        if k not in uniq:
            uniq[k] = f
        else:
            uniq[k]["occurrences"] = uniq[k].get("occurrences", 1) + 1
    findings = list(uniq.values())
    if allowed:
        stats["allowed inline"] = allowed
    baseline = args.baseline or cfg.baseline
    if args.update_baseline:
        if not baseline:
            raise ValueError("--update-baseline needs --baseline FILE or [keywatch] baseline")
        n = output.write_baseline(baseline, findings)
        print("baseline %s: %d accepted finding(s)" % (baseline, n))
        return EXIT_OK
    if baseline:
        accepted = output.load_baseline(baseline)
        before = len(findings)
        findings = [f for f in findings if f["key"] not in accepted]
        if before - len(findings):
            stats["accepted in baseline"] = before - len(findings)
    if verifier is not None:
        stats["verification requests"] = verifier.requests
        notes.append("--verify-own sent %d request(s) to providers, only for keys listed in [own] keys"
                     % verifier.requests)
    stats["findings"] = len(findings)
    findings.sort(key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f["level"]], f.get("path", ""), f.get("line") or 0))
    return _finish(args, cfg, findings, dict(stats), notes, "scan", sigs)


def cmd_usage(args):
    cfg = _cfg(args)
    sigs = Signatures(cfg.signatures_path)
    state = usage.State(args.state or cfg.state)
    notes = []
    stats = {}
    try:
        imports = list(args.imports) + cfg.imports
        for path in imports:
            rows = usage.load_file(path, sigs.columns, args.provider)
            stats["rows imported"] = stats.get("rows imported", 0) + state.add(rows)
        if args.poll:
            polled = 0
            poller = usage.Poller(cfg)
            for prov in ("openai", "anthropic"):
                key = cfg.admin_key(prov)
                if not key:
                    continue
                polled += 1
                try:
                    rows = getattr(poller, prov)(key)
                except ValueError as e:
                    notes.append("%s usage API: %s" % (prov, e))
                    stats["poll errors"] = stats.get("poll errors", 0) + 1
                    continue
                stats["rows from %s API" % prov] = state.add(rows)
            if not polled:
                raise ValueError("--poll: no admin key found (set OPENAI_ADMIN_KEY or ANTHROPIC_ADMIN_KEY, or "
                                 "admin_key_env / admin_key_file in [openai] or [anthropic])")
            stats["API requests"] = poller.requests
        today = args.as_of or usage.today_utc()
        if usage.parse_time(today) is None:
            raise ValueError("--as-of: use YYYY-MM-DD")
        state.prune(max(cfg.days, cfg.spike_days) + cfg.lookback_days + 62, today)
        rows = state.rows()
        stats["rows in state"] = len(rows)
        if not rows:
            notes.append("no usage data yet: give --import FILE or --poll")
        findings = usage.alarms(rows, cfg, today)
        stats["evaluated"] = "%s and %d day(s) before" % (today, max(0, cfg.lookback_days - 1))
        rc = _finish(args, cfg, findings, stats, notes, "usage", state=state)
    finally:
        state.close()
    if stats.get("poll errors") and rc == EXIT_OK:
        return EXIT_ERROR
    return rc


def cmd_logs(args):
    cfg = _cfg(args)
    sigs = Signatures(cfg.signatures_path)
    det = Detector(sigs, demo=args.demo)
    w = LogWatch(det)
    if args.follow:
        notif = output.notifier(cfg, args)
        emit = args.emit or cfg.events_out

        def on_new(new):
            fs = [output.leak_finding(f, "key-in-log") for f in new]
            if emit:
                output.write_events(fs, emit, cfg.hostname)
            if notif is not None:
                output.alert(fs, notif, cfg.alert_level, cfg.hostname)
            for f in fs:
                sys.stdout.write("%s %s\n" % (f["level"], output._headline(f)))
            sys.stdout.flush()
        try:
            follow(w, args.logs, on_new, args.interval)
        except KeyboardInterrupt:
            pass
        finally:
            if notif is not None:
                notif.close(wait=5.0)
        return EXIT_OK
    for p in args.logs:
        w.file(p)
    findings = []
    allowed = 0
    for f in w.findings():
        if f.pop("allowed", False):
            allowed += 1
            continue
        findings.append(output.leak_finding(f, "key-in-log"))
    stats = {"lines": w.lines, "findings": len(findings)}
    if allowed:
        stats["allowed inline"] = allowed
    return _finish(args, cfg, findings, stats, [], "logs", sigs)


def cmd_rules(args):
    cfg = _cfg(args)
    sigs = Signatures(cfg.signatures_path)
    print("%-24s %-14s %-7s %-10s %s" % ("rule", "provider", "level", "context", "what"))
    for r in sigs.rules:
        ctx = "needed" if r.context and r.no_context is None else ("raises" if r.context else "-")
        print("%-24s %-14s %-7s %-10s %s" % (r.name, r.provider, r.level, ctx, r.what))
    return EXIT_OK


def cmd_digest(args):
    if sys.stdin.isatty():
        keys = [getpass.getpass("key (not echoed): ")]
    else:
        keys = [line.strip() for line in sys.stdin if line.strip()]
    if not keys or not keys[0]:
        raise ValueError("no key on stdin")
    for k in keys:
        print(digest(k))
    return EXIT_OK


def run(args, parser):
    fn = {"scan": cmd_scan, "usage": cmd_usage, "logs": cmd_logs, "rules": cmd_rules,
          "digest": cmd_digest}.get(getattr(args, "keywatch_command", None))
    if fn is None:
        parser.print_help()
        return EXIT_ERROR
    return fn(args)
