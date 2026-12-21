# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall policy' subcommands: check, build, simulate, diff."""

import json
import os
import sys
from collections import Counter

from . import behaviour, build, logparse, policy, report, signatures, simulate, targets, verify
from .report import C, _section, _table

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
ALL_TARGETS = list(targets.TARGETS)


def add_parser(sub):
    p = sub.add_parser("policy", help="check, build and simulate a policy file",
                       description="One policy file describes what each kind of client may do. "
                                   "check lints it, build compiles it for servers and firewalls, "
                                   "simulate replays access logs against it, diff compares two.")
    ps = p.add_subparsers(dest="policy_command", metavar="SUBCOMMAND")

    c = ps.add_parser("check", help="lint a policy file")
    c.add_argument("file", metavar="POLICY")
    c.add_argument("--signatures", metavar="FILE")
    c.add_argument("--json", action="store_true")
    c.add_argument("--no-color", action="store_true")

    b = ps.add_parser("build", help="compile a policy for one or more targets",
                      description="Compile a policy. Output goes to DIR/<target>/. The same inputs "
                                  "always give the same files.")
    b.add_argument("file", metavar="POLICY")
    b.add_argument("--target", "-t", default="all",
                   help="comma separated: %s, or all (default)" % ", ".join(ALL_TARGETS))
    b.add_argument("-o", "--output", metavar="DIR", default="agentwall-build",
                   help="output directory (default: agentwall-build)")
    b.add_argument("--diff", action="store_true",
                   help="show what would change in DIR and write nothing (exit 1 if anything would)")
    b.add_argument("--detect", metavar="REPORT", help="JSON from 'agentwall detect --json': spoofers and "
                                                      "high-score clients become address lists")
    b.add_argument("--cache-dir", metavar="DIR", help="range cache (default: ~/.cache/agentwall)")
    b.add_argument("--signatures", metavar="FILE")
    b.add_argument("--host", help="only match this Host (Traefik and Cloudflare rules)")
    b.add_argument("--traefik-service", metavar="NAME", help="service for allowed requests (default: app@docker)")
    b.add_argument("--traefik-entrypoint", metavar="NAME", action="append",
                   help="entry point, repeatable (default: websecure)")
    b.add_argument("--no-traefik-tls", action="store_true", help="routers without 'tls: {}'")
    b.add_argument("--nft-timeout", metavar="T", default="24h", help="deny set timeout (default: 24h)")
    b.add_argument("--nft-ports", metavar="PORTS", default="80, 443", help="ports to drop (default: 80, 443)")
    b.add_argument("--llms-txt", action="store_true", help="also write an llms.txt skeleton")
    b.add_argument("--sitemap", metavar="URL", help="Sitemap line for robots.txt")
    b.add_argument("--traps", metavar="CONFIG", help="trap server config (examples/traps.ini): route trap "
                                                      "paths, the maze, challenge and tarpit to it and "
                                                      "disallow the trap prefix in robots.txt")
    b.add_argument("--no-color", action="store_true")

    s = ps.add_parser("simulate", help="replay access logs against a policy",
                      description="Classify the logs as 'detect' does, decide every request with the "
                                  "policy and report what each action would do, especially to people.")
    s.add_argument("file", metavar="POLICY")
    s.add_argument("logs", nargs="*", metavar="LOG")
    _log_args(s)
    s.add_argument("--max-human-deny", default="0.1", metavar="PCT",
                   help="exit 1 when more than PCT percent of human-likely requests would be blocked "
                        "(default: 0.1)")
    s.add_argument("--json", action="store_true")
    s.add_argument("-o", "--output", metavar="FILE")
    s.add_argument("--top", type=int, default=10, metavar="N")
    s.add_argument("--no-color", action="store_true")

    d = ps.add_parser("diff", help="compare two policy files, optionally on logs",
                      description="Show rules added, removed, moved or changed. With logs, also show "
                                  "how the outcome of the same requests changes.")
    d.add_argument("old", metavar="OLD")
    d.add_argument("new", metavar="NEW")
    d.add_argument("logs", nargs="*", metavar="LOG")
    _log_args(d)
    d.add_argument("--json", action="store_true")
    d.add_argument("--top", type=int, default=10, metavar="N")
    d.add_argument("--no-color", action="store_true")
    return p


def _log_args(p):
    p.add_argument("--format", default="auto", choices=("auto",) + logparse.FORMATS)
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--cache-dir", metavar="DIR")
    p.add_argument("--signatures", metavar="FILE")
    p.add_argument("--behaviour", metavar="FILE")
    p.add_argument("--max-age", type=float, default=7, metavar="DAYS")
    p.add_argument("--events", metavar="FILE", action="append",
                   help="trap and canary event file, repeatable (raises the behaviour score of those clients)")


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def cmd_check(args):
    _color(args, sys.stdout)
    sigs = signatures.load(args.signatures)
    pol = policy.parse(_read(args.file), args.file, sigs)
    findings = policy.lint(pol)
    if args.json:
        json.dump({"policy": args.file, "findings": [f.as_dict() for f in findings]}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        colors = {"error": C.RED, "warning": C.YELLOW, "note": C.DIM}
        for f in findings:
            line = f.format(args.file)
            sys.stdout.write("%s%s%s\n" % (colors[f.level], line, C.NC))
        counts = Counter(f.level for f in findings)
        sys.stdout.write("%d rules, %d errors, %d warnings, %d notes\n"
                         % (len(pol.rules), counts["error"], counts["warning"], counts["note"]))
    levels = {f.level for f in findings}
    if "error" in levels:
        return EXIT_ERROR
    return EXIT_ALERT if "warning" in levels else EXIT_OK


def _targets(text):
    names = [t.strip() for t in text.split(",") if t.strip()]
    if not names or names == ["all"]:
        return ALL_TARGETS
    for n in names:
        if n not in targets.TARGETS:
            raise ValueError("unknown target %r (use %s or all)" % (n, ", ".join(ALL_TARGETS)))
    return names


def make_context(pol, sigs, args):
    cache = verify.RangeCache(args.cache_dir)
    flags, label = None, None
    if getattr(args, "detect", None):
        data = build.load_detect(args.detect)
        flags = build.flags_from_detect(data, pol)
        label = os.path.basename(args.detect)
    options = {
        "host": getattr(args, "host", None),
        "traefik_service": getattr(args, "traefik_service", None),
        "traefik_entrypoints": getattr(args, "traefik_entrypoint", None),
        "traefik_tls": not getattr(args, "no_traefik_tls", False),
        "nft_timeout": getattr(args, "nft_timeout", None),
        "nft_ports": getattr(args, "nft_ports", None),
        "llms_txt": getattr(args, "llms_txt", False),
        "sitemap": getattr(args, "sitemap", None),
    }
    if getattr(args, "traps", None):
        from .traps.routing import TrapRouting
        options["traps"] = TrapRouting.from_config(args.traps)
    return build.BuildContext(pol, sigs, cache, flags, label, options)


def cmd_build(args):
    _color(args, sys.stdout)
    sigs = signatures.load(args.signatures)
    pol = policy.load(args.file, sigs)
    names = _targets(args.target)
    ctx = make_context(pol, sigs, args)
    files = targets.build(ctx, names)
    files = {k.replace("/", os.sep): v for k, v in files.items()}
    for w in ctx.warnings:
        sys.stderr.write("agentwall: warning: %s\n" % w)
    if args.diff:
        d = build.diff_outputs(files, args.output)
        sys.stdout.write(d)
        if not d:
            sys.stdout.write("no changes in %s\n" % args.output)
        return EXIT_ALERT if d else EXIT_OK
    written = build.write_outputs(files, args.output)
    sys.stdout.write("Built %s from %s (%d rules) into %s\n" % (", ".join(names), args.file,
                                                                len(pol.rules), args.output))
    for path in written:
        sys.stdout.write("  %s%s%s\n" % (C.GREEN, os.path.relpath(path, args.output), C.NC))
    return EXIT_OK


def _classify(args, sigs):
    inputs = logparse.expand_inputs(args.logs) if args.logs else ["-"]
    if inputs == ["-"] and sys.stdin.isatty():
        raise ValueError("no log file given and nothing on stdin")
    stats = logparse.ParseStats()
    records = list(logparse.iter_records(inputs, args.format, logparse.parse_time_arg(args.since),
                                         logparse.parse_time_arg(args.until), stats))
    if not records:
        raise ValueError("no parsable access log lines in the input")
    bcfg = behaviour.load_config(args.behaviour)
    verifier = verify.Verifier(verify.RangeCache(args.cache_dir), max_age_days=args.max_age)
    extra = None
    if getattr(args, "events", None):
        from .traps.cli import signals_from
        extra = signals_from(args.events, bcfg)
    cl = report.classify(records, signatures.Matcher(sigs), verifier, bcfg, extra_signals=extra)
    return records, cl, verifier.warnings


def _percent(text):
    v = float(str(text).strip().rstrip("%"))
    if v < 0:
        raise ValueError("--max-human-deny must be >= 0")
    return v / 100.0


def cmd_simulate(args):
    max_human = _percent(args.max_human_deny)
    sigs = signatures.load(args.signatures)
    pol = policy.load(args.file, sigs)
    records, cl, warnings = _classify(args, sigs)
    res = simulate.simulate(pol, records, cl, top=args.top)
    res["warnings"] = list(warnings)
    res["max_human_deny"] = max_human
    res["over_limit"] = res["humans"]["blocked_share"] > max_human
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        _color(args, out)
        if args.json:
            json.dump(res, out, indent=2)
            out.write("\n")
        else:
            simulate.render_terminal(res, out, warnings, max_human, top=args.top)
            if res["over_limit"]:
                out.write("%shuman-likely requests blocked: %.3f%%, above --max-human-deny %.3f%%%s\n"
                          % (C.RED, res["humans"]["blocked_share"] * 100, max_human * 100, C.NC))
    finally:
        if args.output:
            out.close()
    return EXIT_ALERT if res["over_limit"] else EXIT_OK


def _entry_view(r):
    d = r.as_dict()
    for k in ("id", "line", "key_regex", "kind"):
        d.pop(k, None)
    return d


def policy_diff(old, new):
    changes = []
    od = old.as_dict()
    nd = new.as_dict()
    for section in ("defaults", "content"):
        for k in sorted(set(od[section]) | set(nd[section])):
            a, b = od[section].get(k), nd[section].get(k)
            if a != b:
                changes.append({"change": "changed", "entry": "%s.%s" % (section, k), "old": a, "new": b})
    on = [r.name for r in old.rules]
    nn = [r.name for r in new.rules]
    orules = {r.name: r for r in old.rules}
    nrules = {r.name: r for r in new.rules}
    for name in on:
        if name not in nrules:
            changes.append({"change": "removed", "entry": "match:" + name, "old": orules[name].describe()
                            + " -> " + orules[name].action_text(), "new": None})
    for name in nn:
        if name not in orules:
            changes.append({"change": "added", "entry": "match:" + name, "old": None,
                            "new": nrules[name].describe() + " -> " + nrules[name].action_text()})
            continue
        a, b = _entry_view(orules[name]), _entry_view(nrules[name])
        for k in sorted(set(a) | set(b)):
            if a.get(k) != b.get(k):
                changes.append({"change": "changed", "entry": "match:%s.%s" % (name, k),
                                "old": a.get(k), "new": b.get(k)})
    common_old = [n for n in on if n in nrules]
    common_new = [n for n in nn if n in orules]
    if common_old != common_new:
        changes.append({"change": "reordered", "entry": "rules", "old": common_old, "new": common_new})
    return changes


def _short(v):
    if isinstance(v, list):
        v = " ".join(str(x) for x in v)
    s = "-" if v is None else str(v)
    return s if len(s) <= 70 else s[:67] + "..."


def cmd_diff(args):
    _color(args, sys.stdout)
    sigs = signatures.load(args.signatures)
    old = policy.load(args.old, sigs)
    new = policy.load(args.new, sigs)
    changes = policy_diff(old, new)
    result = {"old": args.old, "new": args.new, "changes": changes}
    if args.logs:
        records, cl, warnings = _classify(args, sigs)
        ra = simulate.simulate(old, records, cl, top=args.top)
        rb = simulate.simulate(new, records, cl, top=args.top)
        result["impact"] = {
            "outcomes": {o: {"old": ra["outcomes"][o]["requests"], "new": rb["outcomes"][o]["requests"]}
                         for o in simulate.OUTCOMES},
            "humans_blocked": {"old": ra["humans"]["blocked"], "new": rb["humans"]["blocked"]},
        }
        result["warnings"] = list(warnings)
    if args.json:
        json.dump(result, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
    else:
        sys.stdout.write("%sagentwall policy diff%s %s -> %s\n" % (C.BOLD, C.NC, args.old, args.new))
        if not changes:
            sys.stdout.write("  no differences in rules, defaults or content\n")
        else:
            _table(sys.stdout, ["change", "entry", "old", "new"],
                   [(c["change"], c["entry"], _short(c["old"]), _short(c["new"])) for c in changes])
        if "impact" in result:
            _section(sys.stdout, "Impact on %d requests" % len(records))
            rows = [(o, v["old"], v["new"], "%+d" % (v["new"] - v["old"]))
                    for o, v in result["impact"]["outcomes"].items() if v["old"] or v["new"]]
            h = result["impact"]["humans_blocked"]
            rows.append(("human-likely blocked", h["old"], h["new"], "%+d" % (h["new"] - h["old"])))
            _table(sys.stdout, ["outcome", "old", "new", "change"], rows, ["<", ">", ">", ">"])
        sys.stdout.write("\n")
    return EXIT_ALERT if changes else EXIT_OK


def run(args, parser):
    cmd = getattr(args, "policy_command", None)
    if cmd == "check":
        return cmd_check(args)
    if cmd == "build":
        return cmd_build(args)
    if cmd == "simulate":
        return cmd_simulate(args)
    if cmd == "diff":
        return cmd_diff(args)
    parser.print_help()
    return EXIT_ERROR
