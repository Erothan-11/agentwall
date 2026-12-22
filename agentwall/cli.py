# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Command line interface: agentwall detect | update-ranges | signatures | policy | traps | canary | respond |
exposure | vpatch | guard | host | backup | mcp-audit | keywatch | netwatch | decoys | guardrails | egress | untrusted."""

import argparse
import os
import sys

from . import __version__
from . import behaviour, logparse, policycli, report, signatures, verify
from .backup import cli as backupcli
from .canary import cli as canarycli
from .decoys import cli as decoyscli
from .egress import cli as egresscli
from .exposure import cli as exposurecli
from .guard import cli as guardcli
from .guardrails import cli as guardrailscli
from .host import cli as hostcli
from .mcpaudit import cli as mcpauditcli
from .keywatch import cli as keywatchcli
from .netwatch import cli as netwatchcli
from .respond import cli as respondcli
from .traps import cli as trapcli
from .untrusted import cli as untrustedcli
from .vpatch import cli as vpatchcli
from .report import C

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2


def _err(msg):
    sys.stderr.write("agentwall: error: %s\n" % msg)


def build_parser():
    p = argparse.ArgumentParser(
        prog="agentwall",
        description="Defensive toolkit against AI crawlers and automated agents.")
    p.add_argument("--version", action="version", version="agentwall " + __version__)
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    d = sub.add_parser("detect", help="analyse access logs (report only)",
                       description="Analyse web access logs: known AI bots, verification, "
                                   "spoofed bots and behaviour scores. Reads stdin when no "
                                   "file is given.")
    d.add_argument("logs", nargs="*", metavar="LOG",
                   help="access log files or globs, .gz allowed, '-' for stdin")
    d.add_argument("--format", default="auto", choices=("auto",) + logparse.FORMATS,
                   help="log format (default: detect per line)")
    d.add_argument("--since", help="ignore requests before this time (2026-12-01, "
                                   "2026-12-01T10:00, 24h, 7d)")
    d.add_argument("--until", help="ignore requests from this time on")
    d.add_argument("--signatures", metavar="FILE", help="bot signature file (default: signatures/bots.ini)")
    d.add_argument("--behaviour", metavar="FILE", help="scoring config (default: signatures/behaviour.ini)")
    d.add_argument("--cache-dir", metavar="DIR", help="range cache (default: ~/.cache/agentwall)")
    d.add_argument("--max-age", type=float, default=7, metavar="DAYS",
                   help="warn when cached range lists are older than this (default: 7)")
    d.add_argument("--rdns", action="store_true",
                   help="verify bots by forward-confirmed reverse DNS (network lookups)")
    d.add_argument("--rdns-timeout", type=float, default=2.0, metavar="SEC")
    d.add_argument("--rdns-workers", type=int, default=16, metavar="N")
    fmt = d.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="JSON output")
    fmt.add_argument("--csv", action="store_true", help="CSV output, one row per client")
    d.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    d.add_argument("--top", type=int, default=10, metavar="N", help="rows per table (default: 10)")
    d.add_argument("--threshold", type=int, metavar="N",
                   help="score from which a client is high-score automation (default: from config, 60)")
    d.add_argument("--fail-threshold", type=int, metavar="N",
                   help="exit 1 if a client or network scores at least N (default: --threshold)")
    d.add_argument("--max-internal", type=float, metavar="PCT",
                   help="exit 1 if more than PCT %% of requests come from internal addresses that hide "
                        "their real client (wp-cron and Apache dummy connections do not count); the "
                        "report marks it BLIND from 10 %% either way")
    d.add_argument("--events", metavar="FILE", action="append",
                   help="trap and canary event file (JSON lines), repeatable: trap hits, acknowledgements "
                        "and canary use raise the behaviour score of those clients")
    d.add_argument("--no-color", action="store_true", help="disable colours")

    u = sub.add_parser("update-ranges", help="download published bot IP ranges into the cache",
                       description="Download every range list named in the signature file.")
    u.add_argument("--signatures", metavar="FILE")
    u.add_argument("--cache-dir", metavar="DIR")
    u.add_argument("--timeout", type=float, default=20.0, metavar="SEC")
    u.add_argument("--no-color", action="store_true")

    s = sub.add_parser("signatures", help="list the bot signatures")
    s.add_argument("--signatures", metavar="FILE")

    p.policy_parser = policycli.add_parser(sub)
    p.traps_parser = trapcli.add_parser(sub)
    p.canary_parser = canarycli.add_parser(sub)
    p.respond_parser = respondcli.add_parser(sub)
    p.exposure_parser = exposurecli.add_parser(sub)
    p.vpatch_parser = vpatchcli.add_parser(sub)
    p.guard_parser = guardcli.add_parser(sub)
    p.host_parser = hostcli.add_parser(sub)
    p.backup_parser = backupcli.add_parser(sub)
    p.mcp_audit_parser = mcpauditcli.add_parser(sub)
    p.keywatch_parser = keywatchcli.add_parser(sub)
    p.netwatch_parser = netwatchcli.add_parser(sub)
    p.decoys_parser = decoyscli.add_parser(sub)
    p.guardrails_parser = guardrailscli.add_parser(sub)
    p.egress_parser = egresscli.add_parser(sub)
    p.untrusted_parser = untrustedcli.add_parser(sub)
    return p


def _setup_color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def cmd_detect(args):
    since = logparse.parse_time_arg(args.since)
    until = logparse.parse_time_arg(args.until)
    sigs = signatures.load(args.signatures)
    bcfg = behaviour.load_config(args.behaviour)
    threshold = args.threshold if args.threshold is not None else int(bcfg.high_score)
    fail_threshold = args.fail_threshold if args.fail_threshold is not None else threshold

    inputs = logparse.expand_inputs(args.logs) if args.logs else ["-"]
    if inputs == ["-"] and sys.stdin.isatty():
        raise ValueError("no log file given and nothing on stdin")
    stats = logparse.ParseStats()
    records = list(logparse.iter_records(inputs, args.format, since, until, stats))
    if not records and stats.parsed == 0:
        raise ValueError("no parsable access log lines in the input")

    cache = verify.RangeCache(args.cache_dir)
    verifier = verify.Verifier(cache, rdns=args.rdns, rdns_timeout=args.rdns_timeout,
                               rdns_workers=args.rdns_workers, max_age_days=args.max_age)
    extra = trapcli.signals_from(args.events, bcfg) if args.events else None
    result = report.analyse(records, stats, signatures.Matcher(sigs), verifier, bcfg,
                            top=args.top, threshold=threshold, extra_signals=extra)

    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        _setup_color(args, out)
        if args.json:
            report.render_json(result, out)
        elif args.csv:
            report.render_csv(result, out)
        else:
            report.render_terminal(result, out, top=args.top)
    finally:
        if args.output:
            out.close()

    alert = bool(result["spoofers"]) or any(
        e["score"] >= fail_threshold for e in result["high_score_clients"] + result["high_score_networks"])
    if not alert and fail_threshold < threshold:
        alert = any(e["score"] is not None and e["score"] >= fail_threshold for e in result["clients"])
    internal = result.get("internal")
    if args.max_internal is not None and internal and internal["hidden_share"] * 100 > args.max_internal:
        sys.stderr.write("agentwall detect: %.1f%% of requests hide their real client (above --max-internal "
                         "%g); see docs/real-client-ip.md\n" % (internal["hidden_share"] * 100, args.max_internal))
        alert = True
    return EXIT_ALERT if alert else EXIT_OK


def cmd_update_ranges(args):
    _setup_color(args, sys.stdout)
    sigs = signatures.load(args.signatures)
    urls = list(dict.fromkeys(u for s in sigs for u in s.ranges))
    if not urls:
        raise ValueError("the signature file names no range lists")
    cache = verify.RangeCache(args.cache_dir)
    print("Updating %d range lists into %s" % (len(urls), cache.dir))
    results = cache.update(urls, timeout=args.timeout)
    failed = 0
    for r in results:
        if r["ok"]:
            print("  %s[OK]%s   %-5d %s" % (C.GREEN, C.NC, r["prefixes"], r["url"]))
        else:
            failed += 1
            kept = " (keeping cached copy)" if r["prefixes"] else ""
            print("  %s[FAIL]%s       %s: %s%s" % (C.RED, C.NC, r["url"], r["error"], kept))
    print("%d updated, %d failed" % (len(results) - failed, failed))
    if failed == len(results):
        return EXIT_ERROR
    return EXIT_ALERT if failed else EXIT_OK


def cmd_signatures(args):
    sigs = signatures.load(args.signatures)
    print("%-28s %-22s %-19s %-4s %s" % ("name", "operator", "purpose", "ai", "verify"))
    for s in sigs:
        verify_s = " ".join(s.verify) or "none"
        if s.robots_token:
            verify_s = "robots.txt token only"
        print("%-28s %-22s %-19s %-4s %s" % (s.name, s.operator, s.purpose,
                                              "yes" if s.ai else "no", verify_s))
    return EXIT_OK


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_ERROR
    try:
        if args.command == "detect":
            return cmd_detect(args)
        if args.command == "update-ranges":
            return cmd_update_ranges(args)
        if args.command == "policy":
            return policycli.run(args, parser.policy_parser)
        if args.command == "traps":
            return trapcli.run(args, parser.traps_parser)
        if args.command == "canary":
            return canarycli.run(args, parser.canary_parser)
        if args.command == "respond":
            return respondcli.run(args, parser.respond_parser)
        if args.command == "exposure":
            return exposurecli.run(args, parser.exposure_parser)
        if args.command == "vpatch":
            return vpatchcli.run(args, parser.vpatch_parser)
        if args.command == "guard":
            return guardcli.run(args, parser.guard_parser)
        if args.command == "host":
            return hostcli.run(args, parser.host_parser)
        if args.command == "backup":
            return backupcli.run(args, parser.backup_parser)
        if args.command == "mcp-audit":
            return mcpauditcli.run(args, parser.mcp_audit_parser)
        if args.command == "keywatch":
            return keywatchcli.run(args, parser.keywatch_parser)
        if args.command == "netwatch":
            return netwatchcli.run(args, parser.netwatch_parser)
        if args.command == "decoys":
            return decoyscli.run(args, parser.decoys_parser)
        if args.command == "guardrails":
            return guardrailscli.run(args, parser.guardrails_parser)
        if args.command == "egress":
            return egresscli.run(args, parser.egress_parser)
        if args.command == "untrusted":
            return untrustedcli.run(args, parser.untrusted_parser)
        return cmd_signatures(args)
    except (OSError, ValueError) as e:
        _err(e)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_ERROR
