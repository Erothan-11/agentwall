# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall exposure': init, verify, scan, list."""

import os
import sys

from .. import events
from ..report import C, _table
from . import catalogue as catmod
from . import ownership, report
from .client import Client, Target
from .scan import Scan

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
FAIL_LEVELS = ("critical", "high", "medium", "low", "info", "none")


def add_parser(sub):
    p = sub.add_parser("exposure", help="outside-in check of your own sites for what agents probe first",
                       description="Check sites you control for public secrets, repositories, backups, debug "
                                   "and admin pages, version leaks and WordPress exposures. Every host must "
                                   "prove ownership first (see 'exposure init').")
    ps = p.add_subparsers(dest="exposure_command", metavar="SUBCOMMAND")

    i = ps.add_parser("init", help="make the ownership token for a host and print where to put it")
    i.add_argument("host")
    i.add_argument("--token-file", metavar="FILE", help="default: ~/.local/share/agentwall/exposure-tokens.json")
    i.add_argument("--new", action="store_true", help="replace an existing token")

    def targets(x):
        x.add_argument("urls", nargs="*", metavar="URL", help="https://www.example.com (the site root)")
        x.add_argument("--config", metavar="FILE", help="exposure.ini with an [exposure] section (see examples/)")
        x.add_argument("--target-file", metavar="FILE", help="one target per line: URL [verified-by METHOD[:TOKEN]]")
        x.add_argument("--token-file", metavar="FILE")
        x.add_argument("--method", choices=("file", "dns"), help="proof to check (default: file, then dns)")
        x.add_argument("--dns-server", metavar="IP[,IP]",
                       help="resolvers for the DNS proof, asked in order (default: /etc/resolv.conf, "
                            "or 'ipconfig /all' on Windows)")
        x.add_argument("--dns-public", action="store_true",
                       help="also ask 1.1.1.1, 9.9.9.9 and 8.8.8.8 (opt-in: they learn the host name)")
        x.add_argument("--i-own-this", action="store_true",
                       help="skip the proof for loopback and private addresses only (labs)")
        x.add_argument("--timeout", type=float, metavar="SEC", help="per request (default 10)")
        x.add_argument("--no-color", action="store_true")

    v = ps.add_parser("verify", help="check the ownership proof only (one or two requests per host)")
    targets(v)

    s = ps.add_parser("scan", help="verify each host, then run the checks")
    targets(s)
    s.add_argument("--rate", type=float, metavar="N", help="requests per second per host (default 2)")
    s.add_argument("--concurrency", type=int, metavar="N", help="parallel requests (default 2)")
    s.add_argument("--max-requests", type=int, metavar="N", help="hard cap per host (default 300)")
    s.add_argument("--max-body", type=int, metavar="BYTES", help="read at most this much (default 64 KB)")
    s.add_argument("--checks", metavar="LIST", help="only these checks or groups (comma separated)")
    s.add_argument("--wordpress", choices=("auto", "yes", "no"))
    s.add_argument("--catalogue", metavar="FILE", help="default: signatures/exposure.ini")
    s.add_argument("--traps", action="store_true",
                   help="you run 'agentwall traps': findings on trap paths are marked as probable decoys")
    s.add_argument("--json", action="store_true")
    s.add_argument("-o", "--output", metavar="FILE")
    s.add_argument("--fail-on", choices=FAIL_LEVELS,
                   help="exit 1 when a finding has this severity or higher (default: high)")
    s.add_argument("--events", metavar="FILE", help="append exposure-finding events (JSON lines)")
    s.add_argument("--emit-rules", metavar="DIR", help="write deny rules for the exposed paths into DIR")
    s.add_argument("--emit-targets", metavar="LIST", help="default: nginx,apache,traefik")
    s.add_argument("--no-info", action="store_true", help="leave info findings out of the terminal report")

    ps.add_parser("list", help="list the check catalogue").add_argument("--catalogue", metavar="FILE")
    return p


CONFIG_KEYS = ("targets", "target_file", "token_file", "method", "dns_server", "dns_public", "timeout", "rate", "concurrency",
               "max_requests", "max_body", "checks", "wordpress", "catalogue", "traps", "fail_on", "events",
               "emit_rules", "emit_targets")
DEFAULTS = {"timeout": 10.0, "rate": 2.0, "concurrency": 2, "max_requests": 300, "max_body": 65536,
            "wordpress": "auto", "fail_on": "high", "emit_targets": "nginx,apache,traefik"}
LIMITS = {"rate": (0.05, 100.0), "concurrency": (1, 8), "max_requests": (1, 5000), "max_body": (1024, 1048576),
          "timeout": (1.0, 120.0)}


def apply_config(args):
    """Fill options left unset on the command line from [exposure] in --config, then from DEFAULTS."""
    import configparser
    values = {}
    if getattr(args, "config", None):
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
        cp.optionxform = str.lower
        with open(args.config, encoding="utf-8") as f:
            cp.read_file(f)
        bad = [s for s in cp.sections() if s != "exposure"] + \
              ["%r" % k for k in (cp["exposure"] if cp.has_section("exposure") else {}) if k not in CONFIG_KEYS]
        if bad:
            raise ValueError("%s: unknown section or key: %s" % (args.config, ", ".join(bad)))
        if cp.has_section("exposure"):
            values = {k: v.strip() for k, v in cp["exposure"].items()}
        base = os.path.dirname(os.path.abspath(args.config))
        for k in ("target_file", "token_file", "catalogue", "events", "emit_rules"):
            if values.get(k):
                v = os.path.expanduser(values[k])
                values[k] = v if os.path.isabs(v) else os.path.join(base, v)
    for k in CONFIG_KEYS:
        attr = k
        if k == "targets":
            if not getattr(args, "urls", None) and values.get("targets"):
                args.urls = values["targets"].split()
            continue
        if not hasattr(args, attr):
            continue
        if getattr(args, attr) in (None, False) and k in values:
            v = values[k]
            if k in ("rate", "timeout"):
                v = float(v)
            elif k in ("concurrency", "max_requests", "max_body"):
                v = int(v)
            elif k in ("traps", "dns_public"):
                v = v.lower() in ("yes", "true", "1")
            elif k == "fail_on" and v not in FAIL_LEVELS:
                raise ValueError("[exposure] fail_on must be one of %s" % ", ".join(FAIL_LEVELS))
            setattr(args, attr, v)
        if getattr(args, attr) is None and k in DEFAULTS:
            setattr(args, attr, DEFAULTS[k])
    for k, (lo, hi) in LIMITS.items():
        if hasattr(args, k) and getattr(args, k) is not None and not lo <= getattr(args, k) <= hi:
            raise ValueError("%s must be between %g and %g" % (k.replace("_", "-"), lo, hi))
    return args


def _targets(args):
    items = [(u, None, None) for u in args.urls]
    if args.target_file:
        with open(args.target_file, encoding="utf-8") as f:
            items.extend(ownership.parse_target_file(f.read()))
    if not items:
        raise ValueError("no target: give URLs or --target-file")
    return items


def verify(t, method, token, args, tokens, client):
    """(ok, how). Checks against the address the scan will use."""
    t.resolve()
    lab = all(ownership.is_lab_address(a) for a in t.addresses)
    if args.i_own_this or method == "lab":
        if lab:
            return True, "lab (loopback or private address, --i-own-this)"
        return False, ("--i-own-this and 'verified-by lab' only work for loopback and private addresses; "
                       "%s resolves to %s" % (t.host, ", ".join(t.addresses)))
    token = token or tokens.get(t.host)
    if not token:
        return False, "no ownership token for %s: run 'agentwall exposure init %s'" % (t.host, t.host)
    tried = []
    for m in ([method] if method else (args.method and [args.method]) or ["file", "dns"]):
        if m == "file":
            if t.scheme == "https":
                info = client.probe_tls()
                if not info["verified"] and not lab:
                    tried.append("file: TLS certificate not valid (%s), the file proof needs it" % info["error"][:120])
                    continue
            r = client.get(ownership.well_known_path(token))
            if r.status == 200 and ownership.file_proof_ok(r.body, token):
                return True, "file %s" % ownership.well_known_path(token)
            tried.append("file: %s answered %s" % (ownership.well_known_path(token), r.status or r.error))
        elif m == "dns":
            servers = ownership.resolvers([args.dns_server] if args.dns_server else [],
                                          public=bool(getattr(args, "dns_public", False)))
            if not servers:
                tried.append("dns: no resolver found (give --dns-server IP, or --dns-public to ask "
                             "%s)" % ", ".join(ownership.PUBLIC_RESOLVERS))
                continue
            detail = []
            ok, name = ownership.dns_proof_ok(t.host, token, servers, timeout=min(args.timeout, 5), detail=detail)
            if ok:
                return True, "dns TXT on %s" % name
            tried.append("dns: no 'agentwall-verify=<token>' TXT on %s or _agentwall.%s (asked %s)"
                         % (t.host, t.host, ", ".join(servers)) + (": " + "; ".join(detail[:3]) if detail else ""))
    return False, "ownership not proven (%s)" % "; ".join(tried)


def _client(t, args):
    return Client(t, rate=getattr(args, "rate", 2.0), max_requests=getattr(args, "max_requests", 300),
                  timeout=args.timeout, max_body=getattr(args, "max_body", 65536))


def cmd_init(args):
    text = args.host.strip()
    if "://" in text:
        text = Target(text).host
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    host = ownership.normalise_host(text)
    tokens = ownership.Tokens(args.token_file)
    tok, new = tokens.new(host, force=args.new)
    sys.stdout.write(("New token for %s, saved in %s\n\n" if new else "Existing token for %s (in %s)\n\n")
                     % (host, tokens.path))
    sys.stdout.write(ownership.instructions(host, tok))
    return EXIT_OK


def cmd_verify(args):
    apply_config(args)
    tokens = ownership.Tokens(args.token_file)
    bad = 0
    for url, method, token in _targets(args):
        try:
            t = Target(url)
            ok, how = verify(t, method, token, args, tokens, _client(t, args))
        except (OSError, ValueError) as e:
            ok, how = False, str(e)
        sys.stdout.write("%s %s: %s\n" % ("[OK]     " if ok else "[REFUSED]", url, how))
        bad += 0 if ok else 1
    return EXIT_ERROR if bad else EXIT_OK


def cmd_scan(args):
    apply_config(args)
    cat = catmod.load(args.catalogue)
    tokens = ownership.Tokens(args.token_file)
    checks = [x.strip() for x in (args.checks or "").split(",") if x.strip()]
    trap_matcher = None
    if args.traps:
        from ..traps import catalogue as tcat
        tc = tcat.load(families=["all"])
        trap_matcher = lambda p: tc.match(p.split("?", 1)[0]) is not None  # noqa: E731
    results, refused = [], []
    for url, method, token in _targets(args):
        try:
            t = Target(url)
            client = _client(t, args)
            ok, how = verify(t, method, token, args, tokens, client)
        except (OSError, ValueError) as e:
            ok, how, t = False, str(e), None
        if not ok:
            refused.append((url, how))
            continue
        res = Scan(t, client, cat, args.concurrency, args.wordpress, checks, trap_matcher).run()
        res["verified_by"] = how
        src = ownership.source_address(t.ip, t.port) if t.ip else None
        res["source_address"] = src
        res["allowlist_hint"] = ownership.allowlist_hint(src, t.ip) if src else []
        results.append(res)
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        if args.no_color or os.environ.get("NO_COLOR") or not out.isatty():
            C.disable()
        if args.json:
            report.render_json(results, refused, out)
        else:
            report.render_terminal(results, refused, out, show_info=not args.no_info)
    finally:
        if args.output:
            out.close()
    if args.events and results:
        w = events.EventWriter(args.events)
        try:
            report.write_events(results, w)
        finally:
            w.close()
    if args.emit_rules and results:
        files = report.emit_rules(results, [x.strip() for x in args.emit_targets.split(",") if x.strip()])
        os.makedirs(args.emit_rules, exist_ok=True)
        for name, text in sorted(files.items()):
            with open(os.path.join(args.emit_rules, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        sys.stderr.write("agentwall exposure: deny rules for %d check(s) written to %s\n"
                         % (len(report.deny_rules(results)), args.emit_rules))
    if refused:
        # Refused or unverified targets always fail the run, even when the
        # other targets are clean: a cron job must notice a proof that broke.
        sys.stderr.write("agentwall exposure: %d of %d target(s) refused (not verified, not scanned); exit 2\n"
                         % (len(refused), len(refused) + len(results)))
        return EXIT_ERROR
    return EXIT_ALERT if report.failing(results, args.fail_on) else EXIT_OK


def cmd_list(args):
    cat = catmod.load(args.catalogue)
    rows = [(c.group, c.name, c.severity, c.detector, len(c.paths)) for c in cat.checks]
    _table(sys.stdout, ["group", "check", "severity", "detector", "paths"], rows)
    sys.stdout.write("%d checks, %d distinct paths\n" % (len(cat.checks), len(cat.paths())))
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "exposure_command", None)
    table = {"init": cmd_init, "verify": cmd_verify, "scan": cmd_scan, "list": cmd_list}
    if cmd in table:
        return table[cmd](args)
    parser.print_help()
    return EXIT_ERROR
