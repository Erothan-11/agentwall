# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall egress' subcommands: proxy, check, test, report, rules."""

import json
import os
import shlex
import signal
import sys

from .. import events
from . import policy as polmod
from . import report as repmod
from . import rules as rulesmod

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2


def add_parser(sub):
    p = sub.add_parser("egress", help="egress allowlist proxy for AI agents, with SSRF and rebinding protection",
                       description="Allow an agent to reach only the hosts its profile names: a forward proxy "
                                   "(CONNECT and plain HTTP), URL checks for CI, log reports and the firewall "
                                   "rules that make the proxy the only way out.")
    ps = p.add_subparsers(dest="egress_command", metavar="SUBCOMMAND")

    x = ps.add_parser("proxy", help="run the forward proxy (127.0.0.1:3128 by default)")
    x.add_argument("--policy", metavar="FILE", help="policy INI (see examples/egress.ini)")
    x.add_argument("--listen", metavar="ADDR:PORT", help="where the default profile listens (overrides [egress])")
    x.add_argument("--log", metavar="FILE", help="every request as JSON lines (default: [egress] log, or stdout)")
    x.add_argument("--events", metavar="FILE", help="refusals as events (default: [events] file, else none)")

    c = ps.add_parser("check", help="would the policy allow this URL? (no request is made)")
    c.add_argument("urls", nargs="+", metavar="URL")
    c.add_argument("--policy", metavar="FILE")
    c.add_argument("--profile", metavar="NAME")
    c.add_argument("--method", metavar="METHOD")
    c.add_argument("--resolve", action="store_true", help="look the host up and check the addresses too (DNS)")
    c.add_argument("--json", action="store_true")

    t = ps.add_parser("test", help="run expected decisions from a cases file (for CI)")
    t.add_argument("cases", nargs="+", metavar="CASES", help="lines: allow|deny|ssrf URL [profile=P] [ip=A,B] "
                                                              "[method=M]")
    t.add_argument("--policy", metavar="FILE", required=True)
    t.add_argument("--json", action="store_true")

    r = ps.add_parser("report", help="summarise proxy logs: destinations, AI APIs, refusals, data volume")
    r.add_argument("files", nargs="+", metavar="LOG", help="JSON lines files, .gz allowed, '-' for stdin")
    r.add_argument("--json", action="store_true")
    r.add_argument("-o", "--output", metavar="FILE")
    r.add_argument("--top", type=int, default=30, metavar="N")
    r.add_argument("--exfil-bytes", type=int, default=5 * 1024 * 1024, metavar="N",
                   help="bytes sent to one host that earn an exfil hint (default 5 MiB)")
    r.add_argument("--fail-on", default="ssrf,exfil", metavar="LABELS",
                   help="exit 1 when a host has one of: %s, or 'none' (default: ssrf,exfil)" % ", ".join(repmod.LABELS))

    g = ps.add_parser("rules", help="print firewall rules that leave the agent only the proxy (print only)")
    who = g.add_mutually_exclusive_group()
    who.add_argument("--uid", type=int, help="uid of the dedicated agent user")
    who.add_argument("--user", help="name of the dedicated agent user (looked up in the passwd database)")
    who.add_argument("--cgroup", help="cgroup v2 path of the agent (like system.slice/agent.service)")
    g.add_argument("--format", choices=("nftables", "iptables", "docker"), default="nftables")
    g.add_argument("--proxy-port", type=int, default=polmod.DEFAULT_PORT)
    g.add_argument("--dns", action="append", default=[], metavar="ADDR",
                   help="also allow DNS to this resolver (not needed when the agent only uses the proxy)")
    g.add_argument("--allow-loopback-port", action="append", type=int, default=[], metavar="PORT",
                   help="another local port the agent may use")
    g.add_argument("--ssh-port", action="append", type=int, default=[], metavar="PORT",
                   help="SSH ports besides 22 and those in sshd_config (never matched)")
    g.add_argument("--policy-path", default="/etc/agentwall/egress.ini", help="for --format docker")
    g.add_argument("--no-log", action="store_true", help="no log rule for dropped packets")
    g.add_argument("-o", "--output", metavar="FILE")
    g.add_argument("--apply", action="store_true", help="load the nftables rules now (root, Linux; checked first)")
    return p


def _policy(path):
    return polmod.load(path) if path else polmod.load()


def _notifier(pol):
    a = "alerts"
    if not (pol.get(a, "ntfy") or pol.get(a, "webhook") or pol.get(a, "mail_to")):
        return None
    from ..respond.alerts import RespondNotifier
    on = pol.list(a, "on", "egress-deny egress-ssrf")
    return RespondNotifier(ntfy=pol.get(a, "ntfy"), webhook=pol.get(a, "webhook"), ntfy_token=pol.get(a, "ntfy_token"),
                           mail_to=pol.list(a, "mail_to"), mail_from=pol.get(a, "mail_from"),
                           smtp_host=pol.get(a, "smtp_host"), smtp_port=pol.int(a, "smtp_port", 25),
                           smtp_user=pol.get(a, "smtp_user"),
                           smtp_password=os.environ.get(pol.get(a, "smtp_password_env", "AGENTWALL_SMTP_PASSWORD"), ""),
                           smtp_starttls=pol.bool(a, "smtp_starttls", False), mode="each", on=on,
                           min_interval=pol.float(a, "min_interval", 300), max_per_hour=pol.int(a, "max_per_hour", 30),
                           timeout=pol.float(a, "timeout", 10))


def cmd_proxy(args):
    from .proxy import EgressProxy
    pol = _policy(args.policy)
    e = pol.events()
    log_path = args.log or pol.path_value("egress", "log", "")
    log = events.EventWriter(log_path or None, e["max_bytes"], e["backups"], e["ip_mode"])
    ev_path = args.events or e["file"]
    writer = events.EventWriter(ev_path, e["max_bytes"], e["backups"], e["ip_mode"]) if ev_path else None
    notifier = _notifier(pol)
    proxy = EgressProxy(pol, writer=writer, log=log, notifier=notifier, listen=args.listen)
    ports = proxy.start()
    for name, host, _port in pol.listeners(args.listen):
        wild = host in ("0.0.0.0", "::")
        sys.stderr.write("agentwall egress: profile %-12s on %s port %d%s\n" % (
            name, host, ports[name], " (all addresses: only inside a container or behind a firewall)" if wild else ""))
    sys.stderr.write("agentwall egress: log to %s, events %s, alerts %s\n" % (
        log.path or "stdout", ev_path or "off", "on" if notifier else "off"))
    sys.stderr.write("agentwall egress: binding only if the agent cannot bypass it: 'agentwall egress rules'\n")
    stop = []
    try:
        signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    except (ValueError, AttributeError):
        pass
    try:
        while proxy.thread.is_alive() and not stop:
            proxy.thread.join(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()
        log.close()
        if writer:
            writer.close()
        if notifier:
            notifier.close()
    sys.stderr.write("agentwall egress: stopped (%d allowed, %d denied, %d SSRF)\n" % (
        proxy.counts["allow"], proxy.counts["deny"], proxy.counts["ssrf"]))
    return EXIT_OK


def cmd_check(args):
    worst = EXIT_OK
    out = []
    for u in args.urls:
        if args.resolve:
            d = polmod.check_url(u, args.policy, args.profile, resolve=True, method=args.method)
        else:
            d = _policy(args.policy).decide(u, args.profile, method=args.method)
        out.append(dict(d.as_dict(), url=u))
        if not d.allowed:
            worst = EXIT_ALERT
    if args.json:
        json.dump(out, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for o in out:
            sys.stdout.write("%-5s %s  [%s] %s%s\n" % (o["kind"], o["url"], o["profile"], o["reason"],
                                                       " (address %s)" % o["address"] if o["address"] else ""))
        if not args.resolve and any(o["allowed"] for o in out):
            sys.stdout.write("(host names judged without DNS; the proxy checks every resolved address)\n")
    return worst


def read_cases(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = shlex.split(line, comments=True)
            if len(parts) < 2 or parts[0] not in ("allow", "deny", "ssrf"):
                raise ValueError("%s:%d: expected 'allow|deny|ssrf URL [profile=P] [ip=A,B] [method=M]'" % (path, n))
            case = {"line": n, "file": path, "expect": parts[0], "url": parts[1], "profile": None, "ip": None,
                    "method": None}
            for opt in parts[2:]:
                k, sep, v = opt.partition("=")
                if not sep or k not in ("profile", "ip", "method"):
                    raise ValueError("%s:%d: unknown option %r" % (path, n, opt))
                case[k] = [a for a in v.split(",") if a] if k == "ip" else v
            out.append(case)
    return out


def cmd_test(args):
    pol = _policy(args.policy)
    results = []
    for path in args.cases:
        for c in read_cases(path):
            d = pol.decide(c["url"], c["profile"], addresses=c["ip"], method=c["method"])
            ok = (d.allowed if c["expect"] == "allow" else
                  (not d.allowed) if c["expect"] == "deny" else d.kind == "ssrf")
            results.append(dict(c, ok=ok, got=d.kind, reason=d.reason))
    failed = [r for r in results if not r["ok"]]
    if args.json:
        json.dump({"cases": len(results), "failed": len(failed), "results": results}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for r in failed:
            sys.stdout.write("FAIL %s:%d expected %s, got %s: %s (%s)\n" % (r["file"], r["line"], r["expect"],
                                                                        r["got"], r["url"], r["reason"]))
        sys.stdout.write("%d cases, %d failed\n" % (len(results), len(failed)))
    return EXIT_ALERT if failed else EXIT_OK


def cmd_report(args):
    labels = [x for x in args.fail_on.replace(",", " ").split() if x]
    for x in labels:
        if x not in repmod.LABELS + ("none",):
            raise ValueError("--fail-on: unknown label %r" % x)
    rep = repmod.summarise(args.files, exfil_bytes=args.exfil_bytes)
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        if args.json:
            repmod.render_json(rep, out)
        else:
            repmod.render_text(rep, out, args.top)
    finally:
        if args.output:
            out.close()
    return EXIT_ALERT if "none" not in labels and repmod.failing(rep, labels) else EXIT_OK


def _uid(args):
    if args.user:
        try:
            import pwd
        except ImportError:
            raise ValueError("--user needs a system with a passwd database; give --uid")
        try:
            return pwd.getpwnam(args.user).pw_uid
        except KeyError:
            raise ValueError("no user %r" % args.user)
    return args.uid


def cmd_rules(args):
    if args.format == "docker":
        if args.apply:
            raise ValueError("--apply is for nftables only; start the compose file yourself")
        text = rulesmod.docker(args.proxy_port, args.policy_path)
    else:
        uid = _uid(args)
        ssh = rulesmod.ssh_ports(args.ssh_port)
        fn = rulesmod.nftables if args.format == "nftables" else rulesmod.iptables
        text = fn(args.proxy_port, uid=uid, cgroup=args.cgroup, dns=args.dns, ssh=ssh,
                  allow_loopback=args.allow_loopback_port, log=not args.no_log)
        if args.apply and args.format != "nftables":
            raise ValueError("--apply is for nftables only; review and run the iptables commands yourself")
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        sys.stderr.write("agentwall egress: rules written to %s (not applied)\n" % args.output)
    else:
        sys.stdout.write(text)
    if args.apply:
        rulesmod.apply_nft(text)
        sys.stderr.write("agentwall egress: nftables table inet %s loaded\n" % rulesmod.TABLE)
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "egress_command", None)
    if cmd == "proxy":
        return cmd_proxy(args)
    if cmd == "check":
        return cmd_check(args)
    if cmd == "test":
        return cmd_test(args)
    if cmd == "report":
        return cmd_report(args)
    if cmd == "rules":
        return cmd_rules(args)
    parser.print_help()
    return EXIT_ERROR
