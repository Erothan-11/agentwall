# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall canary' subcommands: new, list, show, revoke, export, serve."""

import csv
import json
import os
import signal
import sys
import time

from ..dconfig import Config, load_secret
from ..report import _table
from . import tokens
from .registry import Registry

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2


def add_parser(sub):
    p = sub.add_parser("canary", help="honeytokens and their callback server",
                       description="Create unique decoy credentials for each place you put one, and run "
                                   "the server that notices when they are used.")
    ps = p.add_subparsers(dest="canary_command", metavar="SUBCOMMAND")

    def common(x):
        x.add_argument("--config", metavar="FILE", help="INI with a [canary] section (see examples/canary.ini)")
        x.add_argument("--registry", metavar="FILE", help="registry file (default: next to the secret)")
        x.add_argument("--secret-file", metavar="FILE", help="shared secret (created on first use)")

    n = ps.add_parser("new", help="create tokens for one placement")
    common(n)
    n.add_argument("--type", "-t", required=True, choices=tokens.TYPES)
    n.add_argument("--placement", "-p", required=True, metavar="WHERE",
                   help="where the token will live, e.g. 'web01:/var/www/shop/.env.backup'")
    n.add_argument("--count", type=int, default=1, metavar="N")
    n.add_argument("--note", default="")
    n.add_argument("--url", metavar="URL", help="public URL of the canary server (overrides [canary] public_url)")
    n.add_argument("--zone", metavar="ZONE", help="delegated DNS zone (overrides [canary] zone)")
    n.add_argument("-o", "--output", metavar="PATH", help="write the material to PATH (with --count > 1, "
                                                          "PATH-1, PATH-2 ...) instead of stdout")

    ls = ps.add_parser("list", help="list registered tokens")
    common(ls)
    ls.add_argument("--json", action="store_true")

    sh = ps.add_parser("show", help="show one token")
    common(sh)
    sh.add_argument("id")
    sh.add_argument("--material", action="store_true", help="print the decoy material again")
    sh.add_argument("--url", metavar="URL")
    sh.add_argument("--zone", metavar="ZONE")

    rv = ps.add_parser("revoke", help="mark a token as revoked (hits are still logged, not alerted)")
    common(rv)
    rv.add_argument("id")

    ex = ps.add_parser("export", help="export the registry (no secret material)")
    common(ex)
    ex.add_argument("--format", choices=("json", "csv"), default="json")
    ex.add_argument("-o", "--output", metavar="FILE")

    sv = ps.add_parser("serve", help="run the HTTP (and optional DNS/TCP) callback listeners")
    common(sv)
    sv.add_argument("--listen", metavar="ADDR", help="HTTP address (default: [canary] listen or 127.0.0.1:8086)")
    sv.add_argument("--events", metavar="FILE", help="event file (default: [events] file, or stdout)")
    return p


def _setup(args):
    cfg = Config(args.config) if args.config else Config()
    secret_path = args.secret_file or cfg.secret_file("canary")
    reg_path = args.registry or cfg.path_value("canary", "registry",
                                               os.path.join(os.path.dirname(os.path.expanduser(secret_path)),
                                                            "canary.json"))
    return cfg, secret_path, reg_path


def _link(cfg, args):
    link = cfg.canary_link()
    if getattr(args, "url", None):
        link["public_url"] = args.url.rstrip("/")
    if getattr(args, "zone", None):
        link["zone"] = args.zone.strip(".").lower()
    return link


def cmd_new(args):
    cfg, secret_path, reg_path = _setup(args)
    if args.count < 1 or args.count > 100:
        raise ValueError("--count must be between 1 and 100")
    secret = load_secret(secret_path)
    reg = Registry(reg_path)
    link = _link(cfg, args)
    if args.type == "dns" and not link["zone"]:
        raise ValueError("--type dns needs a delegated zone: --zone or [canary] zone")
    made = []
    for i in range(args.count):
        tid = tokens.new_id(secret, "k")
        v = tokens.material(secret, tid, link)
        text, fname = tokens.render(args.type, v, args.placement)
        hashes = tokens.secret_hashes(v, tokens.SECRETS[args.type])
        reg.add(tid, args.type, args.placement, hashes, args.note)
        made.append((tid, text, fname))
    reg.save()
    for i, (tid, text, fname) in enumerate(made):
        if args.output:
            path = args.output if args.count == 1 else "%s-%d" % (args.output, i + 1)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            sys.stderr.write("canary %s (%s) -> %s\n" % (tid, args.type, path))
        else:
            sys.stdout.write("# canary %s, type %s, placement %s (suggested file name: %s)\n%s\n"
                             % (tid, args.type, args.placement, fname, text))
    sys.stderr.write("registered %d token(s) in %s\n" % (len(made), reg_path))
    return EXIT_OK


def cmd_list(args):
    _, _, reg_path = _setup(args)
    reg = Registry(reg_path)
    if args.json:
        json.dump(reg.tokens, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return EXIT_OK
    if not reg.tokens:
        sys.stdout.write("no tokens in %s\n" % reg_path)
        return EXIT_OK
    rows = [(t["id"], t["type"], t["created"][:19] + "Z", "revoked " + t["revoked"][:10] if t.get("revoked") else "active",
             t.get("placement", "")) for t in reg.tokens]
    _table(sys.stdout, ["id", "type", "created", "state", "placement"], rows)
    return EXIT_OK


def cmd_show(args):
    cfg, secret_path, reg_path = _setup(args)
    reg = Registry(reg_path)
    t = reg.get(args.id)
    if t is None:
        raise ValueError("no token %s in %s" % (args.id, reg_path))
    json.dump(t, sys.stdout, indent=2)
    sys.stdout.write("\n")
    if args.material:
        secret = load_secret(secret_path, create=False)
        v = tokens.material(secret, t["id"], _link(cfg, args))
        text, _ = tokens.render(t["type"], v, t.get("placement", ""))
        ok = tokens.secret_hashes(v, tokens.SECRETS[t["type"]]) == t.get("sha256", {})
        if not ok:
            sys.stderr.write("agentwall: warning: regenerated material does not match the stored hashes "
                             "(different secret, URL or zone than at creation)\n")
        sys.stdout.write(text)
    return EXIT_OK


def cmd_revoke(args):
    _, _, reg_path = _setup(args)
    reg = Registry(reg_path)
    t = reg.revoke(args.id)
    reg.save()
    sys.stdout.write("%s revoked at %s\n" % (t["id"], t["revoked"]))
    return EXIT_OK


def cmd_export(args):
    _, _, reg_path = _setup(args)
    reg = Registry(reg_path)
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        if args.format == "json":
            json.dump({"schema": "agentwall-canary-export/1",
                       "tokens": [{k: t.get(k) for k in ("id", "type", "placement", "created", "revoked", "note")}
                                  for t in reg.tokens]}, out, indent=2)
            out.write("\n")
        else:
            w = csv.writer(out, lineterminator="\n")
            w.writerow(["id", "type", "placement", "created", "revoked", "note"])
            for t in reg.tokens:
                w.writerow([t["id"], t["type"], t.get("placement", ""), t["created"], t.get("revoked") or "",
                            t.get("note", "")])
    finally:
        if args.output:
            out.close()
    return EXIT_OK


def cmd_serve(args):
    from .. import events
    from .server import CanaryService
    cfg, secret_path, reg_path = _setup(args)
    e = cfg.events()
    writer = events.EventWriter(args.events or e["file"], e["max_bytes"], e["backups"], e["ip_mode"])
    secret = load_secret(secret_path)
    svc = CanaryService(cfg, writer=writer, secret=secret)
    svc.registry = Registry(reg_path)
    addr = None
    if args.listen:
        from ..httpbase import parse_listen
        addr = parse_listen(args.listen, 8086)
    svc.start(addr)
    sys.stderr.write("agentwall canary: http on %s:%d" % (svc.http.server_address[0], svc.http.port))
    if svc.dns:
        sys.stderr.write(", dns on udp %d for %s" % (svc.dns.port, svc.dns.zone.zone))
    for t in svc.tcp:
        sys.stderr.write(", %s on %d" % (t.protocol, t.port))
    sys.stderr.write("; events to %s; alerts %s\n" % (writer.path or "stdout",
                                                       "on" if svc.notifier.enabled else "off"))
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    try:
        while not stop:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    svc.stop()
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "canary_command", None)
    table = {"new": cmd_new, "list": cmd_list, "show": cmd_show, "revoke": cmd_revoke,
             "export": cmd_export, "serve": cmd_serve}
    if cmd in table:
        return table[cmd](args)
    parser.print_help()
    return EXIT_ERROR
