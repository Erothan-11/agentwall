# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall backup': baseline, verify, inspect, check-target, show.

Read-only towards the backups: nothing is extracted, restored, modified or
deleted. The only files written are the ones named on the command line
(the manifest of 'baseline', '--save', '--output', '--events') and the
per-install key the first 'baseline' creates in [backup] secret_file.
"""

import os
import secrets
import sys

from .. import __version__
from ..dconfig import load_secret
from ..guard.privacy import Hasher
from ..report import C
from . import admins as adm
from . import analysis, manifest as mf, output, target
from .config import LEVELS, Config, Rules
from .reader import Scanner

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
DEFAULT_CONFIG = "/etc/agentwall/backup.ini"


def add_parser(sub):
    p = sub.add_parser("backup", help="backup integrity: manifests, admins and scheduled tasks inside backups",
                       description="Hash a backup set into a signed manifest, compare later backups with it, list "
                                   "administrators and scheduled tasks found inside SQL dumps and file backups, "
                                   "and check that the backup destination cannot be wiped from here. Never "
                                   "extracts, restores or changes a backup.")
    ps = p.add_subparsers(dest="backup_command", metavar="SUBCOMMAND")

    def common(x, sources=True):
        x.add_argument("-c", "--config", metavar="FILE",
                       help="backup.ini (default: $AGENTWALL_BACKUP_CONFIG, then %s if present)" % DEFAULT_CONFIG)
        x.add_argument("--key-file", metavar="FILE", help="override [backup] secret_file (manifest key)")
        x.add_argument("--signatures", metavar="FILE", help="rules (default: signatures/backup.ini)")
        x.add_argument("--json", action="store_true", help="JSON report")
        x.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
        x.add_argument("--events", metavar="FILE", help="append backup-* events (JSON lines); default [backup] events")
        x.add_argument("--fail-on", choices=LEVELS[:-1] + ("none",),
                       help="exit 1 at this severity or above (default: [backup] fail_on, high)")
        x.add_argument("--top", type=int, default=40, metavar="N", help="findings shown (default 40)")
        x.add_argument("--all", action="store_true", help="also show info findings")
        x.add_argument("--no-alerts", action="store_true", help="do not send [alerts] messages")
        x.add_argument("--no-color", action="store_true")
        if sources:
            x.add_argument("sources", nargs="+", metavar="[LABEL=]SOURCE",
                           help="directory, .tar[.gz|.xz|.bz2], .zip, .sql[.gz|.xz|.bz2], or '-' with --format")
            x.add_argument("--format", choices=("tar", "sql"), help="format of '-' (stdin)")
            x.add_argument("--strip", metavar="N|auto", help="leading directories to drop from archive names "
                                                             "(default: [backup] strip, auto)")
            x.add_argument("--show-identities", action="store_true",
                           help="print administrator logins and emails in the terminal report (never in JSON, "
                                "events or manifests)")

    b = ps.add_parser("baseline", help="hash a known-good backup set into a signed manifest")
    common(b)
    b.add_argument("-m", "--manifest", required=True, metavar="FILE", help="manifest to write (.gz to compress)")
    b.add_argument("--no-sign", action="store_true", help="do not sign the manifest")

    v = ps.add_parser("verify", help="compare a backup set with a manifest")
    common(v)
    v.add_argument("-m", "--manifest", required=True, metavar="FILE", help="manifest of the known-good set")
    v.add_argument("--save", metavar="FILE", help="also write the manifest of this backup set (for the next run)")
    v.add_argument("--no-sign", action="store_true", help="with --save: do not sign")

    i = ps.add_parser("inspect", help="content checks only: webshell patterns, admins, scheduled tasks")
    common(i)

    t = ps.add_parser("check-target", help="read-only check of a backup destination and of retention")
    common(t, sources=False)
    t.add_argument("target", help="directory (or one file) holding the backups")
    t.add_argument("--pattern", action="append", metavar="GLOB", help="backup file names (default: [retention] "
                                                                       "pattern), repeatable")
    t.add_argument("--max-age", metavar="DURATION", help="newest copy older than this is stale (default 26h)")
    t.add_argument("--recursive", action="store_true", help="also look in subdirectories")

    s = ps.add_parser("show", help="summary of a manifest and its signature")
    s.add_argument("manifest")
    s.add_argument("-c", "--config", metavar="FILE")
    s.add_argument("--key-file", metavar="FILE")
    s.add_argument("--json", action="store_true")
    return p


def _cfg(args):
    path = args.config or os.environ.get("AGENTWALL_BACKUP_CONFIG") or \
        (DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG) else None)
    cfg = Config(path)
    if getattr(args, "key_file", None):
        cfg.secret_file = os.path.expanduser(args.key_file)
    if getattr(args, "strip", None):
        cfg.strip = "auto" if args.strip == "auto" else _int(args.strip, "--strip")
    if getattr(args, "max_age", None):
        from ..respond.config import parse_duration
        cfg.max_age = parse_duration(args.max_age, "--max-age")
    if getattr(args, "pattern", None):
        cfg.pattern = args.pattern
    if getattr(args, "recursive", False):
        cfg.recursive = True
    return cfg


def _int(v, what):
    try:
        return int(v)
    except ValueError:
        raise ValueError("%s must be a number or auto" % what)


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def parse_sources(items):
    out = []
    labels = set()
    for item in items:
        label, path = None, item
        if "=" in item and not os.path.exists(item):
            head, _, rest = item.partition("=")
            if head and "/" not in head and "\\" not in head:
                label, path = head, rest
        if label is None:
            label = "stdin" if path == "-" else mf.series(os.path.basename(os.path.normpath(path)))
        if label in labels:
            raise ValueError("two sources share the label %r: name them LABEL=PATH" % label)
        labels.add(label)
        if path != "-" and not os.path.exists(path):
            raise ValueError("%s does not exist" % path)
        out.append((label, path))
    if sum(1 for _l, p in out if p == "-") > 1:
        raise ValueError("only one source can be '-'")
    return out


def _key(cfg, create, quiet=False):
    existed = os.path.exists(cfg.secret_file)
    if not existed and not create:
        return None
    key = load_secret(cfg.secret_file, create=create)
    if not existed and not quiet:
        sys.stderr.write("agentwall backup: created the manifest key %s; keep it away from the backups "
                         "(see docs/backup.md)\n" % cfg.secret_file)
    return key


def _scan_all(cfg, rules, sources, fmt):
    sc = Scanner(rules, cfg.limits, adm.make_want(rules))
    out = []
    for label, path in sources:
        out.append(sc.scan(path, label, fmt if path == "-" else None, cfg.strip))
    return out


def _finish(args, cfg, command, findings, render):
    findings = analysis.sort_findings(findings)
    events = args.events or cfg.events
    if events:
        output.write_events(events, findings)
    if not args.no_alerts:
        output.send_alerts(cfg, command, findings)
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        _color(args, out)
        render(out, findings)
    finally:
        if args.output:
            out.close()
    level = args.fail_on or cfg.fail_on
    return EXIT_ALERT if output.failed(findings, level) else EXIT_OK


def _manifest_check(doc, key, path):
    status = mf.check(doc, key)
    info = {"path": path, "created": doc.get("created"), "signature": status,
            "key_id": (doc.get("signature") or {}).get("key_id") or doc.get("key_id")}
    fs = []
    if status == "invalid":
        fs.append(analysis.Finding("critical", "backup-manifest", "manifest-invalid",
                                   "the manifest signature does not match: it was changed after it was written",
                                   path=path))
    elif status == "unsigned":
        fs.append(analysis.Finding("medium", "backup-manifest", "manifest-unsigned",
                                   "the manifest is not signed: a change to it would go unnoticed", path=path))
    elif status == "no-key":
        fs.append(analysis.Finding("high", "backup-manifest", "manifest-unchecked",
                                   "no key to check the manifest signature", path=path))
    return info, fs


def cmd_baseline(args):
    cfg = _cfg(args)
    rules = Rules(args.signatures or cfg.signatures)
    key = _key(cfg, create=True)
    snap = analysis.Snapshot(_scan_all(cfg, rules, parse_sources(args.sources), args.format), cfg, rules, Hasher(key))
    findings = analysis.content_findings(snap, None)
    doc = snap.to_manifest(__version__)
    doc["key_id"] = mf.key_id(key)
    if not args.no_sign:
        mf.sign(doc, key)
    mf.save(args.manifest, doc)
    lines = ["manifest written: %s (%s, key %s)" % (args.manifest, "unsigned" if args.no_sign else "signed",
                                                    mf.key_id(key))]
    if any(f.rank >= 3 for f in findings):
        lines.append("WARNING: the set has high or critical findings; check them before trusting this baseline")

    def render(out, fs):
        if args.json:
            output.render_json(output.result_dict("baseline", __version__, snap, fs, extra={
                "manifest": {"path": args.manifest, "signed": not args.no_sign, "key_id": mf.key_id(key)}}), out)
        else:
            output.render_text("baseline", __version__, out, snap, fs, show_identities=args.show_identities,
                               top=args.top, show_info=args.all, extra_lines=lines)
    return _finish(args, cfg, "baseline", findings, render)


def cmd_verify(args):
    cfg = _cfg(args)
    rules = Rules(args.signatures or cfg.signatures)
    doc = mf.load(args.manifest)
    key = _key(cfg, create=False)
    if key is None:
        raise ValueError("the manifest key %s does not exist: verify needs the key the manifest was made with "
                         "(--key-file)" % cfg.secret_file)
    want_id = (doc.get("signature") or {}).get("key_id") or doc.get("key_id")
    if want_id and want_id != mf.key_id(key):
        raise ValueError("the manifest was made with key %s, %s is key %s" % (want_id, cfg.secret_file,
                                                                             mf.key_id(key)))
    minfo, findings = _manifest_check(doc, key, args.manifest)
    snap = analysis.Snapshot(_scan_all(cfg, rules, parse_sources(args.sources), args.format), cfg, rules, Hasher(key))
    findings += analysis.content_findings(snap, doc)
    more, summary = analysis.compare(snap, doc)
    findings += more
    lines = []
    if args.save:
        new = snap.to_manifest(__version__)
        new["key_id"] = mf.key_id(key)
        if not args.no_sign:
            mf.sign(new, key)
        mf.save(args.save, new)
        lines.append("manifest of this set written: %s" % args.save)

    def render(out, fs):
        if args.json:
            output.render_json(output.result_dict("verify", __version__, snap, fs, summary, minfo), out)
        else:
            output.render_text("verify", __version__, out, snap, fs, summary, minfo,
                               show_identities=args.show_identities, top=args.top, show_info=args.all,
                               extra_lines=lines)
    return _finish(args, cfg, "verify", findings, render)


def cmd_inspect(args):
    cfg = _cfg(args)
    rules = Rules(args.signatures or cfg.signatures)
    key = _key(cfg, create=False)
    note = []
    if key is None:
        key = secrets.token_bytes(32)
        note.append("no manifest key: pseudonyms are from a one-off key and will differ on the next run")
    snap = analysis.Snapshot(_scan_all(cfg, rules, parse_sources(args.sources), args.format), cfg, rules, Hasher(key))
    findings = analysis.content_findings(snap, None)

    def render(out, fs):
        if args.json:
            output.render_json(output.result_dict("inspect", __version__, snap, fs), out)
        else:
            output.render_text("inspect", __version__, out, snap, fs, show_identities=args.show_identities,
                               top=args.top, show_info=args.all, extra_lines=note)
    return _finish(args, cfg, "inspect", findings, render)


def cmd_check_target(args):
    cfg = _cfg(args)
    findings, rep = target.check(args.target, cfg)

    def render(out, fs):
        if args.json:
            output.render_json(output.result_dict("check-target", __version__, None, fs, extra={"target": rep}), out)
            return
        lines = ["target %s, as %s: %d backup file(s)" % (rep["target"], rep["user"], rep["files"]),
                 "writable here: directory %s, %d file(s)" % ("yes" if rep["directory_writable"] else "no",
                                                              rep["files_writable"])]
        if rep["lsattr"]:
            lines.append("attributes: %d immutable, %d append-only%s" % (
                rep["immutable"], rep["append_only"], "; directory %s" % "".join(rep.get("directory_attributes", ()))
                if rep.get("directory_attributes") else ""))
        else:
            lines.append("attributes: not checked (lsattr needs Linux and e2fsprogs)")
        if rep.get("mount"):
            m = rep["mount"]
            lines.append("mount: %s (%s)%s" % (m["point"], m["type"], ", read-only" if m["read_only"] else ""))
        for name, s in sorted(rep["series"].items()):
            lines.append("series %s: %d copies, newest %s, %.1f h old, %s%s" % (
                name, s["copies"], s["newest"], s["age_hours"], output._size(s["newest_size"]),
                ", every %.1f h" % s["interval_hours"] if s.get("interval_hours") else ""))
        output.render_text("check-target", __version__, out, None, fs, top=args.top, show_info=args.all,
                           extra_lines=lines)
    return _finish(args, cfg, "check-target", findings, render)


def cmd_show(args):
    import json
    cfg = Config(args.config) if args.config else Config(None)
    if args.key_file:
        cfg.secret_file = os.path.expanduser(args.key_file)
    doc = mf.load(args.manifest)
    key = _key(cfg, create=False)
    status = mf.check(doc, key)
    info = {"manifest": args.manifest, "created": doc.get("created"), "tool": doc.get("tool"), "signature": status,
            "key_id": (doc.get("signature") or {}).get("key_id") or doc.get("key_id"),
            "sources": [{"label": s["label"], "kind": s["kind"], "name": s.get("name"), "entries": len(s["entries"]),
                         "size": s.get("size"), "sha256": s.get("sha256"), "complete": s.get("complete")}
                        for s in doc.get("sources", ())],
            "databases": len(doc.get("databases", ())), "admins": len(doc.get("admins", ())),
            "schedules": len(doc.get("schedules", ())), "wp_cron": len(doc.get("wp_cron", ()))}
    if args.json:
        sys.stdout.write(json.dumps(info, indent=2, sort_keys=True) + "\n")
    else:
        print("manifest %s, created %s by %s" % (args.manifest, output._day(info["created"]), info["tool"]))
        print("  signature: %s (key %s)" % (status, info["key_id"] or "-"))
        for s in info["sources"]:
            print("  %s: %s %s, %d entries, %s" % (s["label"], s["kind"], s["name"], s["entries"],
                                                  output._size(s["size"])))
        print("  %d database dump(s), %d administrator(s), %d scheduled task(s), %d WordPress cron event(s)" % (
            info["databases"], info["admins"], info["schedules"], info["wp_cron"]))
    return EXIT_ALERT if status in ("invalid",) else EXIT_OK


def run(args, parser):
    cmd = getattr(args, "backup_command", None)
    handlers = {"baseline": cmd_baseline, "verify": cmd_verify, "inspect": cmd_inspect,
                "check-target": cmd_check_target, "show": cmd_show}
    if cmd not in handlers:
        parser.print_help()
        return EXIT_ERROR
    return handlers[cmd](args)
