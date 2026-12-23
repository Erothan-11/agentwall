# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall mcp-audit': scan, repo, pin, verify, locations, checks.

Offline and read-only: no server is started, nothing is fetched, the configs
are never written. The only files written are the ones named on the command
line or in mcp-audit.ini: the lock, its key, the report and the events. 'repo' runs git read-only, with
the repository's program-running settings overridden (see repo.py).
"""

import fnmatch
import os
import sys

from ..dconfig import load_secret
from ..report import C
from . import lock as lockmod
from . import output, repo, servers, tools
from .config import LEVELS, Config
from .finding import dedupe

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2


def add_parser(sub):
    p = sub.add_parser("mcp-audit", help="offline audit of MCP and agent configs and tool descriptions",
                       description="Static audit of MCP server definitions and agent settings (Claude Code and "
                                   "Desktop, Cursor, VS Code, Windsurf, Codex, Gemini CLI, Continue, Zed, Cline and "
                                   "more), and of tool lists you export: injection patterns, hidden characters, "
                                   "description pins. It never starts a server and sends nothing.")
    ps = p.add_subparsers(dest="mcp_command", metavar="SUBCOMMAND")

    def common(x):
        x.add_argument("-c", "--config", metavar="FILE", help="mcp-audit.ini (default: $AGENTWALL_MCP_AUDIT_CONFIG)")
        x.add_argument("--signatures", metavar="FILE", help="override [mcp-audit] signatures")
        x.add_argument("--no-color", action="store_true")

    def report(x):
        fmt = x.add_mutually_exclusive_group()
        fmt.add_argument("--json", action="store_true", help="JSON report")
        fmt.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 report (code scanning)")
        x.add_argument("--sarif-root", metavar="DIR", help="make SARIF paths relative to DIR (default: the "
                                                           "current directory)")
        x.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
        x.add_argument("--emit", metavar="FILE", help="append mcp-* events (JSON lines); default: [mcp-audit] "
                                                      "events_out")
        x.add_argument("--fail-on", choices=LEVELS, help="exit 1 at this level or above (default: [mcp-audit] "
                                                         "fail_on, high)")
        x.add_argument("-v", "--verbose", action="store_true", help="also low findings and the server list")

    def where(x):
        x.add_argument("--home", metavar="DIR", action="append", help="home directory to look in, repeatable "
                                                                      "(default: [mcp-audit] homes, then ~)")
        x.add_argument("--project", metavar="DIR", action="append", help="project directory, repeatable "
                                                                         "(default: the current directory)")
        x.add_argument("--root", metavar="DIR", help="prefix for absolute config paths (mounted images, tests)")
        x.add_argument("--no-system", action="store_true", help="skip absolute (managed, system-wide) paths")
        x.add_argument("--no-discover", action="store_true", help="only the paths given")

    def lockargs(x):
        x.add_argument("--lock", metavar="FILE", help="lock file (default: [mcp-audit] lock)")
        x.add_argument("--key-file", metavar="FILE", help="HMAC key for the lock (default: [mcp-audit] key_file; "
                                                          "none: unsigned)")

    s = ps.add_parser("scan", help="audit configs (found or given) and, with --tools, exported tool lists")
    common(s)
    s.add_argument("paths", nargs="*", metavar="PATH", help="config files, or project directories")
    s.add_argument("--tools", metavar="PATH", action="append", help="tools/list export or server.json, file or "
                                                                     "directory, repeatable")
    where(s)
    lockargs(s)
    report(s)

    r = ps.add_parser("repo", help="check a cloned or unpacked repository before an agent or editor opens it",
                      description="What a repository runs or tells the agent when its folder is opened: agent "
                                  "hooks and env, instruction files with hidden text, editor tasks that run on "
                                  "open, git config that runs programs, install scripts, .pth files, links out "
                                  "of the tree, and agent-signed or other-branch changes to those files.")
    common(r)
    r.add_argument("paths", nargs="*", metavar="DIR", help="repository folders (default: the current directory)")
    r.add_argument("--no-git", action="store_true", help="do not run git (no ignore list, no history checks)")
    r.add_argument("--include-ignored", action="store_true", help="also walk files git ignores (an unpacked "
                                                                   "archive can hide files behind its .gitignore)")
    r.add_argument("--max-commits", type=int, metavar="N", help="commits looked at per history check "
                                                                 "(default: [repo] max_commits; 0: none)")
    report(r)

    pn = ps.add_parser("pin", help="record SHA-256 pins of the tools in the manifests given")
    common(pn)
    pn.add_argument("tools", nargs="+", metavar="PATH", help="tools/list exports or server.json, files or "
                                                             "directories")
    lockargs(pn)
    pn.add_argument("--server", metavar="NAME", action="append", help="only update these servers in an existing "
                                                                       "lock, repeatable")
    pn.add_argument("--force", action="store_true", help="pin even when the text checks find high findings")
    pn.add_argument("--json", action="store_true")

    v = ps.add_parser("verify", help="compare the manifests given with the lock (added, removed, changed tools)")
    common(v)
    v.add_argument("tools", nargs="+", metavar="PATH")
    lockargs(v)
    v.add_argument("--partial", action="store_true", help="do not report pinned servers missing from the input")
    report(v)

    lo = ps.add_parser("locations", help="the config paths looked at, and which exist")
    common(lo)
    where(lo)
    lo.add_argument("--all", action="store_true", help="also the paths that do not exist")

    ch = ps.add_parser("checks", help="the checks, their severity and framework ids")
    common(ch)
    return p


# --- helpers ---------------------------------------------------------------

def _cfg(args):
    path = args.config or os.environ.get("AGENTWALL_MCP_AUDIT_CONFIG") or None
    cfg = Config(path)
    if getattr(args, "signatures", None):
        cfg.signatures_path = args.signatures
    if getattr(args, "lock", None):
        cfg.lock = os.path.expanduser(args.lock)
    if getattr(args, "key_file", None):
        cfg.key_file = os.path.expanduser(args.key_file)
    return cfg


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _key(cfg, create):
    if not cfg.key_file:
        return None
    existed = os.path.exists(cfg.key_file)
    if not existed and not create:
        raise ValueError("the lock key %s does not exist" % cfg.key_file)
    key = load_secret(cfg.key_file, create=create)
    if not existed:
        sys.stderr.write("agentwall mcp-audit: created the lock key %s; keep it out of the repository\n"
                         % cfg.key_file)
    return key


def _places(args, cfg):
    explicit = [p for p in getattr(args, "paths", []) or []]
    files = [p for p in explicit if not os.path.isdir(p)]
    projects = list(args.project or []) + [p for p in explicit if os.path.isdir(p)]
    homes = list(args.home or [])
    discover = cfg.discover and not args.no_discover
    if discover and not explicit:
        homes = homes or cfg.homes or [os.path.expanduser("~")]
        projects = projects or cfg.projects or [os.getcwd()]
    for f in files:
        if not os.path.isfile(f):
            raise ValueError("%s: no such file or directory" % f)
    return files, projects, homes, discover and not explicit


def _filtered(findings, cfg):
    out = []
    for f in findings:
        if f["check"] in cfg.checks_off:
            continue
        if f["file"] and any(fnmatch.fnmatchcase(f["file"], p) for p in cfg.allow_paths):
            continue
        out.append(f)
    return dedupe(out)


def _emit(args, cfg, findings):
    path = getattr(args, "emit", None) or cfg.events_out
    if path:
        output.write_events(findings, path)


def _finish(args, cfg, sigs, result, fallback_file=""):
    out = open(args.output, "w", encoding="utf-8", newline="\n") if args.output else sys.stdout
    try:
        _color(args, out)
        if args.json:
            output.render_json(result, out)
        elif args.sarif:
            output.render_sarif(result, out, sigs, root=args.sarif_root or os.getcwd(), fallback_file=fallback_file)
        else:
            output.render_terminal(result, out, verbose=args.verbose)
    finally:
        if args.output:
            out.close()
    _emit(args, cfg, result["findings"])
    return EXIT_ALERT if cfg.failing(result["findings"], args.fail_on) else EXIT_OK


def _manifest_info(ms):
    return [{"server": m.server, "file": m.source, "kind": m.kind, "tools": len(m.tools), "error": m.error}
            for m in ms]


# --- commands --------------------------------------------------------------

def cmd_scan(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    files, projects, homes, discovering = _places(args, cfg)
    system = (discovering or bool(args.root)) and not args.no_system
    found = servers.discover(sigs, homes, projects, root=args.root or "", system=system) \
        if (discovering or projects or homes or args.root) else []
    for f in files:
        ap = os.path.abspath(f)
        if ap not in [p for _n, p in found]:
            found.append((servers.guess_name(sigs, ap), ap))
    findings, inv, notes = [], [], []
    for name, path in found:
        srvs, fs, err = servers.audit_file(name, path, sigs, cfg, homes)
        if err:
            notes.append("%s: %s" % (path, err))
        findings += fs
        inv += [servers.inventory(s, sigs) for s in srvs]
    manifests = tools.load(args.tools or cfg.tools) if (args.tools or cfg.tools) else []
    if manifests:
        findings += tools.audit(manifests, sigs, cfg)
    lock_file = ""
    if manifests and (args.lock or os.path.exists(cfg.lock)):
        lock_file = cfg.lock
        doc = lockmod.load(cfg.lock)
        more, note = lockmod.check_signature(doc, _key(cfg, False), cfg.lock, sigs)
        findings += more + lockmod.compare(doc, manifests, sigs, partial=True)
        notes.append(note)
    if not found and not manifests:
        notes.append("no agent or MCP config found (see 'mcp-audit locations')")
    stats = {"configs": len(found), "servers": len(inv), "tool manifests": len(manifests),
             "tools": sum(len(m.tools) for m in manifests)}
    if lock_file:
        stats["lock"] = lock_file
    result = output.result_dict(_filtered(findings, cfg), stats, inv, _manifest_info(manifests), notes)
    return _finish(args, cfg, sigs, result, fallback_file=lock_file)


def cmd_repo(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    roots = args.paths or [os.getcwd()]
    findings, inv, notes = [], [], []
    stats = {}
    for root in roots:
        if args.max_commits is not None:
            sigs.cp.set("repo", "max_commits", str(max(0, args.max_commits)))
        fs, st, srv, nt = repo.scan(root, sigs, cfg, use_git=not args.no_git, include_ignored=args.include_ignored)
        findings += fs
        inv += srv
        notes += nt
        if len(roots) == 1:
            stats = st
        else:
            for k, v in st.items():
                if isinstance(v, int):
                    stats[k] = stats.get(k, 0) + v
            stats["repositories"] = len(roots)
    result = output.result_dict(_filtered(findings, cfg), stats, inv, (), notes)
    if args.sarif and not args.sarif_root and len(roots) == 1:
        args.sarif_root = roots[0]
    return _finish(args, cfg, sigs, result)


def cmd_pin(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    _color(args, sys.stdout)
    manifests = tools.load(args.tools)
    bad = [m for m in manifests if m.error]
    for m in bad:
        sys.stderr.write("agentwall mcp-audit: %s: %s (not pinned)\n" % (m.source, m.error))
    good = [m for m in manifests if not m.error]
    if not good:
        raise ValueError("no readable tool manifest given")
    high = [f for f in _filtered(tools.audit(good, sigs, cfg), cfg) if f["level"] == "high"]
    if high and not args.force:
        sys.stdout.write("Not pinned: %d high finding(s) in the tool text; review them with 'mcp-audit scan --tools' "
                         "or pin anyway with --force.\n" % len(high))
        for f in high[:20]:
            sys.stdout.write("  %s %s/%s: %s\n" % (f["check"], f["server"], f["tool"], f["detail"]))
        return EXIT_ALERT
    notes = []
    previous = lockmod.load(cfg.lock) if os.path.exists(cfg.lock) else None
    doc = lockmod.build(good, previous, notes)
    if args.server:
        if previous is None:
            raise ValueError("--server needs an existing lock (%s)" % cfg.lock)
        missing = [s for s in args.server if s not in doc["servers"]]
        if missing:
            raise ValueError("not in the manifests given: %s" % ", ".join(missing))
        doc = lockmod.merge(previous, doc, args.server)
    doc = lockmod.save(cfg.lock, doc, _key(cfg, True))
    if args.json:
        output.render_json({"lock": cfg.lock, "servers": {s: len(e["tools"]) for s, e in doc["servers"].items()},
                            "signed": "signature" in doc, "notes": notes}, sys.stdout)
    else:
        for n in notes:
            sys.stdout.write("note: %s\n" % n)
        for s, e in sorted(doc["servers"].items()):
            sys.stdout.write("  %-28s %3d tools%s\n" % (s[:28], len(e["tools"]),
                                                       ", %d packages" % len(e["packages"]) if e["packages"] else ""))
        sys.stdout.write("Pinned %d server(s) in %s (%s).\n" % (len(doc["servers"]), cfg.lock,
                                                              "signed" if "signature" in doc else "unsigned"))
    return EXIT_OK


def cmd_verify(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    if not os.path.exists(cfg.lock):
        raise ValueError("no lock file %s: run 'mcp-audit pin' first" % cfg.lock)
    doc = lockmod.load(cfg.lock)
    manifests = tools.load(args.tools)
    findings, note = lockmod.check_signature(doc, _key(cfg, False), cfg.lock, sigs)
    findings += lockmod.compare(doc, manifests, sigs, partial=args.partial)
    for m in manifests:
        if m.error:
            findings += tools.audit([m], sigs, cfg)
    stats = {"lock": cfg.lock, "pinned servers": len(doc.get("servers", {})), "tool manifests": len(manifests),
             "tools": sum(len(m.tools) for m in manifests)}
    result = output.result_dict(_filtered(findings, cfg), stats, (), _manifest_info(manifests), [note])
    return _finish(args, cfg, sigs, result, fallback_file=cfg.lock)


def cmd_locations(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    homes = args.home or cfg.homes or [os.path.expanduser("~")]
    projects = args.project or cfg.projects or [os.getcwd()]
    found = dict((p, n) for n, p in servers.discover(sigs, homes, projects, root=args.root or "",
                                                     system=not args.no_system))
    if args.all:
        for name, paths in sigs.locations:
            for p in paths:
                sys.stdout.write("  %-18s %s\n" % (name, p))
        sys.stdout.write("\n")
    for p, n in found.items():
        sys.stdout.write("  %-18s %s\n" % (n, p))
    sys.stdout.write("%d config file(s) found in %d home(s) and %d project(s).\n" % (len(found), len(homes),
                                                                                   len(projects)))
    return EXIT_OK


def cmd_checks(args):
    cfg = _cfg(args)
    sigs = cfg.signatures()
    for cid, c in sigs.checks.items():
        sys.stdout.write("%-24s %-6s %s\n" % (cid, c.severity, c.title))
        ids = c.asi + c.llm + c.atlas
        if ids:
            sys.stdout.write("%-31s %s\n" % ("", ", ".join("%s %s" % (i, sigs.frameworks.get(i, "")) for i in ids)))
    for k, v in sigs.sources.items():
        sys.stdout.write("source %s: %s\n" % (k, v))
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "mcp_command", None)
    if cmd == "scan":
        return cmd_scan(args)
    if cmd == "repo":
        return cmd_repo(args)
    if cmd == "pin":
        return cmd_pin(args)
    if cmd == "verify":
        return cmd_verify(args)
    if cmd == "locations":
        return cmd_locations(args)
    if cmd == "checks":
        return cmd_checks(args)
    parser.print_help()
    return EXIT_ERROR
