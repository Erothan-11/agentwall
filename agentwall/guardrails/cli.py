# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall guardrails': mcp-proxy, hook, test, explain, profiles, audit verify|show|rotate.

The policy comes from --policy or $AGENTWALL_GUARDRAILS_POLICY, the profile
from --profile, $AGENTWALL_GUARDRAILS_PROFILE or [guardrails] profile. No
command here edits an agent's settings: docs/guardrails.md shows the
snippets to add by hand.
"""

import json
import os
import sys

from ..dconfig import load_secret
from ..httpbase import parse_listen
from ..logparse import parse_time_arg
from ..report import C
from . import hooks as hookmod
from . import mcpproxy
from .audit import AuditLog
from .engine import Guard, make_notifier
from .policy import Policy

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2


def add_parser(sub):
    p = sub.add_parser("guardrails", help="tool allowlists, argument checks and an audit log for your own agents",
                       description="Runtime guardrails for AI agents you operate: an MCP proxy (stdio and "
                                   "streamable HTTP), PreToolUse/PostToolUse hooks for Claude Code, Codex and "
                                   "Gemini CLI, a Python API, and a hash-chained audit log of every tool call.")
    ps = p.add_subparsers(dest="guardrails_command", metavar="SUBCOMMAND")

    def pol(x, profile=True):
        x.add_argument("--policy", metavar="FILE", help="policy file (default: $AGENTWALL_GUARDRAILS_POLICY)")
        if profile:
            x.add_argument("--profile", metavar="NAME", help="profile (default: $AGENTWALL_GUARDRAILS_PROFILE, "
                                                             "then [guardrails] profile)")
        x.add_argument("--no-color", action="store_true")

    m = ps.add_parser("mcp-proxy", help="run an MCP server behind the guard (stdio), or proxy an HTTP one",
                      description="stdio: guardrails mcp-proxy --policy P -- COMMAND [ARGS]. "
                                  "HTTP: guardrails mcp-proxy --policy P --http-listen 127.0.0.1:8765 --upstream URL.")
    pol(m)
    m.add_argument("--server", metavar="NAME", help="server name, tools are SERVER.TOOL in the policy "
                                                     "(default: the command's base name, or the upstream host)")
    m.add_argument("--session", metavar="ID", help="session id for budgets and the audit log (default: random)")
    m.add_argument("--agent", metavar="NAME", help="agent label recorded in the audit log")
    m.add_argument("--ask", choices=("deny", "allow"), default="deny",
                   help="what an 'ask' decision does here, where nobody can be asked (default: deny)")
    m.add_argument("--deny-as-result", action="store_true",
                   help="answer refused calls with a tool result (isError) instead of a JSON-RPC error")
    m.add_argument("--show-denied", action="store_true", help="do not hide denied tools from tools/list")
    m.add_argument("--state", metavar="FILE", help="rate and budget state (default: in memory)")
    m.add_argument("--no-audit", action="store_true", help="do not write the audit log")
    m.add_argument("--http-listen", metavar="HOST:PORT", help="streamable HTTP mode: listen here (loopback)")
    m.add_argument("--upstream", metavar="URL", help="streamable HTTP mode: the MCP endpoint to forward to")
    m.add_argument("--allow-origin", metavar="ORIGIN", action="append", default=[],
                   help="HTTP mode: browser Origin allowed besides localhost, repeatable")
    m.add_argument("server_command", nargs="*", metavar="-- COMMAND", help="the MCP server command (stdio mode)")

    h = ps.add_parser("hook", help="PreToolUse/PostToolUse hook for an agent CLI (JSON on stdin)",
                      description="Reads one hook call on stdin and prints the decision in the agent's format.")
    h.add_argument("agent", choices=hookmod.AGENTS)
    pol(h)
    h.add_argument("--explicit-allow", action="store_true",
                   help="print an allow decision (skips the agent's own prompt) instead of nothing")
    h.add_argument("--fail-open", action="store_true", help="on an internal error print nothing instead of deny")
    h.add_argument("--agent-label", metavar="NAME", help="agent label recorded in the audit log")
    h.add_argument("--no-audit", action="store_true")

    t = ps.add_parser("test", help="evaluate a policy against sample calls (JSON lines), for CI")
    pol(t, profile=False)
    t.add_argument("cases", nargs="+", metavar="CASES.jsonl")
    t.add_argument("--json", action="store_true")
    t.add_argument("-v", "--verbose", action="store_true", help="also the cases that pass")

    e = ps.add_parser("explain", help="the decision for one call, with every rule that applied")
    pol(e)
    e.add_argument("tool", metavar="TOOL")
    e.add_argument("args", nargs="?", default="{}", metavar="ARGS_JSON", help="arguments as JSON (default: {})")
    e.add_argument("--cwd", metavar="DIR", help="working directory of the agent (default: current)")
    e.add_argument("--server", metavar="NAME", help="MCP server name (TOOL is then the bare tool name)")
    e.add_argument("--json", action="store_true")

    pr = ps.add_parser("profiles", help="the profiles of a policy")
    pol(pr, profile=False)

    a = ps.add_parser("audit", help="verify, show or rotate the audit log")
    aps = a.add_subparsers(dest="audit_command", metavar="ACTION")

    def alog(x):
        pol(x, profile=False)
        x.add_argument("--log", metavar="FILE", help="audit log (default: [guardrails] audit_log)")
        x.add_argument("--key-file", metavar="FILE", help="HMAC key (default: [guardrails] audit_key_file)")

    v = aps.add_parser("verify", help="check the hash chain, the signatures and the head")
    alog(v)
    v.add_argument("--json", action="store_true")
    v.add_argument("--require-signed", action="store_true", help="unsigned records are problems even without a key")
    s = aps.add_parser("show", help="records, filtered")
    alog(s)
    s.add_argument("--tool", metavar="GLOB")
    s.add_argument("--decision", metavar="LIST", help="allow,ask,deny")
    s.add_argument("--session", metavar="ID")
    s.add_argument("--profile", metavar="NAME")
    s.add_argument("--event", metavar="NAME", help="call, result, cancel, start, stop, tamper")
    s.add_argument("--since", metavar="TIME", help="2026-12-01, 2026-12-01T10:00, 24h, 7d")
    s.add_argument("--flagged", action="store_true", help="only records with flags (injection, secrets)")
    s.add_argument("--limit", type=int, default=0, metavar="N", help="the last N records only")
    s.add_argument("--json", action="store_true", help="JSON lines")
    r = aps.add_parser("rotate", help="start a new file now (the chain continues)")
    alog(r)
    p.audit_parser = a
    return p


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


def _policy(args, required=True):
    path = getattr(args, "policy", None) or os.environ.get("AGENTWALL_GUARDRAILS_POLICY")
    if not path:
        if required:
            raise ValueError("no policy: give --policy FILE or set AGENTWALL_GUARDRAILS_POLICY")
        return None
    return Policy(path)


def _profile(args, policy):
    name = getattr(args, "profile", None) or os.environ.get("AGENTWALL_GUARDRAILS_PROFILE") or None
    policy.profile(name)        # raises for an unknown profile
    return name


def cmd_mcp_proxy(args):
    policy = _policy(args)
    profile = _profile(args, policy)
    cmd = list(args.server_command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    http_mode = bool(args.http_listen or args.upstream)
    if http_mode and not (args.http_listen and args.upstream):
        raise ValueError("HTTP mode needs both --http-listen and --upstream")
    if http_mode and cmd:
        raise ValueError("give either a server command (stdio) or --http-listen/--upstream (HTTP), not both")
    if not http_mode and not cmd:
        raise ValueError("no MCP server command: guardrails mcp-proxy --policy P -- COMMAND [ARGS]")
    from urllib.parse import urlsplit
    server = args.server or (urlsplit(args.upstream).hostname if http_mode else
                             os.path.basename(cmd[0]).rsplit(".", 1)[0])
    guard = Guard(policy, source="mcp-proxy", audit=not args.no_audit, state=args.state or "memory",
                  notifier=make_notifier(policy), agent=args.agent)
    relay = mcpproxy.Relay(guard, server, profile=profile, session=args.session, agent=args.agent,
                           deny_as_result=args.deny_as_result, ask=args.ask, hide_denied=not args.show_denied)
    try:
        if http_mode:
            host, port = parse_listen(args.http_listen, 8765)
            if host not in ("127.0.0.1", "::1", "localhost"):
                sys.stderr.write("agentwall guardrails: warning: listening on %s, not loopback; the proxy has no "
                                 "authentication of its own\n" % host)
            proxy = mcpproxy.HttpProxy(relay, (host, port), args.upstream, allow_origins=args.allow_origin)
            sys.stderr.write("agentwall guardrails: MCP HTTP proxy on %s:%d -> %s (profile %s)\n" % (
                host, port, server, profile or policy.default_profile))
            try:
                proxy.serve()
            except KeyboardInterrupt:
                pass
            return EXIT_OK
        try:
            return mcpproxy.StdioProxy(relay, cmd).run()
        except FileNotFoundError:
            raise ValueError("cannot start the MCP server: %s not found" % cmd[0])
    finally:
        guard.close()


def cmd_hook(args):
    raw = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read().encode("utf-8")
    data = None
    try:
        data = json.loads(raw.decode("utf-8-sig") or "{}")
        if not isinstance(data, dict):
            raise ValueError("hook input is not a JSON object")
        policy = _policy(args)
        profile = _profile(args, policy)
        guard = Guard(policy, source="hook-%s" % args.agent, audit=not args.no_audit, state="policy",
                      notifier=make_notifier(policy), agent=args.agent_label)
        try:
            out, code, err = hookmod.handle(args.agent, data, guard, profile, args.explicit_allow, args.agent_label)
        finally:
            notifier = guard.notifier
            guard.close()
            if notifier is not None:
                _drain(notifier)
    except Exception as e:  # fail closed, in the agent's own format
        out, code, err = hookmod.fail_output(args.agent, data, str(e), args.fail_open)
    if err:
        sys.stderr.write(err)
    if out is not None:
        try:
            sys.stdout.write(hookmod.dumps(out) + "\n")
            sys.stdout.flush()
        except (OSError, ValueError) as e:
            sys.stderr.write("agentwall guardrails: %s\n" % e)
            return 2
    return code


def _drain(notifier, timeout=3.0):
    """Give queued alerts a moment to go out before a short-lived hook process exits."""
    import time
    end = time.time() + timeout
    while time.time() < end and not notifier.q.empty():
        time.sleep(0.05)


def _expect_ok(expect, got):
    if isinstance(expect, list):
        return got in expect
    return got == expect


def cmd_test(args):
    _color(args, sys.stdout)
    default_policy = _policy(args, required=False)
    cache = {}
    results = []
    guards = {}
    for path in args.cases:
        base = os.path.dirname(os.path.abspath(path))
        with open(path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("//"):
                    continue
                try:
                    case = json.loads(line)
                except ValueError as e:
                    raise ValueError("%s:%d: not JSON: %s" % (path, n, e))
                if not isinstance(case, dict) or "tool" not in case or "expect" not in case:
                    raise ValueError("%s:%d: a case needs 'tool' and 'expect'" % (path, n))
                pol = default_policy
                if case.get("policy"):
                    pp = os.path.join(base, case["policy"])
                    if pp not in cache:
                        cache[pp] = Policy(pp)
                    pol = cache[pp]
                if pol is None:
                    raise ValueError("%s:%d: no policy (give --policy or a 'policy' in the case)" % (path, n))
                g = guards.get(id(pol))
                if g is None:
                    g = guards[id(pol)] = Guard(pol, source="test", audit=False, state="memory", events_out="")
                cwd = case.get("cwd")
                cwd = os.path.normpath(os.path.join(base, cwd)) if cwd else base
                ctx = {"profile": case.get("profile"), "session": case.get("session") or "test", "cwd": cwd,
                       "server": case.get("server")}
                for _ in range(max(0, int(case.get("repeat", 1)) - 1)):
                    g.check(case["tool"], case.get("args") or {}, ctx)
                d = g.check(case["tool"], case.get("args") or {}, ctx)
                ok = _expect_ok(case["expect"], d.decision)
                if ok and case.get("rule"):
                    ok = any(case["rule"] in r.rule for r in d.reasons) or case["rule"] in d.rule
                results.append({"file": path, "line": n, "name": case.get("name") or "%s:%d" % (
                    os.path.basename(path), n), "tool": d.tool, "expect": case["expect"], "got": d.decision,
                    "rule": d.rule, "message": d.message, "ok": ok})
    for g in guards.values():
        g.close()
    failed = [r for r in results if not r["ok"]]
    if args.json:
        json.dump({"cases": len(results), "failed": len(failed), "results": results}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for r in results:
            if r["ok"] and not args.verbose:
                continue
            tag = "%s[PASS]%s" % (C.GREEN, C.NC) if r["ok"] else "%s[FAIL]%s" % (C.RED, C.NC)
            print("%s %s: %s expected %s, got %s (%s)" % (tag, r["name"], r["tool"], r["expect"], r["got"],
                                                          r["message"][:120]))
        print("%d case(s), %d passed, %d failed" % (len(results), len(results) - len(failed), len(failed)))
    return EXIT_ALERT if failed else EXIT_OK


def cmd_explain(args):
    _color(args, sys.stdout)
    policy = _policy(args)
    profile = _profile(args, policy)
    try:
        call_args = json.loads(args.args)
    except ValueError as e:
        raise ValueError("ARGS_JSON is not JSON: %s" % e)
    g = Guard(policy, source="explain", audit=False, state="memory", events_out="")
    ctx = {"profile": profile, "cwd": args.cwd, "server": args.server, "session": "explain"}
    d = g.evaluate(args.tool, call_args, ctx)
    g.close()
    p = policy.profile(profile)
    names = list(dict.fromkeys([d.tool, d.raw_tool]))
    kinds = sorted(policy.sig.kinds(names))
    if args.json:
        out = d.as_dict()
        out["kinds"] = kinds
        out["updated_args"] = d.updated_args
        json.dump(out, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
    else:
        col = {"allow": C.GREEN, "ask": C.YELLOW, "deny": C.RED}.get(d.decision, "")
        print("%s%s%s  %s  (profile %s, rule %s)" % (col, d.decision.upper(), C.NC, d.tool, p.name, d.rule))
        print("  kinds: %s" % (", ".join(kinds) or "none (generic argument checks only)"))
        for r in d.reasons:
            print("  %-5s %-32s %s" % (r.level, r.rule, r.detail))
        for s in d.secrets:
            print("  secret %s %s %s" % (s["kind"], s["redacted"], s["digest"]))
        if d.updated_args is not None:
            print("  forwarded with secrets redacted")
    return EXIT_OK if d.decision == "allow" else EXIT_ALERT


def cmd_profiles(args):
    policy = _policy(args)
    for name in sorted(policy.profiles):
        p = policy.profiles[name]
        mark = "*" if name == policy.default_profile else " "
        print("%s %-22s default=%-5s allow=%d ask=%d deny=%d roots=%d  %s" % (
            mark, name, p.default, len(p.allow), len(p.ask), len(p.deny), len(p.roots), p.description))
    return EXIT_OK


def _audit_log(args):
    policy = _policy(args, required=not args.log)
    path = args.log or (policy.audit_log if policy else "")
    if not path:
        raise ValueError("no audit log: give --log FILE or a policy with audit_log")
    keyf = args.key_file or (policy.audit_key_file if policy else "")
    key = load_secret(keyf, create=False) if keyf else None
    backups = policy.audit_backups if policy else 5
    max_bytes = policy.audit_max_bytes if policy else 10 * 1024 * 1024
    return policy, AuditLog(path, key, max_bytes, backups)


def cmd_audit(args, parser):
    _color(args, sys.stdout)
    cmd = getattr(args, "audit_command", None)
    if cmd is None:
        parser.print_help()
        return EXIT_ERROR
    policy, log = _audit_log(args)
    if cmd == "rotate":
        print("rotated %s" % log.path if log.rotate() else "nothing to rotate in %s" % log.path)
        return EXIT_OK
    if cmd == "verify":
        if not log.files() and not os.path.exists(log.head_path):
            raise ValueError("%s does not exist" % log.path)
        res = log.verify(require_signed=True if args.require_signed else None)
        if not res["ok"] and policy is not None and policy.events_out:
            g = Guard(policy, source="audit-verify", audit=False, state="memory", notifier=make_notifier(policy))
            g._event("guardrail-tamper", None, {}, {"detail": "; ".join("%s: %s" % p for p in res["problems"][:5]),
                                                    "log": log.path})
            g.close()
        if args.json:
            json.dump(res, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            tag = "%s[OK]%s" % (C.GREEN, C.NC) if res["ok"] else "%s[TAMPERED]%s" % (C.RED, C.NC)
            print("%s %s: %d record(s), %s to %s, %d signed" % (tag, log.path, res["records"], res["first_seq"],
                                                                res["last_seq"], res["signed"]))
            for where, what in res["problems"]:
                print("  %s: %s" % (where, what))
            for n in res["notes"]:
                print("  note: %s" % n)
        return EXIT_OK if res["ok"] else EXIT_ALERT
    since = parse_time_arg(args.since).timestamp() if args.since else None
    dec = set(w for w in (args.decision or "").replace(",", " ").split() if w) or None
    recs = log.show(tool=args.tool, decision=dec, session=args.session, profile=args.profile, since=since,
                    event=args.event, flagged=args.flagged, limit=args.limit)
    for r in recs:
        if args.json:
            sys.stdout.write(json.dumps(r, sort_keys=True) + "\n")
            continue
        ev = r.get("event", "")
        if ev == "call":
            col = {"allow": C.GREEN, "ask": C.YELLOW, "deny": C.RED}.get(r.get("decision"), "")
            print("%s #%-5s %s%-5s%s %-28s %-26s %s" % (r.get("ts", ""), r.get("seq"), col, r.get("decision", ""),
                                                       C.NC, str(r.get("tool", ""))[:28], str(r.get("rule", ""))[:26],
                                                       str(r.get("args_preview", ""))[:100]))
        elif ev == "result":
            print("%s #%-5s %-5s %-28s %d bytes%s%s" % (r.get("ts", ""), r.get("seq"), "->", str(r.get("tool", ""))[:28],
                                                        r.get("result_bytes", 0),
                                                        " error" if r.get("result_error") else "",
                                                        "  flags: " + ", ".join(r["flags"]) if r.get("flags") else ""))
        else:
            extra = {k: v for k, v in r.items() if k not in ("v", "seq", "ts", "prev", "signature", "event")}
            print("%s #%-5s %-5s %s" % (r.get("ts", ""), r.get("seq"), ev, json.dumps(extra, sort_keys=True)[:140]))
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "guardrails_command", None)
    if cmd == "mcp-proxy":
        return cmd_mcp_proxy(args)
    if cmd == "hook":
        return cmd_hook(args)
    if cmd == "test":
        return cmd_test(args)
    if cmd == "explain":
        return cmd_explain(args)
    if cmd == "profiles":
        return cmd_profiles(args)
    if cmd == "audit":
        return cmd_audit(args, parser.audit_parser)
    parser.print_help()
    return EXIT_ERROR
