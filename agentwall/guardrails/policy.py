# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guardrail policies: profiles, tool rules and the decision for one call.

A policy file is INI, like the rest of agentwall (examples/guardrails/):

  [guardrails]          default profile, audit log, key, events, state
  [alerts]              ntfy / webhook / mail, as in respond.ini
  [profile:NAME]        one agent profile: allowed, asked and denied tools,
                        path roots, shell, URL, secret and size rules,
                        rate and budget limits; 'inherit' copies another
  [tool:PROFILE:GLOB]   rules for the tools matching GLOB in PROFILE
                        (PROFILE * for every profile): decision, kind, rate,
                        budget, size, require./deny./ask. regexes per
                        argument, the argument names allowed

evaluate() is pure: it looks at the tool name and the arguments only. Rate
limits and budgets need state and live in engine.Guard. Unknown sections or
keys are errors, so a typo never turns a rule off.
"""

import configparser
import fnmatch
import ipaddress
import json
import os
import re
from urllib.parse import urlsplit

from ..dconfig import STATE_DIR
from . import shell as shellmod

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SIGNATURES = os.path.join(ROOT, "signatures", "guardrails.ini")
MCP_SIGNATURES = os.path.join(ROOT, "signatures", "mcp-audit.ini")
DECISIONS = ("allow", "ask", "deny")
RANK = {"flag": -1, "allow": 0, "ask": 1, "deny": 2}
LEVELS = ("allow", "ask", "deny")
KINDS = ("shell", "file", "fetch", "none")

GLOBAL_KEYS = ("profile", "signatures", "audit_log", "audit_key_file", "audit_max_bytes", "audit_backups",
               "events_out", "state", "preview_chars", "scan_results", "on_injection", "result_secrets")
ALERT_KEYS = ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port", "smtp_user",
              "smtp_password_env", "smtp_starttls", "on", "min_interval", "max_per_hour", "timeout")
PROFILE_KEYS = ("description", "inherit", "default", "allow", "ask", "deny", "max_arg_bytes", "secrets", "budget",
                "rate", "roots", "read_roots", "deny_paths", "sensitive", "sensitive_off", "outside_roots",
                "commands", "ask_commands", "deny_commands", "chaining", "pipes", "subshell", "inline_code", "run_written", "redirect",
                "background", "unparsable", "privilege", "shell_patterns_off", "shell_paths", "url_allow",
                "url_ask", "url_deny", "url_private", "url_default", "url_schemes")
PROFILE_PREFIX_KEYS = ("shell_pattern.",)
TOOL_KEYS = ("decision", "kind", "rate", "budget", "max_arg_bytes", "args_allowed", "description")
TOOL_PREFIX_KEYS = ("require.", "deny.", "ask.")
LIST_KEYS = ("allow", "ask", "deny", "roots", "read_roots", "deny_paths", "sensitive_off", "commands",
             "ask_commands", "deny_commands", "shell_patterns_off", "url_allow", "url_ask", "url_deny", "url_schemes")


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


def _lines(s):
    return [x.strip() for x in (s or "").splitlines() if x.strip()]


def _cp():
    cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None, delimiters=("=",),
                                   strict=False)
    cp.optionxform = str
    return cp


def parse_rate(text, where):
    """'30/60s', '10/min', '100/h' -> (count, seconds), or None for empty or 0."""
    t = (text or "").strip().lower().replace(" ", "")
    if not t or t in ("0", "none", "off"):
        return None
    m = re.match(r"^(\d+)/(\d*\.?\d*)(s|sec|m|min|h|hour|d|day)?$", t)
    if not m:
        raise ValueError("%s: rate must look like 30/60s, 10/min or 100/h, not %r" % (where, text))
    n = int(m.group(1))
    mult = {"s": 1, "sec": 1, None: 1, "m": 60, "min": 60, "h": 3600, "hour": 3600, "d": 86400, "day": 86400}
    num = float(m.group(2)) if m.group(2) else 1.0
    return (n, num * mult[m.group(3)]) if n > 0 else None


class Signatures:
    def __init__(self, path=None):
        self.path = path or DEFAULT_SIGNATURES
        cp = _cp()
        with open(self.path, encoding="utf-8") as f:
            cp.read_file(f)
        self.cp = cp
        t = cp["tools"] if cp.has_section("tools") else {}
        self.kind_globs = {k: _words(t.get(k, "")) for k in ("shell", "file", "fetch", "write")}
        a = cp["arguments"] if cp.has_section("arguments") else {}
        self.arg_names = {k: set(w.lower() for w in _words(a.get(k, ""))) for k in ("command", "path", "url")}
        s = cp["shell"] if cp.has_section("shell") else {}
        self.shells = set(_words(s.get("shells", "sh bash")))
        self.interpreters = set(_words(s.get("interpreters", "python perl")))
        self.wrappers = set(_words(s.get("wrappers", "sudo env")))
        self.privilege = set(_words(s.get("privilege", "sudo")))
        self.downloaders = set(_words(s.get("downloaders", "curl wget")))
        self.safe_redirects = set(w.lower() for w in _words(s.get("safe_redirects", "/dev/null")))
        self.shell_patterns = []
        if cp.has_section("shell-patterns"):
            for name, v in cp.items("shell-patterns"):
                level, _, rx = v.partition("|")
                level = level.strip()
                if level not in ("deny", "ask", "flag"):
                    raise ValueError("%s: [shell-patterns] %s: level must be deny, ask or flag" % (self.path, name))
                try:
                    self.shell_patterns.append((name, level, re.compile(rx.strip())))
                except re.error as e:
                    raise ValueError("%s: [shell-patterns] %s: %s" % (self.path, name, e))
        self.sensitive = self._regexes("sensitive-paths")
        self.secrets = self._regexes("secrets")
        self.result_secrets = self._regexes("result-secrets")
        u = cp["urls"] if cp.has_section("urls") else {}
        self.url_deny = [h.lower() for h in _words(u.get("deny", ""))]
        self.url_schemes = set(w.lower() for w in _words(u.get("schemes", "http https")))
        self.injection = []
        self.exfil_hosts = []
        if os.path.exists(MCP_SIGNATURES):
            mcp = _cp()
            with open(MCP_SIGNATURES, encoding="utf-8") as f:
                mcp.read_file(f)
            if mcp.has_section("injection"):
                for k, v in mcp.items("injection"):
                    self.injection.append((k, re.compile(v.strip())))
            self.exfil_hosts = [h.lower() for h in _words(mcp.get("exfil", "hosts", fallback=""))]

    def _regexes(self, section):
        out = []
        if self.cp.has_section(section):
            for k, v in self.cp.items(section):
                try:
                    out.append((k, re.compile(v.strip())))
                except re.error as e:
                    raise ValueError("%s: [%s] %s: %s" % (self.path, section, k, e))
        return out

    def kinds(self, names):
        out = set()
        for k in ("shell", "file", "fetch"):
            if any(fnmatch.fnmatchcase(n, g) for n in names for g in self.kind_globs[k]):
                out.add(k)
        return out

    def writes(self, names):
        return any(fnmatch.fnmatchcase(n, g) for n in names for g in self.kind_globs["write"])


def canonical(name, server=None):
    """server.tool for MCP tools, the native name otherwise. mcp__srv__tool becomes srv.tool."""
    name = str(name or "")
    if server:
        return "%s.%s" % (server, name)
    if name.startswith("mcp__") and "__" in name[5:]:
        srv, tool = name[5:].split("__", 1)
        return "%s.%s" % (srv, tool)
    return name


def _match(names, globs):
    for g in globs:
        if any(fnmatch.fnmatchcase(n, g) for n in names):
            return g
    return None


class ToolRule:
    def __init__(self, profile, glob, sect, where):
        self.profile, self.glob, self.where = profile, glob, where
        self.decision = sect.get("decision", "").strip() or None
        if self.decision and self.decision not in DECISIONS:
            raise ValueError("%s: decision must be allow, ask or deny" % where)
        self.kind = sect.get("kind", "").strip() or None
        if self.kind and self.kind not in KINDS:
            raise ValueError("%s: kind must be one of %s" % (where, ", ".join(KINDS)))
        self.rate = parse_rate(sect.get("rate", ""), where)
        self.budget = _int(sect.get("budget", ""), where + " budget", 0)
        self.max_arg_bytes = _int(sect.get("max_arg_bytes", ""), where + " max_arg_bytes", 0)
        self.args_allowed = set(w.lower() for w in _words(sect.get("args_allowed", ""))) or None
        self.constraints = []      # (level, arg, regex)
        for k, v in sect.items():
            for pre, level in (("require.", "require"), ("deny.", "deny"), ("ask.", "ask")):
                if k.lower().startswith(pre):
                    try:
                        self.constraints.append((level, k[len(pre):].lower(), re.compile(v.strip())))
                    except re.error as e:
                        raise ValueError("%s: %s: %s" % (where, k, e))


def _int(v, where, default):
    v = (v or "").strip()
    if not v:
        return default
    try:
        return int(v)
    except ValueError:
        raise ValueError("%s must be a whole number, not %r" % (where, v))


class Profile:
    def __init__(self, name, values, where):
        self.name, self.where = name, where
        g = values.get
        self.description = g("description", "")
        self.default = g("default", "deny") or "deny"
        if self.default not in DECISIONS:
            raise ValueError("%s: default must be allow, ask or deny" % where)
        lists = {k: (_lines(g(k, "")) if k in ("roots", "read_roots", "deny_paths") else _words(g(k, "")))
                 for k in LIST_KEYS}
        self.allow, self.ask, self.deny = lists["allow"], lists["ask"], lists["deny"]
        self.max_arg_bytes = _int(g("max_arg_bytes", ""), where + " max_arg_bytes", 256 * 1024)
        self.secrets = self._level(g, "secrets", "deny", ("deny", "ask", "redact", "allow"))
        self.budget = _int(g("budget", ""), where + " budget", 0)
        self.rate = parse_rate(g("rate", ""), where)
        self.roots, self.read_roots, self.deny_paths = lists["roots"], lists["read_roots"], lists["deny_paths"]
        self.sensitive = self._level(g, "sensitive", "deny")
        self.sensitive_off = set(lists["sensitive_off"])
        self.outside_roots = self._level(g, "outside_roots", "deny")
        self.commands, self.ask_commands = lists["commands"], lists["ask_commands"]
        self.deny_commands = lists["deny_commands"]
        self.shell = {k: self._level(g, k, d) for k, d in (("chaining", "allow"), ("pipes", "allow"),
                                                          ("subshell", "ask"), ("inline_code", "ask"), ("run_written", "ask"), ("redirect", "ask"),
                                                          ("background", "ask"), ("unparsable", "deny"),
                                                          ("privilege", "deny"))}
        self.shell_patterns_off = set(lists["shell_patterns_off"])
        self.shell_pattern_levels = {}
        for k, v in values.items():
            if k.startswith("shell_pattern."):
                v = v.strip()
                if v not in ("deny", "ask", "flag", "allow"):
                    raise ValueError("%s: %s must be deny, ask, flag or allow" % (where, k))
                self.shell_pattern_levels[k[len("shell_pattern."):]] = v
        self.shell_paths = g("shell_paths", "sensitive") or "sensitive"
        if self.shell_paths not in ("sensitive", "roots"):
            raise ValueError("%s: shell_paths must be sensitive or roots" % where)
        self.url_allow = [h.lower() for h in lists["url_allow"]]
        self.url_ask = [h.lower() for h in lists["url_ask"]]
        self.url_deny = [h.lower() for h in lists["url_deny"]]
        self.url_private = self._level(g, "url_private", "deny")
        self.url_default = self._level(g, "url_default", "deny")
        self.url_schemes = set(s.lower() for s in lists["url_schemes"])

    def _level(self, g, key, default, allowed=LEVELS):
        v = (g(key, "") or default).strip()
        if v not in allowed:
            raise ValueError("%s: %s must be one of %s, not %r" % (self.where, key, ", ".join(allowed), v))
        return v


class Reason:
    __slots__ = ("level", "rule", "detail")

    def __init__(self, level, rule, detail=""):
        self.level, self.rule, self.detail = level, rule, detail

    def as_dict(self):
        return {"level": self.level, "rule": self.rule, "detail": self.detail}


class Decision:
    """The answer for one call: decision (allow, ask, deny), the rule that decided it and every reason."""

    def __init__(self, tool, profile, decision="allow", rule="", reasons=None, updated_args=None, raw_tool=None):
        self.tool, self.profile, self.raw_tool = tool, profile, raw_tool or tool
        self.decision, self.rule = decision, rule
        self.reasons = reasons or []
        self.updated_args = updated_args
        self.secrets = []          # [{"kind", "redacted", "digest"}], never the value
        self.writes_to = []        # files this call writes (resolved), remembered by the engine
        self.runs = []             # files this call runs as a script or program (resolved)

    @property
    def allowed(self):
        return self.decision == "allow"

    @property
    def message(self):
        top = [r for r in self.reasons if r.level == self.decision and r.level != "allow"]
        r = top[0] if top else None
        if r is None:
            return "%s: %s" % (self.decision, self.rule or "policy")
        return "%s (%s)%s" % (self.decision, r.rule, ": " + r.detail if r.detail else "")

    def as_dict(self):
        return {"tool": self.tool, "raw_tool": self.raw_tool, "profile": self.profile, "decision": self.decision,
                "rule": self.rule, "reasons": [r.as_dict() for r in self.reasons], "secrets": self.secrets,
                "redacted_args": self.updated_args is not None}

    def __repr__(self):
        return "Decision(%s, %s, %s)" % (self.tool, self.decision, self.rule)


class Policy:
    def __init__(self, path=None, text=None, signatures=None):
        self.path = path
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None, delimiters=("=",),
                                       strict=True)
        cp.optionxform = str.lower
        if text is not None:
            cp.read_string(text, source=path or "<string>")
        else:
            with open(path, encoding="utf-8") as f:
                cp.read_file(f)
        self.cp = cp
        self.base = os.path.dirname(os.path.abspath(path)) if path else os.getcwd()
        problems = []
        raw_profiles, raw_tools = {}, []
        for s in cp.sections():
            keys = list(cp[s].keys())
            if s == "guardrails":
                problems += ["unknown key %r in [guardrails]" % k for k in keys if k not in GLOBAL_KEYS]
            elif s == "alerts":
                problems += ["unknown key %r in [alerts]" % k for k in keys if k not in ALERT_KEYS]
            elif s.startswith("profile:"):
                problems += ["unknown key %r in [%s]" % (k, s) for k in keys
                             if k not in PROFILE_KEYS and not k.startswith(PROFILE_PREFIX_KEYS)]
                raw_profiles[s[8:].strip()] = dict(cp[s].items())
            elif s.startswith("tool:"):
                prof, sep, glob = s[5:].partition(":")
                if not sep or not glob.strip():
                    problems.append("[%s]: write [tool:PROFILE:GLOB]" % s)
                    continue
                problems += ["unknown key %r in [%s]" % (k, s) for k in keys
                             if k not in TOOL_KEYS and not k.startswith(TOOL_PREFIX_KEYS)]
                raw_tools.append((prof.strip(), glob.strip(), dict(cp[s].items()), s))
            else:
                problems.append("unknown section [%s]" % s)
        if problems:
            raise ValueError("%s: %s" % (path or "policy", "; ".join(problems)))
        if not raw_profiles:
            raise ValueError("%s: no [profile:NAME] section" % (path or "policy"))
        self.profiles = {}
        for name in raw_profiles:
            self.profiles[name] = Profile(name, self._inherited(name, raw_profiles, []), "[profile:%s]" % name)
        self.tool_rules = []
        for prof, glob, sect, s in raw_tools:
            if prof != "*" and prof not in self.profiles:
                raise ValueError("%s: [%s] names profile %s, which is not defined" % (path or "policy", s, prof))
            self.tool_rules.append(ToolRule(prof, glob, sect, "[%s]" % s))
        g = "guardrails"
        self.default_profile = self.get(g, "profile", "") or sorted(self.profiles)[0]
        if self.default_profile not in self.profiles:
            raise ValueError("[guardrails] profile %s is not defined" % self.default_profile)
        self.signatures_path = self.path_value(g, "signatures", DEFAULT_SIGNATURES)
        self.audit_log = self.path_value(g, "audit_log", os.path.join(STATE_DIR, "guardrails-audit.jsonl"))
        self.audit_key_file = self.path_value(g, "audit_key_file", "")
        self.audit_max_bytes = _int(self.get(g, "audit_max_bytes", ""), "[guardrails] audit_max_bytes",
                                    10 * 1024 * 1024)
        self.audit_backups = _int(self.get(g, "audit_backups", ""), "[guardrails] audit_backups", 5)
        self.events_out = self.path_value(g, "events_out", "")
        self.state = self.path_value(g, "state", os.path.join(STATE_DIR, "guardrails-state.sqlite"))
        self.preview_chars = _int(self.get(g, "preview_chars", ""), "[guardrails] preview_chars", 300)
        self.scan_results = self.get(g, "scan_results", "yes").lower() in ("yes", "true", "on", "1")
        self.on_injection = self.get(g, "on_injection", "flag") or "flag"
        if self.on_injection not in ("flag", "warn", "block"):
            raise ValueError("[guardrails] on_injection must be flag, warn or block")
        self.result_secrets_mode = (self.get(g, "result_secrets", "redact") or "redact").lower()
        if self.result_secrets_mode not in ("flag", "redact"):
            raise ValueError("[guardrails] result_secrets must be flag or redact")
        self.sig = signatures or Signatures(self.signatures_path)

    def _inherited(self, name, raw, seen):
        if name in seen:
            raise ValueError("profile inheritance loop: %s" % " -> ".join(seen + [name]))
        if name not in raw:
            raise ValueError("profile %s inherits from %s, which is not defined" % (seen[-1], name))
        own = raw[name]
        parent = own.get("inherit", "").strip()
        if not parent:
            return dict(own)
        merged = self._inherited(parent, raw, seen + [name])
        merged.update(own)
        return merged

    def get(self, section, key, default=""):
        if self.cp.has_option(section, key):
            v = self.cp.get(section, key).strip()
            return v if v else default
        return default

    def path_value(self, section, key, default=""):
        v = self.get(section, key, "") or default
        if not v or v == "-":
            return "" if v == "-" else v
        v = os.path.expanduser(v)
        return v if os.path.isabs(v) else os.path.join(self.base, v)

    def profile(self, name=None):
        name = name or self.default_profile
        p = self.profiles.get(name)
        if p is None:
            raise ValueError("no profile %r in %s (have: %s)" % (name, self.path or "policy",
                                                                 ", ".join(sorted(self.profiles))))
        return p

    def rules_for(self, profile, names):
        return [r for r in self.tool_rules if r.profile in ("*", profile.name) and _match(names, [r.glob])]

    # --- decisions -----------------------------------------------------------

    def name_decision(self, profile, names, rules=None):
        """(decision, rule id) from the tool name alone."""
        rules = self.rules_for(profile, names) if rules is None else rules
        g = _match(names, profile.deny)
        if g:
            return "deny", "deny:%s" % g
        for r in rules:
            if r.decision:
                return r.decision, "tool:%s:%s" % (r.profile, r.glob)
        g = _match(names, profile.ask)
        if g:
            return "ask", "ask:%s" % g
        g = _match(names, profile.allow)
        if g:
            return "allow", "allow:%s" % g
        return profile.default, "default"

    def visible(self, tool, profile=None, server=None):
        """Whether a tool is shown to the agent at all (tools/list filtering): not denied by name."""
        p = self.profile(profile)
        name = canonical(tool, server)
        return self.name_decision(p, list(dict.fromkeys([name, str(tool)])))[0] != "deny"

    def evaluate(self, tool, args, context=None):
        """Decision for one call, without rate limits and budgets (engine.Guard adds those)."""
        ctx = context or {}
        p = self.profile(ctx.get("profile"))
        name = canonical(tool, ctx.get("server"))
        names = list(dict.fromkeys([name, str(tool)]))
        rules = self.rules_for(p, names)
        dec, rule = self.name_decision(p, names, rules)
        d = Decision(name, p.name, dec, rule, raw_tool=str(tool))
        d.reasons.append(Reason(dec, rule, "tool %s" % name))
        if dec == "deny":
            return d
        args = args if isinstance(args, dict) else {"input": args}
        checker = _ArgChecker(self, p, names, rules, ctx, d)
        checker.run(args)
        worst = max((r for r in d.reasons), key=lambda r: RANK[r.level])
        if RANK[worst.level] > RANK[dec]:
            d.decision, d.rule = worst.level, worst.rule
        return d


def _flatten(obj, prefix=""):
    """[(dotted key, last key in lower case, value)] for every scalar in the arguments."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = "%s.%s" % (prefix, k) if prefix else str(k)
            if isinstance(v, (dict, list)):
                out += _flatten(v, key)
            else:
                out.append((key, str(k).lower(), v))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            key = "%s.%d" % (prefix, i) if prefix else str(i)
            if isinstance(v, (dict, list)):
                out += _flatten(v, key)
            else:
                last = prefix.rsplit(".", 1)[-1].lower() if prefix else ""
                out.append((key, last, v))
    return out


def _lookup(args, dotted):
    cur = args
    for part in dotted.split("."):
        if isinstance(cur, dict):
            hit = None
            for k in cur:
                if str(k).lower() == part:
                    hit = k
                    break
            if hit is None:
                return None
            cur = cur[hit]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _fwd(p):
    return p.replace("\\", "/")


def _inside(path, root):
    try:
        a, b = os.path.normcase(path), os.path.normcase(root)
        return os.path.commonpath([a, b]) == b
    except ValueError:      # different drives on Windows
        return False


def parse_ipv4_loose(host):
    """The address inet_aton would accept (127.1, 0x7f000001, 2130706433, 0177.0.0.1), or None."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(parts):
        return None
    vals = []
    try:
        for x in parts:
            if x.lower().startswith("0x"):
                vals.append(int(x, 16))
            elif len(x) > 1 and x.startswith("0"):
                vals.append(int(x, 8))
            else:
                vals.append(int(x, 10))
    except ValueError:
        return None
    limits = {1: [2 ** 32], 2: [256, 2 ** 24], 3: [256, 256, 2 ** 16], 4: [256] * 4}[len(vals)]
    if any(v >= lim for v, lim in zip(vals, limits)):
        return None
    n = 0
    for v, lim in zip(vals, limits):
        n = n * lim + v
    return ipaddress.IPv4Address(n)


# File headers of an apply_patch patch (Codex): Add/Update/Delete File and Move to.
PATCH_PATH_RE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): ?(.+?)\s*$", re.M)


class _ArgChecker:
    def __init__(self, policy, profile, names, rules, ctx, decision):
        self.pol, self.p, self.names, self.rules, self.ctx, self.d = policy, profile, names, rules, ctx, decision
        self.sig = policy.sig
        kinds = set(policy.sig.kinds(names))
        for r in rules:
            if r.kind:
                kinds = set() if r.kind == "none" else {r.kind}
                break
        self.kinds = kinds
        self.writes = policy.sig.writes(names)
        self.cwd = os.path.abspath(os.path.expanduser(ctx.get("cwd") or os.getcwd()))
        self.home = os.path.expanduser("~")

    def add(self, level, rule, detail=""):
        if level == "allow":
            return
        for r in self.d.reasons:
            if r.level == level and r.rule == rule and r.detail == detail:
                return
        self.d.reasons.append(Reason(level, rule, detail))

    def run(self, args):
        size = len(json.dumps(args, ensure_ascii=False, default=str).encode("utf-8", "replace"))
        limit = self.p.max_arg_bytes
        for r in self.rules:
            if r.max_arg_bytes:
                limit = r.max_arg_bytes
                break
        if limit and size > limit:
            self.add("deny", "size", "arguments are %d bytes (limit %d)" % (size, limit))
        for r in self.rules:
            if r.args_allowed is not None:
                extra = [k for k in args if str(k).lower() not in r.args_allowed]
                if extra:
                    self.add("deny", "args:unexpected", "argument(s) %s not allowed for %s" % (
                        ", ".join(sorted(str(k) for k in extra))[:120], r.glob))
            for level, arg, rx in r.constraints:
                v = _lookup(args, arg)
                text = v if isinstance(v, str) else (json.dumps(v, default=str) if v is not None else None)
                if level == "require":
                    if text is None or not rx.search(text):
                        self.add("deny", "require:%s" % arg, "%s does not match %s" % (arg, rx.pattern[:80]))
                elif text is not None and rx.search(text):
                    self.add(level, "%s:%s" % (level, arg), "%s matches %s" % (arg, rx.pattern[:80]))
        flat = _flatten(args)
        self.secrets(args, flat)
        for key, last, v in flat:
            if not isinstance(v, str):
                continue
            if "file" in self.kinds and "*** Begin Patch" in v:
                # Codex apply_patch: the paths are in the patch headers, not in path arguments
                for target in PATCH_PATH_RE.findall(v):
                    self.path(target.strip(), "patch")
            if last in self.sig.arg_names["command"] and "shell" in self.kinds:
                self.shell(v)
            elif last in self.sig.arg_names["path"] and ("file" in self.kinds or "shell" in self.kinds or
                                                         not self.kinds):
                self.path(v, "path")
            if last in self.sig.arg_names["url"] or ("fetch" in self.kinds and "://" in v):
                for u in (shellmod.URL_RE.findall(v) or ([v] if last in self.sig.arg_names["url"] else [])):
                    self.url(u)
        if "shell" in self.kinds and not any(last in self.sig.arg_names["command"] for _k, last, _v in flat):
            self.add("ask", "shell:no-command", "shell tool without a command argument")

    # --- secrets -------------------------------------------------------------

    def secrets(self, args, flat):
        from . import redaction
        found = redaction.find_secrets(self.sig, [v for _k, _l, v in flat if isinstance(v, str)])
        if not found:
            return
        self.d.secrets = [{"kind": f["kind"], "redacted": f["redacted"], "digest": f["digest"]} for f in found]
        kinds = ", ".join(sorted(set(f["kind"] for f in found)))
        level = self.p.secrets
        if level == "redact":
            self.d.updated_args = redaction.redact_args(self.sig, args)
            self.add("flag", "secret:redacted", "%d secret(s) replaced in the arguments: %s" % (len(found), kinds))
        elif level != "allow":
            self.add(level, "secret", "secret in the arguments: %s" % kinds)
        else:
            self.add("flag", "secret", "secret in the arguments: %s" % kinds)

    # --- paths ---------------------------------------------------------------

    def _forms(self, raw):
        p = shellmod.home_expand(raw, self.home)
        if not os.path.isabs(p) and not re.match(r"^[A-Za-z]:", p):
            p = os.path.join(self.cwd, p)
        lexical = os.path.normpath(p)
        try:
            real = os.path.realpath(p)
        except (OSError, ValueError):
            real = lexical
        return lexical, real

    def _roots(self, roots):
        out = []
        for r in roots:
            r = r.replace("{cwd}", self.cwd).replace("{project}", self.ctx.get("project") or self.cwd)
            r = shellmod.home_expand(r, self.home)
            if not os.path.isabs(r):
                r = os.path.join(self.cwd, r)
            out.append(os.path.realpath(r))
        return out

    def sensitive_hit(self, raw):
        lexical, real = self._forms(raw)
        forms = [_fwd(shellmod.home_expand(raw, self.home)), _fwd(lexical), _fwd(real)]
        for name, rx in self.sig.sensitive:
            if name in self.p.sensitive_off:
                continue
            if any(rx.search(f) for f in forms):
                return name, lexical, real
        return None, lexical, real

    def path(self, raw, via):
        if "\x00" in raw:
            self.add("deny", "path:nul", "NUL byte in a path")
            return
        name, lexical, real = self.sensitive_hit(raw)
        shown = _fwd(raw)[:160]
        if self.writes and via in ("path", "patch"):
            self.d.writes_to.append(os.path.normcase(real))
        if name:
            self.add(self.p.sensitive, "path:sensitive:%s" % name, "%s %s" % (via, shown))
        for root in self._roots(self.p.deny_paths):
            if _inside(real, root) or _inside(lexical, root):
                self.add("deny", "path:denied", "%s %s is under %s" % (via, shown, _fwd(root)))
                break
        if via == "shell-word" and self.p.shell_paths != "roots":
            return
        roots = list(self.p.roots)
        if not self.writes and via == "path":
            roots += self.p.read_roots
        if roots:
            rr = self._roots(roots)
            if not any(_inside(real, r) for r in rr):
                why = "resolves outside the roots" if any(_inside(lexical, r) for r in rr) else "is outside the roots"
                self.add(self.p.outside_roots, "path:outside-roots", "%s %s %s (%s)" % (
                    via, shown, why, _fwd(real)[:160]))

    def files_touched(self, a):
        """Remember what a command writes (redirects) and which files it runs, so that running a
        script the agent itself just wrote can be stopped (run_written)."""
        for r in a.redirects:
            if r and "__SUBST__" not in r and r.lower() not in ("/dev/null", "nul", "/dev/stderr", "/dev/stdout") \
                    and not r.startswith("&"):
                self.d.writes_to.append(os.path.normcase(self._forms(r)[1]))
        runners = self.sig.shells | self.sig.interpreters
        for c in a.commands:
            argv = c["argv"]
            if not argv:
                continue
            targets = []
            if "/" in argv[0] or "\\" in argv[0]:
                targets.append(argv[0])
            if c["program"] in runners:
                targets += [w for w in argv[1:] if w and not w.startswith("-") and "__SUBST__" not in w]
            for t in targets:
                self.d.runs.append(os.path.normcase(self._forms(t)[1]))

    # --- URLs ----------------------------------------------------------------

    def url(self, u):
        shown = u[:160]
        try:
            parts = urlsplit(u.strip())
            host = (parts.hostname or "").rstrip(".").lower()
        except ValueError:
            self.add("deny", "url:unparsable", shown)
            return
        scheme = parts.scheme.lower()
        schemes = self.p.url_schemes or self.sig.url_schemes
        if scheme not in schemes:
            self.add("deny", "url:scheme", "scheme %r in %s" % (scheme, shown))
            return
        if not host:
            self.add("deny", "url:no-host", shown)
            return
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            self.add("deny", "url:bad-host", shown)
            return
        ip = None
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            ip = parse_ipv4_loose(host)
        if ip is not None and getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        private = (host == "localhost" or host.endswith(".localhost") or host.endswith(".local") or
                   host.endswith(".internal") or
                   (ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or
                                        ip.is_unspecified or ip.is_multicast)))
        hostform = str(ip) if ip is not None else host
        for g in self.p.url_deny + self.sig.url_deny + self.sig.exfil_hosts:
            if fnmatch.fnmatchcase(hostform, g) or fnmatch.fnmatchcase(host, g):
                self.add("deny", "url:denied:%s" % g, shown)
                return
        allowed = any(fnmatch.fnmatchcase(host, g) or fnmatch.fnmatchcase(hostform, g) for g in self.p.url_allow)
        if private and not allowed:
            self.add(self.p.url_private, "url:private", "%s (%s)" % (shown, hostform))
            return
        for g in self.p.url_ask:
            if fnmatch.fnmatchcase(host, g):
                self.add("ask", "url:ask:%s" % g, shown)
                return
        if self.p.url_allow and not allowed:
            self.add(self.p.url_default, "url:not-allowed", "%s (host %s)" % (shown, host))

    # --- shell ---------------------------------------------------------------

    def shell(self, command):
        a = shellmod.scan(command, self.sig)
        p = self.p
        if a.unparsable:
            self.add(p.shell["unparsable"], "shell:unparsable", "; ".join(d for n, d in a.findings
                                                                          if n in ("unparsable", "unbalanced",
                                                                                   "too-deep", "too-long"))[:160])
        ops = {"chain": "chaining", "sequence": "chaining", "pipe": "pipes", "subshell": "subshell",
               "redirect": "redirect", "background": "background"}
        for op in sorted(a.operators):
            key = ops[op]
            detail = op
            if op == "redirect":
                detail = "writes to %s" % ", ".join(a.redirects[:3])
            self.add(p.shell[key], "shell:%s" % key, detail)
        for name, detail in a.findings:
            if name == "privilege":
                self.add(p.shell["privilege"], "shell:privilege", detail)
            elif name in ("shell-c", "eval"):
                self.add(p.shell["subshell"], "shell:%s" % name, detail)
            elif name == "inline-code":
                self.add(p.shell["inline_code"], "shell:inline-code", "%s runs code given on the command line" % detail)
            elif name == "env-override":
                self.add("ask", "shell:env-override", detail)
        for name, level, rx in self.sig.shell_patterns:
            if name in p.shell_patterns_off:
                continue
            level = p.shell_pattern_levels.get(name, level)
            texts = [command] + [" ".join(c["argv"]) for c in a.commands]
            m = None
            for t in texts:
                m = rx.search(t)
                if m:
                    break
            if m:
                self.add(level, "shell:%s" % name, m.group(0).strip()[:120])
        for c in a.commands:
            prog = c["program"]
            if not prog:
                continue
            g = _match([prog], p.deny_commands)
            if g:
                self.add("deny", "shell:command-denied", "%s (matches %s)" % (prog, g))
                continue
            g = _match([prog], p.ask_commands)
            if g:
                self.add("ask", "shell:command-ask", "%s (matches %s)" % (prog, g))
                continue
            if p.commands and not _match([prog], p.commands):
                self.add(p.default if p.default != "allow" else "ask", "shell:command-not-allowed", prog)
        for w in shellmod.path_words(a.words):
            if "__SUBST__" in w:
                continue
            self.path(w, "shell-word")
        self.files_touched(a)
        for u in a.urls:
            self.url(u)
