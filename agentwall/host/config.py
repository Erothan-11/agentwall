# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""host.ini and signatures/host.ini.

The signatures (AI endpoints, agents and their bypass flags, config paths,
recon commands) live in signatures/host.ini. The site settings (inputs,
thresholds, allowlists, alerts) live in host.ini; every key has a default,
so host runs without one. Unknown sections and keys in host.ini are errors,
as in guard.ini. See examples/host.ini.
"""

import configparser
import fnmatch
import ipaddress
import os
import re

from ..dconfig import STATE_DIR
from ..respond.config import parse_duration

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SIGNATURES = os.path.join(ROOT, "signatures", "host.ini")
LEVELS = ("high", "medium", "low", "none")
INTERPRETERS = re.compile(r"^(python[0-9.]*|node(js)?|bun|deno|npx|uvx|pipx|ruby|perl)$")

RECON = {
    "window": "2m",         # sliding window for one session
    "min_commands": 8,      # recon commands in the window before anything is scored
    "min_categories": 4,    # distinct recon categories
    "fast_gap": 1.5,        # median seconds between commands at or below this is machine speed
    "regular_cv": 0.35,     # gap variation below this is machine-regular
    "min_gaps": 6,          # gaps needed to judge the timing
    "dirs_min": 8,          # distinct directories listed
    "sensitive_min": 2,     # distinct sensitive commands (privesc, cloud, secrets, users)
}
RECON_WEIGHTS = {"recon": 30, "categories": 25, "fast": 20, "regular": 15, "sensitive": 20, "listing": 10}

KNOWN = {
    "host": ("signatures", "manifest", "baseline", "events_out", "alert", "high", "fail_on", "hostname"),
    "sources": ("audit_logs", "history", "pacct", "dns_logs", "ss", "proc", "passwd", "homes", "projects",
                "year"),
    "honey": ("style", "age", "dirs", "only", "canary_secret", "canary_registry"),
    "recon": tuple(RECON) + tuple("weight_" + k for k in RECON_WEIGHTS) + ("allow_users", "allow_auids"),
    "egress": ("allow_users", "allow_exes", "allow_clients", "addresses", "resolve", "score"),
    "exec": ("allow_users", "allow_parents", "allow_clis"),
    "configs": ("ignore_keys", "ignore_paths"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port", "level",
               "min_interval", "max_per_hour"),
}


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


class Cli:
    def __init__(self, name, names, paths, bypass, kind):
        self.name = name
        self.names = names
        self.paths = paths
        self.kind = kind
        self.bypass = []            # (flag, value or None)
        for b in bypass:
            if "=" in b and b.startswith("-"):
                f, v = b.split("=", 1)
                self.bypass.append((f, v))
            else:
                self.bypass.append((b, None))

    def matches(self, args):
        """True when this argv starts this CLI (directly or through node/python/npx)."""
        if not args:
            return False
        base = os.path.basename(str(args[0]).replace("\\", "/"))
        if base in self.names:
            return True
        if INTERPRETERS.match(base):
            rest = [str(a) for a in args[1:4] if not str(a).startswith("-")]
            if rest and os.path.basename(rest[0].replace("\\", "/")) in self.names:
                return True
        if not self.paths:
            return False
        head = " ".join(str(a) for a in args[:4])
        return any(p in head for p in self.paths)

    def bypass_flags(self, args):
        """The bypass flags present in args, as written."""
        found = []
        args = [str(a) for a in args]
        for i, a in enumerate(args):
            for flag, val in self.bypass:
                if val is None:
                    if a == flag or (flag.startswith("--") and a.startswith(flag + "=") and
                                     a.split("=", 1)[1].lower() not in ("false", "0", "no")):
                        found.append(a)     # combined short flags (-xy) are too ambiguous to read
                elif a == flag + "=" + val:
                    found.append(a)
                elif a == flag and i + 1 < len(args) and args[i + 1] == val:
                    found.append(a + " " + val)
        return list(dict.fromkeys(found))


class Signatures:
    def __init__(self, path=None):
        self.path = path or DEFAULT_SIGNATURES
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None,
                                       delimiters=("=",), strict=False)
        cp.optionxform = str
        with open(self.path, encoding="utf-8") as f:
            cp.read_file(f)
        self.cp = cp
        self.endpoints = [(k.lower(), v.strip()) for k, v in cp.items("ai-endpoints")] \
            if cp.has_section("ai-endpoints") else []
        self.clis = []
        for s in cp.sections():
            if s.startswith("cli:"):
                g = cp[s]
                self.clis.append(Cli(s[4:], _words(g.get("names", "")), _words(g.get("paths", "")),
                                     _words(g.get("bypass", "")), g.get("kind", "agent").strip()))
        up = cp["unexpected-parents"] if cp.has_section("unexpected-parents") else {}
        self.unexpected_users = set(_words(up.get("users", "")))
        self.unexpected_comms = _words(up.get("comms", ""))
        self.shells = set(_words(cp.get("shells", "names", fallback="sh bash dash zsh")))
        self.agent_configs = [(k, _words(v)) for k, v in cp.items("agent-configs")] \
            if cp.has_section("agent-configs") else []
        self.mcp_keys = _words(cp.get("config-mcp", "keys", fallback="mcpServers servers mcp_servers"))
        self.command_keys = _words(cp.get("config-commands", "keys", fallback="*.command"))
        self.risks = [(k, _words(v)) for k, v in cp.items("config-risks")] if cp.has_section("config-risks") else []
        self.broad_allow = _words(cp.get("config-broad-allow", "values", fallback=""))
        self.recon = {k: v.strip() for k, v in cp.items("recon")} if cp.has_section("recon") else {}
        self.recon_patterns = []
        if cp.has_section("recon-patterns"):
            for k, v in cp.items("recon-patterns"):
                if "|" not in v:
                    raise ValueError("%s: [recon-patterns] %s needs 'category | regex'" % (self.path, k))
                cat, rx = v.split("|", 1)
                try:
                    self.recon_patterns.append((k, cat.strip(), re.compile(rx.strip())))
                except re.error as e:
                    raise ValueError("%s: [recon-patterns] %s: %s" % (self.path, k, e))
        self.sensitive = set(_words(cp.get("sensitive", "categories", fallback="privesc cloud secrets users")))

    def endpoint(self, host):
        """The operator of an AI API host name, or None."""
        h = (host or "").strip().rstrip(".").lower()
        if not h:
            return None
        for pat, op in self.endpoints:
            if fnmatch.fnmatchcase(h, pat) or fnmatch.fnmatchcase(h, "*." + pat):
                return op
        return None

    def cli_for(self, args):
        for c in self.clis:
            if c.matches(args):
                return c
        return None

    def unexpected_comm(self, comm):
        return bool(comm) and any(fnmatch.fnmatchcase(comm, p) for p in self.unexpected_comms)


class Config:
    def __init__(self, path=None, text=None):
        self.path = path
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
        cp.optionxform = str.lower
        if text is not None:
            cp.read_string(text, source=path or "<string>")
        elif path:
            with open(path, encoding="utf-8") as f:
                cp.read_file(f)
        problems = []
        for s in cp.sections():
            if s not in KNOWN:
                problems.append("unknown section [%s]" % s)
                continue
            for k in cp[s]:
                if k not in KNOWN[s]:
                    problems.append("unknown key %r in [%s]" % (k, s))
        if problems:
            raise ValueError("%s: %s" % (path or "config", "; ".join(problems)))
        self.cp = cp
        self.base = os.path.dirname(os.path.abspath(path)) if path else os.getcwd()
        self._load()

    def get(self, section, key, default=""):
        if self.cp.has_option(section, key):
            v = self.cp.get(section, key).strip()
            return v if v else default
        return default

    def num(self, section, key, default, cast=float):
        v = self.get(section, key, "")
        if not v:
            return default
        try:
            return cast(v)
        except ValueError:
            raise ValueError("[%s] %s must be a number, not %r" % (section, key, v))

    def path_value(self, section, key, default=""):
        v = self.get(section, key, "") or default
        if not v or v == "-":
            return v
        v = os.path.expanduser(v)
        return v if os.path.isabs(v) else os.path.join(self.base, v)

    def paths(self, section, key):
        out = []
        for p in _words(self.get(section, key, "")):
            p = os.path.expanduser(p)
            out.append(p if os.path.isabs(p) else os.path.join(self.base, p))
        return out

    def words(self, section, key, default=""):
        return _words(self.get(section, key, default))

    def _load(self):
        h = "host"
        self.signatures_path = self.path_value(h, "signatures", DEFAULT_SIGNATURES)
        self.manifest = self.path_value(h, "manifest", os.path.join(STATE_DIR, "host-honey.json"))
        self.baseline = self.path_value(h, "baseline", os.path.join(STATE_DIR, "host-configs.json"))
        self.events_out = self.path_value(h, "events_out", "")
        self.alert = int(self.num(h, "alert", 60, int))
        self.high = int(self.num(h, "high", 80, int))
        self.fail_on = self.get(h, "fail_on", "medium")
        if self.fail_on not in LEVELS:
            raise ValueError("[host] fail_on must be one of %s" % ", ".join(LEVELS))
        self.hostname = self.get(h, "hostname", "")

        s = "sources"
        self.audit_logs = self.paths(s, "audit_logs")
        self.history = self.paths(s, "history")
        self.pacct = self.paths(s, "pacct")
        self.dns_logs = self.paths(s, "dns_logs")
        self.ss = self.paths(s, "ss")
        self.proc = self.path_value(s, "proc", "")
        self.passwd = self.path_value(s, "passwd", "")
        self.homes = self.paths(s, "homes")
        self.projects = self.paths(s, "projects")
        self.year = int(self.num(s, "year", 0, int))

        g = "honey"
        self.style = self.get(g, "style", "placeholder")
        if self.style not in ("placeholder", "canary"):
            raise ValueError("[honey] style must be placeholder or canary")
        self.age = parse_duration(self.get(g, "age", "120d"), "[honey] age")
        self.honey_dirs = self.paths(g, "dirs")
        self.honey_only = self.words(g, "only")
        self.canary_secret = self.path_value(g, "canary_secret", "")
        self.canary_registry = self.path_value(g, "canary_registry", "")

        r = "recon"
        self.recon = {}
        for k, v in RECON.items():
            if k == "window":
                self.recon[k] = parse_duration(self.get(r, k, v), "[recon] window")
            else:
                self.recon[k] = self.num(r, k, v)
        self.recon_w = {k: self.num(r, "weight_" + k, v) for k, v in RECON_WEIGHTS.items()}
        self.recon_allow_users = set(self.words(r, "allow_users"))
        self.recon_allow_auids = set(self.words(r, "allow_auids"))

        e = "egress"
        self.egress_allow_users = set(self.words(e, "allow_users"))
        self.egress_allow_exes = self.words(e, "allow_exes")
        self.egress_allow_clients = []
        for item in self.words(e, "allow_clients"):
            try:
                self.egress_allow_clients.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise ValueError("[egress] allow_clients: not an address or network: %r" % item)
        self.egress_addresses = {}
        for item in self.words(e, "addresses"):
            if "=" not in item:
                raise ValueError("[egress] addresses: use ADDRESS=OPERATOR, not %r" % item)
            a, op = item.split("=", 1)
            try:
                self.egress_addresses[ipaddress.ip_network(a, strict=False)] = op.replace("_", " ")
            except ValueError:
                raise ValueError("[egress] addresses: not an address or network: %r" % a)
        self.egress_resolve = self.get(e, "resolve", "no").lower() in ("yes", "true", "1", "on")
        self.egress_score = int(self.num(e, "score", 60, int))

        x = "exec"
        self.exec_allow_users = set(self.words(x, "allow_users"))
        self.exec_allow_parents = self.words(x, "allow_parents")
        self.exec_allow_clis = set(self.words(x, "allow_clis"))

        c = "configs"
        self.ignore_keys = self.words(c, "ignore_keys")
        self.ignore_paths = self.words(c, "ignore_paths")

        a = "alerts"
        self.alert_level = self.get(a, "level", "high")
        if self.alert_level not in LEVELS:
            raise ValueError("[alerts] level must be one of %s" % ", ".join(LEVELS))

    def signatures(self):
        return Signatures(self.signatures_path)

    def level(self, score):
        if score >= self.high:
            return "high"
        if score >= self.alert:
            return "medium"
        return "low"

    def failing(self, findings, level=None):
        level = level or self.fail_on
        if level == "none":
            return False
        rank = {"high": 0, "medium": 1, "low": 2}
        return any(rank[f["level"]] <= rank[level] for f in findings)

    def egress_allowed_client(self, ip_s):
        try:
            ip = ipaddress.ip_address(ip_s)
        except (ValueError, TypeError):
            return False
        return any(ip.version == n.version and ip in n for n in self.egress_allow_clients)
