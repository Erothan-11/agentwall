# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""mcp-audit.ini and signatures/mcp-audit.ini.

The signatures (checks with their severity and framework ids, config
locations, runners, well-known packages, text patterns) live in
signatures/mcp-audit.ini; the Linux and project config locations and the
risky settings are shared with 'host' through signatures/host.ini. The site
settings live in mcp-audit.ini; every key has a default and unknown sections
or keys are errors, as in host.ini. See examples/mcp-audit.ini.
"""

import configparser
import os
import re

from ..dconfig import STATE_DIR
from ..host.config import DEFAULT_SIGNATURES as HOST_SIGNATURES
from ..host.config import Signatures as HostSignatures

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SIGNATURES = os.path.join(ROOT, "signatures", "mcp-audit.ini")
LEVELS = ("high", "medium", "low", "none")
SEVERITIES = ("high", "medium", "low")
SCORES = {"high": 80, "medium": 60, "low": 30}

KNOWN = {
    "mcp-audit": ("signatures", "host_signatures", "lock", "key_file", "events_out", "fail_on", "homes", "projects",
                  "tools", "discover"),
    "allow": ("packages", "hosts", "servers", "paths", "checks_off", "tools"),
    "limits": ("max_description", "base64_min", "shadow_min_name"),
}


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


def _lines(s):
    return [x.strip() for x in (s or "").splitlines() if x.strip()]


class Check:
    __slots__ = ("id", "severity", "title", "asi", "llm", "atlas")

    def __init__(self, cid, severity, title, asi, llm, atlas):
        self.id, self.severity, self.title = cid, severity, title
        self.asi, self.llm, self.atlas = asi, llm, atlas


class Signatures:
    def __init__(self, path=None, host_path=None):
        self.path = path or DEFAULT_SIGNATURES
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None,
                                       delimiters=("=",), strict=False)
        cp.optionxform = str
        with open(self.path, encoding="utf-8") as f:
            cp.read_file(f)
        self.cp = cp
        self.host = HostSignatures(host_path or HOST_SIGNATURES)
        self.sources = dict(cp.items("sources")) if cp.has_section("sources") else {}
        self.frameworks = dict(cp.items("frameworks")) if cp.has_section("frameworks") else {}
        self.checks = {}
        for s in cp.sections():
            if not s.startswith("check:"):
                continue
            g = cp[s]
            sev = g.get("severity", "medium").strip()
            if sev not in SEVERITIES:
                raise ValueError("%s: [%s] severity must be high, medium or low" % (self.path, s))
            c = Check(s[6:], sev, g.get("title", s[6:]).strip(), _words(g.get("asi", "")), _words(g.get("llm", "")),
                      _words(g.get("atlas", "")))
            for fid in c.asi + c.llm + c.atlas:
                if fid not in self.frameworks:
                    raise ValueError("%s: [%s] names %s, which [frameworks] does not list" % (self.path, s, fid))
            self.checks[c.id] = c
        # locations: host.ini first (Linux and project paths), then ours
        self.locations = [(n, list(p)) for n, p in self.host.agent_configs]
        if cp.has_section("locations"):
            for name, v in cp.items("locations"):
                self.locations.append((name, _lines(v)))
        self.server_keys = list(dict.fromkeys(self.host.mcp_keys + _words(cp.get("server-keys", "keys",
                                                                                 fallback=""))))
        if cp.has_section("config-risks"):
            self.host.risks = list(self.host.risks) + [(k, _words(v)) for k, v in cp.items("config-risks")]
        r = cp["runners"] if cp.has_section("runners") else {}
        self.runners = {k: [w.split(":") for w in _words(r.get(k, ""))] for k in ("npm", "npm-sub", "pypi", "docker")}
        self.install = self._regexes("install-at-run")
        self.remote_script = self._regexes("remote-script")
        self.shell_names = self._lower_words("shell-servers", "names")
        self.shells = set(self._lower_words("shell-servers", "shells"))
        self.shell_flags = set(_words(cp.get("shell-servers", "shell_flags", fallback="-c")))
        self.fs_names = self._lower_words("filesystem-servers", "names")
        self.broad_roots = set(_words(cp.get("filesystem-servers", "broad_roots", fallback="/ ~")))
        self.privileged = _words(cp.get("docker", "privileged", fallback="--privileged"))
        self.host_network = _words(cp.get("docker", "host_network", fallback="--network=host --net=host"))
        self.sensitive_mounts = set(_words(cp.get("docker", "sensitive_mounts", fallback="/ /var/run/docker.sock")))
        self.scope_keys = _words(cp.get("scopes", "keys", fallback="*SCOPE*"))
        self.broad_scopes = set(x.lower() for x in _words(cp.get("scopes", "broad", fallback="* all admin")))
        self.hook_keys = _words(cp.get("hook-keys", "keys", fallback="hooks.*.command"))
        self.hook_network = re.compile(cp.get("hook-network", "network", fallback=r"\bcurl\b"))
        self.hook_decode = re.compile(cp.get("hook-network", "decode", fallback=r"\bbase64\s+-d\b"))
        w = cp["well-known"] if cp.has_section("well-known") else {}
        self.well_known = {k: _words(w.get(k, "")) for k in ("npm", "pypi", "docker")}
        self.short = int(w.get("short", "10"))
        self.injection = self._regexes("injection")
        self.sensitive_paths = self._regexes("sensitive-paths")
        self.exfil_verbs = re.compile(cp.get("exfil", "verbs", fallback=r"(?i)\bsend\b.{0,80}https?://"))
        self.exfil_hosts = self._lower_words("exfil", "hosts")
        self.shadowing = self._regexes("shadowing")
        self.suspicious_params = self._lower_words("suspicious-params", "names")
        lim = cp["limits"] if cp.has_section("limits") else {}
        self.limits = {"max_description": int(lim.get("max_description", "2000")),
                       "base64_min": int(lim.get("base64_min", "80")),
                       "shadow_min_name": int(lim.get("shadow_min_name", "5"))}

    def _regexes(self, section):
        out = []
        if not self.cp.has_section(section):
            return out
        for k, v in self.cp.items(section):
            try:
                out.append((k, re.compile(v.strip())))
            except re.error as e:
                raise ValueError("%s: [%s] %s: %s" % (self.path, section, k, e))
        return out

    def _lower_words(self, section, key):
        return [w.lower() for w in _words(self.cp.get(section, key, fallback=""))]

    def check(self, cid):
        c = self.checks.get(cid)
        if c is None:
            raise KeyError("no [check:%s] in %s" % (cid, self.path))
        return c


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

    def path_value(self, section, key, default=""):
        v = self.get(section, key, "") or default
        if not v or v == "-":
            return v
        v = os.path.expanduser(v)
        return v if os.path.isabs(v) else os.path.join(self.base, v)

    def paths(self, section, key):
        out = []
        for p in _lines(self.get(section, key, "")):
            p = os.path.expanduser(p)
            out.append(p if os.path.isabs(p) else os.path.join(self.base, p))
        return out

    def words(self, section, key):
        return _words(self.get(section, key, ""))

    def _load(self):
        m = "mcp-audit"
        self.signatures_path = self.path_value(m, "signatures", DEFAULT_SIGNATURES)
        self.host_signatures_path = self.path_value(m, "host_signatures", HOST_SIGNATURES)
        self.lock = self.path_value(m, "lock", os.path.join(STATE_DIR, "mcp-audit.lock.json"))
        self.key_file = self.path_value(m, "key_file", "")
        self.events_out = self.path_value(m, "events_out", "")
        self.fail_on = self.get(m, "fail_on", "high")
        if self.fail_on not in LEVELS:
            raise ValueError("[mcp-audit] fail_on must be one of %s" % ", ".join(LEVELS))
        self.homes = self.paths(m, "homes")
        self.projects = self.paths(m, "projects")
        self.tools = self.paths(m, "tools")
        self.discover = self.get(m, "discover", "yes").lower() in ("yes", "true", "1", "on")
        a = "allow"
        self.allow_packages = set(self.words(a, "packages"))
        self.allow_hosts = set(h.lower() for h in self.words(a, "hosts"))
        self.allow_servers = set(self.words(a, "servers"))
        self.allow_paths = self.words(a, "paths")
        self.checks_off = set(self.words(a, "checks_off"))
        self.allow_tools = set(self.words(a, "tools"))
        lim = "limits"
        self.limits = {}
        for k in KNOWN[lim]:
            v = self.get(lim, k, "")
            if v:
                try:
                    self.limits[k] = int(v)
                except ValueError:
                    raise ValueError("[limits] %s must be a whole number, not %r" % (k, v))

    def signatures(self):
        sigs = Signatures(self.signatures_path, self.host_signatures_path)
        sigs.limits.update(self.limits)
        return sigs

    def failing(self, findings, level=None):
        level = level or self.fail_on
        if level == "none":
            return False
        rank = {"high": 0, "medium": 1, "low": 2}
        return any(rank[f["level"]] <= rank[level] for f in findings)
