# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""respond.ini: sources, engine, safety rails, rules, backends and alerts.

Every key has a default that errs on the side of doing nothing: the mode is
report-only, private ranges are never banned, nothing wider than a /24 or
/48 is banned, every backend is off. Unknown sections and keys are errors,
so a typo never silently disables a safety rail. See examples/respond.ini.
"""

import configparser
import ipaddress
import os
import re

from ..dconfig import STATE_DIR

MODES = ("report-only", "enforce")
ACTIONS = ("ban", "limit", "challenge", "alert")
SCOPES = ("client", "network")
SIGNALS = ("canary", "shibboleth", "trap", "score", "net-score", "bait", "spoofed", "policy", "manual",
           "guard", "guard-net", "netwatch", "honeypot", "decoy", "forged", "volume")
BACKENDS = ("nftables", "ipset", "fail2ban", "crowdsec", "nginx", "wordpress", "cloudflare", "webhook")

KNOWN = {
    "respond": ("mode", "state", "dry_run", "retention", "evidence_retention", "status_interval", "ssh_ports"),
    "sources": ("access_logs", "events", "stdin", "from_start", "format", "queue_size", "poll_interval"),
    "engine": ("policy", "signatures", "behaviour", "cache_dir", "rdns", "rdns_timeout", "window",
               "max_clients", "max_networks", "max_window_requests", "rescore_every", "threshold"),
    "signals": ("score_min", "bait_min_paths", "policy_min_denied", "trap_confidence", "spoofed_points",
                "policy_points", "bait_points", "ignore_dns_canary", "forged_points", "volume_min_pages",
                "volume_min_distinct", "volume_max_asset_share", "volume_min_score", "volume_points"),
    "safety": ("allowlist", "allowlist_file", "allow_private", "allow_own_addresses", "max_bans_per_minute",
               "max_active_bans", "max_prefix_v4", "max_prefix_v6", "allow_wide", "min_signals",
               "high_confidence", "max_ttl", "min_ttl"),
    "escalation": ("ladder", "repeat_window"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port",
               "smtp_user", "smtp_password_env", "smtp_starttls", "mode", "digest_minutes", "on",
               "min_interval", "max_per_hour", "timeout"),
    "rule": ("signals", "require", "min_score", "min_points", "scope", "action", "ttl", "escalate", "note"),
    "backend:nftables": ("enabled", "command", "family", "table", "ports", "docker", "timeout", "priority",
                         "sudo", "allow_ssh_ban", "allow_all_ports"),
    "backend:ipset": ("enabled", "ipset", "iptables", "ip6tables", "set_v4", "set_v6", "chains", "ports",
                      "docker", "timeout", "sudo", "allow_ssh_ban", "allow_all_ports"),
    "backend:fail2ban": ("enabled", "command", "jail", "timeout", "sudo", "ports", "allow_ssh_ban",
                         "allow_all_ports"),
    "backend:crowdsec": ("enabled", "url", "machine_id", "password_env", "password_file", "origin",
                         "scenario_prefix", "timeout"),
    "backend:nginx": ("enabled", "deny_file", "flags_file", "test_command", "reload_command",
                      "min_reload_interval", "timeout"),
    "backend:wordpress": ("enabled", "command", "path", "docker", "containers", "user", "extra_args",
                          "timeout"),
    "backend:cloudflare": ("enabled", "account_id", "list_id", "challenge_list_id", "token_env", "api",
                           "timeout"),
    "backend:webhook": ("enabled", "url", "token_env", "secret_env", "timeout", "actions"),
}

DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdw]?)\s*$", re.I)
UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}

# Ranges that are never banned unless allow_private = yes. Documentation
# ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are
# deliberately not here, so the examples and tests behave like real traffic.
PRIVATE = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10",
    "ff00::/8", "::ffff:0:0/96")]


def parse_duration(text, what="duration"):
    """'90s', '10m', '1h', '7d', '2w' or plain seconds -> seconds (int)."""
    m = DURATION_RE.match(str(text or ""))
    if not m:
        raise ValueError("%s: cannot read %r (use 90s, 10m, 1h, 7d, 2w)" % (what, text))
    return int(float(m.group(1)) * UNITS[m.group(2).lower()])


def fmt_duration(seconds):
    s = int(round(seconds))
    for unit, n in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n and s % n == 0:
            return "%d%s" % (s // n, unit)
    if s >= 3600:
        return "%dh%02dm" % (s // 3600, (s % 3600) // 60)
    if s >= 60:
        return "%dm%02ds" % (s // 60, s % 60)
    return "%ds" % s


class Rule:
    def __init__(self, name, line=None):
        self.name = name
        self.line = line
        self.signals = set()       # any of
        self.require = set()       # all of
        self.min_score = None
        self.min_points = None
        self.scope = "client"
        self.action = "ban"
        self.ttl = 3600
        self.escalate = True
        self.note = ""

    def describe(self):
        parts = []
        if self.signals:
            parts.append("any of " + " ".join(sorted(self.signals)))
        if self.require:
            parts.append("all of " + " ".join(sorted(self.require)))
        if self.min_score is not None:
            parts.append("score >= %d" % self.min_score)
        if self.min_points is not None:
            parts.append("points >= %d" % self.min_points)
        return ", ".join(parts) or "any signal"


class Config:
    def __init__(self, path=None, text=None, sshd_files=None):
        """sshd_files: sshd configuration files for the SSH lockout guard
        (default /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/*.conf)."""
        self.path = path
        self.sshd_files = sshd_files
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
        cp.optionxform = str.lower
        if text is not None:
            cp.read_string(text, source=path or "<string>")
        elif path:
            with open(path, encoding="utf-8") as f:
                cp.read_file(f)
        self.cp = cp
        self.base = os.path.dirname(os.path.abspath(path)) if path else os.getcwd()
        problems = []
        for s in cp.sections():
            kind = "rule" if s.startswith("rule:") else s
            if kind not in KNOWN:
                problems.append("unknown section [%s]" % s)
                continue
            for k in cp[s]:
                if k not in KNOWN[kind]:
                    problems.append("unknown key %r in [%s]" % (k, s))
        if problems:
            raise ValueError("%s: %s" % (path or "config", "; ".join(problems)))
        self._load()

    # --- typed getters ---
    def get(self, section, key, default=""):
        if self.cp.has_option(section, key):
            return self.cp.get(section, key).strip()
        return default

    def int(self, section, key, default):
        v = self.get(section, key, "")
        try:
            return int(v) if v else int(default)
        except ValueError:
            raise ValueError("[%s] %s must be a whole number, not %r" % (section, key, v))

    def float(self, section, key, default):
        v = self.get(section, key, "")
        try:
            return float(v) if v else float(default)
        except ValueError:
            raise ValueError("[%s] %s must be a number, not %r" % (section, key, v))

    def bool(self, section, key, default=False):
        v = self.get(section, key, "").lower()
        if not v:
            return default
        if v in ("yes", "true", "on", "1"):
            return True
        if v in ("no", "false", "off", "0"):
            return False
        raise ValueError("[%s] %s must be yes or no" % (section, key))

    def list(self, section, key, default=""):
        return [x for x in self.get(section, key, default).replace(",", " ").split() if x]

    def duration(self, section, key, default):
        v = self.get(section, key, "") or default
        return parse_duration(v, "[%s] %s" % (section, key))

    def path_value(self, section, key, default=""):
        v = self.get(section, key, "") or default
        if not v:
            return v
        v = os.path.expanduser(v)
        return v if os.path.isabs(v) else os.path.join(self.base, v)

    def paths(self, section, key):
        out = []
        for line in self.get(section, key, "").splitlines():
            for p in line.split():
                p = os.path.expanduser(p)
                out.append(p if os.path.isabs(p) else os.path.join(self.base, p))
        return out

    # --- the parsed configuration ---
    def _load(self):
        self.mode = self.get("respond", "mode", "report-only")
        if self.mode not in MODES:
            raise ValueError("[respond] mode must be report-only or enforce, not %r" % self.mode)
        self.state = self.path_value("respond", "state", os.path.join(STATE_DIR, "respond.db"))
        self.dry_run = self.bool("respond", "dry_run", False)
        self.retention = self.duration("respond", "retention", "30d")
        self.evidence_retention = self.duration("respond", "evidence_retention", "7d")
        self.status_interval = self.duration("respond", "status_interval", "5s")

        self.access_logs = self.paths("sources", "access_logs")
        self.event_files = self.paths("sources", "events")
        self.stdin = self.bool("sources", "stdin", False)
        self.from_start = self.bool("sources", "from_start", False)
        self.log_format = self.get("sources", "format", "auto")
        self.queue_size = self.int("sources", "queue_size", 10000)
        self.poll_interval = self.float("sources", "poll_interval", 0.5)

        self.policy = self.path_value("engine", "policy", "")
        self.signatures = self.path_value("engine", "signatures", "")
        self.behaviour = self.path_value("engine", "behaviour", "")
        self.cache_dir = self.path_value("engine", "cache_dir", "")
        self.rdns = self.bool("engine", "rdns", False)
        self.rdns_timeout = self.float("engine", "rdns_timeout", 2.0)
        self.window = self.duration("engine", "window", "30m")
        self.max_clients = self.int("engine", "max_clients", 50000)
        self.max_networks = self.int("engine", "max_networks", 10000)
        self.max_window_requests = self.int("engine", "max_window_requests", 1000)
        self.rescore_every = max(1, self.int("engine", "rescore_every", 10))
        thr = self.get("engine", "threshold", "")
        self.threshold = int(thr) if thr else None

        self.score_min = self.int("signals", "score_min", 60)
        self.bait_min_paths = self.int("signals", "bait_min_paths", 3)
        self.policy_min_denied = self.int("signals", "policy_min_denied", 10)
        self.trap_confidence = self.float("signals", "trap_confidence", 0.7)
        self.spoofed_points = self.int("signals", "spoofed_points", 70)
        self.policy_points = self.int("signals", "policy_points", 40)
        self.bait_points = self.int("signals", "bait_points", 45)
        self.ignore_dns_canary = self.bool("signals", "ignore_dns_canary", True)
        self.forged_points = self.int("signals", "forged_points", 80)
        self.volume_min_pages = self.int("signals", "volume_min_pages", 300)
        self.volume_min_distinct = self.int("signals", "volume_min_distinct", 100)
        self.volume_max_asset_share = self.float("signals", "volume_max_asset_share", 0.02)
        self.volume_min_score = self.int("signals", "volume_min_score", 40)
        self.volume_points = self.int("signals", "volume_points", 70)

        self.allowlist = []
        for item in self.list("safety", "allowlist", ""):
            self.allowlist.append(_net(item, "[safety] allowlist"))
        f = self.path_value("safety", "allowlist_file", "")
        if f:
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    line = line.split("#", 1)[0].strip()
                    if line:
                        self.allowlist.append(_net(line, f))
        self.allow_private = self.bool("safety", "allow_private", False)
        self.allow_own_addresses = self.bool("safety", "allow_own_addresses", True)
        self.max_bans_per_minute = self.int("safety", "max_bans_per_minute", 20)
        self.max_active_bans = self.int("safety", "max_active_bans", 5000)
        self.allow_wide = self.bool("safety", "allow_wide", False)
        self.max_prefix_v4 = self.int("safety", "max_prefix_v4", 24)
        self.max_prefix_v6 = self.int("safety", "max_prefix_v6", 48)
        if not self.allow_wide and (self.max_prefix_v4 < 24 or self.max_prefix_v6 < 48):
            raise ValueError("[safety] networks wider than /24 (IPv4) or /48 (IPv6) need allow_wide = yes")
        self.min_signals = max(1, self.int("safety", "min_signals", 2))
        self.high_confidence = set(self.list("safety", "high_confidence", "canary shibboleth trap decoy forged volume"))
        for s in self.high_confidence:
            if s not in SIGNALS:
                raise ValueError("[safety] high_confidence: unknown signal %r" % s)
        self.max_ttl = self.duration("safety", "max_ttl", "30d")
        self.min_ttl = self.duration("safety", "min_ttl", "60s")

        ladder = self.list("escalation", "ladder", "1h 6h 24h 7d")
        self.ladder = [parse_duration(x, "[escalation] ladder") for x in ladder]
        if self.ladder != sorted(self.ladder):
            raise ValueError("[escalation] ladder must go from short to long")
        self.repeat_window = self.duration("escalation", "repeat_window", "30d")

        self.rules = []
        for s in self.cp.sections():
            if s.startswith("rule:"):
                self.rules.append(self._rule(s))
        if not self.rules:
            self.rules = default_rules()

        self.alert_mode = self.get("alerts", "mode", "each")
        if self.alert_mode not in ("each", "digest", "off"):
            raise ValueError("[alerts] mode must be each, digest or off")
        self.alert_on = set(self.list("alerts", "on", "ban breaker backend-failure authenticated"))
        self.digest_minutes = self.float("alerts", "digest_minutes", 60)

        self.backends = {}
        for name in BACKENDS:
            sec = "backend:" + name
            if self.cp.has_section(sec) and self.bool(sec, "enabled", True):
                self.backends[name] = sec
        from . import sshguard
        # Fails closed: a backend that could drop SSH stops the configuration from loading.
        self.warnings = sshguard.check(self, self.sshd_files)

    def _rule(self, section):
        r = Rule(section[5:])
        r.signals = set(self.list(section, "signals", ""))
        r.require = set(self.list(section, "require", ""))
        for s in r.signals | r.require:
            if s not in SIGNALS:
                raise ValueError("[%s] unknown signal %r (known: %s)" % (section, s, ", ".join(SIGNALS)))
        if self.get(section, "min_score"):
            r.min_score = self.int(section, "min_score", 0)
        if self.get(section, "min_points"):
            r.min_points = self.int(section, "min_points", 0)
        r.scope = self.get(section, "scope", "client")
        if r.scope not in SCOPES:
            raise ValueError("[%s] scope must be client or network" % section)
        r.action = self.get(section, "action", "ban")
        if r.action not in ACTIONS:
            raise ValueError("[%s] action must be one of %s" % (section, ", ".join(ACTIONS)))
        r.ttl = self.duration(section, "ttl", "1h")
        r.escalate = self.bool(section, "escalate", True)
        r.note = self.get(section, "note", "")
        return r

    def backend(self, name):
        """Section proxy for one backend, or None when it is not enabled."""
        sec = self.backends.get(name)
        return Section(self, sec) if sec else None


class Section:
    """Typed access to one section, for the backends."""

    def __init__(self, cfg, name):
        self.cfg = cfg
        self.name = name

    def get(self, key, default=""):
        return self.cfg.get(self.name, key, default)

    def int(self, key, default):
        return self.cfg.int(self.name, key, default)

    def float(self, key, default):
        return self.cfg.float(self.name, key, default)

    def bool(self, key, default=False):
        return self.cfg.bool(self.name, key, default)

    def list(self, key, default=""):
        return self.cfg.list(self.name, key, default)

    def path(self, key, default=""):
        return self.cfg.path_value(self.name, key, default)


def _net(text, where):
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise ValueError("%s: not an address or network: %r" % (where, text))


def default_rules():
    """The rules used when respond.ini has no [rule:] section (same as the example)."""
    specs = [
        ("canary", {"signals": {"canary"}, "ttl": 86400}),
        ("agent-notice", {"signals": {"shibboleth"}, "ttl": 21600}),
        ("trap", {"signals": {"trap"}, "ttl": 3600}),
        # a known crawler's name on a client that asks for bait paths
        ("forged", {"signals": {"forged"}, "ttl": 3600}),
        ("network", {"signals": {"net-score"}, "scope": "network", "min_score": 75, "ttl": 3600}),
        ("automation", {"signals": {"score"}, "min_score": 85, "ttl": 3600}),
        # a mass scraper: many distinct pages, no assets, high score
        ("volume", {"signals": {"volume"}, "ttl": 3600}),
        ("spoofed", {"require": {"spoofed"}, "ttl": 3600}),
        ("limit", {"signals": {"score"}, "min_score": 60, "action": "limit", "ttl": 1800}),
        # guard findings about many accounts or payments (never one account)
        ("guard-network", {"signals": {"guard-net"}, "scope": "network", "min_points": 80, "ttl": 3600}),
        ("guard", {"signals": {"guard"}, "ttl": 3600}),
        # a decoy service was used (login attempt, MCP tool call, Modbus write ...)
        ("decoy", {"signals": {"decoy"}, "ttl": 21600}),
    ]
    out = []
    for name, d in specs:
        r = Rule(name)
        for k, v in d.items():
            setattr(r, k, v)
        out.append(r)
    return out
