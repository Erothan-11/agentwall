# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""keywatch.ini: what to scan, your own keys, budgets and alarms.

Every key has a default, so keywatch runs without a file. Unknown sections
and keys are errors, as in host.ini. Admin keys for the usage APIs are never
written in this file: it names an environment variable or a file that holds
them. See examples/keywatch.ini.
"""

import configparser
import os
import re
import stat

from ..dconfig import STATE_DIR
from .detectors import DEFAULT_SIGNATURES

LEVELS = ("high", "medium", "low", "none")
PROVIDERS = ("openai", "anthropic", "google")
BUDGET_RE = re.compile(r"^(daily|monthly)(_(openai|anthropic|google))?$")

KNOWN = {
    "keywatch": ("signatures", "state", "baseline", "events_out", "fail_on", "hostname", "max_file_mb", "exclude"),
    "own": ("keys", "verify_timeout"),
    "usage": ("imports", "lookback_days", "days", "hourly_days", "timeout", "max_pages"),
    "openai": ("admin_key_env", "admin_key_file", "base_url"),
    "anthropic": ("admin_key_env", "admin_key_file", "base_url"),
    "budget": ("warn_ratio",),
    "alarms": ("spike_factor", "spike_days", "spike_min_days", "spike_min_cost", "spike_min_tokens",
               "token_factor", "token_min", "quiet_hours", "utc_offset", "quiet_min_requests", "known_keys",
               "known_projects", "allowed_models", "retired_keys", "learn"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port", "level",
               "min_interval", "max_per_hour"),
}
DEFAULT_ENV = {"openai": "OPENAI_ADMIN_KEY", "anthropic": "ANTHROPIC_ADMIN_KEY"}
DEFAULT_BASE = {"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com"}


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


def _hours(spec):
    """'0-6 22-23' -> set of hours. Ranges are inclusive, wrap allowed (22-5)."""
    out = set()
    for part in _words(spec):
        if "-" in part:
            a, b = part.split("-", 1)
            a, b = int(a), int(b)
            if not (0 <= a <= 23 and 0 <= b <= 23):
                raise ValueError("[alarms] quiet_hours: hours go from 0 to 23, not %r" % part)
            h = a
            while True:
                out.add(h)
                if h == b:
                    break
                h = (h + 1) % 24
        else:
            h = int(part)
            if not 0 <= h <= 23:
                raise ValueError("[alarms] quiet_hours: hours go from 0 to 23, not %r" % part)
            out.add(h)
    return out


def _offset(s):
    """'+01:00', '-5', '0' -> minutes."""
    s = (s or "0").strip()
    m = re.match(r"^([+-]?)(\d{1,2})(?::?(\d{2}))?$", s)
    if not m:
        raise ValueError("[alarms] utc_offset: use +HH:MM, not %r" % s)
    mins = int(m.group(2)) * 60 + int(m.group(3) or 0)
    return -mins if m.group(1) == "-" else mins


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
                if k not in KNOWN[s] and not (s == "budget" and BUDGET_RE.match(k)):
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

    def words(self, section, key, default=""):
        return _words(self.get(section, key, default))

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

    def flag(self, section, key, default):
        v = self.get(section, key, "")
        if not v:
            return default
        return v.lower() in ("yes", "true", "1", "on")

    def _load(self):
        k = "keywatch"
        self.signatures_path = self.path_value(k, "signatures", DEFAULT_SIGNATURES)
        self.state = self.path_value(k, "state", os.path.join(STATE_DIR, "keywatch.sqlite"))
        self.baseline = self.path_value(k, "baseline", "")
        self.events_out = self.path_value(k, "events_out", "")
        self.fail_on = self.get(k, "fail_on", "medium")
        if self.fail_on not in LEVELS:
            raise ValueError("[keywatch] fail_on must be one of %s" % ", ".join(LEVELS))
        self.hostname = self.get(k, "hostname", "")
        self.max_bytes = int(self.num(k, "max_file_mb", 100.0) * 1024 * 1024)
        self.exclude = self.words(k, "exclude")

        o = "own"
        self.own = set()
        for d in self.words(o, "keys"):
            if not re.match(r"^sha256:[0-9a-f]{16}$", d):
                raise ValueError("[own] keys: %r is not a digest; get one with 'agentwall keywatch digest'" % d)
            self.own.add(d)
        self.verify_timeout = self.num(o, "verify_timeout", 8.0)

        u = "usage"
        self.imports = self.paths(u, "imports")
        self.lookback_days = int(self.num(u, "lookback_days", 2, int))
        self.days = int(self.num(u, "days", 31, int))
        self.hourly_days = int(self.num(u, "hourly_days", 2, int))
        self.timeout = self.num(u, "timeout", 20.0)
        self.max_pages = int(self.num(u, "max_pages", 50, int))

        self.budget = {}
        for key in (self.cp["budget"] if self.cp.has_section("budget") else {}):
            if BUDGET_RE.match(key):
                self.budget[key] = self.num("budget", key, 0.0)
        self.warn_ratio = self.num("budget", "warn_ratio", 0.8)

        a = "alarms"
        self.spike_factor = self.num(a, "spike_factor", 3.0)
        self.spike_days = int(self.num(a, "spike_days", 14, int))
        self.spike_min_days = int(self.num(a, "spike_min_days", 5, int))
        self.spike_min_cost = self.num(a, "spike_min_cost", 5.0)
        self.spike_min_tokens = self.num(a, "spike_min_tokens", 200000.0)
        self.token_factor = self.num(a, "token_factor", 5.0)
        self.token_min = self.num(a, "token_min", 500000.0)
        self.quiet_hours = _hours(self.get(a, "quiet_hours", ""))
        self.utc_offset = _offset(self.get(a, "utc_offset", "0"))
        self.quiet_min_requests = self.num(a, "quiet_min_requests", 20.0)
        self.known_keys = set(self.words(a, "known_keys"))
        self.known_projects = set(self.words(a, "known_projects"))
        self.allowed_models = self.words(a, "allowed_models")
        self.retired_keys = set(self.words(a, "retired_keys"))
        self.learn = self.flag(a, "learn", True)

        al = "alerts"
        self.alert_level = self.get(al, "level", "high")
        if self.alert_level not in LEVELS:
            raise ValueError("[alerts] level must be one of %s" % ", ".join(LEVELS))

    def budget_for(self, period, provider):
        """The budget in USD for daily or monthly, for one provider or all (provider None)."""
        if provider:
            return self.budget.get("%s_%s" % (period, provider))
        return self.budget.get(period)

    def base_url(self, provider):
        return (self.get(provider, "base_url", "") or DEFAULT_BASE[provider]).rstrip("/")

    def admin_key(self, provider):
        """The admin key from its environment variable or file, or ''. Never logged."""
        f = self.path_value(provider, "admin_key_file", "")
        if f:
            st = os.stat(f)
            if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise ValueError("[%s] admin_key_file %s is readable by group or others; chmod 600 it"
                                 % (provider, f))
            with open(f, encoding="utf-8") as fh:
                return fh.read().strip()
        return os.environ.get(self.get(provider, "admin_key_env", DEFAULT_ENV[provider]), "").strip()

    def failing(self, findings, level=None):
        level = level or self.fail_on
        if level == "none":
            return False
        rank = {"high": 0, "medium": 1, "low": 2}
        return any(rank[f["level"]] <= rank[level] for f in findings)
