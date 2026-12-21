# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""guard.ini: inputs, windows, thresholds, weights, actions and retention.

Every key has a default, so guard runs without a file. Unknown sections and
keys are errors, as in respond.ini. See examples/guard.ini.
"""

import configparser
import ipaddress
import os

from ..dconfig import STATE_DIR
from ..respond.config import parse_duration

MODES = ("log-only", "enforce")

# Small on purpose: the services everyone knows. Add your own in [disposable].
DISPOSABLE = (
    "10minutemail.com", "burnermail.io", "dispostable.com", "emailondeck.com", "fakeinbox.com",
    "getnada.com", "guerrillamail.com", "guerrillamail.net", "mailinator.com", "maildrop.cc",
    "mailnesia.com", "mintemail.com", "mohmal.com", "sharklasers.com", "spamgourmet.com",
    "temp-mail.org", "tempmail.dev", "tempr.email", "throwawaymail.com", "trashmail.com",
    "yopmail.com",
)

THRESHOLDS = {
    # logins
    "accounts_min": 5,          # distinct accounts failing from one address, network or session
    "fails_min": 10,            # failures on one account (brute force)
    "failure_ratio": 0.8,       # failures / attempts from one source
    "unknown_share": 0.5,       # share of failures on usernames that do not exist
    "networks_min": 3,          # networks failing on one account
    "signin_only_min": 3,       # login attempts with no page or asset fetched before
    "pacing_min": 8,            # attempts needed to judge the pacing
    "pacing_cv": 0.25,          # gap variation below this is machine-regular
    "xmlrpc_min": 5,            # xmlrpc.php POSTs from a client that browses nothing
    "xmlrpc_batch": 10,         # logins tried inside xmlrpc requests (bridge)
    "twofa_min": 3,             # second-factor failures
    # checkout
    "checkout_min": 5,
    "decline_ratio": 0.6,
    "small_share": 0.6,
    "pm_min": 3,                # distinct payment methods (bridge) or add-payment-method attempts
    "coupon_min": 8,            # distinct invalid coupon codes
    "shape_min": 5,             # invalid codes with the same shape (AAAA9999)
    # accounts
    "signup_min": 5,
    "disposable_share": 0.5,
    "mailbox_min": 3,           # signups mapping to one mailbox (+tags, gmail dots)
    "reset_min": 5,
    "site_signups": 30,         # signups on the whole site inside signup_window
}

WEIGHTS = {
    "many_accounts": 45, "failure_ratio": 20, "unknown_users": 15, "signin_only": 20, "pacing": 15,
    "under_limit": 15, "failures": 35, "checkouts": 35, "brute_force": 35, "many_networks": 35, "xmlrpc": 45, "second_factor": 30,
    "declines": 45, "small_amounts": 20, "payment_methods": 30, "coupons": 35, "coupon_shape": 15,
    "signups": 35, "disposable": 25, "mailbox": 30, "resets": 40, "site_signups": 75, "new_device": 60,
}

KNOWN = {
    "guard": ("mode", "secret_file", "state", "decisions", "events_out", "retention", "auth_window",
              "window", "signup_window", "max_entities", "max_window_obs", "log_actions", "account_paths",
              "small_amount", "rate_limit", "alert", "high", "flush_interval", "ignore"),
    "sources": ("access_logs", "events", "format"),
    "thresholds": tuple(THRESHOLDS),
    "weights": tuple(WEIGHTS),
    "actions": ("delay_at", "challenge_at", "block_at", "second_factor_at", "decision_ttl", "delay_seconds",
                "delay_max"),
    "disposable": ("domains", "file"),
}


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
            return self.cp.get(section, key).strip()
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
        for p in self.get(section, key, "").split():
            p = os.path.expanduser(p)
            out.append(p if os.path.isabs(p) else os.path.join(self.base, p))
        return out

    def _load(self):
        g = "guard"
        self.mode = self.get(g, "mode", "log-only")
        if self.mode not in MODES:
            raise ValueError("[guard] mode must be log-only or enforce, not %r" % self.mode)
        self.secret_file = self.path_value(g, "secret_file", os.path.join(STATE_DIR, "guard.secret"))
        self.state = self.path_value(g, "state", os.path.join(STATE_DIR, "guard-state.json"))
        self.decisions = self.path_value(g, "decisions", "")
        self.events_out = self.path_value(g, "events_out", "")
        self.retention = parse_duration(self.get(g, "retention", "30d"), "[guard] retention")
        self.auth_window = parse_duration(self.get(g, "auth_window", "24h"), "[guard] auth_window")
        self.window = parse_duration(self.get(g, "window", "1h"), "[guard] window")
        self.signup_window = parse_duration(self.get(g, "signup_window", "6h"), "[guard] signup_window")
        self.max_entities = int(self.num(g, "max_entities", 50000, int))
        self.max_window_obs = int(self.num(g, "max_window_obs", 2000, int))
        self.log_actions = self.get(g, "log_actions", "auto")
        if self.log_actions not in ("auto", "yes", "no"):
            raise ValueError("[guard] log_actions must be auto, yes or no")
        self.account_paths = [p.rstrip("/").lower() or "/" for p in
                              self.get(g, "account_paths", "/my-account/").split()]
        self.small_amount = self.num(g, "small_amount", 5.0)
        self.rate_limit = None
        rl = self.get(g, "rate_limit", "")
        if rl:
            try:
                n, per = rl.split("/", 1)
                self.rate_limit = (int(n), parse_duration(per, "[guard] rate_limit"))
            except ValueError:
                raise ValueError("[guard] rate_limit must look like 5/1m (attempts per period), not %r" % rl)
        self.alert = int(self.num(g, "alert", 60, int))
        self.high = int(self.num(g, "high", 80, int))
        self.flush_interval = parse_duration(self.get(g, "flush_interval", "10s"), "[guard] flush_interval")
        self.ignore = []
        for item in self.get(g, "ignore", "").replace(",", " ").split():
            try:
                self.ignore.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise ValueError("[guard] ignore: not an address or network: %r" % item)

        self.access_logs = self.paths("sources", "access_logs")
        self.event_files = self.paths("sources", "events")
        self.log_format = self.get("sources", "format", "auto")

        self.t = dict(THRESHOLDS)
        for k in THRESHOLDS:
            self.t[k] = self.num("thresholds", k, THRESHOLDS[k])
        self.w = dict(WEIGHTS)
        for k in WEIGHTS:
            self.w[k] = self.num("weights", k, WEIGHTS[k])

        a = "actions"
        self.delay_at = int(self.num(a, "delay_at", 50, int))
        self.challenge_at = int(self.num(a, "challenge_at", 70, int))
        self.block_at = int(self.num(a, "block_at", 85, int))
        self.second_factor_at = int(self.num(a, "second_factor_at", 60, int))
        if not self.delay_at <= self.challenge_at <= self.block_at:
            raise ValueError("[actions] needs delay_at <= challenge_at <= block_at")
        self.decision_ttl = parse_duration(self.get(a, "decision_ttl", "1h"), "[actions] decision_ttl")
        self.delay_seconds = self.num(a, "delay_seconds", 3.0)
        self.delay_max = self.num(a, "delay_max", 10.0)

        self.disposable = set(DISPOSABLE)
        self.disposable.update(d.lower() for d in self.get("disposable", "domains", "").replace(",", " ").split())
        f = self.path_value("disposable", "file", "")
        if f:
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    line = line.split("#", 1)[0].strip().lower()
                    if line:
                        self.disposable.add(line)

    def ignored(self, ip_s):
        if not self.ignore:
            return False
        try:
            ip = ipaddress.ip_address(ip_s)
        except ValueError:
            return False
        return any(ip.version == n.version and ip in n for n in self.ignore)
