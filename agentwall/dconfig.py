# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Configuration for the deception listeners (traps and canary).

One INI format for both. 'agentwall traps serve' reads [traps], [maze],
[challenge], [events] and [canary]; 'agentwall canary serve' reads [canary],
[dns], [tcp], [alerts] and [events]. A single file with every section works
for both. Every key has a safe default: listeners bind to 127.0.0.1, events
rotate at 10 MB, alerts are off. See examples/traps.ini and docs/traps.md.
"""

import configparser
import os
import secrets

from .httpbase import Limits, parse_listen, parse_networks

STATE_DIR = os.environ.get("AGENTWALL_HOME") or os.path.join("~", ".local", "share", "agentwall")

KNOWN = {
    "traps": ("listen", "prefix", "catalogue", "families", "site_host", "secret_file",
              "trusted_proxies", "max_connections", "timeout", "max_body", "max_header_bytes",
              "variants", "asset", "contact"),
    "maze": ("links", "max_depth", "client_pages_per_hour", "client_bytes_per_hour",
             "global_pages_per_minute", "max_clients", "drip", "drip_bytes", "drip_interval",
             "drip_max_seconds", "drip_max_concurrent"),
    "challenge": ("difficulty", "cookie_name", "cookie_ttl", "contact"),
    "sinkhole": ("enabled", "patterns", "extra"),
    "events": ("file", "max_bytes", "backups", "client_ip"),
    "canary": ("listen", "public_url", "zone", "registry", "secret_file", "trusted_proxies",
               "max_connections", "timeout", "max_body", "db_host", "postgres_port", "mysql_port",
               "redis_port", "ssh_host", "ssh_port", "decoy_tools"),
    "dns": ("enabled", "listen", "zone", "answer_a", "answer_aaaa", "ttl", "max_per_minute"),
    "tcp": ("postgres", "mysql", "redis", "ssh", "max_connections", "timeout"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "min_interval", "max_per_hour", "timeout"),
}


class Config:
    known = KNOWN       # sections and keys allowed; subclasses (decoys) bring their own

    def __init__(self, path=None, text=None):
        self.path = path
        self.cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
        self.cp.optionxform = str.lower
        if text is not None:
            self.cp.read_string(text, source=path or "<string>")
        elif path:
            with open(path, encoding="utf-8") as f:
                self.cp.read_file(f)
        problems = []
        for s in self.cp.sections():
            if s not in self.known:
                problems.append("unknown section [%s]" % s)
                continue
            for k in self.cp[s]:
                if k not in self.known[s]:
                    problems.append("unknown key %r in [%s]" % (k, s))
        if problems:
            raise ValueError("%s: %s" % (path or "config", "; ".join(problems)))
        self.base = os.path.dirname(os.path.abspath(path)) if path else os.getcwd()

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

    def list_lines(self, section, key):
        """One value per line (for regular expressions, which may hold commas)."""
        return [x.strip() for x in self.get(section, key, "").splitlines() if x.strip()]

    def path_value(self, section, key, default):
        v = self.get(section, key, "") or default
        if not v:
            return v
        v = os.path.expanduser(v)
        return v if os.path.isabs(v) else os.path.join(self.base, v)

    def listen(self, section, default_port):
        return parse_listen(self.get(section, "listen", ""), default_port)

    def limits(self, section):
        return Limits(max_connections=self.int(section, "max_connections", 64),
                      timeout=self.float(section, "timeout", 10),
                      max_body=self.int(section, "max_body", 16384),
                      max_header_bytes=self.int(section, "max_header_bytes", 16384))

    def trusted(self, section):
        return parse_networks(self.get(section, "trusted_proxies", "127.0.0.1 ::1"))

    def secret_file(self, section):
        return self.path_value(section, "secret_file", os.path.join(STATE_DIR, "secret"))

    def events(self):
        mode = self.get("events", "client_ip", "full")
        if mode not in ("full", "network"):
            raise ValueError("[events] client_ip must be full or network")
        return {"file": self.path_value("events", "file", ""),
                "max_bytes": self.int("events", "max_bytes", 10 * 1024 * 1024),
                "backups": self.int("events", "backups", 5),
                "ip_mode": mode}

    def canary_link(self):
        """Where tokens embedded in decoys point to (the canary server as seen from outside)."""
        return {
            "public_url": self.get("canary", "public_url", "https://canary.example.com").rstrip("/"),
            "zone": self.get("canary", "zone", "").strip(".").lower(),
            "db_host": self.get("canary", "db_host", ""),
            "postgres_port": self.int("canary", "postgres_port", 5432),
            "mysql_port": self.int("canary", "mysql_port", 3306),
            "redis_port": self.int("canary", "redis_port", 6379),
            "ssh_host": self.get("canary", "ssh_host", ""),
            "ssh_port": self.int("canary", "ssh_port", 22),
        }


def load_secret(path, create=True):
    """32 random bytes shared by traps and canary to sign ids and cookies."""
    path = os.path.expanduser(path)
    if os.path.exists(path):
        with open(path, encoding="ascii") as f:
            text = f.read().strip()
        try:
            key = bytes.fromhex(text)
        except ValueError:
            raise ValueError("%s does not hold a hex secret" % path)
        if len(key) < 16:
            raise ValueError("%s: secret too short (need at least 16 bytes)" % path)
        return key
    if not create:
        raise ValueError("secret file %s does not exist" % path)
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
    return key
