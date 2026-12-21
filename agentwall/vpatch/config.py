# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""vpatch.ini: inventory, feeds, curated rules, where rules are written, alerts.

Defaults do nothing on their own: no feed needs a key except Wordfence, no
file is written without 'apply --write' (or [apply] dry_run = no), no
service is reloaded unless reload_command is set, and no component is ever
updated unless [update] update = yes. Unknown sections and keys are errors.
See examples/vpatch.ini.
"""

import configparser
import os
import shlex

from ..dconfig import STATE_DIR, Config as _Base
from ..respond.config import parse_duration
from ..targets.deny import TARGETS

KNOWN = {
    "vpatch": ("state", "cache_dir", "max_age", "epss_high", "fail_on", "ttl", "include_passive",
               "include_unknown", "kev_product_days"),
    "inventory": ("source", "command", "path", "containers", "docker", "user", "extra_args", "file",
                  "exposure_report", "timeout", "packages", "os_release", "apps"),
    "feed:osv": ("enabled", "mode", "url", "zip_url", "ecosystems"),
    "feed:kev": ("enabled", "url"),
    "feed:epss": ("enabled", "mode", "url", "csv_url"),
    "feed:wordfence": ("enabled", "url", "api_key_env", "api_key_file"),
    "feed:local": ("enabled", "file"),
    "rules": ("file", "fallback", "builtin"),
    "apply": ("directory", "targets", "dry_run", "test_commands", "reload_command", "timeout",
              "traefik_entrypoints", "traefik_tls"),
    "update": ("update", "command", "target", "timeout"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port",
               "smtp_user", "smtp_password_env", "smtp_starttls", "on", "min_interval", "max_per_hour",
               "timeout"),
}
ALERT_LEVELS = ("critical", "high", "medium", "low", "kev")


class Config(_Base):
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
            if s not in KNOWN:
                problems.append("unknown section [%s]" % s)
                continue
            for k in self.cp[s]:
                if k not in KNOWN[s]:
                    problems.append("unknown key %r in [%s]" % (k, s))
        if problems:
            raise ValueError("%s: %s" % (path or "config", "; ".join(problems)))
        self.base = os.path.dirname(os.path.abspath(path)) if path else os.getcwd()
        self._check()

    def _check(self):
        src = self.inventory_source()
        if src not in ("wp-cli", "file", "none"):
            raise ValueError("[inventory] source must be wp-cli, file or none (packages and apps only)")
        if self.get("feed:osv", "mode", "api") not in ("api", "zip"):
            raise ValueError("[feed:osv] mode must be api or zip")
        for t in self.list("apply", "targets", "nginx"):
            if t not in TARGETS:
                raise ValueError("[apply] targets: unknown %r (use %s)" % (t, ", ".join(TARGETS)))
        if self.get("rules", "fallback", "none") not in ("none", "plugin-php"):
            raise ValueError("[rules] fallback must be none or plugin-php")
        if self.get("update", "update", "no") not in ("no", "print", "yes"):
            raise ValueError("[update] update must be no, print or yes")
        for lv in self.list("alerts", "on", "critical high"):
            if lv not in ALERT_LEVELS:
                raise ValueError("[alerts] on: unknown level %r" % lv)
        self.ttl()

    @property
    def state_path(self):
        return self.path_value("vpatch", "state", os.path.join(os.path.expanduser(STATE_DIR), "vpatch-state.json"))

    @property
    def cache_dir(self):
        return self.path_value("vpatch", "cache_dir", "") or None

    def ttl(self):
        return parse_duration(self.get("vpatch", "ttl", "14d"), "[vpatch] ttl")

    def inventory_source(self):
        default = "file" if self.get("inventory", "file") else \
            "wp-cli" if (self.get("inventory", "command") or self.get("inventory", "containers")
                         or self.get("inventory", "path") or not self.package_specs()) else "none"
        return self.get("inventory", "source", default)

    def package_specs(self):
        """[inventory] packages: one [SITE=][KIND:]PATH per line or word; relative paths from the config."""
        from .packages import KINDS, _SITE_PREFIX
        out = []
        for item in self.get("inventory", "packages", "").split():
            m = _SITE_PREFIX.match(item)
            site = m.group(1) + "=" if m else ""
            item = m.group(2) if m else item
            kind, sep, rest = item.partition(":")
            if not (sep and kind in KINDS):
                kind, rest = "", item
            p = os.path.expanduser(rest)
            p = p if os.path.isabs(p) else os.path.join(self.base, p)
            out.append(site + ("%s:%s" % (kind, p) if kind else p))
        return out

    def apps(self):
        """[inventory] apps: NAME=VERSION words you declare yourself (e.g. jenkins=2.426.3)."""
        out = []
        for item in self.get("inventory", "apps", "").split():
            name, _, ver = item.partition("=")
            out.append((name.strip().lower(), ver.strip()))
        return out

    def test_commands(self):
        out = []
        for line in self.get("apply", "test_commands", "").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(shlex.split(line))
        return out

    def reload_command(self):
        v = self.get("apply", "reload_command", "")
        return shlex.split(v) if v else []

    def wordfence_key(self):
        f = self.path_value("feed:wordfence", "api_key_file", "")
        if f:
            with open(f, encoding="utf-8") as fh:
                return fh.read().strip()
        return os.environ.get(self.get("feed:wordfence", "api_key_env", "AGENTWALL_WORDFENCE_KEY"), "").strip()
