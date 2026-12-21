# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""backup.ini (what to expect, limits, alerts) and signatures/backup.ini (rules).

Every key of backup.ini has a default, so the commands run without a file.
Unknown sections and keys are errors, as in the other modules. See
examples/backup.ini and docs/backup.md.
"""

import configparser
import fnmatch
import os
import re

from ..dconfig import STATE_DIR, Config as _Base
from ..respond.config import parse_duration
from ..signatures import DATA_DIR

DEFAULT_RULES = os.path.join(DATA_DIR, "backup.ini")
LEVELS = ("critical", "high", "medium", "low", "info")
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
WHEN = ("added", "changed", "removed")

KNOWN = {
    "backup": ("secret_file", "signatures", "fail_on", "events", "strip", "max_findings"),
    "admins": ("expected", "allowed_domains", "recent_days", "drupal_roles", "joomla_groups", "nextcloud_groups"),
    "schedules": ("known_hooks", "web_users"),
    "retention": ("pattern", "max_age", "gap_factor", "drop_ratio", "history", "recursive"),
    "limits": ("max_entries", "max_file_bytes", "max_total_bytes", "max_ratio", "max_statement", "keep_bytes"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port", "smtp_user",
               "smtp_password_env", "smtp_starttls", "on", "min_interval", "max_per_hour", "timeout"),
}
DEFAULT_PATTERN = ("*.tar *.tar.gz *.tgz *.tar.xz *.txz *.tar.bz2 *.tbz2 *.tar.zst *.zip *.sql *.sql.gz *.sql.xz "
                   "*.sql.bz2 *.sql.zst *.dump *.bak *.7z")


def rank(level):
    try:
        return RANK[level]
    except KeyError:
        raise ValueError("unknown severity %r (use %s)" % (level, ", ".join(LEVELS)))


def glob_regex(pattern):
    """A path glob as a regex: ** crosses '/', * and ? do not; no leading '/' = any depth."""
    p = pattern.strip()
    anchored = p.startswith("/")
    p = p.lstrip("/")
    out = []
    i = 0
    while i < len(p):
        c = p[i]
        if p.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if p.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = p.find("]", i)
            if j < 0:
                out.append(re.escape(c))
            else:
                out.append("[" + p[i + 1:j].replace("\\", "\\\\") + "]")
                i = j + 1
                continue
        else:
            out.append(re.escape(c))
        i += 1
    return ("^" if anchored else "(?:^|.*/)") + "".join(out) + "$"


class GlobSet:
    def __init__(self, patterns):
        self.patterns = [p for p in patterns if p]
        self.rx = re.compile("|".join("(?:%s)" % glob_regex(p) for p in self.patterns)) if self.patterns else None

    def match(self, path):
        return bool(self.rx and self.rx.match(path))

    def __bool__(self):
        return bool(self.patterns)


class NameSet:
    def __init__(self, patterns):
        self.patterns = [p.lower() for p in patterns if p]

    def match(self, name):
        n = name.lower()
        return any(fnmatch.fnmatchcase(n, p) for p in self.patterns)

    def __bool__(self):
        return bool(self.patterns)


class PathRule:
    def __init__(self, name, severity, when, paths, names, excepts, message):
        self.name = name
        self.severity = severity
        self.when = when
        self.paths = GlobSet(paths)
        self.names = NameSet(names)
        self.excepts = GlobSet(excepts)
        self.message = message

    def matches(self, path, change):
        if change not in self.when:
            return False
        if self.excepts.match(path):
            return False
        if self.paths and not self.paths.match(path):
            return False
        if self.names and not self.names.match(path.rsplit("/", 1)[-1]):
            return False
        return bool(self.paths or self.names)


class Pattern:
    __slots__ = ("name", "severity", "rx")

    def __init__(self, name, severity, rx):
        self.name = name
        self.severity = severity
        self.rx = rx


class Rules:
    """signatures/backup.ini."""

    def __init__(self, path=None, text=None):
        self.path = path or DEFAULT_RULES
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
        cp.optionxform = str.lower
        if text is not None:
            cp.read_string(text, source=self.path)
        else:
            with open(self.path, encoding="utf-8") as f:
                cp.read_file(f)
        self.rules = []
        self.content = {"php": [], "config": [], "image": [], "cron": []}
        self.tables = []
        for s in cp.sections():
            if s.startswith("rule:"):
                self.rules.append(self._rule(s, cp[s]))
            elif s.startswith("content-") and s[8:] in self.content:
                for k, v in cp[s].items():
                    self.content[s[8:]].append(self._pattern(s, k, v))
            elif s == "tables":
                for k, v in cp[s].items():
                    try:
                        self.tables.append((k, re.compile(v.strip(), re.I)))
                    except re.error as e:
                        raise ValueError("%s [tables] %s: %s" % (self.path, k, e))
            elif s not in ("scan", "wp-cron"):
                raise ValueError("%s: unknown section [%s]" % (self.path, s))
        sc = cp["scan"] if cp.has_section("scan") else {}
        self.script_ext = tuple(x.lower() for x in sc.get("script_extensions", ".php").split())
        self.config_names = tuple(x.lower() for x in sc.get("config_names", ".htaccess").split())
        self.image_ext = tuple(x.lower() for x in sc.get("image_extensions", "").split())
        self.magic = []
        for item in sc.get("executable_magic", "7f454c46:ELF 4d5a:PE").split():
            hexs, _, label = item.partition(":")
            try:
                self.magic.append((bytes.fromhex(hexs), label or hexs))
            except ValueError:
                raise ValueError("%s [scan] executable_magic: bad hex %r" % (self.path, hexs))
        self.scan_bytes = int(sc.get("scan_bytes", "2097152"))
        wc = cp["wp-cron"] if cp.has_section("wp-cron") else {}
        self.known_hooks = set(wc.get("known", "").split())
        self.hook_prefixes = tuple(wc.get("prefixes", "").split())
        self.suspicious_hooks = re.compile(wc.get("suspicious_hooks", r"(?!x)x").strip(), re.I)
        self.suspicious_args = re.compile(wc.get("suspicious_args", r"(?!x)x").strip(), re.I)

    def _rule(self, s, sec):
        name = s[5:]
        sev = sec.get("severity", "medium").strip()
        rank(sev)
        when = tuple(sec.get("when", "added changed").split())
        for w in when:
            if w not in WHEN:
                raise ValueError("%s [%s] when: unknown %r" % (self.path, s, w))
        for k in sec:
            if k not in ("severity", "when", "paths", "names", "except", "message"):
                raise ValueError("%s [%s]: unknown key %r" % (self.path, s, k))
        return PathRule(name, sev, when, sec.get("paths", "").split(), sec.get("names", "").split(),
                        sec.get("except", "").split(), sec.get("message", name).strip())

    def _pattern(self, s, k, v):
        sev, _, rx = v.strip().partition(" ")
        rank(sev)
        try:
            return Pattern(k, sev, re.compile(rx.strip(), re.I | re.M))
        except re.error as e:
            raise ValueError("%s [%s] %s: %s" % (self.path, s, k, e))

    def hook_known(self, hook, extra=()):
        return hook in self.known_hooks or hook in extra or any(hook.startswith(p) for p in self.hook_prefixes)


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
        self._load()

    def _load(self):
        b = "backup"
        self.secret_file = self.path_value(b, "secret_file", os.path.join(STATE_DIR, "backup.secret"))
        self.signatures = self.path_value(b, "signatures", "") or None
        self.fail_on = self.get(b, "fail_on", "high")
        if self.fail_on != "none":
            rank(self.fail_on)
        self.events = self.path_value(b, "events", "")
        self.strip = self.get(b, "strip", "auto")
        if self.strip != "auto":
            try:
                self.strip = int(self.strip)
            except ValueError:
                raise ValueError("[backup] strip must be auto or a number of leading directories")
        self.max_findings = self.int(b, "max_findings", 200)

        a = "admins"
        self.expected_admins = [x.strip().lower() for x in self.list(a, "expected")]
        self.allowed_domains = [x.strip().lower().lstrip("@.") for x in self.list(a, "allowed_domains")]
        self.recent_days = self.float(a, "recent_days", 30)
        self.drupal_roles = self.list(a, "drupal_roles", "administrator")
        self.joomla_groups = self.list(a, "joomla_groups", "8")
        self.nextcloud_groups = self.list(a, "nextcloud_groups", "admin")

        self.known_hooks = set(self.list("schedules", "known_hooks"))
        self.web_users = set(self.list("schedules", "web_users", "www-data apache nginx http httpd nobody wwwrun"))

        r = "retention"
        self.pattern = self.list(r, "pattern", DEFAULT_PATTERN)
        self.max_age = parse_duration(self.get(r, "max_age", "26h"), "[retention] max_age")
        self.gap_factor = self.float(r, "gap_factor", 2.0)
        self.drop_ratio = self.float(r, "drop_ratio", 0.5)
        if not 0 < self.drop_ratio < 1:
            raise ValueError("[retention] drop_ratio must be between 0 and 1")
        self.history = self.int(r, "history", 7)
        self.recursive = self.bool(r, "recursive", False)

        lm = "limits"
        self.limits = Limits(
            max_entries=self.int(lm, "max_entries", 2000000),
            max_file_bytes=self.int(lm, "max_file_bytes", 64 * 1024 ** 3),
            max_total_bytes=self.int(lm, "max_total_bytes", 2 * 1024 ** 4),
            max_ratio=self.int(lm, "max_ratio", 200),
            max_statement=self.int(lm, "max_statement", 256 * 1024 ** 2),
            keep_bytes=self.int(lm, "keep_bytes", 1024 ** 2))

        self.alert_on = self.list("alerts", "on", "critical high")
        for lv in self.alert_on:
            rank(lv)


class Limits:
    """Bounds on what one run reads, against archive bombs and oversized dumps."""

    def __init__(self, max_entries=2000000, max_file_bytes=64 * 1024 ** 3, max_total_bytes=2 * 1024 ** 4,
                 max_ratio=200, max_statement=256 * 1024 ** 2, keep_bytes=1024 ** 2):
        self.max_entries = max_entries
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.max_ratio = max_ratio
        self.max_statement = max_statement
        self.keep_bytes = keep_bytes
