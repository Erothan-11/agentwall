# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The exposure check catalogue: signatures/exposure.ini, with trap paths expanded."""

import configparser
import os
import re

from ..signatures import DATA_DIR

DEFAULT_CATALOGUE = os.path.join(DATA_DIR, "exposure.ini")
TRAPS_CATALOGUE = os.path.join(DATA_DIR, "traps.ini")
SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
DETECTORS = ("content", "listing", "generator", "components", "server", "sec-headers", "xmlrpc", "rest-users",
             "author", "wp-cron", "tls", "apps")
REDACT = ("keys", "sections", "firstline", "magic", "count", "version", "none")
CHECK_KEYS = ("group", "severity", "title", "detector", "paths", "match", "magic", "not_html", "redact", "version",
              "component", "wordpress", "fix")
FIX_KEYS = ("nginx", "apache", "wordpress", "other")


class Check:
    def __init__(self, name, sec, trap_paths, source):
        unknown = [k for k in sec if k not in CHECK_KEYS]
        if unknown:
            raise ValueError("%s: [check:%s] unknown key(s): %s" % (source, name, ", ".join(sorted(unknown))))
        self.name = name
        self.group = sec.get("group", "").strip()
        self.severity = sec.get("severity", "info").strip()
        if self.severity not in SEVERITIES:
            raise ValueError("%s: [check:%s] severity must be one of %s" % (source, name, ", ".join(SEVERITIES)))
        self.title = " ".join(sec.get("title", name).split())
        self.detector = sec.get("detector", "content").strip()
        if self.detector not in DETECTORS:
            raise ValueError("%s: [check:%s] unknown detector %r" % (source, name, self.detector))
        self.paths = []
        for p in sec.get("paths", "").split():
            if p.startswith("@traps:"):
                tp = trap_paths.get(p[7:])
                if tp is None:
                    raise ValueError("%s: [check:%s] no trap named %r in traps.ini" % (source, name, p[7:]))
                for x in tp:
                    if x not in self.paths:
                        self.paths.append(x)
            elif p.startswith("/"):
                if p not in self.paths:
                    self.paths.append(p)
            else:
                raise ValueError("%s: [check:%s] path %r must start with '/'" % (source, name, p))
        try:
            self.match = re.compile(sec["match"]) if sec.get("match") else None
            self.version = re.compile(sec["version"]) if sec.get("version") else None
        except re.error as e:
            raise ValueError("%s: [check:%s] bad regex: %s" % (source, name, e))
        try:
            self.magic = [bytes.fromhex(h) for h in sec.get("magic", "").split()]
        except ValueError:
            raise ValueError("%s: [check:%s] magic must be hex" % (source, name))
        self.not_html = sec.get("not_html", "").strip().lower() in ("yes", "true", "1")
        self.redact = sec.get("redact", "none").strip()
        if self.redact not in REDACT:
            raise ValueError("%s: [check:%s] redact must be one of %s" % (source, name, ", ".join(REDACT)))
        comp = sec.get("component", "").strip()
        self.component = tuple(comp.split(":", 1)) if comp else None
        self.wordpress = sec.get("wordpress", "").strip().lower() in ("yes", "true", "1")
        self.fix = sec.get("fix", "").strip()
        if self.detector == "content" and not self.paths:
            raise ValueError("%s: [check:%s] needs paths" % (source, name))


class Catalogue:
    def __init__(self, checks, fixes, path):
        self.checks = checks
        self.fixes = fixes
        self.path = path

    def get(self, name):
        for c in self.checks:
            if c.name == name:
                return c
        return None

    def paths(self):
        out = []
        for c in self.checks:
            for p in c.paths:
                if p not in out:
                    out.append(p)
        return out


def trap_paths(path=None):
    """{trap name: [literal paths]} from traps.ini (patterns with '*' left out)."""
    cp = configparser.ConfigParser(interpolation=None)
    with open(path or TRAPS_CATALOGUE, encoding="utf-8") as f:
        cp.read_file(f)
    return {name: [p for p in cp[name].get("paths", "").split() if "*" not in p] for name in cp.sections()}


def load(path=None, traps_path=None):
    path = path or DEFAULT_CATALOGUE
    cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
    cp.optionxform = str.lower
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    tp = trap_paths(traps_path)
    checks, fixes = [], {}
    for s in cp.sections():
        if s.startswith("check:"):
            checks.append(Check(s[6:], cp[s], tp, path))
        elif s.startswith("fix:"):
            bad = [k for k in cp[s] if k not in FIX_KEYS]
            if bad:
                raise ValueError("%s: [%s] unknown key(s): %s" % (path, s, ", ".join(bad)))
            fixes[s[4:]] = {k: " ".join(cp[s][k].split()) for k in cp[s]}
        else:
            raise ValueError("%s: unknown section [%s]" % (path, s))
    for c in checks:
        if c.fix and c.fix not in fixes:
            raise ValueError("%s: [check:%s] fix %r has no [fix:%s]" % (path, c.name, c.fix, c.fix))
    return Catalogue(checks, fixes, path)
