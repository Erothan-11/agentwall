# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Curated virtual patch rules: signatures/vpatch-rules.ini.

Feeds say which versions are vulnerable, rarely which request triggers the
bug. This file maps a component and version range to the request shape to
deny while the component is vulnerable. One section per rule:

    type       plugin | theme | core
    slug       the WordPress slug (directory name)
    affected   version range (see agentwall/vpatch/versions.py), '*' for all
    fixed      first fixed version, empty if there is none
    cves       CVE ids covered, space separated
    paths      whole-path patterns to deny ('*' wildcard)
    methods    HTTP methods (empty: any)
    query      name=value pairs in the query string, all required
    args       name=value pairs in the query string or the body (ModSecurity/
               Coraza only for the body; see agentwall/targets/deny.py)
    routes     WordPress REST routes (/namespace/v1/route), denied both as
               /wp-json/... and ?rest_route=...
    note       what the bug is, in a few words
    reference  advisory URL
    exploited  yes when exploitation in the wild has been reported

Denying the endpoint usually disables the feature behind it as well. That is
the trade-off of a virtual patch: it buys time until the update, it is not
the fix. A local file can add or override rules ([rules] file in vpatch.ini).

The generic fallback (opt-in with [rules] fallback = plugin-php) denies
direct requests to PHP files under the plugin directory. Plugins that serve
their own PHP entry points break under it, so it is never on by default.
"""

import configparser
import os

from ..signatures import DATA_DIR
from ..targets.deny import DenyRule
from . import versions

DEFAULT_RULES = os.path.join(DATA_DIR, "vpatch-rules.ini")
KEYS = ("type", "slug", "affected", "fixed", "cves", "paths", "methods", "query", "args", "routes", "note",
        "reference", "exploited")
TYPES = ("plugin", "theme", "core", "app")      # app: a name from signatures/apps.ini


class CuratedRule:
    def __init__(self, name, sec, source):
        self.name = name
        self.source = source
        unknown = [k for k in sec if k not in KEYS]
        if unknown:
            raise ValueError("%s: [%s] unknown key(s): %s" % (source, name, ", ".join(sorted(unknown))))
        self.type = sec.get("type", "plugin").strip()
        if self.type not in TYPES:
            raise ValueError("%s: [%s] type must be one of %s" % (source, name, ", ".join(TYPES)))
        self.slug = sec.get("slug", "").strip().lower() or ("wordpress" if self.type == "core" else "")
        if not self.slug:
            raise ValueError("%s: [%s] needs slug" % (source, name))
        self.affected_text = sec.get("affected", "*").strip() or "*"
        self.ranges = versions.parse_ranges(self.affected_text)
        self.fixed = sec.get("fixed", "").strip()
        self.cves = sorted({c.upper() for c in sec.get("cves", "").split() if c})
        self.paths = sec.get("paths", "").split()
        self.methods = sec.get("methods", "").split()
        self.query = sec.get("query", "").split()
        self.args = sec.get("args", "").split()
        self.routes = sec.get("routes", "").split()
        self.note = " ".join(sec.get("note", "").split())
        self.reference = sec.get("reference", "").strip()
        self.exploited = sec.get("exploited", "").strip().lower() in ("yes", "true", "1")
        # Fails early on bad paths or ids.
        self.deny_rule("", "")

    def applies(self, comp):
        """True, False, or None (version unknown) for a Component."""
        if comp.type != self.type or comp.slug != self.slug:
            return False
        return versions.affected(comp.version, self.ranges)

    def deny_rule(self, covers, expires):
        return DenyRule(self.name, note=" ".join(x for x in (" ".join(self.cves), self.note) if x),
                        paths=self.paths, methods=self.methods, query=self.query, args=self.args,
                        routes=self.routes, expires=expires, covers=covers)


def fallback_rule(comp, covers, expires):
    """Generic: deny direct PHP requests under the plugin or theme directory."""
    base = "/wp-content/%s/%s/" % ("plugins" if comp.type == "plugin" else "themes", comp.slug)
    rid = "fallback-%s-%s" % (comp.type, comp.slug)
    rid = "".join(c if c.isalnum() or c in "-_." else "-" for c in rid.lower())
    return DenyRule(rid, note="generic: direct PHP requests under %s" % base, paths=[base + "*.php"],
                    expires=expires, covers=covers)


def load(paths):
    """{name: CuratedRule}; later files override earlier ones by section name."""
    out = {}
    for p in paths:
        if not p:
            continue
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
        cp.optionxform = str.lower
        with open(p, encoding="utf-8") as f:
            cp.read_file(f)
        for name in cp.sections():
            out[name] = CuratedRule(name, cp[name], p)
    return out
