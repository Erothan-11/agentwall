# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Inventory x vulnerability records, joined with KEV and EPSS, in priority order.

Priority, highest first:

    critical  the CVE is in CISA KEV (exploited in the wild)
    high      EPSS >= epss_high (default 0.1), or CVSS >= 9.0
    medium    CVSS >= 7.0, or EPSS percentile >= 0.9
    low       everything else, and records marked informational

Inside a level: KEV first, then EPSS, then CVSS. A component whose
installed version cannot be read only matches records that affect every
version or are in KEV; the rest are counted, not listed.
"""

from . import versions

LEVELS = ("critical", "high", "medium", "low")
RANK = {l: i for i, l in enumerate(LEVELS)}


class Match:
    def __init__(self, comp, rec, kev=None, epss=None):
        self.comp = comp
        self.rec = rec
        self.cves = list(rec.get("cves") or [])
        self.kev = kev or {}            # {cve: info}
        self.epss = epss                # (score, percentile) of the highest CVE, or None
        self.cvss = rec.get("cvss")
        self.fixed_in = versions.lowest_fix(comp.version, rec.get("fixed"))
        self.rules = []                 # curated rule names that cover it
        self.version_known = versions.parse(comp.version) is not None
        self.priority = self._priority()

    @property
    def in_kev(self):
        return bool(self.kev)

    @property
    def exploited(self):
        if self.kev:
            return "yes (KEV%s)" % (", ransomware" if any(v.get("ransomware") for v in self.kev.values()) else "")
        if self.rules_exploited:
            return "yes (reported)"
        return "-"

    rules_exploited = False

    def _priority(self, epss_high=0.1):
        if self.rec.get("informational"):
            return "low"
        if self.kev:
            return "critical"
        e, pct = self.epss if self.epss else (None, None)
        if (e is not None and e >= epss_high) or (self.cvss is not None and self.cvss >= 9.0):
            return "high"
        if (self.cvss is not None and self.cvss >= 7.0) or (pct is not None and pct >= 0.9):
            return "medium"
        return "low"

    def reprioritise(self, epss_high):
        self.priority = self._priority(epss_high)
        if self.rules_exploited and RANK[self.priority] > RANK["high"]:
            self.priority = "high"

    def sort_key(self):
        e = self.epss[0] if self.epss else -1.0
        return (RANK[self.priority], 0 if self.kev else 1, -e, -(self.cvss or 0.0), self.comp.site,
                self.comp.slug, self.rec.get("id", ""))

    @property
    def key(self):
        """Stable identity for alert deduplication."""
        return "%s|%s|%s|%s" % (self.comp.site, self.comp.key, self.comp.version, self.rec.get("id", ""))

    def action(self):
        c = self.comp
        parts = []
        if self.fixed_in:
            if c.update_version and versions.compare(c.update_version, self.fixed_in) is not None \
                    and versions.compare(c.update_version, self.fixed_in) >= 0:
                parts.append("update to %s (available)" % c.update_version)
            else:
                parts.append("update to %s or later" % self.fixed_in)
        else:
            parts.append("no fixed version: remove or deactivate")
        if self.rules:
            parts.append("virtual patch: " + ", ".join(self.rules))
        if not self.version_known:
            parts.insert(0, "check the installed version")
        return "; ".join(parts)

    def as_dict(self):
        c = self.comp
        return {"site": c.site, "type": c.type, "component": c.slug, "installed": c.version or None,
                "source": c.source, "confidence": c.confidence, "fixed_in": self.fixed_in, "cves": self.cves,
                "kev": self.in_kev, "kev_info": self.kev, "epss": self.epss[0] if self.epss else None,
                "epss_percentile": self.epss[1] if self.epss else None, "cvss": self.cvss,
                "rating": self.rec.get("rating", ""), "exploited": self.exploited, "priority": self.priority,
                "title": self.rec.get("title", ""), "id": self.rec.get("id", ""), "feed": self.rec.get("source", ""),
                "link": self.rec.get("link", ""), "rules": self.rules, "action": self.action()}


def _ranges(rec):
    out = []
    for r in rec.get("ranges") or []:
        try:
            if isinstance(r, (list, tuple)) and len(r) == 4:
                out.append(versions.Range(r[0], r[1], r[2], r[3]))
            elif isinstance(r, str):
                out.extend(versions.parse_ranges(r))
        except ValueError:
            continue
    return out


def _all_versions(ranges):
    return any(r.from_v is None and r.to_v is None for r in ranges)


def find(components, records, kev=None, epss=None, epss_high=0.1, curated=None):
    """(matches sorted by priority, stats). records: iterable of normalised feed records."""
    kev = kev or {}
    epss = epss or {}
    by_key = {}
    for c in components:
        by_key.setdefault((c.type, "wordpress" if c.type == "core" else c.slug), []).append(c)
    matches, stats = [], {"records": 0, "unknown_version_skipped": 0, "bad_ranges": 0}
    seen = set()
    for rec in records:
        stats["records"] += 1
        rtype = rec.get("type", "plugin")
        slug = "wordpress" if rtype == "core" else rec.get("slug", "")
        comps = by_key.get((rtype, slug))
        if not comps:
            continue
        ranges = _ranges(rec)
        if not ranges:
            stats["bad_ranges"] += 1
            continue
        cves = rec.get("cves") or []
        kev_hits = {c: kev[c] for c in cves if c in kev}
        for comp in comps:
            hit = versions.affected(comp.version, ranges)
            if hit is False:
                continue
            if hit is None and not (_all_versions(ranges) or kev_hits):
                stats["unknown_version_skipped"] += 1
                continue
            ident = (comp.site, comp.key, rec.get("source"), rec.get("id"))
            if ident in seen:
                continue
            seen.add(ident)
            scores = [(epss[c]["epss"], epss[c].get("percentile")) for c in cves if c in epss]
            m = Match(comp, rec, kev_hits, max(scores) if scores else None)
            for name, rule in (curated or {}).items():
                if rule.type == comp.type and rule.slug == comp.slug and (
                        set(rule.cves) & set(cves) or rule.applies(comp)):
                    m.rules.append(name)
                    if rule.exploited:
                        m.rules_exploited = True
            m.reprioritise(epss_high)
            matches.append(m)
    matches.sort(key=lambda m: m.sort_key())
    return matches, stats


def at_least(matches, level):
    """Matches at this level or above. level: critical, high, medium, low, kev or none."""
    if level in ("none", "", None):
        return []
    if level == "kev":
        return [m for m in matches if m.in_kev]
    return [m for m in matches if RANK[m.priority] <= RANK[level]]
