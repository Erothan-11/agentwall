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

from . import ecosystems, versions

LEVELS = ("critical", "high", "medium", "low")
RANK = {l: i for i, l in enumerate(LEVELS)}


class Match:
    def __init__(self, comp, rec, kev=None, epss=None, cmp=None, how=""):
        self.comp = comp
        self.rec = rec
        no_cmp = cmp is None and comp.type == "package"
        self.cmp = cmp or ecosystems.COMPARATORS["php"]
        self.how = how                  # 'versions', 'range', 'osv.dev', 'kev-product' or ''
        self.cves = list(rec.get("cves") or [])
        self.kev = kev or {}            # {cve: info}
        self.epss = epss                # (score, percentile) of the highest CVE, or None
        self.cvss = rec.get("cvss")
        if no_cmp:
            # No comparator for this ecosystem: name every fixed version, pick none.
            fx = sorted(set(rec.get("fixed") or []))
            self.fixed_in = " or ".join(fx)[:80] or None
            self.version_known = bool(comp.version)
        else:
            self.fixed_in = self.cmp.lowest_fix(comp.version, rec.get("fixed"))
            self.version_known = self.cmp.parse(comp.version) is not None
        self.rules = []                 # curated rule names that cover it
        self.priority = self._priority()

    @property
    def in_kev(self):
        return bool(self.kev)

    @property
    def exploited(self):
        if self.rec.get("kev_product"):
            return "product in KEV"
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
        if self.rec.get("kev_product"):
            return self.rec["kev_product"]
        e, pct = self.epss if self.epss else (None, None)
        rating = self.rec.get("rating", "") if self.cvss is None else ""
        if (e is not None and e >= epss_high) or (self.cvss is not None and self.cvss >= 9.0) or rating == "critical":
            return "high"
        if (self.cvss is not None and self.cvss >= 7.0) or (pct is not None and pct >= 0.9) or rating == "high":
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
        if self.rec.get("kev_product"):
            return self.rec.get("action", "")
        parts = []
        if self.fixed_in:
            if c.update_version and self.cmp.compare(c.update_version, self.fixed_in) is not None \
                    and self.cmp.compare(c.update_version, self.fixed_in) >= 0:
                parts.append("update to %s (available)" % c.update_version)
            else:
                parts.append("update to %s or later" % self.fixed_in)
        elif self.rec.get("fix_note"):
            parts.append(self.rec["fix_note"])
        else:
            parts.append("no fixed version: remove or deactivate")
        if self.rules:
            parts.append("virtual patch: " + ", ".join(self.rules))
        if not self.version_known:
            parts.insert(0, "check the installed version")
        if self.how == "osv.dev":
            parts.append("matched by OSV.dev (no local comparator for %s)" % ecosystems.base_ecosystem(c.ecosystem))
        return "; ".join(parts)

    def as_dict(self):
        c = self.comp
        extra = {}
        if c.ecosystem:
            extra = {"ecosystem": c.ecosystem, "name": c.name, "matched_by": self.how}
        return dict(extra, **{"site": c.site, "type": c.type, "component": c.slug, "installed": c.version or None,
                "source": c.source, "confidence": c.confidence, "fixed_in": self.fixed_in, "cves": self.cves,
                "kev": self.in_kev, "kev_info": self.kev, "epss": self.epss[0] if self.epss else None,
                "epss_percentile": self.epss[1] if self.epss else None, "cvss": self.cvss,
                "rating": self.rec.get("rating", ""), "exploited": self.exploited, "priority": self.priority,
                "title": self.rec.get("title", ""), "id": self.rec.get("id", ""), "feed": self.rec.get("source", ""),
                "link": self.rec.get("link", ""), "rules": self.rules, "action": self.action()})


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
    from . import osv
    kev = kev or {}
    epss = epss or {}
    by_key, by_pkg = {}, {}
    for c in components:
        by_key.setdefault((c.type, "wordpress" if c.type == "core" else c.slug), []).append(c)
        if c.ecosystem and c.type in ("package", "app"):
            by_pkg.setdefault((c.ecosystem, osv.norm_name(c.ecosystem, c.name)), []).append(c)
    matches, stats = [], {"records": 0, "unknown_version_skipped": 0, "bad_ranges": 0, "cannot_compare": 0,
                          "cannot_compare_ecosystems": []}
    seen = set()
    no_cmp = set()
    for rec in records:
        stats["records"] += 1
        if rec.get("type") == "package":
            if rec.get("withdrawn"):
                continue
            comps = by_pkg.get((rec.get("ecosystem", ""), osv.norm_name(rec.get("ecosystem", ""), rec.get("name", ""))))
            if not comps:
                continue
            cmp = ecosystems.comparator(rec["ecosystem"])
            cves = rec.get("cves") or []
            kev_hits = {c: kev[c] for c in cves if c in kev}
            for comp in comps:
                hit, how = osv.affected(comp.version, rec, cmp)
                if hit is None and osv.query_key(comp.ecosystem, comp.name, comp.version) in \
                        (rec.get("osv_matched") or []):
                    hit, how = True, "osv.dev"
                if hit is None:
                    if comp.version and cmp is None:
                        stats["cannot_compare"] += 1
                        no_cmp.add(ecosystems.base_ecosystem(comp.ecosystem))
                    else:
                        stats["unknown_version_skipped"] += 1
                    continue
                if not hit:
                    continue
                ident = (comp.site, comp.key, "osv", rec.get("id"))
                if ident in seen:
                    continue
                seen.add(ident)
                scores = [(epss[c]["epss"], epss[c].get("percentile")) for c in cves if c in epss]
                m = Match(comp, rec, kev_hits, max(scores) if scores else None, cmp, how)
                _attach_rules(m, comp, cves, curated)
                m.reprioritise(epss_high)
                matches.append(m)
            continue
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
            _attach_rules(m, comp, cves, curated)
            m.reprioritise(epss_high)
            matches.append(m)
    stats["cannot_compare_ecosystems"] = sorted(no_cmp)
    matches.sort(key=lambda m: m.sort_key())
    return matches, stats


def _attach_rules(m, comp, cves, curated):
    for name, rule in (curated or {}).items():
        if rule.type == comp.type and rule.slug == comp.slug and (set(rule.cves) & set(cves) or rule.applies(comp)):
            m.rules.append(name)
            if rule.exploited:
                m.rules_exploited = True


def curated_apps(components, curated, kev=None, epss=None, epss_high=0.1, matches=()):
    """Rows for applications whose version falls in a curated rule's range.

    Most self-hosted applications have no package feed, so the ranges in
    signatures/vpatch-rules.ini (taken from the vendor advisories) are the
    precise source for them. A CVE that a feed already matched is skipped."""
    kev = kev or {}
    epss = epss or {}
    out = []
    for c in components:
        if c.type != "app" or not c.version:
            continue
        covered = {cve for m in list(matches) + out if m.comp is c for cve in m.cves}
        for name, rule in sorted((curated or {}).items()):
            if rule.type != "app" or rule.slug != c.slug or rule.applies(c) is not True:
                continue
            if rule.cves and set(rule.cves) <= covered:
                continue
            rec = {"source": "curated", "id": "rule:" + name, "type": "app", "slug": c.slug,
                   "title": rule.note or name, "cves": list(rule.cves), "fixed": [rule.fixed] if rule.fixed else [],
                   "link": rule.reference,
                   "fix_note": "" if rule.fixed else "update to the fixed release of your branch (see the advisory)"}
            kev_hits = {x: kev[x] for x in rule.cves if x in kev}
            scores = [(epss[x]["epss"], epss[x].get("percentile")) for x in rule.cves if x in epss]
            m = Match(c, rec, kev_hits, max(scores) if scores else None, None, "curated")
            m.rules.append(name)
            m.rules_exploited = rule.exploited
            m.reprioritise(epss_high)
            out.append(m)
    return out


def kev_products(components, kev, matches, catalogue, now=None, recent_days=365):
    """Rows for applications and appliances whose product has CISA KEV entries
    that no version match covers: KEV has no version ranges, so these say
    'check your version', at high when an entry is recent, medium otherwise.

    Skipped when the component has a version and an OSV package (the OSV
    records then say precisely which CVEs apply)."""
    import time as _t
    now = now or _t.time()
    out = []
    for c in components:
        if c.type != "app":
            continue
        app = catalogue.get(c.slug)
        if app is None:
            continue
        if c.version and app.osv:
            continue
        entries = app.kev_entries(kev)
        covered = {cve for m in matches if m.comp is c for cve in m.cves}
        todo = {cve: i for cve, i in entries.items() if cve not in covered}
        if not todo:
            continue
        def added(i):
            try:
                return _t.mktime(_t.strptime(i.get("date_added", ""), "%Y-%m-%d"))
            except ValueError:
                return 0
        newest = sorted(todo, key=lambda x: (added(todo[x]), x), reverse=True)
        recent = [x for x in newest if now - added(todo[x]) <= recent_days * 86400]
        level = "high" if recent else "medium"
        shown = ", ".join(newest[:4]) + (" (+%d more)" % (len(newest) - 4) if len(newest) > 4 else "")
        ver = "version %s" % c.version if c.version else "the installed version"
        action = "check %s against the vendor advisories for %s%s" % (
            ver, shown, "; patching is vendor-only: update, and keep the login page off the open Internet"
            if app.kind == "appliance" else "; update to the vendor's latest fixed release")
        ransom = any(todo[x].get("ransomware") for x in todo)
        rec = {"source": "kev", "id": "kev-product:%s" % c.slug,
               "title": "%s: %d known exploited vulnerabilit%s in CISA KEV%s (KEV has no version ranges)" % (
                   app.title, len(todo), "y" if len(todo) == 1 else "ies", ", ransomware use known" if ransom else ""),
               "cves": newest, "fixed": [], "kev_product": level, "action": action,
               "link": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}
        m = Match(c, rec, {}, None, None, "kev-product")
        out.append(m)
    return out


def at_least(matches, level):
    """Matches at this level or above. level: critical, high, medium, low, kev or none."""
    if level in ("none", "", None):
        return []
    if level == "kev":
        return [m for m in matches if m.in_kev]
    return [m for m in matches if RANK[m.priority] <= RANK[level]]
