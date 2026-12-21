# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""OSV.dev: vulnerability records for packages of every ecosystem OSV covers.

Two ways to fill the cache ([feed:osv] mode):

  api   POST /v1/querybatch with one query per (ecosystem, name, version) of
        the inventory; OSV answers with the ids of the records that affect
        each version (pages followed with next_page_token). Each record is
        then fetched once with GET /v1/vulns/{id} and kept until its
        'modified' date changes. No key; only the inventory's package names
        and versions are sent.
  zip   download <ecosystem>/all.zip for the ecosystems of the inventory (or
        the ones listed in [feed:osv] ecosystems) and index every record.
        Nothing about the inventory leaves the machine.

Both write the same compact index (osv-index.jsonl): one line per affected
package of a record, with the ranges and explicit versions of that package.

Matching follows the OSV schema: in each range of type ECOSYSTEM or SEMVER
the events are sorted with the ecosystem's comparator; a version is affected
after an 'introduced' event until a 'fixed' event at or below it, a
'last_affected' event below it, or a 'limit' at or below it. GIT ranges are
ignored. An explicit version in 'versions' matches by equality, which is
safe without a comparator. Without a comparator for the ecosystem a range is
"cannot compare", never a guess; in api mode the answer OSV gave for that
exact version is used instead and the row says so.

Licences are those of each upstream database (see docs/vpatch.md); the
report prints one attribution line per database that contributed a match.
"""

import io
import json
import math
import os
import re
import urllib.parse
import urllib.request
import zipfile

from . import ecosystems
from .feeds import USER_AGENT, _now_iso, http_download, http_json

OSV_API = "https://api.osv.dev"
OSV_ZIP = "https://osv-vulnerabilities.storage.googleapis.com"
BATCH = 500

# Record id prefix -> (database, licence). From https://google.github.io/osv.dev/data/
DATABASES = (
    ("GHSA-", "GitHub Advisory Database", "CC-BY 4.0"),
    ("PYSEC-", "PyPI Advisory Database (PyPA)", "CC-BY 4.0"),
    ("GO-", "Go Vulnerability Database", "CC-BY 4.0"),
    ("RUSTSEC-", "RustSec Advisory Database", "CC0 1.0"),
    ("DRUPAL-", "Drupal Advisory Database", "MIT"),
    ("DSA-", "Debian Security Tracker (converted by OSV)", "CC-BY 4.0"),
    ("DLA-", "Debian Security Tracker (converted by OSV)", "CC-BY 4.0"),
    ("DTSA-", "Debian Security Tracker (converted by OSV)", "CC-BY 4.0"),
    ("DEBIAN-", "Debian Security Tracker (converted by OSV)", "CC-BY 4.0"),
    ("USN-", "Ubuntu Security Notices", "CC-BY-SA 4.0"),
    ("UBUNTU-", "Ubuntu CVE Tracker", "CC-BY-SA 4.0"),
    ("ALPINE-", "Alpine SecDB (converted by OSV)", "CC-BY-SA 4.0"),
    ("ALSA-", "AlmaLinux errata", "MIT"), ("ALBA-", "AlmaLinux errata", "MIT"), ("ALEA-", "AlmaLinux errata", "MIT"),
    ("RLSA-", "Rocky Linux errata", "BSD"), ("RXSA-", "Rocky Linux errata", "BSD"),
    ("RHSA-", "Red Hat Security Data", "CC-BY 4.0"), ("RHBA-", "Red Hat Security Data", "CC-BY 4.0"),
    ("SUSE-", "SUSE security data", "CC-BY 4.0"), ("openSUSE-", "SUSE security data", "CC-BY 4.0"),
    ("BIT-", "Bitnami Vulnerability Database", "Apache-2.0"),
    ("CGA-", "Chainguard security data", "CC-BY-NC-ND 4.0: do not redistribute"),
    ("MAL-", "OpenSSF Malicious Packages", "Apache-2.0"),
    ("CVE-", "CVE List (converted by OSV)", "CC-BY 4.0"),
)


def database(rid):
    for prefix, name, lic in DATABASES:
        if rid.startswith(prefix):
            return name, lic
    return "OSV.dev", "see https://google.github.io/osv.dev/data/"


# ------------------------------------------------------------------ CVSS 3.x

_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector):
    """Base score of a CVSS:3.0 or 3.1 vector, or None."""
    if not vector or not vector.startswith("CVSS:3."):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        s = m["S"]
        pr = {"N": 0.85, "L": 0.62 if s == "U" else 0.68, "H": 0.27 if s == "U" else 0.5}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["C"][m["I"]]) * (1 - _W["C"][m["A"]])
        if s == "U":
            impact = 6.42 * iss
        elif s == "C":
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            return None
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    if s == "U":
        return _roundup(min(impact + expl, 10))
    return _roundup(min(1.08 * (impact + expl), 10))


RATING = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


# -------------------------------------------------------------- normalising

def _cves(vuln):
    ids = [vuln.get("id", "")] + list(vuln.get("aliases") or []) + list(vuln.get("upstream") or [])
    return sorted({i.upper() for i in ids if isinstance(i, str) and i.upper().startswith("CVE-")})


def normalise(vuln):
    """Index rows (one per affected package) of an OSV record."""
    if not isinstance(vuln, dict) or not vuln.get("id"):
        return []
    rid = vuln["id"]
    score, vector = None, ""
    for sv in vuln.get("severity") or []:
        if isinstance(sv, dict) and str(sv.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(sv.get("score", ""))
            vector = sv.get("score", "")
            break
    dbs = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
    rating = RATING.get(str(dbs.get("severity", "")).upper(), "")
    title = vuln.get("summary") or (vuln.get("details") or "").strip().split("\n", 1)[0][:200]
    rows = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") if isinstance(aff, dict) else None
        if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("ecosystem"):
            continue
        ranges, fixed = [], []
        for r in aff.get("ranges") or []:
            if not isinstance(r, dict) or r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            evs = []
            for e in r.get("events") or []:
                if isinstance(e, dict) and len(e) == 1:
                    (k, v), = e.items()
                    if k in ("introduced", "fixed", "last_affected", "limit"):
                        evs.append([k, str(v)])
                        if k == "fixed":
                            fixed.append(str(v))
            if evs:
                ranges.append([r["type"], evs])
        vers = [str(v) for v in aff.get("versions") or []]
        if not ranges and not vers:
            continue
        rows.append({"source": "osv", "id": rid, "title": title, "type": "package",
                     "ecosystem": pkg["ecosystem"], "name": pkg["name"], "purl": pkg.get("purl", ""),
                     "osv_ranges": ranges, "versions": vers, "fixed": sorted(set(fixed)), "cves": _cves(vuln),
                     "aliases": sorted(vuln.get("aliases") or []), "cvss": score, "vector": vector, "rating": rating,
                     "link": "https://osv.dev/vulnerability/%s" % urllib.parse.quote(rid),
                     "published": vuln.get("published", ""), "modified": vuln.get("modified", ""),
                     "withdrawn": bool(vuln.get("withdrawn")), "database": database(rid)[0]})
    return rows


def norm_name(ecosystem, name):
    base = ecosystems.base_ecosystem(ecosystem)
    if base == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if base in ("Packagist", "npm", "NuGet"):
        return name.lower()
    return name


def comp_version(ecosystem, version):
    if ecosystems.base_ecosystem(ecosystem) == "Go":
        return ecosystems.go_version(version)
    return version


# ----------------------------------------------------------------- matching

def _range_hit(version, events, cmp):
    """True/False for one ECOSYSTEM or SEMVER range, None when a bound cannot be read."""
    import functools
    keyed = []
    for kind, v in events:
        if v == "0" and kind == "introduced":
            keyed.append((None, kind))          # "0": before every version
            continue
        if cmp.parse(v) is None:
            return None
        keyed.append((v, kind))

    def order(a, b):
        if a[0] is None:
            return -1 if b[0] is not None else 0
        if b[0] is None:
            return 1
        return cmp.compare(a[0], b[0])

    keyed.sort(key=functools.cmp_to_key(order))
    hit = False
    for bound, kind in keyed:
        c = 1 if bound is None else cmp.compare(version, bound)
        if kind == "introduced" and c >= 0:
            hit = True
        elif kind == "fixed" and c >= 0:
            hit = False
        elif kind == "last_affected" and c > 0:
            hit = False
        elif kind == "limit" and c >= 0:
            hit = False
    return hit


def affected(version, row, cmp):
    """(result, how): result True, False or None (cannot compare / unreadable).
    how: 'versions', 'range' or the reason it is None."""
    if not version:
        return None, "installed version unknown"
    eco = row.get("ecosystem", "")
    vv = comp_version(eco, version)
    listed = row.get("versions") or []
    if version in listed or vv in listed:
        return True, "versions"
    if cmp is None:
        return None, "no comparator for %s" % ecosystems.base_ecosystem(eco)
    if cmp.parse(vv) is None:
        return None, "cannot read version %s" % version
    unknown = False
    for _t, events in row.get("osv_ranges") or []:
        r = _range_hit(vv, events, cmp)
        if r:
            return True, "range"
        if r is None:
            unknown = True
    if row.get("versions") and not row.get("osv_ranges"):
        # Only an explicit list: compare by value too (1.0 vs 1.0.0).
        if any(cmp.compare(vv, comp_version(eco, v)) == 0 for v in listed if cmp.parse(comp_version(eco, v)) is not None):
            return True, "versions"
    return (None, "range bound unreadable") if unknown else (False, "")


# --------------------------------------------------------------------- feed

def http_post_json(url, doc, timeout=60.0):
    data = json.dumps(doc).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, "Content-Type": "application/json",
                                                          "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(64 * 1024 * 1024 + 1)
    if len(body) > 64 * 1024 * 1024:
        raise ValueError("%s: answer too large" % url)
    return json.loads(body.decode("utf-8", "replace"))


def query_key(ecosystem, name, version):
    return "%s|%s|%s" % (ecosystem, norm_name(ecosystem, name), version)


class OSV:
    name = "osv"
    index_file = "osv-index.jsonl"
    vulns_file = "osv-vulns.json"     # id -> modified (api mode)
    queried_file = "osv-queried.json"

    def __init__(self, mode="api", api=OSV_API, zip_base=OSV_ZIP, ecosystems_list=()):
        if mode not in ("api", "zip"):
            raise ValueError("[feed:osv] mode must be api or zip")
        self.mode = mode
        self.api = api.rstrip("/")
        self.zip_base = zip_base.rstrip("/")
        self.ecosystems = list(ecosystems_list)

    # ---- storage
    def _load_json(self, store, name, default):
        p = store.path(name)
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                try:
                    return json.load(f)
                except ValueError:
                    return default
        return default

    def _save_json(self, store, name, doc):
        os.makedirs(store.dir, exist_ok=True)
        tmp = store.path(name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
        os.replace(tmp, store.path(name))

    def records(self, store):
        p = store.path(self.index_file)
        if not os.path.isfile(p):
            return
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue

    def queried(self, store):
        return self._load_json(store, self.queried_file, {})

    def _write_index(self, store, rows):
        os.makedirs(store.dir, exist_ok=True)
        p = store.path(self.index_file)
        tmp = p + ".tmp"
        n = 0
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            for r in rows:
                f.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
                n += 1
        os.replace(tmp, p)
        return n

    # ---- update
    def update(self, store, comps, getter=None, poster=None, downloader=None, timeout=120.0):
        pkgs = [c for c in comps if c.ecosystem and c.version and c.type in ("package", "app")]
        if self.mode == "zip":
            return self._update_zip(store, pkgs, downloader or http_download, timeout)
        return self._update_api(store, pkgs, getter or http_json, poster or http_post_json, timeout)

    def _update_api(self, store, pkgs, getter, poster, timeout):
        queries, seen = [], set()
        for c in pkgs:
            k = query_key(c.ecosystem, c.name, c.version)
            if k in seen:
                continue
            seen.add(k)
            queries.append((k, {"package": {"name": c.name, "ecosystem": c.ecosystem},
                                "version": comp_version(c.ecosystem, c.version)}))
        hits = {}                 # vuln id -> modified
        matched = {}              # vuln id -> [query keys]
        for i in range(0, len(queries), BATCH):
            chunk = queries[i:i + BATCH]
            pending = [(k, dict(q)) for k, q in chunk]
            while pending:
                doc = poster(self.api + "/v1/querybatch", {"queries": [q for _k, q in pending]}, timeout=timeout)
                results = doc.get("results") if isinstance(doc, dict) else None
                if not isinstance(results, list) or len(results) != len(pending):
                    raise ValueError("osv: querybatch answered %s results for %d queries"
                                     % (len(results) if isinstance(results, list) else "no", len(pending)))
                nxt = []
                for (k, q), res in zip(pending, results):
                    for v in (res or {}).get("vulns") or []:
                        if isinstance(v, dict) and v.get("id"):
                            hits[v["id"]] = v.get("modified", "")
                            matched.setdefault(v["id"], []).append(k)
                    tok = (res or {}).get("next_page_token")
                    if tok:
                        q2 = dict(q)
                        q2["page_token"] = tok
                        nxt.append((k, q2))
                pending = nxt
        known = self._load_json(store, self.vulns_file, {})
        cache_dir = store.path("osv")
        os.makedirs(cache_dir, exist_ok=True)
        fetched = 0
        for vid, modified in sorted(hits.items()):
            path = os.path.join(cache_dir, _safe(vid) + ".json")
            if known.get(vid) == modified and modified and os.path.isfile(path):
                continue
            doc = getter("%s/v1/vulns/%s" % (self.api, urllib.parse.quote(vid, safe="")), timeout=timeout)
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(doc, f, sort_keys=True)
            os.replace(path + ".tmp", path)
            known[vid] = modified or doc.get("modified", "")
            fetched += 1
        rows = []
        for vid in sorted(hits):
            with open(os.path.join(cache_dir, _safe(vid) + ".json"), encoding="utf-8") as f:
                for r in normalise(json.load(f)):
                    r["osv_matched"] = sorted(set(matched.get(vid, [])))
                    rows.append(r)
        self._save_json(store, self.vulns_file, known)
        now = _now_iso()
        self._save_json(store, self.queried_file, {k: now for k, _q in queries})
        n = self._write_index(store, rows)
        store.record(self.name, file=self.index_file, url=self.api, records=n, mode="api", queries=len(queries),
                     downloaded=fetched)
        return n

    def _update_zip(self, store, pkgs, downloader, timeout):
        ecos = self.ecosystems or sorted({c.ecosystem for c in pkgs})
        if not ecos:
            raise ValueError("osv: no package ecosystem in the inventory and none in [feed:osv] ecosystems")
        rows, done, seen = [], [], set()
        for eco in ecos:
            url = "%s/%s/all.zip" % (self.zip_base, urllib.parse.quote(eco, safe=""))
            dest = store.tmpfile("osv-%s.zip" % _safe(eco))
            downloader(url, dest, timeout=timeout)
            try:
                with zipfile.ZipFile(dest) as z:
                    for info in z.infolist():
                        if not info.filename.endswith(".json") or info.file_size > 16 * 1024 * 1024:
                            continue
                        with z.open(info) as fh:
                            try:
                                doc = json.load(io.TextIOWrapper(fh, encoding="utf-8", errors="replace"))
                            except ValueError:
                                continue
                        for r in normalise(doc):
                            # A record can list packages of other ecosystems; it is
                            # also in their own zip, so keep only this one's.
                            k = (r["id"], r["ecosystem"], r["name"])
                            if (r["ecosystem"] == eco or r["ecosystem"].startswith(eco + ":")) and k not in seen:
                                seen.add(k)
                                rows.append(r)
            finally:
                try:
                    os.remove(dest)
                except OSError:
                    pass
            done.append(eco)
        n = self._write_index(store, rows)
        store.record(self.name, file=self.index_file, url=self.zip_base, records=n, mode="zip", ecosystems=done)
        return n


def _safe(text):
    return re.sub(r"[^A-Za-z0-9._-]", "_", text)


def attribution(dbs):
    """One line naming OSV.dev and each upstream database (with its licence)."""
    if not dbs:
        return ""
    parts = []
    for name in sorted(dbs):
        lic = next((l for _p, n, l in DATABASES if n == name), "")
        parts.append("%s (%s)" % (name, lic) if lic else name)
    return "Vulnerability data: OSV.dev, https://osv.dev - records from " + "; ".join(parts) + \
        "; each record links to its OSV page."
