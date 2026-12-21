# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Vulnerability feeds, cached locally with their fetch dates.

    kev        CISA Known Exploited Vulnerabilities catalogue (JSON, no key)
    epss       FIRST EPSS scores: the public API for the CVEs that matched
               (default) or the daily bulk CSV
    wordfence  Wordfence Intelligence vulnerability data feed v3 (free API
               key from a wordfence.com account; attribution required)
    local      your own advisories in the normalised format below

WordPress sources share one interface (WordPressFeed): update() fetches and
writes a compact index, records() yields normalised records:

    {"source", "id", "title", "type": core|plugin|theme, "slug", "name",
     "ranges": [[from, from_inclusive, to, to_inclusive], ...],
     "fixed": [versions], "cves": [ids], "cvss": score or null, "rating",
     "vector", "cwe", "link", "remediation", "published", "informational"}

The Wordfence production feed is a single JSON object of tens of megabytes.
It is streamed to disk and read one record at a time, so memory stays small
on a small server; only the compact index is kept.
"""

import csv
import gzip
import io
import json
import os
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .. import __version__
from ..verify import default_cache_dir

USER_AGENT = "agentwall-vpatch/%s (+https://github.com/Erothan-11/agentwall)" % __version__
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
EPSS_CSV = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
WORDFENCE_URL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"
MAX_FEED_BYTES = 512 * 1024 * 1024


def _now_iso(t=None):
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(s):
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def http_download(url, dest, headers=None, timeout=60.0, max_bytes=MAX_FEED_BYTES):
    """Stream url into dest (atomically). Returns the number of bytes."""
    h = {"User-Agent": USER_AGENT, "Accept": "application/json, text/csv, */*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h)
    tmp = dest + ".part"
    n = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, "wb") as out:
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            n += len(chunk)
            if n > max_bytes:
                out.close()
                os.remove(tmp)
                raise ValueError("%s: larger than %d bytes" % (url, max_bytes))
            out.write(chunk)
    os.replace(tmp, dest)
    return n


def http_json(url, headers=None, timeout=30.0):
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers or {})
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as resp:
        data = resp.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError("%s: response too large" % url)
    return json.loads(data.decode("utf-8", "replace"))


class FeedStore:
    """Files under <cache>/feeds plus index.json with fetch dates."""

    def __init__(self, cache_dir=None):
        self.dir = os.path.join(cache_dir or default_cache_dir(), "feeds")
        self.index_path = os.path.join(self.dir, "index.json")
        self.index = {"version": 1, "feeds": {}}
        if os.path.isfile(self.index_path):
            with open(self.index_path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict) and isinstance(loaded.get("feeds"), dict):
                self.index = loaded

    def path(self, name):
        return os.path.join(self.dir, name)

    def entry(self, feed):
        return self.index["feeds"].get(feed)

    def age_days(self, feed, now=None):
        e = self.entry(feed)
        t = _parse_iso(e.get("fetched")) if e else None
        if t is None:
            return None
        return ((now or time.time()) - t) / 86400.0

    def record(self, feed, **fields):
        os.makedirs(self.dir, exist_ok=True)
        e = dict(fields)
        e.setdefault("fetched", _now_iso())
        self.index["feeds"][feed] = e
        self.save()

    def save(self):
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.index_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.index, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, self.index_path)

    def tmpfile(self, name):
        os.makedirs(self.dir, exist_ok=True)
        return self.path(name)


# ----------------------------------------------------------------- streaming

def iter_object_items(fh, chunk=1 << 20):
    """Yield (key, value) of a top-level JSON object read from a text stream,
    one entry at a time. Also accepts a top-level array (yields (index, value))."""
    dec = json.JSONDecoder()
    buf = fh.read(chunk)
    pos = 0
    eof = not buf

    def more():
        nonlocal buf, pos, eof
        data = fh.read(chunk)
        if not data:
            eof = True
            return False
        buf = buf[pos:] + data
        pos = 0
        return True

    def skip_ws():
        nonlocal pos
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf) or not more():
                return

    def decode():
        nonlocal pos
        while True:
            try:
                val, end = dec.raw_decode(buf, pos)
                # A number at the very end of the buffer may continue in the next chunk.
                if end == len(buf) and not eof and more():
                    continue
                pos = end
                return val
            except ValueError:
                if eof or not more():
                    raise ValueError("feed: malformed or truncated JSON")

    skip_ws()
    if pos >= len(buf):
        return
    if buf.startswith("\ufeff", pos):
        pos += 1
    opener = buf[pos]
    if opener not in "{[":
        raise ValueError("feed: expected a JSON object or array")
    pos += 1
    idx = 0
    while True:
        skip_ws()
        if pos >= len(buf):
            raise ValueError("feed: truncated JSON")
        if buf[pos] in "}]":
            return
        if opener == "{":
            key = decode()
            skip_ws()
            if pos >= len(buf) or buf[pos] != ":":
                raise ValueError("feed: expected ':' after key")
            pos += 1
            skip_ws()
            val = decode()
            yield key, val
        else:
            val = decode()
            yield idx, val
            idx += 1
        if pos > chunk:
            buf = buf[pos:]
            pos = 0


# ----------------------------------------------------------------------- KEV

class KEV:
    name = "kev"
    file = "kev.json"

    def __init__(self, url=KEV_URL):
        self.url = url
        self._data = None

    def update(self, store, getter=None, timeout=60.0):
        dest = store.tmpfile(self.file)
        (getter or http_download)(self.url, dest, timeout=timeout)
        data = self.load(store, force=True)
        if not data:
            raise ValueError("KEV: no vulnerabilities in the download")
        store.record(self.name, file=self.file, url=self.url, records=len(data))
        return len(data)

    def load(self, store, force=False):
        if self._data is not None and not force:
            return self._data
        p = store.path(self.file)
        out = {}
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as f:
                doc = json.load(f)
            for v in doc.get("vulnerabilities", []) if isinstance(doc, dict) else []:
                cve = str(v.get("cveID", "")).upper()
                if cve:
                    out[cve] = {"date_added": v.get("dateAdded", ""), "due": v.get("dueDate", ""),
                                "name": v.get("vulnerabilityName", ""),
                                "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
                                "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                                "action": v.get("requiredAction", "")}
        self._data = out
        return out


# ---------------------------------------------------------------------- EPSS

class EPSS:
    """mode 'api': ask the API for given CVEs and cache the answers (epss.json).
    mode 'csv': download the daily bulk file and read only the CVEs asked for."""
    name = "epss"
    cache_file = "epss.json"
    csv_file = "epss_scores-current.csv.gz"

    def __init__(self, mode="api", api=EPSS_API, csv_url=EPSS_CSV, max_query_chars=1900):
        if mode not in ("api", "csv"):
            raise ValueError("[feed:epss] mode must be api or csv")
        self.mode = mode
        self.api = api
        self.csv_url = csv_url
        self.max_query_chars = max_query_chars

    def _cache(self, store):
        p = store.path(self.cache_file)
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                return d
        return {}

    def _save(self, store, d):
        os.makedirs(store.dir, exist_ok=True)
        tmp = store.path(self.cache_file + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1, sort_keys=True)
        os.replace(tmp, store.path(self.cache_file))

    def update(self, store, cves, getter=None, timeout=30.0):
        """Fetch scores for these CVEs. Returns how many got a score."""
        cves = sorted({c.upper() for c in cves if c})
        cache = self._cache(store)
        now = _now_iso()
        if self.mode == "csv":
            dest = store.tmpfile(self.csv_file)
            (getter or http_download)(self.csv_url, dest, timeout=timeout)
            found = self._from_csv(dest, set(cves))
            got = 0
            for c in cves:
                if c in found:
                    cache[c] = dict(found[c], fetched=now)
                    got += 1
            self._save(store, cache)
            store.record(self.name, file=self.cache_file, url=self.csv_url, records=len(cache), mode="csv")
            return got
        getter = getter or http_json
        got = 0
        for batch in self._batches(cves):
            url = "%s?%s" % (self.api, urllib.parse.urlencode({"cve": ",".join(batch)}, safe=","))
            doc = getter(url, timeout=timeout)
            for row in (doc.get("data") or []) if isinstance(doc, dict) else []:
                c = str(row.get("cve", "")).upper()
                try:
                    cache[c] = {"epss": float(row.get("epss")), "percentile": float(row.get("percentile")),
                                "date": row.get("date", ""), "fetched": now}
                    got += 1
                except (TypeError, ValueError):
                    continue
        self._save(store, cache)
        store.record(self.name, file=self.cache_file, url=self.api, records=len(cache), mode="api")
        return got

    def _batches(self, cves):
        batch, size = [], 0
        for c in cves:
            if batch and size + len(c) + 1 > self.max_query_chars:
                yield batch
                batch, size = [], 0
            batch.append(c)
            size += len(c) + 1
        if batch:
            yield batch

    @staticmethod
    def _from_csv(path, wanted):
        out = {}
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            date = ""
            first = f.readline()
            if first.startswith("#"):
                for part in first.lstrip("#").strip().split(","):
                    if part.startswith("score_date:"):
                        date = part.split(":", 1)[1][:10]
                header = f.readline()
            else:
                header = first
            cols = [c.strip() for c in header.split(",")]
            reader = csv.reader(f)
            for row in reader:
                if not row:
                    continue
                rec = dict(zip(cols, row))
                c = rec.get("cve", "").upper()
                if c in wanted:
                    try:
                        out[c] = {"epss": float(rec["epss"]), "percentile": float(rec["percentile"]), "date": date}
                    except (KeyError, ValueError):
                        pass
        return out

    def scores(self, store):
        return self._cache(store)


# ------------------------------------------------------------ WordPress feeds

class WordPressFeed:
    """Interface for WordPress vulnerability sources."""
    name = ""
    needs_key = False
    attribution = ""

    def update(self, store, getter=None, timeout=120.0):
        raise NotImplementedError

    def records(self, store):
        raise NotImplementedError

    def index_path(self, store):
        return store.path("%s-index.jsonl" % self.name)

    def _read_index(self, store):
        p = self.index_path(store)
        if not os.path.isfile(p):
            return
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue

    def _write_index(self, store, records):
        p = self.index_path(store)
        tmp = p + ".tmp"
        n = 0
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            for r in records:
                f.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
                n += 1
        os.replace(tmp, p)
        return n


def _cves(value):
    if not value:
        return []
    if isinstance(value, str):
        value = [value]
    return sorted({str(v).upper() for v in value if str(v).upper().startswith("CVE-")})


class Wordfence(WordPressFeed):
    """Wordfence Intelligence vulnerability data feed, v3 production endpoint.

    Needs a free API key (wordfence.com account, Integrations), sent as a
    bearer token. The data is free to use and redistribute under Defiant's
    licence provided each record keeps a link to its Wordfence page and
    credits Wordfence; CVE text carries MITRE's terms. See docs/vpatch.md.
    """
    name = "wordfence"
    needs_key = True
    attribution = ("Vulnerability data: Wordfence Intelligence (Defiant Inc.), "
                   "https://www.wordfence.com/threat-intel/ - each record links to its source page.")

    def __init__(self, url=WORDFENCE_URL, api_key=""):
        self.url = url
        self.api_key = api_key

    def update(self, store, getter=None, timeout=300.0):
        if not self.api_key:
            raise ValueError("wordfence: no API key (set [feed:wordfence] api_key_env or api_key_file; "
                             "keys are free with a wordfence.com account)")
        raw = store.tmpfile("wordfence-raw.json")
        (getter or http_download)(self.url, raw, headers={"Authorization": "Bearer " + self.api_key},
                                  timeout=timeout)
        try:
            notice = {}
            with open(raw, encoding="utf-8", errors="replace") as fh:
                n = self._write_index(store, self._normalise(iter_object_items(fh), notice))
        finally:
            try:
                os.remove(raw)
            except OSError:
                pass
        if n == 0:
            raise ValueError("wordfence: no records in the download")
        store.record(self.name, file=os.path.basename(self.index_path(store)), url=self.url, records=n,
                     copyright=notice.get("copyright", {}))
        return n

    @staticmethod
    def _normalise(items, notice):
        for key, rec in items:
            if not isinstance(rec, dict):
                continue
            if not notice and isinstance(rec.get("copyrights"), dict):
                notice["copyright"] = {k: {"notice": v.get("notice", ""), "license_url": v.get("license_url", "")}
                                       for k, v in rec["copyrights"].items() if isinstance(v, dict)}
            cvss = rec.get("cvss") if isinstance(rec.get("cvss"), dict) else {}
            cwe = rec.get("cwe") if isinstance(rec.get("cwe"), dict) else {}
            refs = [r for r in rec.get("references") or [] if isinstance(r, str)]
            link = next((r for r in refs if "wordfence.com" in r), refs[0] if refs else "")
            for sw in rec.get("software") or []:
                if not isinstance(sw, dict) or not sw.get("slug"):
                    continue
                ranges = []
                av = sw.get("affected_versions") or {}
                for _label, r in (av.items() if isinstance(av, dict) else []):
                    if isinstance(r, dict):
                        ranges.append([r.get("from_version", "*"), bool(r.get("from_inclusive", True)),
                                       r.get("to_version", "*"), bool(r.get("to_inclusive", True))])
                try:
                    score = float(cvss["score"]) if cvss.get("score") is not None else None
                except (TypeError, ValueError):
                    score = None
                yield {"source": "wordfence", "id": str(rec.get("id") or key), "title": rec.get("title", ""),
                       "type": sw.get("type", "plugin"), "slug": str(sw["slug"]).lower(), "name": sw.get("name", ""),
                       "ranges": ranges, "fixed": [str(v) for v in sw.get("patched_versions") or []],
                       "cves": _cves(rec.get("cve")), "cvss": score, "rating": cvss.get("rating", ""),
                       "vector": cvss.get("vector", ""), "cwe": cwe.get("name", ""), "link": link,
                       "remediation": sw.get("remediation") or rec.get("remediation") or "",
                       "published": rec.get("published") or "", "informational": bool(rec.get("informational"))}

    def records(self, store):
        return self._read_index(store)


class LocalFeed(WordPressFeed):
    """A JSON file (array of normalised records) or JSON lines file you maintain."""
    name = "local"

    def __init__(self, path):
        self.path = path

    def update(self, store, getter=None, timeout=0):
        return sum(1 for _ in self.records(store))

    def records(self, store):
        if not self.path or not os.path.isfile(self.path):
            return
        with open(self.path, encoding="utf-8") as f:
            text = f.read()
        s = text.lstrip()
        if s.startswith("["):
            items = json.loads(s)
        elif s.startswith("{") and "\n{" not in s.strip():
            items = [v for _k, v in iter_object_items(io.StringIO(s))]
        else:
            items = [json.loads(l) for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        for r in items:
            if isinstance(r, dict) and r.get("slug"):
                r = dict(r)
                r.setdefault("source", "local")
                r.setdefault("type", "plugin")
                r["slug"] = str(r["slug"]).lower()
                r["cves"] = _cves(r.get("cves") or r.get("cve"))
                r.setdefault("ranges", [["*", True, "*", True]])
                r.setdefault("fixed", [])
                yield r


WORDPRESS_FEEDS = {"wordfence": Wordfence, "local": LocalFeed}
