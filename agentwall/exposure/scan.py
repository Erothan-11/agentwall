# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the exposure checks against one verified target.

Order: home page (headers, generator, WordPress detection, plugin and theme
slugs it references), TLS, a soft-404 baseline, then the path checks with
`concurrency` workers sharing the client's rate limit, then the component
versions. A finding never holds body content: only status, size, type, a
redacted fingerprint (see redact()) and a short hash of what was read.

Soft-404: before the checks, a few random paths of the same shapes as the
checks (plain, .php, dotfile, directory) are requested. A check answer
that looks like the baseline of its shape (same status and the same body,
or nearly the same length and text) is a page the site sends for anything,
not the file asked for. Detectors still have to recognise the content
itself, so a site answering 200 to everything gives no findings.
"""

import concurrent.futures
import difflib
import hashlib
import json
import re
import secrets

from .catalogue import RANK
from .client import CapReached

HTML_RE = re.compile(rb"^\s*(?:<!doctype html|<html|<head|<body|<\?xml[^>]*>\s*<html)", re.I)
LISTING_RE = re.compile(r"(?i)<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|<title>Directory listing")
GENERATOR_RE = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']""", re.I)
GENERATOR_RE2 = re.compile(r"""<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']""", re.I)
PLUGIN_RE = re.compile(r"/wp-content/plugins/([a-z0-9][a-z0-9_-]{0,80})/", re.I)
THEME_RE = re.compile(r"/wp-content/themes/([a-z0-9][a-z0-9_-]{0,80})/", re.I)
STABLE_RE = re.compile(r"(?im)^\s*Stable tag:\s*([0-9][0-9A-Za-z.\-]*)")
STYLE_VERSION_RE = re.compile(r"(?im)^\s*Version:\s*([0-9][0-9A-Za-z.\-]*)")
ENV_KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=")
SECTION_RE = re.compile(r"^\s*\[([^\]\r\n]{1,80})\]\s*$")
YAML_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]{0,60})\s*:")
KEEP_WORDS = {"--", "mysql", "mariadb", "postgresql", "dump", "distrib", "database", "create", "table", "insert",
              "into", "values", "drop", "if", "exists", "set", "<?php", "php", "ref:", "refs", "heads", "define",
              "b0vim", "[core]", "/*!40101", "*/;", "-*-", "coding:"}
MAGIC = ((b"PK\x03\x04", "zip archive"), (b"\x1f\x8b", "gzip data"), (b"SQLite format 3\x00", "SQLite database"),
         (b"-----BEGIN ", "PEM block"), (b"JAVA PROFILE", "Java heap dump"), (b"b0VIM", "vim swap file"),
         (b"%PDF", "PDF"))
SEC_HEADERS = (("strict-transport-security", "Strict-Transport-Security", True),
               ("x-content-type-options", "X-Content-Type-Options", False),
               ("x-frame-options", "X-Frame-Options (or CSP frame-ancestors)", False),
               ("referrer-policy", "Referrer-Policy", False),
               ("content-security-policy", "Content-Security-Policy", False))


# -------------------------------------------------------------- redaction

def evidence_hash(body):
    return "sha256:" + hashlib.sha256(body or b"").hexdigest()[:16]


def _mask_token(tok):
    low = tok.lower()
    if low in KEEP_WORDS or re.match(r"^[\W_]+$", tok):
        return tok
    return "***"


def mask_line(line, limit=80):
    """Keep the shape and a few format words of a line; mask every value."""
    toks = re.split(r"(\s+)", line.strip())
    out = "".join(t if t.isspace() else _mask_token(t) for t in toks)
    out = re.sub(r"(?:\*\*\*\s*){3,}", "*** ... ", out)
    return out[:limit]


def magic_name(body):
    for sig, name in MAGIC:
        if body.startswith(sig):
            return name
    if body[:5] == b"ustar" or body[257:262] == b"ustar":
        return "tar archive"
    return "text" if not body or _printable(body[:512]) else "binary data"


def _printable(b):
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return sum(1 for c in s if c.isprintable() or c in "\r\n\t") >= 0.95 * max(1, len(s))


def redact(mode, body, check=None):
    """A short description of the body that holds no secret value."""
    text = body.decode("utf-8", "replace")
    lines = [l for l in text.splitlines() if l.strip()]
    if mode == "keys":
        keys = []
        for l in lines:
            m = ENV_KEY_RE.match(l)
            if m and m.group(1) not in keys:
                keys.append(m.group(1))
        if not keys:
            try:
                doc = json.loads(text)
                keys = list(doc.keys()) if isinstance(doc, dict) else []
            except ValueError:
                keys = [m.group(1) for m in map(YAML_KEY_RE.match, lines) if m]
        shown = ", ".join(k[:40] for k in keys[:15])
        more = " (+%d more)" % (len(keys) - 15) if len(keys) > 15 else ""
        return "%d key(s): %s%s; values not shown" % (len(keys), shown, more)
    if mode == "sections":
        secs = []
        for l in lines:
            m = SECTION_RE.match(l)
            if m:
                name = re.sub(r'"[^"]*"', '"***"', m.group(1))
                secs.append("[%s]" % name)
            else:
                y = YAML_KEY_RE.match(l)
                if y and not l.startswith((" ", "\t")):
                    secs.append(y.group(1) + ":")
        uniq = list(dict.fromkeys(secs))
        return "sections: %s; values not shown" % (" ".join(uniq[:12]) or "-")
    if mode == "firstline":
        kind = magic_name(body)
        if kind not in ("text",):
            return kind
        return "first line: %s (%d lines read)" % (mask_line(lines[0]) if lines else "-", len(lines))
    if mode == "magic":
        return magic_name(body)
    if mode == "count":
        return "%d line(s) read" % len(lines)
    if mode == "version" and check is not None and check.version is not None:
        m = check.version.search(text)
        return "version %s" % m.group(1) if m else ""
    return ""


# --------------------------------------------------------------- baseline

def shape(path):
    p = path.split("?", 1)[0]
    if p.endswith("/"):
        return "dir"
    last = p.rsplit("/", 1)[-1]
    if any(seg.startswith(".") for seg in p.split("/") if seg):
        return "dot"
    if last.endswith(".php"):
        return "php"
    return "plain"


def baseline_paths():
    tok = secrets.token_hex(6)
    return {"plain": "/aw-%s-missing" % tok, "php": "/aw-%s-missing.php" % tok, "dot": "/.aw-%s-missing" % tok,
            "dir": "/aw-%s-missing/" % tok}


def _norm(resp):
    b = resp.body
    p = resp.path.encode("utf-8", "replace")
    if p:
        b = b.replace(p, b"")
    return b


def looks_like(resp, base):
    """True if resp is the page the site sends for any path (soft-404)."""
    if base is None or base.status == 0 or resp.status != base.status:
        return False
    a, b = _norm(resp), _norm(base)
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > max(64, 0.05 * max(la, lb)):
        return False
    sa, sb = a[:4096].decode("utf-8", "replace"), b[:4096].decode("utf-8", "replace")
    return difflib.SequenceMatcher(None, sa, sb).quick_ratio() > 0.9 and \
        difflib.SequenceMatcher(None, sa, sb).ratio() > 0.9


# -------------------------------------------------------------- the scan

class Scan:
    def __init__(self, target, client, catalogue, concurrency=2, wordpress="auto", checks=None, trap_matcher=None,
                 max_components=25):
        self.t = target
        self.c = client
        self.cat = catalogue
        self.concurrency = max(1, int(concurrency))
        self.wordpress_mode = wordpress
        self.only = set(checks or [])
        self.trap_matcher = trap_matcher
        self.max_components = max_components
        self.findings = []
        self.errors = []
        self.cap_reached = False
        self.skipped = []
        self.is_wordpress = False
        self.home = None
        self.base = {}

    def _checks(self, detector=None):
        out = []
        for ch in self.cat.checks:
            if self.only and ch.name not in self.only and ch.group not in self.only:
                continue
            if ch.wordpress and not self.is_wordpress:
                continue
            if detector is None or ch.detector == detector:
                out.append(ch)
        return out

    def finding(self, check, resp=None, fingerprint="", severity=None, component=None, path=None, note=""):
        f = {"check": check.name, "group": check.group, "severity": severity or check.severity,
             "title": check.title, "path": path or (resp.path if resp else "/"),
             "url": self.t.url + (path or (resp.path if resp else "/"))}
        if resp is not None:
            f.update({"status": resp.status, "size": resp.length if resp.length >= 0 else None,
                      "content_type": resp.ctype or None, "evidence": evidence_hash(resp.body)})
        f["fingerprint"] = fingerprint
        if component:
            f["component"] = component
        if note:
            f["note"] = note
        if self.trap_matcher is not None and self.trap_matcher(f["path"]):
            f["note"] = ((f.get("note") or "") + " " if f.get("note") else "") + \
                "path is a trap in the catalogue: if your proxy routes it to 'agentwall traps', this is a decoy"
            f["severity"] = "info"
        fx = self.cat.fixes.get(check.fix) or {}
        if fx:
            f["fix"] = dict(fx)
        self.findings.append(f)
        return f

    def get(self, path):
        try:
            r = self.c.get(path)
        except CapReached:
            self.cap_reached = True
            return None
        if r.error:
            self.errors.append("%s: %s" % (path, r.error))
        return r

    # --- phases ---
    def run(self):
        self.c.probe_tls() if self.t.scheme == "https" else None
        self.home = self.get("/")
        if self.home is None or self.home.status == 0:
            self.errors.append("home page did not answer; nothing else checked")
            return self.result()
        html = self.home.text()
        if self.wordpress_mode == "yes":
            self.is_wordpress = True
        elif self.wordpress_mode == "auto":
            self.is_wordpress = bool(re.search(r"/wp-(?:content|includes)/|wp-json|generator[^>]+WordPress", html))
        self._tls()
        self._home_checks(html)
        for sh, p in baseline_paths().items():
            r = self.get(p)
            self.base[sh] = r
        self._path_checks()
        self._components(html)
        self._apps()
        self.findings.sort(key=lambda f: (RANK[f["severity"]], f["group"], f["check"], f["path"]))
        return self.result()

    def result(self):
        return {"host": self.t.host, "url": self.t.url, "address": self.t.ip, "wordpress": self.is_wordpress,
                "requests": self.c.count, "cap_reached": self.cap_reached, "errors": self.errors[:50],
                "findings": self.findings}

    def _tls(self):
        for ch in self._checks("tls"):
            info = self.c.tls
            if not info:
                if self.t.scheme == "http":
                    self.finding(ch, fingerprint="site scanned over plain HTTP", severity="info")
                continue
            if not info["verified"]:
                self.finding(ch, fingerprint="certificate not valid: %s" % info["error"][:200], severity="high")
                continue
            d = info["days"]
            sev = "critical" if d is not None and d < 0 else "high" if d is not None and d < 7 else \
                "medium" if d is not None and d < 21 else "info"
            self.finding(ch, fingerprint="valid, expires %s (%s days), issuer %s" % (
                info["not_after"] or "?", d if d is not None else "?", info["issuer"] or "?"), severity=sev)

    def _home_checks(self, html):
        h = self.home
        for ch in self._checks("server"):
            parts = []
            for name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
                v = h.header(name)
                if v and re.search(r"\d", v):
                    parts.append("%s: %s" % (name, v[:80]))
            if parts:
                self.finding(ch, h, "; ".join(parts))
        for ch in self._checks("sec-headers"):
            missing = []
            for key, label, https_only in SEC_HEADERS:
                if https_only and self.t.scheme != "https":
                    continue
                if key == "x-frame-options" and "frame-ancestors" in h.header("content-security-policy"):
                    continue
                if not h.header(key):
                    missing.append(label)
            if missing:
                sev = "low" if any(m.startswith(("Strict", "X-Content")) for m in missing) else "info"
                self.finding(ch, h, "missing: " + ", ".join(missing), severity=sev)
        for ch in self._checks("generator"):
            for m in list(GENERATOR_RE.finditer(html)) + list(GENERATOR_RE2.finditer(html)):
                gen = m.group(1).strip()
                wm = re.match(r"(?i)^WordPress\s+([0-9][0-9.]*)", gen)
                if wm:
                    self.finding(ch, h, "generator: WordPress %s" % wm.group(1),
                                 component={"type": "core", "slug": "wordpress", "version": wm.group(1),
                                            "source": "generator"})
                    continue
                wc = re.match(r"(?i)^WooCommerce\s+([0-9][0-9.]*)", gen)
                if wc:
                    self.finding(ch, h, "generator: WooCommerce %s" % wc.group(1), severity="info",
                                 component={"type": "plugin", "slug": "woocommerce", "version": wc.group(1),
                                            "source": "generator"})

    def _path_checks(self):
        jobs = []
        for ch in self._checks():
            if ch.detector in ("content", "listing", "xmlrpc", "rest-users", "author", "wp-cron"):
                for p in ch.paths:
                    jobs.append((ch, p))
        cache = {}
        paths = list(dict.fromkeys(p for _ch, p in jobs))
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            for p, r in zip(paths, ex.map(self.get, paths)):
                cache[p] = r
        for ch, p in jobs:
            r = cache.get(p)
            if r is None:
                self.skipped.append("%s %s" % (ch.name, p))
                continue
            if r.status == 0:
                continue
            getattr(self, "_d_" + ch.detector.replace("-", "_"))(ch, r)

    def _soft(self, r):
        if looks_like(r, self.base.get(shape(r.path))):
            return True
        if self.home is not None and r.path != "/" and looks_like(r, self.home):
            return True
        return False

    def _d_content(self, ch, r):
        if r.status not in (200, 206) or self._soft(r):
            return
        body = r.body
        if ch.not_html and (HTML_RE.match(body[:512]) or r.ctype in ("text/html", "application/xhtml+xml")):
            return
        ok = False
        if ch.magic and any(body.startswith(m) or (m == b"ustar" and body[257:262] == m) for m in ch.magic):
            ok = True
        elif ch.match is not None:
            ok = bool(ch.match.search(body.decode("utf-8", "replace")))
        elif not ch.magic:
            ok = len(body) > 0
        if not ok:
            return
        comp = None
        if ch.version is not None and ch.component:
            m = ch.version.search(body.decode("utf-8", "replace"))
            if m:
                comp = {"type": ch.component[0], "slug": ch.component[1], "version": m.group(1),
                        "source": ch.name}
        self.finding(ch, r, redact(ch.redact, body, ch), component=comp)

    def _d_listing(self, ch, r):
        if r.status != 200:
            return
        text = r.text()
        if not LISTING_RE.search(text):
            return
        entries = max(0, len(re.findall(r"(?i)<a\s+href=", text)) - 1)
        self.finding(ch, r, "auto index with about %d entries (names not shown)" % entries)

    def _d_xmlrpc(self, ch, r):
        text = r.text()
        if r.status in (200, 405) and "XML-RPC server accepts POST requests only" in text:
            self.finding(ch, r, "answers GET with 'XML-RPC server accepts POST requests only'")

    def _d_rest_users(self, ch, r):
        if r.status != 200 or self._soft(r):
            return
        try:
            doc = json.loads(r.text())
        except ValueError:
            return
        if isinstance(doc, list) and doc and all(isinstance(u, dict) and ("slug" in u or "id" in u) for u in doc):
            self.finding(ch, r, "%d user(s) listed with their login slugs (names not shown)" % len(doc))

    def _d_author(self, ch, r):
        loc = r.header("location")
        if r.status in (301, 302, 303, 307, 308) and "/author/" in loc:
            self.finding(ch, r, "redirects to /author/***/ (name not shown)")

    def _d_wp_cron(self, ch, r):
        if r.status == 200 and r.length in (0, -1) and not r.body.strip() and not self._soft(r):
            self.finding(ch, r, "answers 200 with an empty body")

    def _apps(self):
        """Applications and appliances of signatures/apps.ini: one GET per
        distinct probe path (the home page is reused), presence by MATCH and a
        version only where the application states it."""
        chs = self._checks("apps")
        if not chs:
            return
        ch = chs[0]
        from ..vpatch import apps as appcat
        catalogue = appcat.load()
        paths = list(dict.fromkeys(p.path for a in catalogue.values() for p in a.probes if p.path != "/"))
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            resps = dict(zip(paths, ex.map(self.get, paths)))
        resps["/"] = self.home
        for name in sorted(catalogue):
            app = catalogue[name]
            seen_at, version, vpath = None, "", None
            for pr in app.probes:
                r = resps.get(pr.path)
                if r is None or r.status not in (200, 401, 403) or (pr.path != "/" and self._soft(r)):
                    continue
                text = appcat.answer_text(r)
                if not pr.match.search(text):
                    continue
                seen_at = seen_at or r
                if pr.version is not None and not version:
                    m = pr.version.search(text)
                    if m:
                        version, vpath = m.group(1), r
            if seen_at is None:
                continue
            r = vpath or seen_at
            appliance = app.kind == "appliance"
            fp = "%s%s%s" % (app.title, " %s" % version if version else "",
                             " (version stated by the application)" if version and app.confidence == "high" else
                             " (version as published; may lag)" if version else ", version not visible")
            if appliance:
                fp += "; vendor-patched appliance: keep it updated and its login page off the open Internet"
            if app.note:
                fp += "; " + app.note
            self.finding(ch, r, fp, severity="medium" if appliance else None,
                         component={"type": "app", "slug": name, "version": version, "source": r.path,
                                    "confidence": app.confidence if version else "low"})

    def _components(self, html):
        chs = self._checks("components")
        if not chs:
            return
        ch = chs[0]
        plugins = list(dict.fromkeys(m.lower() for m in PLUGIN_RE.findall(html)))[:self.max_components]
        themes = list(dict.fromkeys(m.lower() for m in THEME_RE.findall(html)))[:5]
        reqs = [("plugin", s, "/wp-content/plugins/%s/readme.txt" % s, STABLE_RE) for s in plugins] + \
               [("theme", s, "/wp-content/themes/%s/style.css" % s, STYLE_VERSION_RE) for s in themes]
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            resps = list(ex.map(lambda q: self.get(q[2]), reqs))
        for (ctype, slug, path, rx), r in zip(reqs, resps):
            if r is None or r.status != 200 or self._soft(r) or HTML_RE.match(r.body[:512]):
                continue
            m = rx.search(r.text())
            if not m:
                continue
            what = "Stable tag" if ctype == "plugin" else "Version"
            self.finding(ch, r, "%s %s: %s %s (as published in the file; may lag behind the code)" % (
                ctype, slug, what, m.group(1)),
                component={"type": ctype, "slug": slug, "version": m.group(1),
                           "source": "readme.txt" if ctype == "plugin" else "style.css"})
