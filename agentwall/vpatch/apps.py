# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-hosted applications and edge appliances: signatures/apps.ini.

One section per application, used by two modules:

  exposure  sends a plain GET to each probe path of a verified host, and
            reports the application when the answer matches; the version is
            read only when the application states it itself (an X-Jenkins
            header, Grafana's /api/health, Nextcloud's status.php, the
            ajs-version-number meta tag of Atlassian login pages, ...).
  vpatch    matches the application against OSV through 'osv' (the package
            name its advisories use) and against CISA KEV through 'vendor' and
            'product' (regular expressions over the KEV vendorProject and
            product fields, which vary between entries of the same product).

Keys:

    title       display name
    kind        app | appliance (appliances are patched by the vendor only)
    vendor      regex over KEV vendorProject (case-insensitive)
    product     regex over KEV product (case-insensitive)
    osv         ECOSYSTEM:PACKAGE in OSV (e.g. Packagist:drupal/core), if any
    probes      one probe per line:  PATH ;; MATCH ;; VERSION
                MATCH and VERSION are regexes over the answer as text:
                the headers as 'name: value' lines, a blank line, the body.
                VERSION (optional) must capture a full version in group 1.
    confidence  of a version read by a probe: high | medium | low
    note        one line shown with the finding
"""

import configparser
import os
import re

from ..signatures import DATA_DIR

DEFAULT_APPS = os.path.join(DATA_DIR, "apps.ini")
KEYS = ("title", "kind", "vendor", "product", "osv", "probes", "confidence", "note")
_CACHE = {}


class Probe:
    def __init__(self, path, match, version):
        self.path = path
        self.match = match
        self.version = version


class App:
    def __init__(self, name, sec, source):
        bad = [k for k in sec if k not in KEYS]
        if bad:
            raise ValueError("%s: [app:%s] unknown key(s): %s" % (source, name, ", ".join(sorted(bad))))
        self.name = name
        self.title = sec.get("title", name).strip()
        self.kind = sec.get("kind", "app").strip()
        if self.kind not in ("app", "appliance"):
            raise ValueError("%s: [app:%s] kind must be app or appliance" % (source, name))
        try:
            self.vendor_re = re.compile(sec.get("vendor", "").strip() or "(?!)", re.I)
            self.product_re = re.compile(sec.get("product", "").strip() or "(?!)", re.I)
        except re.error as e:
            raise ValueError("%s: [app:%s] bad regex: %s" % (source, name, e))
        self.vendor = sec.get("vendor", "").strip()
        self.product = sec.get("product", "").strip()
        osv = sec.get("osv", "").strip()
        if osv:
            eco, sep, pkg = osv.partition(":")      # Maven names keep their own ':'
            if not (sep and eco and pkg):
                raise ValueError("%s: [app:%s] osv must be ECOSYSTEM:PACKAGE" % (source, name))
            self.osv = (eco, pkg)
        else:
            self.osv = None
        self.confidence = sec.get("confidence", "medium").strip()
        if self.confidence not in ("high", "medium", "low"):
            raise ValueError("%s: [app:%s] confidence must be high, medium or low" % (source, name))
        self.note = " ".join(sec.get("note", "").split())
        self.probes = []
        for line in sec.get("probes", "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(";;")]
            if len(parts) < 2 or not parts[0].startswith("/"):
                raise ValueError("%s: [app:%s] probe must be 'PATH ;; MATCH [;; VERSION]': %r" % (source, name, line))
            try:
                m = re.compile(parts[1])
                v = re.compile(parts[2]) if len(parts) > 2 and parts[2] else None
            except re.error as e:
                raise ValueError("%s: [app:%s] bad probe regex: %s" % (source, name, e))
            if v is not None and v.groups < 1:
                raise ValueError("%s: [app:%s] VERSION regex needs a group" % (source, name))
            self.probes.append(Probe(parts[0], m, v))

    def kev_entries(self, kev):
        """{cve: info} of the KEV catalogue entries for this product."""
        return {c: i for c, i in kev.items()
                if self.vendor_re.search(i.get("vendor", "")) and self.product_re.search(i.get("product", ""))}


def load(path=None):
    path = path or DEFAULT_APPS
    if path in _CACHE:
        return _CACHE[path]
    cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
    cp.optionxform = str.lower
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    out = {}
    for s in cp.sections():
        if not s.startswith("app:"):
            raise ValueError("%s: unknown section [%s]" % (path, s))
        out[s[4:]] = App(s[4:], cp[s], path)
    _CACHE[path] = out
    return out


def answer_text(resp):
    """Headers as 'name: value' lines, a blank line, then the body."""
    head = "\n".join("%s: %s" % (k, v) for k, v in sorted(resp.headers.items()))
    return head + "\n\n" + resp.text()
