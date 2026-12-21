# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The trap catalogue: signatures/traps.ini and its decoy templates.

Templates are read once when the catalogue loads; serving a decoy never
touches the file system. Rendering only substitutes generated values into
the template: nothing from the request is copied into a decoy.
"""

import configparser
import gzip
import io
import os
import re
import tarfile
import time
import zipfile

from ..policy import glob_regex
from ..signatures import DATA_DIR
from . import shibboleth

DEFAULT_CATALOGUE = os.path.join(DATA_DIR, "traps.ini")
FAMILIES = ("dotfiles", "ci", "logs", "backups", "admin", "ai-agents", "api")
DEFAULT_FAMILIES = ("dotfiles", "ci", "logs", "backups", "admin", "ai-agents")
KINDS = ("text", "gzip", "zip", "tar.gz")
_PH = re.compile(r"\{\{([a-z_]+)\}\}")
CONTEXT_NAMES = ("notice", "site_host", "prefix", "ack_url", "asset_url", "form_url", "rid", "date",
                 "datetime", "datetime_iso", "datetime_php", "datetime_apache", "year")
# Fixed time stamp for archive members, so archives do not reveal when they were made.
ARCHIVE_TIME = (2026, 11, 30, 3, 15, 0)


class Trap:
    def __init__(self, name, family, paths, content_type, status, kind, templates, notice):
        self.name = name
        self.family = family
        self.paths = paths
        self.content_type = content_type
        self.status = status
        self.kind = kind
        self.templates = templates      # [(member name or None, template text)]
        self.notice = notice
        self.regex = re.compile("^(?:%s)$" % "|".join(pattern_regex(p) for p in paths))

    def matches(self, path):
        return self.regex.match(path) is not None

    def placeholders(self):
        out = set()
        for _, t in self.templates:
            out.update(_PH.findall(t))
        return out


def pattern_regex(p):
    """Whole-path regex for a catalogue pattern ('*' is any run, '/' included)."""
    return glob_regex(p + "$")[:-1]


class Catalogue:
    def __init__(self, traps, path):
        self.traps = traps
        self.path = path

    def match(self, path):
        for t in self.traps:
            if t.matches(path):
                return t
        return None

    def patterns(self):
        """Every path pattern, in catalogue order, without duplicates."""
        out = []
        for t in self.traps:
            for p in t.paths:
                if p not in out:
                    out.append(p)
        return out

    def by_family(self):
        out = {}
        for t in self.traps:
            out.setdefault(t.family, []).append(t)
        return out


def load(path=None, families=None, value_names=None):
    """Load the catalogue, keeping only the given families (default: all but api)."""
    path = path or DEFAULT_CATALOGUE
    base = os.path.join(os.path.dirname(os.path.abspath(path)), "traps")
    cp = configparser.ConfigParser(interpolation=None)
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    wanted = set(families or DEFAULT_FAMILIES)
    if "all" in wanted:
        wanted = set(FAMILIES)
    for fam in wanted - set(FAMILIES):
        raise ValueError("unknown trap family %r (use %s or all)" % (fam, ", ".join(FAMILIES)))
    cache = {}

    def read_template(name):
        if name in cache:
            return cache[name]
        if "/" in name or "\\" in name or name.startswith("."):
            raise ValueError("%s: template names are plain file names (%r)" % (path, name))
        with open(os.path.join(base, name), encoding="utf-8") as f:
            lines = f.read().split("\n")
        # Leading '{{! ... }}' lines are comments (the licence header), never served.
        while lines and lines[0].startswith("{{!") and lines[0].rstrip().endswith("}}"):
            lines.pop(0)
        cache[name] = "\n".join(lines)
        return cache[name]

    traps = []
    for name in cp.sections():
        s = cp[name]
        family = s.get("family", "").strip()
        if family not in FAMILIES:
            raise ValueError("%s: [%s] unknown family %r" % (path, name, family))
        paths = s.get("paths", "").split()
        if not paths or any(not p.startswith("/") for p in paths):
            raise ValueError("%s: [%s] needs paths starting with '/'" % (path, name))
        kind = s.get("kind", "text").strip()
        if kind not in KINDS:
            raise ValueError("%s: [%s] unknown kind %r" % (path, name, kind))
        notice = s.get("notice", "none").strip()
        if notice not in shibboleth.STYLES:
            raise ValueError("%s: [%s] unknown notice style %r" % (path, name, notice))
        if kind in ("zip", "tar.gz"):
            members = []
            for pair in s.get("members", "").split():
                member, _, tname = pair.partition(":")
                if not member or not tname or member.startswith("/") or ".." in member.split("/"):
                    raise ValueError("%s: [%s] bad member %r" % (path, name, pair))
                members.append((member, read_template(tname)))
            if not members:
                raise ValueError("%s: [%s] kind %s needs members" % (path, name, kind))
        else:
            members = [(None, read_template(s.get("template", "").strip()))]
        trap = Trap(name, family, paths, s.get("content_type", "text/plain; charset=utf-8").strip(),
                    int(s.get("status", "200")), kind, members, notice)
        if value_names is not None:
            unknown = trap.placeholders() - set(value_names) - set(CONTEXT_NAMES)
            if unknown:
                raise ValueError("%s: [%s] unknown placeholders: %s" % (path, name, ", ".join(sorted(unknown))))
        if family in wanted:
            traps.append(trap)
    return Catalogue(traps, path)


def context_dates(t=None):
    t = time.time() if t is None else t
    g = time.gmtime(t)
    return {
        "date": time.strftime("%Y-%m-%d", g),
        "datetime": time.strftime("%Y-%m-%d %H:%M:%S", g),
        "datetime_iso": time.strftime("%Y-%m-%dT%H:%M:%S", g) + ".%06d" % int((t % 1) * 1e6),
        "datetime_php": time.strftime("%d-%b-%Y %H:%M:%S UTC", g),
        "datetime_apache": time.strftime("%A, %d-%b-%Y %H:%M:%S UTC", g),
        "year": time.strftime("%Y", g),
    }


def fill(template, values):
    return _PH.sub(lambda m: values.get(m.group(1), ""), template)


def render(trap, values):
    """Decoy body (bytes) for one response."""
    if trap.kind == "text":
        return fill(trap.templates[0][1], values).encode("utf-8")
    if trap.kind == "gzip":
        data = fill(trap.templates[0][1], values).encode("utf-8")
        return gzip.compress(data, mtime=int(time.mktime(ARCHIVE_TIME + (0, 0, 0))))
    if trap.kind == "zip":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for member, t in trap.templates:
                info = zipfile.ZipInfo(member, ARCHIVE_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                z.writestr(info, fill(t, values))
        return buf.getvalue()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for member, t in trap.templates:
            data = fill(t, values).encode("utf-8")
            info = tarfile.TarInfo(member)
            info.size = len(data)
            info.mtime = int(time.mktime(ARCHIVE_TIME + (0, 0, 0)))
            info.mode = 0o644
            info.uname = info.gname = "www-data"
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()
