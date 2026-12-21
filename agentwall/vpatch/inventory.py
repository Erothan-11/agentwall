# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What is installed: WordPress core, plugins and themes.

Three sources, one format:

  wp-cli    runs three read-only WP-CLI commands, locally or through a
            command prefix (docker exec, sudo -n docker exec ...):
                wp core version
                wp plugin list --format=json --fields=name,status,version,update_version
                wp theme list  --format=json --fields=name,status,version,update_version
            Nothing else is ever run through this prefix.
  file      a JSON file written by 'vpatch inventory -o FILE' or put
            together by hand from the output of those three commands, so
            the matching can run on a laptop from a file copied from a server.
  passive   versions seen from outside by 'exposure' (generator meta tag,
            plugin readme.txt Stable tag, theme style.css). Lower confidence:
            a readme can lag behind the code, a generator tag can be removed.

Inventory file format:

    {"sites": [{"site": "www.example.com", "source": "wp-cli",
                "core": "6.7.1",
                "plugins": [{"name": "example-forms", "status": "active",
                             "version": "2.4.0", "update_version": "2.4.1"}],
                "themes":  [...]}]}

A single site object without "sites", or the raw outputs under the keys
"core_version", "plugin_list" and "theme_list", are accepted too.
"""

import json
import re
import shlex
import subprocess
import time

READONLY_COMMANDS = (
    ("core", ["core", "version"]),
    ("plugins", ["plugin", "list", "--format=json", "--fields=name,status,version,update_version"]),
    ("themes", ["theme", "list", "--format=json", "--fields=name,status,version,update_version"]),
)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


class Component:
    __slots__ = ("site", "type", "slug", "version", "status", "update_version", "source", "confidence", "evidence",
                 "ecosystem", "name", "vendor", "product")

    def __init__(self, site, ctype, slug, version, status="", update_version="", source="wp-cli",
                 confidence="high", evidence="", ecosystem="", name=""):
        self.site = site or "-"
        self.type = ctype
        # type 'package' (OSV ecosystem + name, see packages.py) and 'app'
        # (a self-hosted application or appliance, see signatures/apps.ini)
        # carry an ecosystem; WordPress components do not.
        self.ecosystem = ecosystem or ""
        self.name = str(name or slug).strip()
        self.vendor = ""
        self.product = ""
        self.slug = str(slug).strip().lower()
        self.version = (str(version).strip() if version not in (None, "") else "")
        self.status = status or ""
        self.update_version = update_version or ""
        self.source = source
        self.confidence = confidence
        self.evidence = evidence

    @property
    def key(self):
        if self.type == "package":
            return "package:%s:%s" % (self.ecosystem, self.name)
        return "%s:%s" % (self.type, self.slug)

    def label(self):
        return "%s@%s" % (self.name if self.type == "package" else self.slug, self.version or "?")

    def as_dict(self):
        d = {k: getattr(self, k) for k in self.__slots__ if getattr(self, k) not in ("", None)}
        if d.get("name") == self.slug:
            del d["name"]
        return d


class CommandFailed(RuntimeError):
    pass


def _run(argv, timeout):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                           universal_newlines=True, timeout=timeout)
    except FileNotFoundError:
        raise CommandFailed("%s: command not found" % argv[0])
    except subprocess.TimeoutExpired:
        raise CommandFailed("%s: timed out after %gs" % (argv[0], timeout))
    if p.returncode != 0:
        msg = (p.stderr or p.stdout or "").strip().splitlines()
        raise CommandFailed("%s exited with %d: %s" % (" ".join(argv[:4]), p.returncode,
                                                        (msg[-1] if msg else "no output")[:300]))
    return p.stdout


def wpcli_prefixes(command="wp", path="", containers=(), docker="docker", user="", extra=""):
    """[(site label, argv prefix)] for every install."""
    wp = shlex.split(command or "wp")
    base = wp + (["--path=%s" % path] if path else []) + shlex.split(extra or "")
    if not containers:
        return [("local" if not path else path, base)]
    out = []
    for c in containers:
        if not NAME_RE.match(c):
            raise ValueError("[inventory] containers: bad name %r" % c)
        pre = shlex.split(docker or "docker") + ["exec"] + (["-u", user] if user else []) + [c]
        out.append((c, pre + base))
    return out


def _json_list(text, what):
    text = (text or "").strip()
    start = text.find("[")
    if start < 0:
        raise CommandFailed("%s: no JSON list in the output" % what)
    try:
        data = json.loads(text[start:])
    except ValueError:
        raise CommandFailed("%s: output is not JSON" % what)
    if not isinstance(data, list):
        raise CommandFailed("%s: expected a JSON list" % what)
    return data


def collect_wpcli(prefixes, timeout=60.0, runner=None):
    """Run the read-only commands for every prefix. Returns (sites, errors)."""
    run = runner or _run
    sites, errors = [], []
    for site, prefix in prefixes:
        doc = {"site": site, "source": "wp-cli", "collected": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        try:
            for key, args in READONLY_COMMANDS:
                out = run(list(prefix) + args, timeout)
                if key == "core":
                    lines = [l.strip() for l in (out or "").splitlines() if l.strip()]
                    doc["core"] = lines[-1] if lines else ""
                else:
                    doc[key] = _json_list(out, "wp %s list" % key[:-1])
            sites.append(doc)
        except CommandFailed as e:
            errors.append("%s: %s" % (site, e))
    return sites, errors


def _site_docs(doc):
    if isinstance(doc, list):
        return [{"site": "-", "plugins": doc}]
    if not isinstance(doc, dict):
        raise ValueError("inventory: expected a JSON object")
    if isinstance(doc.get("sites"), list):
        return [d for d in doc["sites"] if isinstance(d, dict)]
    return [doc]


def components(doc, source=None):
    """Component objects from an inventory document (any accepted shape)."""
    out = []
    for d in _site_docs(doc):
        site = d.get("site") or d.get("url") or "-"
        src = source or d.get("source") or "file"
        conf = "low" if src == "passive" else "high"
        core = d.get("core", d.get("core_version"))
        if isinstance(core, dict):
            core = core.get("version")
        if core:
            out.append(Component(site, "core", "wordpress", str(core).strip(), "active", "", src, conf,
                                 d.get("core_evidence", "")))
        for key, ctype in (("plugins", "plugin"), ("plugin_list", "plugin"), ("themes", "theme"),
                           ("theme_list", "theme")):
            for p in d.get(key) or []:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                uv = p.get("update_version") or ""
                if uv in ("none", "available"):
                    uv = ""
                out.append(Component(site, ctype, p["name"], p.get("version", ""), p.get("status", ""), uv,
                                     p.get("source", src), p.get("confidence", conf), p.get("evidence", "")))
        for p in d.get("packages") or []:
            if isinstance(p, dict) and p.get("name") and p.get("ecosystem"):
                out.append(Component(p.get("site") or site, "package", p["name"], p.get("version", ""), "installed",
                                     "", p.get("source", src), p.get("confidence", conf), p.get("evidence", ""),
                                     p["ecosystem"], p["name"]))
        for p in d.get("apps") or []:
            if isinstance(p, dict) and p.get("name"):
                out.append(app_component(p.get("site") or site, p["name"], p.get("version", ""),
                                         p.get("source", src), p.get("confidence", conf), p.get("evidence", "")))
    return out


def app_component(site, app, version, source, confidence, evidence=""):
    """A self-hosted application (signatures/apps.ini name). When the catalogue
    maps it to an OSV package, ecosystem and name are filled so OSV records
    match it too."""
    from . import apps
    c = Component(site, "app", app, version, "", "", source, confidence, evidence)
    spec = apps.load().get(c.slug)
    if spec is not None:
        c.vendor, c.product = spec.vendor, spec.product
        if spec.osv:
            c.ecosystem, c.name = spec.osv
    return c


def load_file(path):
    with open(path, encoding="utf-8") as f:
        return components(json.load(f))


def from_exposure(report):
    """Passive components from an 'exposure --json' report (lower confidence)."""
    sites = {}
    for t in report.get("targets", []) if isinstance(report, dict) else []:
        for f in t.get("findings", []):
            c = f.get("component")
            if not isinstance(c, dict) or not c.get("slug"):
                continue
            site = t.get("host") or "-"
            key = (site, c.get("type"), c.get("slug"))
            if c.get("type") == "app":
                # Version from a login page or an API answer: medium when the
                # fingerprint read a version the application states itself.
                sites[key] = app_component(site, c["slug"], c.get("version", ""), "passive",
                                           c.get("confidence", "low"), f.get("check", ""))
                continue
            sites[key] = Component(site, c.get("type", "plugin"), c["slug"], c.get("version", ""), "", "",
                                   "passive", "low", f.get("check", ""))
    return list(sites.values())
