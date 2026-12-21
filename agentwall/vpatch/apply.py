# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Active virtual patches: state, rule files, validation and rollback.

The state file (JSON) lists the active rules, what each one covers
(site: component@version), its CVEs, when it was created and when it
expires. Rule files are rendered from the state only, so 'apply' and
'expire' always write the full set and a hand edit never survives.

Writing is guarded:

  - files go only into [apply] directory, under fixed names
    (vpatch-http.conf, vpatch-server.conf, vpatch-apache.conf, ...);
    symbolic links there are refused;
  - each file is written to a temporary file and renamed;
  - every [apply] test_commands line (nginx -t, apachectl -t, ...) must
    succeed, or all files are put back as they were and nothing is
    reloaded;
  - the only service command ever run is [apply] reload_command, once,
    after the tests pass and only when a file changed.

Without --write (or [apply] dry_run = no) nothing is written: the files
that would change are shown instead.
"""

import calendar
import difflib
import json
import os
import subprocess
import time

from ..targets import deny
from . import versions

STATE_VERSION = 1


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


class State:
    def __init__(self, path):
        self.path = path
        self.rules = {}         # name -> entry
        self.alerted = {}       # match key -> ts
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                self.rules = d.get("rules") or {}
                self.alerted = d.get("alerted") or {}

    def save(self):
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = self.path + ".tmp"
        # Drop alert marks older than 90 days so the file stays small.
        cut = time.time() - 90 * 86400
        self.alerted = {k: v for k, v in self.alerted.items() if v >= cut}
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"version": STATE_VERSION, "rules": self.rules, "alerted": self.alerted}, f,
                      indent=2, sort_keys=True)
            f.write("\n")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)


def entry_for(rule, comps, ttl, now, matches=()):
    """State entry for a curated (or fallback) rule covering these components."""
    cves = set(getattr(rule, "cves", []) or [])
    for m in matches:
        cves.update(m.cves)
    fixed = getattr(rule, "fixed", "") or ""
    if not fixed:
        fx = [m.fixed_in for m in matches if m.fixed_in]
        fixed = versions.lowest_fix("", fx) or ""
    return {
        "rule": rule.name if hasattr(rule, "name") else rule.id,
        "kind": "curated" if hasattr(rule, "slug") else "fallback",
        "type": comps[0].type, "slug": comps[0].slug,
        "affected": getattr(rule, "affected_text", "") or "",
        "fixed": fixed,
        "covers": sorted({"%s: %s" % (c.site, c.label()) for c in comps}),
        "cves": sorted(cves),
        "created": iso(now), "expires": iso(now + ttl), "ttl": int(ttl),
    }


def deny_rules(state, curated, now=None):
    """DenyRule objects for the active (not expired) state entries, sorted by name."""
    from .rules import fallback_rule
    from .inventory import Component
    now = now or time.time()
    out = []
    for name in sorted(state.rules):
        e = state.rules[name]
        if _ts(e.get("expires")) <= now:
            continue
        covers = ", ".join(e.get("covers", []))
        if e.get("kind") == "fallback":
            out.append(fallback_rule(Component("-", e["type"], e["slug"], ""), covers, e["expires"]))
        elif name in curated:
            out.append(curated[name].deny_rule(covers, e["expires"]))
    return out


def _ts(s):
    try:
        return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return 0


class Writer:
    def __init__(self, directory, targets, test_commands=(), reload_command=(), dry_run=True, out=None,
                 timeout=30.0, traefik_entrypoints=("websecure",), traefik_tls=True):
        if not directory:
            raise ValueError("[apply] directory is not set: vpatch writes nowhere else")
        self.directory = os.path.abspath(os.path.expanduser(directory))
        self.targets = list(targets)
        self.tests = [list(c) for c in test_commands]
        self.reload = list(reload_command)
        self.dry_run = dry_run
        self.out = out
        self.timeout = timeout
        self.entrypoints = traefik_entrypoints
        self.traefik_tls = traefik_tls

    def say(self, text):
        if self.out is not None:
            self.out.write(text + "\n")

    def render(self, rules):
        return deny.build(rules, self.targets, "vpatch", self.entrypoints, self.traefik_tls)

    def _path(self, name):
        if os.sep in name or "/" in name or name.startswith("."):
            raise ValueError("refusing file name %r" % name)
        p = os.path.join(self.directory, name)
        if os.path.islink(p):
            raise ValueError("refusing to write through a symbolic link: %s" % p)
        return p

    @staticmethod
    def _read(p):
        try:
            with open(p, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return None

    @staticmethod
    def _atomic(p, text):
        tmp = p + ".aw-tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.replace(tmp, p)

    def _cmd(self, argv):
        try:
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                               universal_newlines=True, timeout=self.timeout)
        except FileNotFoundError:
            return "%s: command not found" % argv[0]
        except subprocess.TimeoutExpired:
            return "%s: timed out" % argv[0]
        if p.returncode != 0:
            lines = [l.strip() for l in (p.stderr or p.stdout or "").splitlines() if l.strip()]
            errs = [l for l in lines if "[emerg]" in l or "error" in l.lower() or "syntax" in l.lower()]
            return "%s exited with %d: %s" % (" ".join(argv[:3]), p.returncode,
                                               ((errs or lines or ["no output"])[0])[:300])
        return ""

    def write(self, rules):
        """Returns {'changed': [names], 'error': '' or text, 'restored': bool, 'dry_run': bool}."""
        files = self.render(rules)
        paths = {name: self._path(name) for name in files}
        old = {name: self._read(p) for name, p in paths.items()}
        changed = [n for n in sorted(files) if old[n] != files[n]]
        res = {"changed": changed, "error": "", "restored": False, "dry_run": self.dry_run, "files": paths}
        if self.dry_run:
            for n in changed:
                diff = difflib.unified_diff((old[n] or "").splitlines(True), files[n].splitlines(True),
                                            fromfile=paths[n] if old[n] is not None else "/dev/null",
                                            tofile=paths[n])
                self.say("would write %s:" % paths[n])
                self.say("".join(diff).rstrip("\n"))
            if not changed:
                self.say("no change to the rule files in %s" % self.directory)
            return res
        if not changed:
            return res
        os.makedirs(self.directory, exist_ok=True)
        for n in changed:
            self._atomic(paths[n], files[n])
        for argv in self.tests:
            err = self._cmd(argv)
            if err:
                for n in changed:
                    if old[n] is None:
                        try:
                            os.remove(paths[n])
                        except OSError:
                            pass
                    else:
                        self._atomic(paths[n], old[n])
                res["error"] = "test failed, previous files restored: %s" % err
                res["restored"] = True
                return res
        if self.reload:
            err = self._cmd(self.reload)
            if err:
                res["error"] = "files written and tested, but the reload failed: %s" % err
        return res


def plan(state, curated, comps, matches, ttl, now=None, fallback="none", include_unknown=False):
    """Add or refresh state entries for every curated rule that applies. Returns (added, refreshed)."""
    from .rules import fallback_rule
    now = now or time.time()
    added, refreshed = [], []
    hits = {}
    for name, rule in curated.items():
        cs = []
        for c in comps:
            a = rule.applies(c)
            if a or (a is None and include_unknown):
                cs.append(c)
        if cs:
            hits[name] = (rule, cs)
    if fallback == "plugin-php":
        covered = {(r.type, r.slug) for r, _cs in hits.values()}
        for m in matches:
            c = m.comp
            if c.type in ("plugin", "theme") and (c.type, c.slug) not in covered and m.priority in ("critical", "high"):
                fr = fallback_rule(c, "", "")
                prev = hits.get(fr.id)
                hits[fr.id] = (_FallbackRef(fr.id), (prev[1] if prev else []) + [c])
    for name, (rule, cs) in sorted(hits.items()):
        ms = [m for m in matches if (m.comp.type, m.comp.slug) == (cs[0].type, cs[0].slug)]
        e = entry_for(rule, cs, ttl, now, ms)
        if name in state.rules:
            prev = state.rules[name]
            e["created"] = prev.get("created", e["created"])
            # Renew only past half of the TTL, so a frequent 'apply' does not
            # rewrite the files (and reload) every time.
            if _ts(prev.get("expires")) - now > ttl / 2.0 and prev.get("covers") == e["covers"]:
                continue
            refreshed.append(name)
        else:
            added.append(name)
        state.rules[name] = e
    return added, refreshed


class _FallbackRef:
    def __init__(self, rid):
        self.id = rid


def expire(state, comps, now=None, inventory_ok=True):
    """Remove entries whose TTL passed or whose components are all fixed or gone.

    Returns [(name, reason)]. Without a fresh inventory (inventory_ok False)
    only the TTL is checked.
    """
    now = now or time.time()
    out = []
    for name in sorted(state.rules):
        e = state.rules[name]
        if _ts(e.get("expires")) <= now:
            out.append((name, "TTL ended %s" % e.get("expires")))
            continue
        if not inventory_ok:
            continue
        same = [c for c in comps if c.type == e.get("type") and c.slug == e.get("slug")]
        if not same:
            out.append((name, "%s %s is no longer installed" % (e.get("type"), e.get("slug"))))
            continue
        rng = versions.parse_ranges(e.get("affected") or "*") if e.get("affected") else None
        still = []
        for c in same:
            if rng is not None:
                hit = versions.affected(c.version, rng)
            else:
                hit = None
            if e.get("fixed") and versions.parse(c.version) is not None:
                if versions.compare(c.version, e["fixed"]) >= 0:
                    hit = False
                elif hit is None:
                    hit = True
            if hit is not False:
                still.append(c)
        if not still:
            out.append((name, "fixed: %s" % ", ".join("%s: %s" % (c.site, c.label()) for c in same)))
    for name, _why in out:
        state.rules.pop(name, None)
    return out
