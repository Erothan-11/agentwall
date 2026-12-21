# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""From scanned sources to findings: content checks, and the comparison
with a manifest.

A finding has a severity, an event type (backup-changed, backup-content,
backup-admin, backup-schedule, backup-manifest), a kind, the source label
and path, a message, and two dicts: 'data' with pseudonyms only (JSON,
events, alerts) and 'clear' with the clear usernames and emails, which
only the terminal report shows, and only with --show-identities.
"""

import os
import time

from . import admins as adm
from . import manifest as mf
from . import schedules as sch
from .config import RANK, GlobSet

WEB_DIRS = GlobSet(["wp-content/**", "sites/*/files/**", "pub/media/**", "public_html/**", "htdocs/**",
                    "var/www/**", "srv/www/**", "uploads/**", "media/**", "images/**"])


class Finding:
    __slots__ = ("severity", "etype", "kind", "label", "path", "message", "count", "examples", "data", "clear")

    def __init__(self, severity, etype, kind, message, label="", path="", count=1, examples=None, data=None,
                 clear=None):
        self.severity = severity
        self.etype = etype
        self.kind = kind
        self.label = label
        self.path = path
        self.message = message
        self.count = count
        self.examples = examples or []
        self.data = data or {}
        self.clear = clear or {}

    @property
    def rank(self):
        return RANK[self.severity]

    def as_dict(self):
        d = {"severity": self.severity, "type": self.etype, "kind": self.kind, "message": self.message}
        if self.label:
            d["source"] = self.label
        if self.path:
            d["path"] = self.path
        if self.count != 1:
            d["count"] = self.count
        if self.examples:
            d["examples"] = self.examples
        if self.data:
            d["data"] = self.data
        return d


def _sev_max(*levels):
    return max(levels, key=lambda s: RANK[s])


# ------------------------------------------------------------------ snapshot
class Snapshot:
    """Everything one run learned from its sources, with clear identities in memory only."""

    def __init__(self, scans, cfg, rules, hasher):
        self.scans = scans
        self.cfg = cfg
        self.rules = rules
        self.hasher = hasher
        self.admins = []        # (label, series, Admin, reference time)
        self.wp_cron = []       # (label, CronEvent)
        self.tasks = []         # (label, Task)
        self.databases = []     # dicts for the manifest
        self.problems = []      # (label, message)
        for sc in scans:
            self._collect(sc)

    def _collect(self, sc):
        for path, dump in sc.dumps:
            ser = mf.series(path)
            tag = ser
            probs = []
            ref = adm.parse_time(dump.dumped)
            ent = sc.entries.get(path)
            if ref is None and ent is not None and ent.mtime:
                ref = ent.mtime
            for a in adm.find(dump, self.cfg, probs, tag):
                self.admins.append((sc.label, ser, a, ref))
            for ev in adm.wp_cron(dump, probs, tag):
                self.wp_cron.append((sc.label, ev))
            for p in dump.problems + probs:
                self.problems.append((sc.label, "%s: %s" % (path, p)))
            self.databases.append({
                "label": sc.label, "file": path, "series": ser, "dialect": dump.dialect, "dumped": dump.dumped,
                "tables": {n: [st.rows, st.bytes] for n, st in sorted(dump.tables.items())}})
        for path in sorted(sc.kept):
            for t in sch.parse(path, sc.kept[path]):
                self.tasks.append((sc.label, t))

    # identities ---------------------------------------------------------
    def admin_ids(self, a):
        h = self.hasher
        return {"key": h.h("account", a.key_text()), "login": h.h("account", a.login) if a.login else "",
                "email": h.h("mailbox", a.email) if a.email else "",
                "domain": h.h("domain", a.domain) if a.domain else ""}

    def to_manifest(self, tool_version, now=None):
        doc = {"schema": mf.SCHEMA, "created": int(now or time.time()), "tool": "agentwall " + tool_version,
               "sources": [], "databases": self.databases, "admins": [], "schedules": [], "wp_cron": []}
        for sc in self.scans:
            doc["sources"].append({
                "label": sc.label, "kind": sc.kind, "name": os.path.basename(sc.path.rstrip("/\\")) or sc.path,
                "size": sc.size, "sha256": sc.sha256, "strip": sc.strip, "complete": sc.complete,
                "entries": {p: e.as_list() for p, e in sorted(sc.entries.items())},
                "hits": {p: sorted({h[0] for h in v}) for p, v in sorted(sc.hits.items())},
                "magic": dict(sorted(sc.magic.items()))})
        for label, ser, a, _ref in self.admins:
            ids = self.admin_ids(a)
            doc["admins"].append({"source": label, "series": ser, "platform": a.platform, "site": a.site,
                                  "role": a.role, "created": a.created, "active": a.active, **ids})
        for label, t in self.tasks:
            d = t.as_dict()
            d["source"] = label
            doc["schedules"].append(d)
        for label, ev in self.wp_cron:
            doc["wp_cron"].append({"source": label, "site": ev.site, "hook": ev.hook, "schedule": str(ev.schedule),
                                   "args": sch.wp_args_hash(ev), "id": sch.wp_task_id(ev)})
        return doc


# ------------------------------------------------------------------ content checks
def content_findings(snap, previous=None):
    """Findings that need no manifest, refined by one when given."""
    cfg, rules = snap.cfg, snap.rules
    out = []
    old_hits = {}
    old_entries = {}
    if previous:
        for s in previous.get("sources", ()):
            old_hits[s["label"]] = s.get("hits", {})
            old_entries[s["label"]] = s.get("entries", {})

    # reader problems
    for sc in snap.scans:
        groups = {}
        for p in sc.problems:
            groups.setdefault((p.severity, p.kind, p.message if not p.path else ""), []).append(p)
        for (sev, kind, _m), ps in sorted(groups.items(), key=lambda kv: -RANK[kv[0][0]]):
            first = ps[0]
            out.append(Finding(sev, "backup-content", kind, first.message, sc.label, first.path, len(ps),
                               [p.path for p in ps[:20] if p.path]))
    for label, msg in snap.problems:
        out.append(Finding("low", "backup-content", "parse-problem", msg, label))

    # content patterns
    for sc in snap.scans:
        oh = old_hits.get(sc.label, {})
        oe = old_entries.get(sc.label, {})
        for path, hits in sorted(sc.hits.items()):
            names = sorted({h[0] for h in hits})
            sev = _sev_max(*[h[1] for h in hits])
            ent = sc.entries.get(path)
            old = oe.get(path)
            accepted = previous is not None and set(names) <= set(oh.get(path, ())) and old is not None and \
                ent is not None and old[4] == ent.sha256
            if accepted:
                out.append(Finding("low", "backup-content", "pattern-accepted",
                                   "content pattern %s, unchanged since the manifest (accepted there)"
                                   % ", ".join(names), sc.label, path, data={"patterns": names}))
            else:
                out.append(Finding(sev, "backup-content", "webshell-pattern",
                                   "content matches %s" % ", ".join(names), sc.label, path,
                                   data={"patterns": names, "sha256": ent.sha256 if ent else None}))
        if previous is None:
            exe = [p for p in sorted(sc.magic) if WEB_DIRS.match(p)]
            if exe:
                out.append(Finding("high", "backup-content", "executable-in-web-dir",
                                   "%s executable inside a web directory" % sc.magic[exe[0]], sc.label, exe[0],
                                   len(exe), exe[:20]))

    out += admin_findings(snap, previous)
    out += schedule_findings(snap, previous)
    return out


def admin_findings(snap, previous=None):
    cfg = snap.cfg
    out = []
    old = {}
    if previous is not None:
        for a in previous.get("admins", ()):
            old[a.get("key")] = a
    expected = set(cfg.expected_admins)
    seen = set()
    for label, ser, a, ref in snap.admins:
        ids = snap.admin_ids(a)
        seen.add(ids["key"])
        reasons = []
        sev = "info"
        if expected:
            if a.login.lower() not in expected and a.email.lower() not in expected:
                reasons.append("not in [admins] expected")
                sev = _sev_max(sev, "high")
        elif previous is not None and ids["key"] not in old:
            reasons.append("new since the manifest")
            sev = _sev_max(sev, "high")
        if cfg.allowed_domains and a.email:
            d = a.domain
            if not any(d == x or d.endswith("." + x) for x in cfg.allowed_domains):
                reasons.append("email domain not in allowed_domains")
                sev = _sev_max(sev, "high")
        elif cfg.allowed_domains and not a.email:
            reasons.append("no email address")
            sev = _sev_max(sev, "low")
        refx = ref or time.time()
        if a.created and 0 <= refx - a.created <= cfg.recent_days * 86400:
            reasons.append("account created %d day(s) before the dump" % int((refx - a.created) // 86400))
            sev = _sev_max(sev, "medium")
        if "no user row" in a.role:
            reasons.append("capability row without a user")
            sev = _sev_max(sev, "medium")
        data = {"platform": a.platform, "site": a.site, "role": a.role, "account": ids["key"],
                "login": ids["login"], "email": ids["email"], "domain": ids["domain"], "created": a.created,
                "active": a.active, "series": ser}
        clear = {"login": a.login, "email": a.email}
        if reasons:
            out.append(Finding(sev, "backup-admin", "admin", "%s %s (%s): %s" % (
                a.platform, a.site, a.role, "; ".join(reasons)), label, data=data, clear=clear))
        else:
            out.append(Finding("info", "backup-admin", "admin", "%s %s (%s)" % (a.platform, a.site, a.role),
                               label, data=data, clear=clear))
    if previous is not None:
        for k, a in old.items():
            if k not in seen:
                out.append(Finding("low", "backup-admin", "admin-removed", "%s %s (%s): no longer an administrator"
                                   % (a.get("platform"), a.get("site"), a.get("role")), a.get("source", ""),
                                   data={k2: a.get(k2) for k2 in ("platform", "site", "role", "login", "email",
                                                                  "domain")}))
    return out


def _cron_patterns(rules, text):
    found = []
    for p in rules.content["cron"]:
        if p.rx.search(text):
            found.append((p.name, p.severity))
    return found


def schedule_findings(snap, previous=None):
    cfg, rules = snap.cfg, snap.rules
    out = []
    old_tasks = None
    old_wp = None
    if previous is not None:
        old_tasks = {t.get("id") for t in previous.get("schedules", ())}
        old_wp = {}
        for e in previous.get("wp_cron", ()):
            old_wp.setdefault(e.get("site"), set()).add(e.get("hook"))
    for label, t in snap.tasks:
        reasons = []
        sev = "info"
        pats = _cron_patterns(rules, t.raw if t.kind not in ("systemd-timer",) else t.command)
        pats = [p for p in pats if p[1] != "low" or t.kind != "systemd-service"]
        if pats:
            sev = _sev_max(sev, *[p[1] for p in pats])
            reasons.append("command matches %s" % ", ".join(p[0] for p in pats))
        if t.user and t.user in cfg.web_users and t.kind in ("cron", "systemd-service"):
            reasons.append("runs as the web server user %s" % t.user)
            sev = _sev_max(sev, "high")
        if t.kind == "at":
            reasons.append("at job waiting to run")
            sev = _sev_max(sev, "medium")
        if old_tasks is not None and t.id not in old_tasks:
            reasons.append("new since the manifest")
            sev = _sev_max(sev, "medium" if t.kind == "systemd-service" else "high")
        data = t.as_dict()
        if reasons:
            out.append(Finding(sev, "backup-schedule", t.kind,
                               "%s %s: %s" % (t.kind, t.when or "-", "; ".join(reasons)),
                               label, t.file, data=data))
    if old_tasks is not None:
        now_ids = {t.id for _l, t in snap.tasks}
        for t in previous.get("schedules", ()):
            if t.get("id") not in now_ids:
                out.append(Finding("low", "backup-schedule", "task-removed", "%s task no longer present"
                                   % t.get("kind"), t.get("source", ""), t.get("file", ""), data=t))
    seen = set()
    for label, ev in snap.wp_cron:
        k = (ev.site, ev.hook, sch.wp_args_hash(ev))
        if k in seen:
            continue
        seen.add(k)
        reasons = []
        sev = "info"
        known = rules.hook_known(ev.hook, cfg.known_hooks)
        if rules.suspicious_hooks.search(ev.hook):
            reasons.append("suspicious hook name")
            sev = _sev_max(sev, "high")
        if ev.objects:
            reasons.append("arguments hold a serialized object")
            sev = _sev_max(sev, "high")
        if ev.args_text:
            if rules.suspicious_args.search(ev.args_text):
                reasons.append("suspicious arguments")
                sev = _sev_max(sev, "high")
            pats = [p for p in _cron_patterns(rules, ev.args_text) if p[1] != "low"]
            if pats:
                reasons.append("arguments match %s" % ", ".join(p[0] for p in pats))
                sev = _sev_max(sev, *[p[1] for p in pats])
        if not known:
            is_new = old_wp is not None and ev.hook not in old_wp.get(ev.site, set())
            reasons.append("unknown hook" + (", new since the manifest" if is_new else ""))
            sev = _sev_max(sev, "medium" if is_new else "low")
        if reasons:
            out.append(Finding(sev, "backup-schedule", "wp-cron", "WordPress cron %s on %s (%s): %s" % (
                ev.hook[:80], ev.site, ev.schedule, "; ".join(reasons)), label,
                data={"site": ev.site, "hook": ev.hook[:200], "schedule": str(ev.schedule),
                      "args": sch.wp_args_hash(ev), "next_run": ev.next_run}))
    return out


# ------------------------------------------------------------------ comparison
def _rule_findings(rules, label, changes):
    """changes: {'added': [paths], 'changed': [...], 'removed': [...]}."""
    out = []
    for r in rules.rules:
        hit = []
        for kind in r.when:
            for p in changes.get(kind, ()):
                if r.matches(p, kind):
                    hit.append((kind, p))
        if hit:
            kinds = sorted({k for k, _p in hit})
            out.append(Finding(r.severity, "backup-changed", r.name, "%s (%s)" % (r.message, "/".join(kinds)),
                               label, hit[0][1], len(hit), ["%s %s" % (k, p) for k, p in hit[:20]]))
    return out


def compare(snap, previous, posix_modes=None):
    """Findings from the differences between the sources and a manifest; (findings, summary)."""
    rules, cfg = snap.rules, snap.cfg
    out = []
    summary = {}
    old_sources = {s["label"]: s for s in previous.get("sources", ())}
    new_labels = {sc.label for sc in snap.scans}
    for label, s in old_sources.items():
        if label not in new_labels:
            out.append(Finding("high", "backup-changed", "source-missing",
                               "source %r of the manifest was not given (or the backup is gone)" % label, label))
    for sc in snap.scans:
        old = old_sources.get(sc.label)
        if old is None:
            out.append(Finding("info", "backup-changed", "source-new", "source not in the manifest", sc.label))
            continue
        oe = old.get("entries", {})
        ne = sc.entries
        added = sorted(p for p in ne if p not in oe)
        removed = sorted(p for p in oe if p not in ne)
        changed = []
        modes = []
        for p, e in ne.items():
            o = oe.get(p)
            if o is None:
                continue
            if o[0] != e.type or o[4] != e.sha256 or (o[5] or None) != (e.link or None) or \
                    (e.sha256 is None and o[1] != e.size):
                changed.append(p)
            elif o[2] != e.mode:
                modes.append(p)
        changed.sort()
        summary[sc.label] = {"added": len(added), "changed": len(changed), "removed": len(removed),
                             "mode_changed": len(modes), "files": len(ne), "baseline_files": len(oe),
                             "lists": {"added": added[:1000], "changed": changed[:1000], "removed": removed[:1000]}}
        # path rules look at files, links and devices, not at the directories holding them
        out += _rule_findings(rules, sc.label, {"added": [p for p in added if ne[p].type != "dir"],
                                                "changed": [p for p in changed if ne[p].type != "dir"],
                                                "removed": [p for p in removed if oe[p][0] != "dir"]})

        # executables, set-id bits, links
        exe = [p for p in added + changed if p in sc.magic]
        if exe:
            out.append(Finding("high", "backup-changed", "executable-added", "%s executable added or changed"
                               % sc.magic[exe[0]], sc.label, exe[0], len(exe), exe[:20]))
        use_modes = posix_modes if posix_modes is not None else not (sc.kind == "dir" and os.name == "nt")
        if use_modes:
            became_x, setid = [], []
            for p in added + changed + modes:
                e = ne[p]
                if e.type != "file":
                    continue
                o = oe.get(p)
                omode = o[2] if o else 0
                if e.mode & 0o6000 and not omode & 0o6000:
                    setid.append(p)
                elif e.mode & 0o111 and not omode & 0o111 and WEB_DIRS.match(p):
                    became_x.append(p)
            if setid:
                out.append(Finding("high", "backup-changed", "setuid", "file with the setuid or setgid bit added",
                                   sc.label, setid[0], len(setid), setid[:20]))
            if became_x:
                out.append(Finding("medium", "backup-changed", "became-executable",
                                   "file in a web directory made executable", sc.label, became_x[0], len(became_x),
                                   became_x[:20]))
        links = [p for p in added if ne[p].type == "symlink" and ne[p].link and
                 _escapes(p, ne[p].link)]
        if links:
            out.append(Finding("medium", "backup-changed", "symlink-outside",
                               "symbolic link added that points outside the backup (%s)" % ne[links[0]].link[:100],
                               sc.label, links[0], len(links), links[:20]))
        old_files = sum(1 for v in oe.values() if v[0] == "file")
        removed_files = sum(1 for p in removed if oe[p][0] == "file")
        if removed_files >= 50 and removed_files > 0.3 * old_files:
            out.append(Finding("high", "backup-changed", "mass-removal",
                               "%d of %d files of the manifest are gone (wiping, or a broken backup job)"
                               % (removed_files, old_files), sc.label, count=removed_files,
                               examples=[p for p in removed if oe[p][0] == "file"][:20]))
        if old.get("size") and sc.size is not None and sc.size < cfg.drop_ratio * old["size"]:
            out.append(Finding("high", "backup-changed", "size-drop", "the backup is %d bytes, the manifest's %d"
                               % (sc.size, old["size"]), sc.label))
        if not sc.complete:
            out.append(Finding("high", "backup-changed", "incomplete", "the source could not be read to the end; "
                               "the comparison is partial", sc.label))
        if added or changed or removed:
            out.append(Finding("info", "backup-changed", "changes", "%d added, %d changed, %d removed"
                               % (len(added), len(changed), len(removed)), sc.label,
                               count=len(added) + len(changed) + len(removed),
                               examples=(["added " + p for p in added[:7]] + ["changed " + p for p in changed[:7]] +
                                         ["removed " + p for p in removed[:6]])))

    # databases
    old_dbs = {(d["label"], d["series"]): d for d in previous.get("databases", ())}
    new_dbs = {(d["label"], d["series"]): d for d in snap.databases}
    for k, d in old_dbs.items():
        if k[0] in new_labels and k not in new_dbs:
            out.append(Finding("high", "backup-changed", "dump-missing", "database dump %s is not in this backup"
                               % d["file"], k[0], d["file"]))
    for k, d in new_dbs.items():
        o = old_dbs.get(k)
        if o is None:
            continue
        missing, shrunk = [], []
        for t, (rows, size) in o.get("tables", {}).items():
            now = d["tables"].get(t)
            if now is None:
                if size:
                    missing.append(t)
            elif size >= 65536 and now[1] < cfg.drop_ratio * size:
                shrunk.append("%s %d -> %d bytes" % (t, size, now[1]))
        if missing:
            out.append(Finding("medium", "backup-changed", "table-missing", "%d table(s) of the manifest are gone"
                               % len(missing), k[0], d["file"], len(missing), missing[:20]))
        if shrunk:
            out.append(Finding("medium", "backup-changed", "table-shrunk", "%d table(s) lost more than %d%% of "
                               "their data" % (len(shrunk), int((1 - cfg.drop_ratio) * 100)), k[0], d["file"],
                               len(shrunk), shrunk[:20]))
    return out, summary


def _escapes(path, target):
    from .reader import link_escapes
    return link_escapes(path, target)


def sort_findings(fs):
    return sorted(fs, key=lambda f: (-f.rank, f.etype, f.label, f.kind, f.path))
