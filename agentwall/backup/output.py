# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Text and JSON reports, events and alerts for 'agentwall backup'.

JSON, events and alerts carry pseudonyms only (HMACs of logins and emails,
as in guard). The terminal report shows the clear login and email of an
administrator only with --show-identities; password hashes are never read
in the first place (admins.py).
"""

import json
import os
import time

from .. import events as evmod
from ..report import C, _section, _table
from .config import RANK

SEV_COLOR = {"critical": "RED", "high": "RED", "medium": "YELLOW", "low": "CYAN", "info": "DIM"}
TYPE_SHORT = {"backup-changed": "changed", "backup-content": "content", "backup-admin": "admin",
              "backup-schedule": "schedule", "backup-manifest": "manifest", "backup-stale": "stale",
              "backup-target": "target"}


def counts(findings):
    c = {k: 0 for k in RANK}
    for f in findings:
        c[f.severity] += 1
    return c


def failed(findings, level):
    if level == "none":
        return False
    return any(f.rank >= RANK[level] for f in findings)


def _size(n):
    if n is None:
        return "?"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def _day(t):
    if not t:
        return ""
    return time.strftime("%Y-%m-%d", time.gmtime(t))


def result_dict(command, version, snap=None, findings=(), summary=None, manifest_info=None, extra=None):
    d = {"command": command, "version": version, "generated": evmod.iso(), "counts": counts(findings),
         "findings": [f.as_dict() for f in findings]}
    if snap is not None:
        d["sources"] = [{"label": sc.label, "kind": sc.kind, "name": os.path.basename(sc.path.rstrip("/\\")),
                         "entries": len(sc.entries), "size": sc.size, "sha256": sc.sha256, "complete": sc.complete,
                         "strip": sc.strip, "databases": len(sc.dumps)} for sc in snap.scans]
        d["administrators"] = len(snap.admins)
        d["scheduled_tasks"] = len(snap.tasks)
        d["wp_cron_events"] = len(snap.wp_cron)
    if summary is not None:
        d["changes"] = summary
    if manifest_info is not None:
        d["manifest"] = manifest_info
    if extra:
        d.update(extra)
    return d


def render_json(doc, out):
    out.write(json.dumps(doc, indent=2, sort_keys=True, default=str) + "\n")


def _who(f, show):
    d = f.data
    if show and f.clear.get("login") or show and f.clear.get("email"):
        login = f.clear.get("login") or "-"
        email = f.clear.get("email")
        return "%s <%s>" % (login, email) if email else login
    return "account %s" % (d.get("account", "")[:12] or "?")


def render_text(command, version, out, snap=None, findings=(), summary=None, manifest_info=None,
                show_identities=False, top=30, show_info=False, extra_lines=()):
    out.write("%sagentwall backup %s%s %s\n" % (C.BOLD, command, C.NC, version))
    if snap is not None:
        for sc in snap.scans:
            files = sum(1 for e in sc.entries.values() if e.type == "file")
            out.write("  %s: %s, %d entries (%d files), %s%s%s%s\n" % (
                sc.label, sc.kind, len(sc.entries), files, _size(sc.size if sc.size is not None else
                                                                 sum(e.size for e in sc.entries.values())),
                ", sha256 %s" % sc.sha256[:16] if sc.sha256 else "",
                ", top directory %s ignored" % sc.strip if sc.strip else "",
                "" if sc.complete else ", %sincomplete%s" % (C.RED, C.NC)))
            for path, dump in sc.dumps:
                out.write("    %s: %s dump%s, %d tables\n" % (path, dump.dialect, " of %s" % dump.dumped if dump.dumped
                                                                else "", len(dump.tables)))
    if manifest_info:
        out.write("  manifest %s: created %s, signature %s\n" % (
            manifest_info.get("path"), _day(manifest_info.get("created")), manifest_info.get("signature")))
    if summary:
        for label, s in summary.items():
            out.write("  changes in %s: %d added, %d changed, %d removed, %d mode changes (%d files, manifest %d)\n"
                      % (label, s["added"], s["changed"], s["removed"], s["mode_changed"], s["files"],
                         s["baseline_files"]))
    for line in extra_lines:
        out.write("  %s\n" % line)

    shown = [f for f in findings if f.severity != "info" or show_info]
    shown = [f for f in shown if f.etype != "backup-admin" or f.severity != "info"]
    _section(out, "Findings (%d)" % len(shown) if shown else "Findings: none")
    rows = []
    for f in shown[:top]:
        col = getattr(C, SEV_COLOR[f.severity])
        what = f.message
        if f.etype == "backup-admin":
            what = "%s: %s" % (_who(f, show_identities), f.message)
        where = f.path or ""
        if f.count > 1:
            where = (where + " " if where else "") + "(+%d more)" % (f.count - 1)
        rows.append([col + f.severity.upper() + C.NC, TYPE_SHORT.get(f.etype, f.etype), f.kind, f.label or "",
                     where[:70], what[:160]])
    if rows:
        _table(out, ["severity", "type", "kind", "source", "path", "message"], rows)
    if len(shown) > top:
        out.write("  (+%d more; --top N or --json)\n" % (len(shown) - top))
    for f in shown[:top]:
        if f.examples and f.count > 1 and f.etype in ("backup-changed", "backup-content", "backup-stale"):
            out.write("  %s %s:\n" % (f.kind, f.label))
            for e in f.examples[:8]:
                out.write("      %s\n" % e)
            if f.count > 8:
                out.write("      ... %d in all\n" % f.count)

    if snap is not None:
        admins = [f for f in findings if f.etype == "backup-admin" and f.kind == "admin"]
        if admins:
            _section(out, "Administrators (%d)" % len(admins))
            arows = []
            for f in admins:
                d = f.data
                arows.append([d.get("platform"), d.get("site"), d.get("role"), _who(f, show_identities),
                              _day(d.get("created")) or "-", "yes" if d.get("active", True) else "no",
                              f.severity if f.severity != "info" else ""])
            _table(out, ["platform", "site", "role", "who", "created", "active", "flag"], arows)
            if not show_identities:
                out.write("  (pseudonyms; --show-identities prints logins and emails on this terminal only)\n")
        if snap.tasks or snap.wp_cron:
            kinds = {}
            for _l, t in snap.tasks:
                kinds[t.kind] = kinds.get(t.kind, 0) + 1
            out.write("\n  scheduled tasks: %s; WordPress cron events: %d\n" % (
                ", ".join("%d %s" % (n, k) for k, n in sorted(kinds.items())) or "none in the files",
                len(snap.wp_cron)))
    c = counts(findings)
    out.write("\n  %s\n" % ", ".join("%d %s" % (c[k], k) for k in ("critical", "high", "medium", "low")))


def to_event(f):
    data = dict(f.data)
    if f.examples:
        data["examples"] = f.examples[:20]
    if f.count != 1:
        data["count"] = f.count
    return evmod.make("backup", f.etype, None, signal="backup", score=0, severity=f.severity, kind=f.kind,
                      source_label=f.label, path=f.path, message=f.message, evidence=data)


def write_events(path, findings, min_level="low"):
    if not path:
        return 0
    w = evmod.EventWriter(path)
    n = 0
    try:
        for f in findings:
            if f.rank >= RANK[min_level]:
                w.write(to_event(f))
                n += 1
    finally:
        w.close()
    return n


def send_alerts(cfg, command, findings, sender=None):
    """One message through the respond notifier for findings at [alerts] on levels."""
    a = "alerts"
    if sender is None and not (cfg.get(a, "ntfy") or cfg.get(a, "webhook") or cfg.get(a, "mail_to")):
        return 0
    pick = [f for f in findings if f.severity in cfg.alert_on]
    if not pick:
        return 0
    from ..respond.alerts import RespondNotifier
    n = RespondNotifier(ntfy=cfg.get(a, "ntfy"), webhook=cfg.get(a, "webhook"), ntfy_token=cfg.get(a, "ntfy_token"),
                        mail_to=cfg.list(a, "mail_to"), mail_from=cfg.get(a, "mail_from"),
                        smtp_host=cfg.get(a, "smtp_host"), smtp_port=cfg.int(a, "smtp_port", 25),
                        smtp_user=cfg.get(a, "smtp_user"),
                        smtp_password=os.environ.get(cfg.get(a, "smtp_password_env", "AGENTWALL_SMTP_PASSWORD"), ""),
                        smtp_starttls=cfg.bool(a, "smtp_starttls", False), on=("backup",),
                        min_interval=cfg.float(a, "min_interval", 0), max_per_hour=cfg.int(a, "max_per_hour", 30),
                        timeout=cfg.float(a, "timeout", 10), sender=sender)
    if not n.enabled:
        return 0
    lines = []
    for f in pick[:30]:
        lines.append("%s %s %s %s: %s" % (f.severity.upper(), f.label or "-", f.kind, f.path or "", f.message[:200]))
    if len(pick) > 30:
        lines.append("(+%d more; run 'agentwall backup %s')" % (len(pick) - 30, command))
    title = "agentwall backup %s: %d %s finding(s)" % (command, len(pick), pick[0].severity)
    n("backup", title, "\n".join(lines), {"findings": [to_event(f) for f in pick[:30]]}, force=True)
    n.close(wait=cfg.float(a, "timeout", 10) + 1)
    return len(pick)
