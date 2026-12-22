# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Findings of 'agentwall host': events, alerts, text and JSON."""

import json
import socket
import time

from .. import __version__
from .. import events as evmod
from ..report import C, _section, _table

TITLES = {
    "honeytoken": "Honeytokens",
    "enum": "Shell enumeration bursts",
    "agent-exec": "AI agents running",
    "agent-egress": "AI API egress",
    "agent-config": "Agent and MCP config changes",
}
ORDER = ("honeytoken", "enum", "agent-exec", "agent-egress", "agent-config")
DROP = ("type", "score", "level", "kind")


def honey_findings(audit_hits=(), stat_hits=(), watch_hits=(), cfg=None):
    """Honeytoken findings: any read is high; a change or removal is reported too."""
    out = []
    for h in audit_hits:
        f = dict(h, kind="honeytoken", type="host-honeytoken", change="read", score=100,
                 key="%s:%s:%s" % (h["path"], h.get("exe") or h.get("comm"), h.get("auid")))
        f["command"] = _redacted_command(h.get("command"))
        f["signals"] = [{"name": "honeytoken-read", "points": 100,
                         "detail": "%s read by %s (uid %s, auid %s), %d time(s)" % (
                             h["path"], h.get("exe") or h.get("comm") or "?", h.get("uid"), h.get("auid"),
                             h.get("count", 1))}]
        out.append(f)
    for h in list(stat_hits) + list(watch_hits):
        pts = {"read": 90, "modified": 80, "gone": 70}.get(h["change"], 70)
        f = dict(h, kind="honeytoken", type="host-honeytoken", score=pts, key="%s:%s" % (h["path"], h["change"]))
        f["signals"] = [{"name": "honeytoken-" + h["change"], "points": pts, "detail": "%s: %s" % (h["path"],
                                                                                                 h["detail"])}]
        out.append(f)
    for f in out:
        f["level"] = cfg.level(f["score"]) if cfg else ("high" if f["score"] >= 80 else "medium")
    return out


def _redacted_command(argv):
    from . import redact
    return redact.argv(argv, 200) if argv else ""


def to_event(f, hostname=""):
    t = f.get("last") or f.get("first")
    evidence = {k: v for k, v in f.items() if k not in DROP and v not in (None, "", [], {})}
    evidence["level"] = f["level"]
    return evmod.make("host", f["type"], None, t=t if isinstance(t, (int, float)) else None, signal="host",
                      score=int(f["score"]), host=hostname or socket.gethostname(), evidence=evidence)


def write_events(findings, path, hostname="", min_score=0):
    w = evmod.EventWriter(path)
    n = 0
    try:
        for f in findings:
            if f["score"] >= min_score:
                w.write(to_event(f, hostname))
                n += 1
    finally:
        w.close()
    return n


def alert(findings, notifier, level="high", hostname=""):
    """One message per finding at or above level (the notifier deduplicates and caps)."""
    if notifier is None or not notifier.enabled or level == "none":
        return 0
    rank = {"high": 0, "medium": 1, "low": 2}
    n = 0
    for f in findings:
        if rank[f["level"]] > rank[level]:
            continue
        title = "agentwall host %s: %s %s" % (hostname or socket.gethostname(), f["kind"], f["level"])
        body = "\n".join(s["detail"] for s in f.get("signals", [])[:6])
        if notifier("host", title, body, {"finding": {k: v for k, v in f.items() if k != "changes"}}):
            n += 1
    return n


def _when(t):
    if not isinstance(t, (int, float)):
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def _color(level):
    return {"high": C.RED, "medium": C.YELLOW}.get(level, C.DIM)


def result_dict(findings, stats, notes=()):
    return {"version": __version__, "generated": evmod.iso(), "stats": stats, "notes": list(notes),
            "summary": {k: sum(1 for f in findings if f["kind"] == k) for k in ORDER},
            "levels": {lv: sum(1 for f in findings if f["level"] == lv) for lv in ("high", "medium", "low")},
            "findings": findings}


def render_json(result, out):
    json.dump(result, out, indent=2, sort_keys=False, default=str)
    out.write("\n")


def render_terminal(result, out, verbose=False):
    out.write("%sagentwall host%s %s\n" % (C.BOLD, C.NC, result["version"]))
    for k, v in sorted(result["stats"].items()):
        out.write("  %s: %s\n" % (k, v))
    for n in result["notes"]:
        out.write("  %snote:%s %s\n" % (C.DIM, C.NC, n))
    findings = result["findings"]
    if not findings:
        out.write("\n%sNothing found.%s\n" % (C.GREEN, C.NC))
        return
    for kind in ORDER:
        fs = [f for f in findings if f["kind"] == kind]
        if not fs:
            continue
        _section(out, "%s (%d)" % (TITLES[kind], len(fs)))
        for f in fs:
            out.write("  %s%-6s%s %3d  %s\n" % (_color(f["level"]), f["level"], C.NC, f["score"], _headline(f)))
            for s in f.get("signals", [])[:8]:
                out.write("         - %s\n" % s["detail"])
            if kind == "enum":
                cmds = f["commands"] if verbose else f["commands"][:8]
                _table(out, ["+sec", "category", "command"],
                       [("%.2f" % c["t"], c["category"], c["command"][:100]) for c in cmds], indent="         ")
                more = len(f["commands"]) - len(cmds) + f.get("more_commands", 0)
                if more:
                    out.write("         (+%d more, --verbose or --json)\n" % more)
            if kind == "agent-config" and verbose:
                for c in f.get("changes", [])[:20]:
                    out.write("         %s: %s -> %s\n" % (c["key"], c["old"], c["new"]))
    lv = result["levels"]
    out.write("\n%d high, %d medium, %d low. Report only: nothing was stopped or changed.\n"
              % (lv["high"], lv["medium"], lv["low"]))


def _headline(f):
    k = f["kind"]
    if k == "honeytoken":
        who = f.get("exe") or f.get("comm") or ""
        if f.get("processes"):
            who = ", ".join("%s[%s]" % (p.get("comm", "?"), p["pid"]) for p in f["processes"])
        return "%s %s (%s, %s)%s" % (f["name"], f.get("change", "read"), f["path"], f.get("how", ""),
                                     (" by " + who) if who else "")
    if k == "enum":
        user = f["user"] if not f.get("other_users") else "%s (also %s)" % (f["user"], ", ".join(f["other_users"]))
        return "%s user %s auid %s, %d commands in %.0fs, %s - %s" % (
            f["key"], user, f["auid"] or "-", f["details"]["commands"], f["last"] - f["first"],
            _when(f["first"]), _when(f["last"]))
    if k == "agent-exec":
        par = f.get("parent") or {}
        return "%s pid %s user %s parent %s: %s" % (f["cli"], f["pid"], f["user"], par.get("comm") or "?",
                                                   f["command"][:120])
    if k == "agent-egress":
        who = f.get("comm") or f.get("client") or f.get("user") or "local"
        return "%s (%s) from %s, %d time(s) [%s]" % (f["host"], f["operator"], who, f["count"], f["how"])
    if k == "agent-config":
        return "%s %s (%s)" % (f["path"], f["status"], f["config"])
    return f.get("key", "")
