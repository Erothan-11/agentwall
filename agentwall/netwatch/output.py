# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Findings of 'agentwall netwatch': events, alerts, text and JSON."""

import json
import socket
import time

from .. import __version__
from .. import events as evmod
from ..report import C, _section, _table

TITLES = {
    "block": "Block scans (many hosts, many ports)",
    "hscan": "Horizontal scans (one port, many hosts)",
    "vscan": "Vertical scans (one host, many ports)",
    "slow": "Slow scans",
    "sweep": "Management and OT port sweeps",
    "lateral": "Lateral movement (many internal peers)",
    "ot": "Reaches into OT zones",
    "honeypot": "Honeypot interactions",
    "honeypot-agent": "Honeypot sessions that look agent-driven",
}
ORDER = ("ot", "block", "hscan", "vscan", "sweep", "lateral", "slow", "honeypot-agent", "honeypot")
DROP = ("type", "score", "kind", "client")


def group(f):
    k = f["kind"]
    if k == "honeypot-agent":
        return k
    if k.startswith("honeypot-"):
        return "honeypot"
    return k


def to_event(f, hostname=""):
    t = f.get("last") or f.get("first")
    evidence = {k: v for k, v in f.items() if k not in DROP and v not in (None, "", [], {})}
    evidence["kind"] = f["kind"]
    evidence["high"] = f["level"] == "high"
    signal = "honeypot" if f["kind"].startswith("honeypot") else "netwatch"
    return evmod.make("netwatch", f["type"], f.get("client"), t=t if isinstance(t, (int, float)) and t > 0 else None,
                      signal=signal, score=int(f["score"]), host=hostname or socket.gethostname(), evidence=evidence)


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
    if notifier is None or not notifier.enabled or level == "none":
        return 0
    rank = {"high": 0, "medium": 1, "low": 2}
    n = 0
    for f in findings:
        if rank[f["level"]] > rank[level]:
            continue
        title = "agentwall netwatch %s: %s from %s (%s)" % (hostname or socket.gethostname(), f["kind"],
                                                           f.get("client"), f["level"])
        body = "\n".join(s["detail"] for s in f.get("signals", [])[:8])
        if f.get("zone"):
            body += "\nzone %s (%s)" % (f["zone"], f.get("role"))
        if notifier("netwatch", title, body, {"finding": {k: v for k, v in f.items()
                                                          if k not in ("commands", "logins", "samples")}}):
            n += 1
    return n


def _when(t):
    if not isinstance(t, (int, float)) or t <= 0:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))


def _color(level):
    return {"high": C.RED, "medium": C.YELLOW}.get(level, C.DIM)


def result_dict(findings, stats, notes=()):
    return {"version": __version__, "generated": evmod.iso(), "stats": stats, "notes": list(notes),
            "summary": {k: sum(1 for f in findings if group(f) == k) for k in ORDER},
            "levels": {lv: sum(1 for f in findings if f["level"] == lv) for lv in ("high", "medium", "low")},
            "findings": findings}


def render_json(result, out):
    json.dump(result, out, indent=2, sort_keys=False, default=str)
    out.write("\n")


def _stats_lines(out, stats):
    for k, v in sorted(stats.items()):
        if k == "files":
            for f in v:
                fm = ", ".join("%s %d" % kv for kv in sorted(f.get("formats", {}).items())) or "no known format"
                out.write("  %s: %d lines, %d flows (%s), %d not understood\n"
                          % (f["name"], f.get("lines", 0), f.get("flows", 0), fm, f.get("junk", 0)))
            continue
        if isinstance(v, dict):
            v = ", ".join("%s %s" % kv for kv in sorted(v.items())) or "-"
        out.write("  %s: %s\n" % (k, v))


def render_terminal(result, out, verbose=False, title="netwatch"):
    out.write("%sagentwall %s%s %s\n" % (C.BOLD, title, C.NC, result["version"]))
    _stats_lines(out, result["stats"])
    for n in result["notes"]:
        out.write("  %snote:%s %s\n" % (C.DIM, C.NC, n))
    findings = result["findings"]
    if not findings:
        out.write("\n%sNothing found.%s\n" % (C.GREEN, C.NC))
        return
    for g in ORDER:
        fs = [f for f in findings if group(f) == g]
        if not fs:
            continue
        _section(out, "%s (%d)" % (TITLES[g], len(fs)))
        for f in fs:
            out.write("  %s%-6s%s %3d  %s\n" % (_color(f["level"]), f["level"], C.NC, f["score"], headline(f)))
            for s in f.get("signals", [])[:10]:
                out.write("         - %s (%+d)\n" % (s["detail"], s["points"]))
            if f.get("commands") and (verbose or g == "honeypot-agent"):
                cmds = f["commands"] if verbose else f["commands"][:8]
                t0 = f.get("first") or 0
                _table(out, ["+sec", "command"], [("%.1f" % ((c["t"] or t0) - t0), c["command"][:110])
                                                  for c in cmds], indent="         ")
            elif f.get("hosts") and verbose:
                out.write("         hosts: %s\n" % ", ".join("%s x%d" % (h, n) for h, n in f["hosts"][:10]))
                out.write("         ports: %s\n" % ", ".join("%s x%d" % (p, n) for p, n in f["ports"][:10]))
            if f.get("actionable"):
                out.write("         %sactionable for respond (signal %s)%s\n"
                          % (C.YELLOW, "honeypot" if g.startswith("honeypot") else "netwatch", C.NC))
    lv = result["levels"]
    out.write("\n%d high, %d medium, %d low. Report only: nothing was blocked or changed.\n"
              % (lv["high"], lv["medium"], lv["low"]))


def headline(f):
    k = f["kind"]
    zone = (" [%s %s]" % (f["role"], f["zone"])) if f.get("zone") else (" [internal]" if f.get("internal") else
                                                                         " [external]")
    when = "%s - %s" % (_when(f.get("first")), _when(f.get("last")))
    if k.startswith("honeypot-"):
        if f.get("honeypot") == "cowrie":
            extra = "session %s, %d login(s)%s, %d command(s)" % (
                f.get("session"), f.get("login_count", 0), " ok" if f.get("success") else "",
                len(f.get("commands") or []))
            if k == "honeypot-agent":
                extra = "session %s, agent score %d" % (f.get("session"), f["score"])
            return "%s%s %s via cowrie, %s, %s" % (f["client"], zone, k[9:], extra, when)
        return "%s%s %s via opencanary, %d event(s), %s" % (f["client"], zone, k[9:], f.get("count", 0), when)
    if k == "ot":
        return "%s%s into %s: %d attempt(s), %d OT host(s), %s" % (f["client"], zone, ", ".join(f.get("ot_zones", [])),
                                                                f.get("attempts", 0), f.get("count", 0), when)
    return "%s%s %d targets, %d attempts (%d failed), %s" % (f["client"], zone, f.get("count", 0),
                                                            f.get("attempts", 0), f.get("failed", 0), when)


def render_explain(ex, out):
    out.write("%sagentwall netwatch explain%s %s\n" % (C.BOLD, C.NC, ex["client"]))
    m = ex.get("metrics")
    if m:
        out.write("  zone: %s (%s), internal: %s, busy allowlist: %s\n" % (m["zone"] or "-", m["role"] or "-",
                                                                         "yes" if m["internal"] else "no",
                                                                         "yes" if m["busy"] else "no"))
        out.write("  flows kept: %d%s, formats: %s, devices: %s\n" % (
            m["flows"], (" (+%d over max_per_source)" % m["dropped"]) if m["dropped"] else "",
            ", ".join("%s %d" % kv for kv in sorted(m["formats"].items())), ", ".join(m["devices"]) or "-"))
        out.write("  failed share: %.0f%%, OT attempts: %d\n" % (m["failed_share"] * 100, m["ot_attempts"]))
        pk = m["peaks"]
        out.write("  peaks in a %ds window: hosts on one port %d, ports on one host %d, pairs %d, mgmt/OT hosts %d, "
                  "internal peers %d\n" % (m["window"], pk["hscan"], pk["vscan"], pk["pairs"], pk["sweep"],
                                           pk["peers"]))
        out.write("  host:port pairs in the long window: %d\n" % m["slow_pairs"])
        if m["peer_windows"]:
            out.write("  internal peers in other windows: %s\n" % ", ".join(str(x) for x in m["peer_windows"][:30]))
        out.write("  top ports: %s\n" % ", ".join("%s x%d" % (p, n) for p, n in m["ports"]))
    for note in ex.get("notes", []):
        out.write("  %snote:%s %s\n" % (C.DIM, C.NC, note))
    if not ex["findings"]:
        out.write("\n%sNo finding for this address.%s\n" % (C.GREEN, C.NC))
        return
    for f in ex["findings"]:
        _section(out, "%s %s %d" % (f["kind"], f["level"], f["score"]))
        out.write("  %s\n" % headline(f))
        for s in f["signals"]:
            out.write("  %+4d  %s: %s\n" % (s["points"], s["name"], s["detail"]))
        tm = f.get("timing") or {}
        if tm:
            out.write("  timing: %s\n" % ", ".join("%s=%s" % (k, v) for k, v in tm.items()
                                                     if k not in ("fast", "regular", "paced")))
        if f.get("hosts"):
            out.write("  hosts: %s\n" % ", ".join("%s x%d" % (h, n) for h, n in f["hosts"]))
            out.write("  ports: %s\n" % ", ".join("%s x%d" % (p, n) for p, n in f["ports"]))
        for c in (f.get("commands") or [])[:40]:
            out.write("  > %s\n" % c["command"][:150])
        for lg in (f.get("logins") or [])[:10]:
            out.write("  login %s %s (password: %d characters, %s)\n" % (
                lg["username"], "ok" if lg["ok"] else "failed", lg["password"].get("length", 0),
                lg["password"].get("digest", "-")))
        out.write("  actionable for respond: %s\n" % ("yes" if f.get("actionable") else "no"))
