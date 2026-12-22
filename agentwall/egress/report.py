# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Summary of egress proxy logs: who went where, how much, what was refused.

Per profile and destination host: requests, allowed, denied, SSRF attempts,
bytes up (sent by the agent) and down. AI API hosts are named with their
operator from signatures/host.ini [ai-endpoints]. A host that received at
least exfil_bytes, or far more than it sent back, gets an exfil hint: a
reason to look, not proof (uploads to an object store are normal for some
agents).
"""

import json

from .. import events
from ..host.config import Signatures as HostSignatures

LABELS = ("ssrf", "deny", "exfil", "ai-api")


def summarise(paths, exfil_bytes=5 * 1024 * 1024, ratio=4.0, host_sigs=None):
    sigs = host_sigs or HostSignatures()
    stats = {}
    rows = {}
    first = last = None
    for ev in events.read(paths, stats):
        if ev.get("source") != "egress" or not str(ev.get("type", "")).startswith("egress-"):
            continue
        evd = ev.get("evidence") or {}
        key = (evd.get("profile") or "-", (ev.get("host") or "-").lower())
        r = rows.get(key)
        if r is None:
            r = rows[key] = {"profile": key[0], "host": key[1], "requests": 0, "allowed": 0, "denied": 0, "ssrf": 0,
                             "bytes_up": 0, "bytes_down": 0, "ports": set(), "reasons": {}, "operator": None,
                             "clients": set()}
        r["requests"] += 1
        kind = ev["type"][7:]
        if kind == "allow":
            r["allowed"] += 1
        elif kind == "ssrf":
            r["ssrf"] += 1
        else:
            r["denied"] += 1
        if kind != "allow" and evd.get("reason"):
            r["reasons"][evd["reason"]] = r["reasons"].get(evd["reason"], 0) + 1
        r["bytes_up"] += int(evd.get("bytes_up") or 0)
        r["bytes_down"] += int(evd.get("bytes_down") or 0)
        if evd.get("port"):
            r["ports"].add(int(evd["port"]))
        if ev.get("client"):
            r["clients"].add(ev["client"])
        first = ev["_t"] if first is None else min(first, ev["_t"])
        last = ev["_t"] if last is None else max(last, ev["_t"])
    out = []
    for r in rows.values():
        r["operator"] = sigs.endpoint(r["host"])
        labels = []
        if r["ssrf"]:
            labels.append("ssrf")
        if r["denied"]:
            labels.append("deny")
        up = r["bytes_up"]
        if up >= exfil_bytes or (up >= 1024 * 1024 and up > ratio * max(1, r["bytes_down"])):
            labels.append("exfil")
        if r["operator"]:
            labels.append("ai-api")
        r["labels"] = labels
        r["ports"] = sorted(r["ports"])
        r["clients"] = sorted(r["clients"])
        out.append(r)
    out.sort(key=lambda r: (-r["ssrf"], -("exfil" in r["labels"]), -r["bytes_up"], -r["requests"], r["host"]))
    totals = {"requests": sum(r["requests"] for r in out), "allowed": sum(r["allowed"] for r in out),
              "denied": sum(r["denied"] for r in out), "ssrf": sum(r["ssrf"] for r in out),
              "bytes_up": sum(r["bytes_up"] for r in out), "bytes_down": sum(r["bytes_down"] for r in out),
              "hosts": len(out), "ai_api_hosts": sum(1 for r in out if r["operator"]),
              "bad_lines": stats.get("bad", 0),
              "from": events.iso(first) if first else None, "until": events.iso(last) if last else None}
    return {"totals": totals, "hosts": out}


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return ("%d %s" % (n, unit)) if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024.0


def render_text(rep, out, top=30):
    t = rep["totals"]
    out.write("egress: %d requests to %d hosts (%d allowed, %d denied, %d SSRF), %s up, %s down\n" % (
        t["requests"], t["hosts"], t["allowed"], t["denied"], t["ssrf"], human(t["bytes_up"]), human(t["bytes_down"])))
    if t["from"]:
        out.write("from %s until %s\n" % (t["from"], t["until"]))
    if not rep["hosts"]:
        return
    out.write("\n%-12s %-40s %6s %6s %5s %10s %10s  %s\n" % ("profile", "host", "reqs", "denied", "ssrf", "up",
                                                             "down", "notes"))
    for r in rep["hosts"][:top]:
        notes = list(r["labels"])
        if r["operator"]:
            notes[notes.index("ai-api")] = "AI API (%s)" % r["operator"]
        if r["reasons"]:
            notes.append("; ".join("%s x%d" % kv for kv in sorted(r["reasons"].items(), key=lambda kv: -kv[1])[:2]))
        out.write("%-12s %-40s %6d %6d %5d %10s %10s  %s\n" % (r["profile"][:12], r["host"][:40], r["requests"],
                                                               r["denied"], r["ssrf"], human(r["bytes_up"]),
                                                               human(r["bytes_down"]), ", ".join(notes)))
    if len(rep["hosts"]) > top:
        out.write("(+%d more hosts; --top or --json)\n" % (len(rep["hosts"]) - top))


def render_json(rep, out):
    json.dump(rep, out, indent=2, sort_keys=True)
    out.write("\n")


def failing(rep, labels):
    return any(set(labels) & set(r["labels"]) for r in rep["hosts"])
