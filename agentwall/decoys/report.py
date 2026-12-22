# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall decoys report': what the decoys saw, per client and per decoy."""

import json
from collections import Counter, defaultdict

from .. import __version__, events
from ..report import C, _cut, _section, _table
from . import timing

ORDER = {"llm-agent": 0, "script": 1, "human-likely": 2}


def load(paths):
    stats = {}
    evs = [e for e in events.read(paths, stats) if e.get("source") == "decoys"]
    evs.sort(key=lambda e: e["_t"])
    return evs, stats


def _what(e):
    evd = e.get("evidence") or {}
    t = e.get("type", "")
    if t == "decoy-ack":
        return "acknowledged the notice" + (" in band" if evd.get("in_band") else "")
    if t == "decoy-ssh":
        mode = evd.get("mode")
        if mode == "ssh":
            return "ssh handshake %s" % _cut(evd.get("client_version") or "-", 40)
        if mode == "text":
            return "text login, %d attempt(s)" % (evd.get("attempts") or 0)
        return mode or "connect"
    if t == "decoy-http":
        a = evd.get("action") or "-"
        return "%s %s" % (a, evd.get("panel") or e.get("path") or "")
    if t == "decoy-mcp":
        m = evd.get("mcp_method") or "-"
        return "%s %s" % (m, evd.get("tool") or "")
    if t == "decoy-smb":
        return "%s %s" % (evd.get("stage") or "-", evd.get("dialect") or "")
    if t == "decoy-modbus":
        return "%d request(s) %s" % (evd.get("requests") or 0, " ".join(evd.get("flags") or []))
    return t


def analyse(evs, stats=None, top=20):
    clients = []
    for client, cevs in events.by_client(evs).items():
        res = timing.classify_client(cevs)
        res.update({"client": client, "events": len(cevs), "first": cevs[0]["ts"], "last": cevs[-1]["ts"],
                    "high": sum(1 for e in cevs if (e.get("evidence") or {}).get("high")),
                    "types": dict(Counter(e["type"] for e in cevs)),
                    "user_agent": Counter(e.get("ua") or "-" for e in cevs).most_common(1)[0][0],
                    "seen": [_what(e) for e in cevs][-5:]})
        clients.append(res)
    clients.sort(key=lambda c: (ORDER.get(c["label"], 3), -c["high"], -c["events"], c["client"]))
    per_decoy = defaultdict(lambda: {"events": 0, "clients": set(), "high": 0})
    for e in evs:
        d = per_decoy[e.get("decoy") or "-"]
        d["events"] += 1
        d["clients"].add(e.get("client"))
        d["high"] += 1 if (e.get("evidence") or {}).get("high") else 0
    tops = {k: Counter() for k in ("hassh", "ssh_client", "user", "password_digest", "mcp_tool", "mcp_client",
                                   "panel", "smb_dialect", "smb_fingerprint", "smb_user", "modbus_flag")}
    writes = []
    for e in evs:
        evd = e.get("evidence") or {}
        t = e["type"]
        if t == "decoy-ssh":
            if evd.get("hassh"):
                tops["hassh"][evd["hassh"]] += 1
            if evd.get("client_version"):
                tops["ssh_client"][evd["client_version"]] += 1
            for u in evd.get("users") or []:
                if u:
                    tops["user"][u] += 1
            for p in evd.get("passwords") or []:
                if p.get("digest"):
                    tops["password_digest"][p["digest"]] += 1
        elif t == "decoy-http":
            if evd.get("panel"):
                tops["panel"][evd["panel"]] += 1
            if evd.get("user"):
                tops["user"][evd["user"]] += 1
            if (evd.get("password") or {}).get("digest"):
                tops["password_digest"][evd["password"]["digest"]] += 1
        elif t == "decoy-mcp":
            if evd.get("tool"):
                tops["mcp_tool"][evd["tool"]] += 1
            if evd.get("client_info"):
                tops["mcp_client"][evd["client_info"]] += 1
        elif t == "decoy-smb":
            if evd.get("dialect"):
                tops["smb_dialect"][evd["dialect"]] += 1
            if evd.get("fingerprint"):
                tops["smb_fingerprint"][evd["fingerprint"]] += 1
            if evd.get("user"):
                tops["smb_user"][evd["user"]] += 1
        elif t == "decoy-modbus":
            for f in evd.get("flags") or []:
                tops["modbus_flag"][f] += 1
            for w in evd.get("writes") or []:
                if len(writes) < 100:
                    writes.append(dict(w, client=e.get("client"), ts=e["ts"]))
    acks = [e for e in evs if e["type"] == "decoy-ack"]
    return {
        "generator": "agentwall %s" % __version__,
        "events": len(evs), "bad_lines": (stats or {}).get("bad", 0),
        "first": evs[0]["ts"] if evs else None, "last": evs[-1]["ts"] if evs else None,
        "high_events": sum(1 for e in evs if (e.get("evidence") or {}).get("high")),
        "acks": len(acks),
        "ack_variants": dict(Counter(e.get("variant") or "-" for e in acks)),
        "labels": dict(Counter(c["label"] for c in clients)),
        "decoys": {k: {"events": v["events"], "clients": len(v["clients"]), "high": v["high"]}
                   for k, v in sorted(per_decoy.items())},
        "top": {k: v.most_common(top) for k, v in tops.items() if v},
        "modbus_writes": writes,
        "clients": clients[:max(top, 1) * 10],
    }


def render_terminal(res, out, top=20):
    out.write("%sagentwall decoys report%s  %d events" % (C.BOLD, C.NC, res["events"]))
    if res["first"]:
        out.write(", %s to %s" % (res["first"][:19] + "Z", res["last"][:19] + "Z"))
    out.write("\n  %d high-confidence events, %d acknowledgements, labels: %s\n" % (
        res["high_events"], res["acks"], ", ".join("%s %d" % kv for kv in sorted(res["labels"].items())) or "-"))
    _section(out, "Decoys")
    if res["decoys"]:
        _table(out, ["decoy", "events", "clients", "high"],
               [(k, v["events"], v["clients"], v["high"]) for k, v in res["decoys"].items()], ["<", ">", ">", ">"])
    else:
        out.write("  no decoy events\n")
    _section(out, "Clients")
    colors = {"llm-agent": C.MAGENTA, "script": C.YELLOW, "human-likely": C.GREEN}
    for c in res["clients"][:top]:
        out.write("  %s%-12s%s %.2f  %-39s %3d events, %d high  %s\n"
                  % (colors.get(c["label"], ""), c["label"], C.NC, c["confidence"], c["client"], c["events"],
                     c["high"], ", ".join(c["features"]["decoys"])))
        for line in c["evidence"][:3]:
            out.write("      %s%s%s\n" % (C.DIM, line, C.NC))
        out.write("      %slast: %s%s\n" % (C.DIM, "; ".join(c["seen"][-3:]), C.NC))
    if not res["clients"]:
        out.write("  none\n")
    names = {"hassh": "SSH HASSH", "ssh_client": "SSH client versions", "user": "user name pseudonyms",
             "password_digest": "password digests", "mcp_tool": "MCP tools called", "mcp_client": "MCP clients",
             "panel": "HTTP panels", "smb_dialect": "SMB dialects", "smb_fingerprint": "SMB fingerprints",
             "smb_user": "SMB user pseudonyms", "modbus_flag": "Modbus flags"}
    for k, rows in res["top"].items():
        _section(out, names.get(k, k))
        _table(out, ["value", "count"], [(_cut(v, 70), n) for v, n in rows[:top]], ["<", ">"])
    if res["modbus_writes"]:
        _section(out, "Modbus writes")
        _table(out, ["time", "client", "fc", "unit", "address", "values"],
               [(w["ts"][:19] + "Z", w["client"], w["fc"], w["unit"], w["addr"], _cut(w.get("values"), 30))
                for w in res["modbus_writes"][:top]])
    out.write("\n")


def render_json(res, out):
    json.dump(res, out, indent=2)
    out.write("\n")


def failed(res, fail_on):
    """True when the report should exit 1: a client label listed, 'high' events, or 'any' event."""
    if "any" in fail_on and res["events"]:
        return True
    if "high" in fail_on and res["high_events"]:
        return True
    return any(label in fail_on for label in res["labels"])
