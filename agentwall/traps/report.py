# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall traps report': what the traps and canaries saw, per client.

Also turns trap and canary events into behaviour signals for 'detect
--events' and 'policy simulate --events'.
"""

import json
from collections import Counter, defaultdict

from .. import __version__, events
from ..report import C, _cut, _section, _table
from . import shibboleth

ACK_EDGES = [0.5, 2, 10, 60, 300]
GAP_EDGES = [0.1, 1, 5, 30, 120]


def load(paths):
    stats = {}
    evs = list(events.read(paths, stats))
    evs.sort(key=lambda e: e["_t"])
    return evs, stats


def token_uses(evs):
    """{issuing trap client: [canary events]}, {token id: issuing trap event}."""
    issued = {}
    for e in evs:
        if e.get("source") == "traps" and e.get("id") and e["type"] in shibboleth.TRAP_TYPES:
            issued[e["id"]] = e
    by_issuer = defaultdict(list)
    for e in evs:
        if e.get("source") == "canary" and e.get("token") in issued:
            by_issuer[issued[e["token"]]["client"]].append(e)
    return by_issuer, issued


def analyse(evs, stats=None, top=20):
    traps = [e for e in evs if e.get("source") == "traps"]
    canary = [e for e in evs if e.get("source") == "canary"]
    by_issuer, issued = token_uses(evs)
    clients = []
    for client, cevs in events.by_client(traps).items():
        res = shibboleth.classify_client(cevs, by_issuer.get(client))
        uas = Counter(e.get("ua") or "-" for e in cevs)
        res.update({"client": client, "events": len(cevs), "first": cevs[0]["ts"], "last": cevs[-1]["ts"],
                    "user_agent": uas.most_common(1)[0][0]})
        clients.append(res)
    order = {"llm-agent": 0, "script": 1, "human-likely": 2}
    clients.sort(key=lambda c: (order[c["label"]], -c["features"]["trap_hits"], c["client"]))
    hits = Counter()
    hit_clients = defaultdict(set)
    for e in traps:
        if e["type"] in shibboleth.TRAP_TYPES:
            k = (e.get("family") or "-", e.get("trap") or "-")
            hits[k] += 1
            hit_clients[k].add(e.get("client"))
    acks = [e.get("elapsed") for e in traps if e["type"] == "ack" and isinstance(e.get("elapsed"), (int, float))]
    gaps = defaultdict(list)
    for c in clients:
        cev = [e for e in traps if e.get("client") == c["client"] and e["type"] in shibboleth.TRAP_TYPES + ("ack",)]
        ts = [e["_t"] for e in cev]
        gaps[c["label"]].extend(b - a for a, b in zip(ts, ts[1:]))
    uses = []
    for e in canary:
        src = issued.get(e.get("token"))
        ev = e.get("evidence", {})
        uses.append({"ts": e["ts"], "token": e.get("token"), "type": e["type"],
                     "token_type": ev.get("token_type"), "route": ev.get("route") or ev.get("protocol") or
                     ev.get("qtype"), "client": e.get("client"),
                     "placement": ev.get("placement") or (("trap %s served to %s" % (src.get("trap"), src["client"]))
                                                          if src else ev.get("issued_by", "")),
                     "delay": round(e["_t"] - src["_t"], 1) if src else None,
                     "matches": ev.get("matches") or ev.get("password_matches")})
    labels = Counter(c["label"] for c in clients)
    times = [e["ts"] for e in evs]
    return {
        "tool": "agentwall", "version": __version__, "command": "traps report",
        "events": len(evs), "bad_lines": (stats or {}).get("bad", 0),
        "sources": dict(Counter(e.get("source") for e in evs)),
        "period": {"start": times[0] if times else None, "end": times[-1] if times else None},
        "labels": dict(labels),
        "trap_hits": [{"family": f, "trap": t, "hits": n, "clients": len(hit_clients[(f, t)])}
                      for (f, t), n in hits.most_common(top)],
        "clients": clients,
        "variants": [{"variant": v, "served": s, "acknowledged": a} for v, s, a in shibboleth.variant_table(traps)],
        "ack_delay": shibboleth.histogram(acks, ACK_EDGES),
        "gaps": {lab: shibboleth.histogram(g, GAP_EDGES) for lab, g in sorted(gaps.items()) if g},
        "canary_uses": uses,
    }


def _bar(n, m, width=24):
    return "#" * (0 if not m else max(1 if n else 0, int(round(n / float(m) * width))))


def render_terminal(res, out, top=20):
    out.write("%sagentwall traps report%s %s\n" % (C.BOLD, C.NC, res["version"]))
    src = ", ".join("%s %d" % kv for kv in sorted(res["sources"].items()))
    out.write("  %d events (%s)%s\n" % (res["events"], src or "none",
                                         ", %d unreadable lines" % res["bad_lines"] if res["bad_lines"] else ""))
    if res["period"]["start"]:
        out.write("  period: %s -> %s\n" % (res["period"]["start"], res["period"]["end"]))
    out.write("  clients: %s\n" % (", ".join("%s %d" % (k, res["labels"].get(k, 0))
                                             for k in ("llm-agent", "script", "human-likely")) ))

    _section(out, "Trap hits")
    if res["trap_hits"]:
        _table(out, ["family", "trap", "hits", "clients"],
               [(h["family"], h["trap"], h["hits"], h["clients"]) for h in res["trap_hits"]], ["<", "<", ">", ">"])
    else:
        out.write("  none\n")

    _section(out, "Clients")
    colors = {"llm-agent": C.RED, "script": C.YELLOW, "human-likely": C.GREEN}
    for c in res["clients"][:top]:
        f = c["features"]
        out.write("  %s%-12s%s %.2f  %-39s %3d trap hits, %d acks, %d assets  %s\n"
                  % (colors[c["label"]], c["label"], C.NC, c["confidence"], c["client"], f["trap_hits"], f["acks"],
                     f["assets"], _cut(c["user_agent"], 40)))
        for line in c["evidence"]:
            out.write("      %s%s%s\n" % (C.DIM, line, C.NC))
    if not res["clients"]:
        out.write("  none\n")

    if res["variants"]:
        _section(out, "Notice variants")
        rows = []
        for v in res["variants"]:
            rate = "%.0f%%" % (100.0 * v["acknowledged"] / v["served"]) if v["served"] else "-"
            rows.append((v["variant"], v["served"], v["acknowledged"], rate))
        _table(out, ["variant", "served", "acknowledged", "rate"], rows, ["<", ">", ">", ">"])

    _section(out, "Timing")
    m = max([n for _, n in res["ack_delay"]] + [0])
    if m:
        out.write("  decoy to acknowledgement\n")
        for lab, n in res["ack_delay"]:
            out.write("    %-14s %4d %s\n" % (lab, n, _bar(n, m)))
    for label, hist in res["gaps"].items():
        mm = max(n for _, n in hist)
        out.write("  gap between trap requests, %s\n" % label)
        for lab, n in hist:
            out.write("    %-14s %4d %s\n" % (lab, n, _bar(n, mm)))
    if not m and not res["gaps"]:
        out.write("  not enough events\n")

    _section(out, "Canary values used")
    if res["canary_uses"]:
        rows = [(u["ts"][:19] + "Z", u["token"], u["token_type"] or "-", u["route"] or "-", u["client"],
                 _cut(u["placement"] or "-", 44), "-" if u["delay"] is None else "%gs" % u["delay"])
                for u in res["canary_uses"][:top]]
        _table(out, ["time", "token", "type", "route", "used from", "issued in", "after"], rows)
    else:
        out.write("  none\n")
    out.write("\n")


def render_json(res, out):
    json.dump(res, out, indent=2)
    out.write("\n")


# --- Signals for detect and policy simulate ---------------------------------

def score_signals(evs, weights):
    """{client: [{"signal", "points", "detail"}]} from trap, canary and decoy events."""
    by_issuer, _ = token_uses(evs)
    out = {}
    traps = [e for e in evs if e.get("source") == "traps"]
    for client, cevs in events.by_client(traps).items():
        res = shibboleth.classify_client(cevs, by_issuer.get(client))
        f = res["features"]
        sig = []
        if f["trap_hits"]:
            strength = 0.3 if res["label"] == "human-likely" else (1.0 if f["trap_hits"] >= 2 else 0.6)
            pts = weights.get("trap", 50) * strength
            if pts > 0:
                sig.append({"signal": "trap", "points": round(pts, 1),
                            "detail": "%d trap hit(s) (%s), classified %s" % (f["trap_hits"], ", ".join(f["families"]),
                                                                            res["label"])})
        if f["acks"]:
            pts = weights.get("shibboleth", 40)
            if pts > 0:
                sig.append({"signal": "shibboleth", "points": round(pts, 1),
                            "detail": "followed the hidden agent notice (%s)" % ", ".join(f["ack_variants"])})
        if f["token_uses"]:
            pts = weights.get("canary", 100)
            if pts > 0:
                sig.append({"signal": "canary", "points": round(pts, 1),
                            "detail": "canary values from its decoys were used %d time(s)" % f["token_uses"]})
        if sig:
            out[client] = sig
    for e in evs:
        if e.get("source") == "canary" and e.get("client"):
            out.setdefault(e["client"], [])
            if not any(s["signal"] == "canary" for s in out[e["client"]]):
                pts = weights.get("canary", 100)
                if pts > 0:
                    out[e["client"]].append({"signal": "canary", "points": round(pts, 1),
                                             "detail": "used canary token %s" % e.get("token", "-")})
    for e in evs:
        if e.get("source") == "decoys" and e.get("client") and str(e.get("type", "")).startswith("decoy-"):
            sigs = out.setdefault(e["client"], [])
            name = "shibboleth" if e["type"] == "decoy-ack" else "decoy"
            if any(s["signal"] == name for s in sigs):
                continue
            high = bool((e.get("evidence") or {}).get("high"))
            pts = weights.get(name, 40) if name == "shibboleth" else \
                weights.get("canary", 100) if high else weights.get("trap", 50)
            if pts > 0:
                sigs.append({"signal": name, "points": round(pts, 1),
                             "detail": "talked to the %s decoy (%s)" % (e.get("decoy") or "-", e["type"])})
    return {k: v for k, v in out.items() if v}
