# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay classified logs against a policy before anyone enables it.

Each request gets the policy key the servers would compute, the first
matching entry decides, and limits are replayed with the same leaky bucket
nginx uses (rate, burst, nodelay). Human-likely requests that end up
blocked are the estimated false positives.
"""

from collections import Counter, defaultdict

from . import __version__
from .behaviour import _bare_path
from .build import flags_from_classification, request_keys
from .policy import rate_per_second
from .report import C, _cut, _section, _table, human_bytes

OUTCOMES = ("allowed", "logged", "limited-pass", "limited-reject", "denied", "challenged", "tarpitted")
BLOCKED = ("limited-reject", "denied", "challenged", "tarpitted")


class Bucket:
    """nginx limit_req with nodelay: excess drains at rate, reject above burst."""

    def __init__(self, per_second, burst):
        self.rate = per_second
        self.burst = burst
        self.state = {}

    def take(self, key, t):
        prev = self.state.get(key)
        if prev is None:
            self.state[key] = (0.0, t)
            return True
        excess, last = prev
        excess = max(0.0, excess - self.rate * max(0.0, t - last)) + 1.0
        if excess > self.burst:
            return False
        self.state[key] = (excess, t)
        return True


def simulate(policy, records, cl, top=10):
    flags = flags_from_classification(cl, policy)
    keys = request_keys(cl, flags)
    order = sorted(range(len(records)), key=lambda i: records[i].ts)
    buckets = {}
    for r in policy.table:
        if r.action == "limit" and r.rate:
            buckets[r.id] = Bucket(rate_per_second(r.rate), r.burst)

    entry_cache = {}
    outcome_of = [None] * len(records)
    entry_of = [None] * len(records)
    for i in order:
        rec = records[i]
        key = keys[i]
        e = entry_cache.get(key)
        if e is None:
            e = policy.evaluate(key)
            if len(entry_cache) < 500000:
                entry_cache[key] = e
        entry_of[i] = e
        a = e.action
        if a == "allow":
            out = "allowed"
        elif a == "log-only":
            out = "logged"
        elif a == "deny":
            out = "denied"
        elif a == "challenge":
            out = "challenged"
        elif a == "tarpit":
            out = "tarpitted"
        else:
            b = buckets.get(e.id)
            if b is None:
                out = "allowed"
            else:
                bkey = (cl.matched[i][1].name if cl.matched[i][1] else "") if e.limit_by == "bot" else rec.ip
                # nginx does not count requests whose limit key is empty.
                ok = b.take(bkey, rec.ts.timestamp()) if bkey else True
                out = "limited-pass" if ok else "limited-reject"
        outcome_of[i] = out

    total = len(records)
    actions = {o: {"requests": 0, "bytes": 0, "clients": set()} for o in OUTCOMES}
    per_entry = {r.id: {"id": r.id, "entry": r.section, "kind": r.kind, "line": r.line,
                        "action": r.action_text(), "requests": 0, "clients": set(), "outcomes": Counter()}
                 for r in policy.table}
    humans = {"requests": 0, "blocked": 0, "limited": 0, "clients": set(), "blocked_clients": set()}
    human_paths, human_path_entry = Counter(), defaultdict(Counter)
    by_cat = defaultdict(Counter)
    for i, rec in enumerate(records):
        out, e = outcome_of[i], entry_of[i]
        a = actions[out]
        a["requests"] += 1
        a["bytes"] += rec.size
        a["clients"].add(rec.ip)
        pe = per_entry[e.id]
        pe["requests"] += 1
        pe["clients"].add(rec.ip)
        pe["outcomes"][out] += 1
        cat = keys[i].split("|", 2)[1]
        by_cat[cat][out] += 1
        if cl.cats[i] == "human":
            humans["requests"] += 1
            humans["clients"].add(rec.ip)
            if out in BLOCKED:
                humans["blocked"] += 1
                humans["blocked_clients"].add(rec.ip)
                p = _bare_path(rec.path) or "-"
                human_paths[p] += 1
                human_path_entry[p][e.section] += 1
            elif out == "limited-pass":
                humans["limited"] += 1

    saved = sum(actions[o]["bytes"] for o in BLOCKED)
    for a in actions.values():
        a["clients"] = len(a["clients"])
    entries = []
    for r in policy.table:
        pe = per_entry[r.id]
        pe["clients"] = len(pe["clients"])
        pe["outcomes"] = dict(pe["outcomes"])
        entries.append(pe)
    hr = humans["requests"]
    return {
        "tool": "agentwall", "version": __version__, "command": "policy simulate",
        "policy": policy.path, "requests": total,
        "bytes": sum(r.size for r in records),
        "flags": len(flags),
        "outcomes": actions,
        "bytes_saved": saved,
        "categories": {k: dict(v) for k, v in sorted(by_cat.items())},
        "humans": {"requests": hr, "clients": len(humans["clients"]),
                   "blocked": humans["blocked"], "blocked_clients": len(humans["blocked_clients"]),
                   "limited_but_passed": humans["limited"],
                   "blocked_share": round(humans["blocked"] / float(hr), 6) if hr else 0.0},
        "human_blocked_paths": [{"path": p, "requests": n, "entries": dict(human_path_entry[p])}
                                for p, n in human_paths.most_common(top)],
        "entries": entries,
        "never_hit": [e["entry"] for e in entries if e["requests"] == 0 and e["kind"] == "rule"],
    }


def render_terminal(res, out, warnings=(), max_human=None, top=10):
    out.write("%sagentwall policy simulate%s %s\n" % (C.BOLD, C.NC, res["version"]))
    out.write("  policy: %s\n" % res["policy"])
    out.write("  %d requests, %s; %d addresses or networks flagged by score or spoofing\n"
              % (res["requests"], human_bytes(res["bytes"]), res["flags"]))
    for w in warnings:
        out.write("  %s[WARN]%s %s\n" % (C.YELLOW, C.NC, w))

    _section(out, "Outcome")
    rows = []
    total = float(res["requests"] or 1)
    for o in OUTCOMES:
        a = res["outcomes"][o]
        if a["requests"]:
            rows.append((o, a["requests"], "%5.1f%%" % (a["requests"] / total * 100), a["clients"],
                         human_bytes(a["bytes"])))
    _table(out, ["outcome", "requests", "share", "clients", "bytes"], rows, ["<", ">", ">", ">", ">"])
    out.write("  bytes not served (blocked outcomes): %s\n" % human_bytes(res["bytes_saved"]))

    h = res["humans"]
    _section(out, "Estimated false positives (human-likely requests)")
    color = C.RED if (max_human is not None and h["blocked_share"] > max_human) else C.GREEN
    out.write("  %s%d of %d blocked (%.3f%%)%s, %d of %d clients; %d more limited but under the rate\n"
              % (color, h["blocked"], h["requests"], h["blocked_share"] * 100, C.NC,
                 h["blocked_clients"], h["clients"], h["limited_but_passed"]))
    if res["human_blocked_paths"]:
        rows = [(_cut(p["path"], 50), p["requests"], ", ".join(p["entries"])) for p in res["human_blocked_paths"][:top]]
        _table(out, ["path", "requests", "blocked by"], rows, ["<", ">", "<"])

    _section(out, "Per category")
    rows = []
    for cat, outs in res["categories"].items():
        rows.append((cat, sum(outs.values()), ", ".join("%s %d" % kv for kv in sorted(outs.items(), key=lambda kv: -kv[1]))))
    _table(out, ["category", "requests", "outcomes"], rows, ["<", ">", "<"])

    _section(out, "Entries (first match wins)")
    rows = []
    for e in res["entries"]:
        if e["requests"] or e["kind"] == "rule":
            outs = ", ".join("%s %d" % kv for kv in sorted(e["outcomes"].items(), key=lambda kv: -kv[1]))
            rows.append((e["entry"], e["line"] or "", e["action"], e["requests"], e["clients"], outs or "-"))
    _table(out, ["entry", "line", "action", "requests", "clients", "outcomes"], rows,
           ["<", ">", "<", ">", ">", "<"])
    if res["never_hit"]:
        out.write("  %snever hit:%s %s\n" % (C.YELLOW, C.NC, ", ".join(res["never_hit"])))
    out.write("\n")


