# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""exposure output: terminal report, JSON, events and deny rules."""

import json

from .. import __version__, events
from ..report import C, _section
from ..targets import deny
from .catalogue import RANK, SEVERITIES

COLORS = {"critical": "RED", "high": "RED", "medium": "YELLOW", "low": "CYAN", "info": "DIM"}
# Groups whose findings are files or endpoints that should never be public:
# these get deny rules with --emit-rules.
DENY_GROUPS = ("secrets", "vcs", "backups", "debug", "admin", "listing")


def counts(results):
    c = {s: 0 for s in SEVERITIES}
    for r in results:
        for f in r["findings"]:
            c[f["severity"]] += 1
    return c


def render_terminal(results, refused, out, show_info=True):
    out.write("agentwall exposure %s\n" % __version__)
    for host, why in refused:
        out.write("  %s[REFUSED]%s %s: %s\n" % (C.RED, C.NC, host, why))
    for r in results:
        _section(out, "%s (%s)%s" % (r["url"], r["address"], ", WordPress" if r["wordpress"] else ""))
        out.write("  %d requests%s, verified by %s\n" % (r["requests"], ", request cap reached: some checks not run"
                                                         if r["cap_reached"] else "", r.get("verified_by", "-")))
        for line in r.get("allowlist_hint") or []:
            out.write("  %s%s%s\n" % (C.DIM, line, C.NC))
        shown = [f for f in r["findings"] if show_info or f["severity"] != "info"]
        if not shown:
            out.write("  nothing found\n")
        for f in shown:
            col = getattr(C, COLORS[f["severity"]])
            st = " %s" % f["status"] if f.get("status") else ""
            size = " %sB" % f["size"] if f.get("size") is not None else ""
            out.write("  %s%-8s%s %s%s%s  %s\n" % (col, f["severity"], C.NC, f["path"], st, size, f["title"]))
            if f.get("fingerprint"):
                out.write("           %s\n" % f["fingerprint"])
            if f.get("evidence") and f["severity"] in ("critical", "high", "medium"):
                out.write("           evidence %s%s\n" % (f["evidence"],
                                                         ", %s" % f["content_type"] if f.get("content_type") else ""))
            if f.get("note"):
                out.write("           note: %s\n" % f["note"])
            fx = f.get("fix") or {}
            if f["severity"] != "info":
                for k in ("nginx", "apache", "wordpress", "other"):
                    if fx.get(k):
                        out.write("           fix (%s): %s\n" % (k, fx[k]))
        for e in r["errors"][:5]:
            out.write("  %serror%s %s\n" % (C.DIM, C.NC, e))
    c = counts(results)
    out.write("\n%d target(s), %d refused: %s\n" % (len(results), len(refused),
                                                    ", ".join("%s %d" % (s, c[s]) for s in SEVERITIES)))


def render_json(results, refused, out):
    doc = {"version": __version__, "targets": results, "refused": [{"host": h, "reason": w} for h, w in refused],
           "counts": counts(results)}
    out.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")


def failing(results, level):
    if level == "none":
        return False
    return any(RANK[f["severity"]] <= RANK[level] for r in results for f in r["findings"])


def write_events(results, writer):
    for r in results:
        for f in r["findings"]:
            ev = events.make("exposure", "exposure-finding", None, host=r["host"], path=f["path"],
                             signal="exposure", score=0, check=f["check"], severity=f["severity"],
                             evidence={k: f[k] for k in ("group", "title", "status", "size", "content_type",
                                                         "fingerprint", "evidence", "component")
                                       if f.get(k) is not None})
            writer.write(ev)


def deny_rules(results):
    by_check = {}
    for r in results:
        for f in r["findings"]:
            if f["group"] not in DENY_GROUPS or f["severity"] == "info":
                continue
            by_check.setdefault(f["check"], []).append(f["path"])
    rules = []
    for name in sorted(by_check):
        paths = sorted(set(by_check[name]))
        rules.append(deny.DenyRule("exposure-" + name, note="found public by agentwall exposure",
                                   paths=[p.split("?", 1)[0] for p in paths]))
    return rules


def emit_rules(results, targets):
    targets = [t for t in targets if t in ("nginx", "apache", "traefik", "modsecurity", "cloudflare")]
    return deny.build(deny_rules(results), targets, tool="exposure")
