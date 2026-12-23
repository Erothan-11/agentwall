# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Findings of 'agentwall mcp-audit': text, JSON, SARIF 2.1.0 and events."""

import json
import os
import re
import socket

from .. import __version__
from .. import events as evmod
from ..report import C, _section

INFO_URI = "https://github.com/Erothan-11/agentwall"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.5", "low": "2.0"}
TITLES = {"config": "Configs and servers", "tool": "Tool descriptions and schemas", "pin": "Pins (lock file)",
          "repo": "Repository files"}
EVENT_TYPE = {"config": "mcp-config", "tool": "mcp-tool", "pin": "mcp-pin", "repo": "mcp-repo"}


def result_dict(findings, stats, servers=(), manifests=(), notes=()):
    return {"version": __version__, "generated": evmod.iso(), "stats": stats, "notes": list(notes),
            "levels": {lv: sum(1 for f in findings if f["level"] == lv) for lv in ("high", "medium", "low")},
            "servers": list(servers), "manifests": list(manifests), "findings": findings}


def render_json(result, out):
    json.dump(result, out, indent=2, sort_keys=False, ensure_ascii=True, default=str)
    out.write("\n")


def _color(level):
    return {"high": C.RED, "medium": C.YELLOW}.get(level, C.DIM)


def _ids(f):
    return " ".join(f["asi"] + f["llm"] + f["atlas"])


def render_terminal(result, out, verbose=False):
    out.write("%sagentwall mcp-audit%s %s\n" % (C.BOLD, C.NC, result["version"]))
    for k, v in result["stats"].items():
        out.write("  %s: %s\n" % (k, v))
    for n in result["notes"]:
        out.write("  %snote:%s %s\n" % (C.DIM, C.NC, n))
    if result["servers"] and verbose:
        _section(out, "Servers (%d)" % len(result["servers"]))
        for s in result["servers"]:
            out.write("  %-24s %-6s %s\n" % (s["server"][:24], s["transport"], s["command"] or s["url"]))
            out.write("  %s%s%s\n" % (C.DIM, s["file"], C.NC))
    findings = result["findings"]
    shown = [f for f in findings if verbose or f["level"] != "low"]
    if not findings:
        out.write("\n%sNothing found.%s\n" % (C.GREEN, C.NC))
    for cat in ("repo", "config", "tool", "pin"):
        fs = [f for f in shown if f["category"] == cat]
        if not fs:
            continue
        _section(out, "%s (%d)" % (TITLES[cat], len(fs)))
        for f in fs:
            where = f["server"] + ("/" + f["tool"] if f["tool"] else "")
            out.write("  %s%-6s%s %-22s %s\n" % (_color(f["level"]), f["level"], C.NC, f["check"], where or "-"))
            out.write("         %s\n" % f["detail"])
            loc = f["file"] + (":%d" % f["line"] if f["line"] else "")
            if loc:
                out.write("         %s%s%s\n" % (C.DIM, loc, C.NC))
            if _ids(f):
                out.write("         %s%s%s\n" % (C.DIM, _ids(f), C.NC))
    hidden = len(findings) - len(shown)
    lv = result["levels"]
    out.write("\n%d high, %d medium, %d low%s. Static audit: no server was started, nothing was changed.\n"
              % (lv["high"], lv["medium"], lv["low"], " (%d low hidden, --verbose)" % hidden if hidden else ""))


def _rule_name(cid):
    return "".join(p.capitalize() for p in re.split(r"[-_]", cid))


def _uri(path, root):
    if not path:
        return None
    ap = os.path.abspath(path)
    if root:
        rr = os.path.abspath(root)
        try:
            rel = os.path.relpath(ap, rr)
        except ValueError:
            rel = None
        if rel and not rel.startswith(".."):
            return rel.replace("\\", "/")
    p = ap.replace("\\", "/")
    return "file://" + ("/" if not p.startswith("/") else "") + p


def sarif(result, sigs, root=None, fallback_file=""):
    """A SARIF 2.1.0 log for GitHub code scanning and other CI tools."""
    used = []
    for f in result["findings"]:
        if f["check"] not in used:
            used.append(f["check"])
    rules = []
    for cid in used:
        c = sigs.check(cid)
        ids = c.asi + c.llm + c.atlas
        names = ["%s %s" % (i, sigs.frameworks.get(i, "")) for i in ids]
        help_text = c.title + (". Maps to: " + "; ".join(names) + "." if names else ".") + \
            " See docs/mcp-audit.md#checks."
        rules.append({
            "id": cid, "name": _rule_name(cid), "shortDescription": {"text": c.title},
            "fullDescription": {"text": help_text}, "help": {"text": help_text},
            "helpUri": INFO_URI + "/blob/main/docs/mcp-audit.md#checks",
            "defaultConfiguration": {"level": SARIF_LEVEL[c.severity]},
            "properties": {"tags": ["security", "mcp"] + ids, "security-severity": SECURITY_SEVERITY[c.severity],
                           "precision": "medium"}})
    index = {cid: i for i, cid in enumerate(used)}
    results = []
    for f in result["findings"]:
        r = {"ruleId": f["check"], "ruleIndex": index[f["check"]], "level": SARIF_LEVEL[f["level"]],
             "message": {"text": f["detail"]},
             "partialFingerprints": {"agentwall/v1": f["fingerprint"]},
             "properties": {"server": f["server"], "tool": f["tool"], "where": f["where"], "asi": f["asi"],
                            "llm": f["llm"], "atlas": f["atlas"], "security-severity": SECURITY_SEVERITY[f["level"]]}}
        uri = _uri(f["file"] or fallback_file, root)
        if uri:
            loc = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            r["locations"] = [loc]
        results.append(r)
    run = {"tool": {"driver": {"name": "agentwall-mcp-audit", "version": __version__, "informationUri": INFO_URI,
                               "rules": rules}},
           "results": results, "columnKind": "unicodeCodePoints"}
    if root:
        base = os.path.abspath(root).replace("\\", "/")
        run["originalUriBaseIds"] = {"SRCROOT": {"uri": "file://" + ("/" if not base.startswith("/") else "") +
                                                 base.rstrip("/") + "/"}}
        for r in results:
            for loc in r.get("locations", []):
                al = loc["physicalLocation"]["artifactLocation"]
                if not al["uri"].startswith("file:"):
                    al["uriBaseId"] = "SRCROOT"
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def render_sarif(result, out, sigs, root=None, fallback_file=""):
    json.dump(sarif(result, sigs, root, fallback_file), out, indent=2, ensure_ascii=True)
    out.write("\n")


def to_event(f, hostname=""):
    evidence = {k: v for k, v in f.items() if k not in ("score", "level", "category") and v not in (None, "", [], {})}
    evidence["level"] = f["level"]
    return evmod.make("mcp-audit", EVENT_TYPE[f["category"]], None, signal="mcp-audit", score=int(f["score"]),
                      host=hostname or socket.gethostname(), evidence=evidence)


def write_events(findings, path, hostname=""):
    w = evmod.EventWriter(path)
    try:
        for f in findings:
            w.write(to_event(f, hostname))
    finally:
        w.close()
    return len(findings)
