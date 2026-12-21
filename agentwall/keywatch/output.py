# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Findings of 'agentwall keywatch': baseline, events, alerts, SARIF, text and JSON.

Leak findings never hold a key: only the redacted form (prefix and last
four characters) and the SHA-256 digest leave detectors.py, and the same
holds for every format written here.
"""

import hashlib
import json
import os
import socket
import time

from .. import __version__
from .. import events as evmod
from ..report import C, _section

POINTS = {"high": 90, "medium": 60, "low": 30}
TITLES = {
    "leak": "Leaked keys",
    "key-in-log": "Keys in logs and requests",
    "spend": "Budgets",
    "spike": "Spend spikes",
    "tokens": "Sudden token volume per key",
    "retired-key": "Retired keys in use",
    "new-key": "Keys, projects and workspaces never seen before",
    "new-model": "Models",
    "odd-hours": "Use at quiet hours",
}
ORDER = tuple(TITLES)
DROP = ("type", "score", "level", "kind", "preview_full")


def leak_finding(f, kind="leak"):
    """Turn a detector hit into a finding (in place) and return it."""
    f["kind"] = kind
    f["type"] = "keywatch-" + kind
    v = f.get("verified")
    if v == "valid" or (v or "").startswith("valid"):
        f["level"] = "high"
    elif v == "rejected" and f["level"] != "low":
        f["level"] = "low"
    f["score"] = POINTS[f["level"]]
    where = f.get("path", "-")
    if f.get("commit"):
        where = "%s@%s" % (where, f["commit"])
    detail = "%s %s %s at %s:%s" % (f["provider"], f.get("what_kind", "key"), f["redacted"], where, f.get("line"))
    f["signals"] = [{"name": f["rule"], "points": f["score"], "detail": " ".join(detail.split())}]
    f["key"] = fingerprint(f)
    return f


def fingerprint(f):
    """Stable id for the baseline: rule, digest and file, not the line number."""
    base = "%s|%s|%s" % (f.get("rule"), f.get("digest"), (f.get("path") or "").replace("\\", "/"))
    return "kw1:" + hashlib.sha256(base.encode("utf-8")).hexdigest()[:20]


# --- baseline ------------------------------------------------------------------

def load_baseline(path):
    if not path or not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get("format") != "agentwall-keywatch-baseline/1":
        raise ValueError("%s: not a keywatch baseline" % path)
    return {e["fingerprint"] for e in data.get("accepted", []) if isinstance(e, dict) and "fingerprint" in e}


def write_baseline(path, findings, keep=()):
    old = {}
    if path and os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                for e in json.load(f).get("accepted", []):
                    if e.get("fingerprint") in keep:
                        old[e["fingerprint"]] = e
        except (ValueError, OSError, AttributeError):
            pass
    for f in findings:
        old.setdefault(f["key"], {"fingerprint": f["key"], "rule": f["rule"], "provider": f["provider"],
                                  "redacted": f["redacted"], "digest": f["digest"], "path": f.get("path", ""),
                                  "accepted": evmod.iso()})
    data = {"format": "agentwall-keywatch-baseline/1", "generated": evmod.iso(),
            "accepted": sorted(old.values(), key=lambda e: (e["path"], e["rule"], e["fingerprint"]))}
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
    return len(old)


# --- events and alerts -------------------------------------------------------------

def to_event(f, hostname=""):
    t = f.get("t")
    evidence = {k: v for k, v in f.items() if k not in DROP and k != "t" and v not in (None, "", [], {})}
    evidence["level"] = f["level"]
    return evmod.make("keywatch", f["type"], f.get("client"), t=t if isinstance(t, (int, float)) else None,
                      signal="keywatch", score=0, host=hostname or socket.gethostname(), evidence=evidence)


def write_events(findings, path, hostname=""):
    w = evmod.EventWriter(path)
    n = 0
    try:
        for f in findings:
            w.write(to_event(f, hostname))
            n += 1
    finally:
        w.close()
    return n


def notifier(cfg, args):
    if getattr(args, "no_alert", False):
        return None
    a = "alerts"
    if not (cfg.get(a, "ntfy") or cfg.get(a, "webhook") or cfg.get(a, "mail_to")):
        return None
    from ..respond.alerts import RespondNotifier
    return RespondNotifier(ntfy=cfg.get(a, "ntfy"), webhook=cfg.get(a, "webhook"), ntfy_token=cfg.get(a, "ntfy_token"),
                           mail_to=cfg.words(a, "mail_to"), mail_from=cfg.get(a, "mail_from"),
                           smtp_host=cfg.get(a, "smtp_host"), smtp_port=int(cfg.num(a, "smtp_port", 25, int)),
                           smtp_password=os.environ.get("AGENTWALL_SMTP_PASSWORD", ""), on=("keywatch",),
                           min_interval=cfg.num(a, "min_interval", 60),
                           max_per_hour=int(cfg.num(a, "max_per_hour", 20, int)))


def alert(findings, notif, level="high", hostname="", skip=None):
    """One message per finding at or above level. skip(fp) True: already sent before."""
    if notif is None or not notif.enabled or level == "none":
        return []
    rank = {"high": 0, "medium": 1, "low": 2}
    sent = []
    for f in findings:
        if rank[f["level"]] > rank[level] or (skip is not None and skip(f["key"])):
            continue
        body = "\n".join(s["detail"] for s in f.get("signals", [])[:6])
        title = "agentwall keywatch %s: %s %s: %s" % (hostname or socket.gethostname(), f["kind"], f["level"],
                                                      body.split("\n", 1)[0][:100])
        data = {k: v for k, v in f.items() if k not in ("preview",)}
        if notif("keywatch", title, body, {"finding": data}):
            sent.append(f["key"])
    return sent


# --- SARIF ------------------------------------------------------------------------------

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def sarif(findings, sigs):
    rules = []
    used = sorted({f["rule"] for f in findings})
    for name in used:
        r = sigs.by_name.get(name)
        rules.append({"id": "keywatch/" + name, "name": name,
                      "shortDescription": {"text": "%s %s" % (r.provider if r else name, r.what if r else "")},
                      "help": {"text": "Revoke the key at the provider, then remove it from the file and its "
                                       "history. See docs/keywatch.md."},
                      "properties": {"tags": ["security", "secret", "ai"]}})
    results = []
    for f in findings:
        uri = (f.get("path") or "-").replace("\\", "/")
        if "!" in uri:
            uri = uri.split("!", 1)[0]
        loc = {"physicalLocation": {"artifactLocation": {"uri": uri},
                                    "region": {"startLine": int(f.get("line") or 1),
                                               "startColumn": int(f.get("column") or 1)}}}
        msg = "%s %s found: %s (%s)" % (f["provider"], f.get("what_kind", "key"), f["redacted"], f["digest"])
        if f.get("commit"):
            msg += " in commit %s" % f["commit"]
        if "!" in (f.get("path") or ""):
            msg += " inside %s" % f["path"]
        res = {"ruleId": "keywatch/" + f["rule"], "level": SARIF_LEVEL[f["level"]], "message": {"text": msg},
               "locations": [loc], "partialFingerprints": {"keywatch/v1": f["key"]},
               "properties": {"digest": f["digest"], "redacted": f["redacted"], "source": f.get("source", "file")}}
        if f.get("commit"):
            res["properties"]["commit"] = f["commit"]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "agentwall keywatch", "version": __version__,
                                          "informationUri": "https://github.com/Erothan-11/agentwall",
                                          "rules": rules}},
                      "results": results}]}


# --- text and JSON ---------------------------------------------------------------------

def result_dict(findings, stats, notes=(), title="keywatch"):
    return {"version": __version__, "generated": evmod.iso(), "command": title, "stats": stats, "notes": list(notes),
            "summary": {k: sum(1 for f in findings if f["kind"] == k) for k in ORDER
                        if any(f["kind"] == k for f in findings)},
            "levels": {lv: sum(1 for f in findings if f["level"] == lv) for lv in ("high", "medium", "low")},
            "findings": findings}


def render_json(result, out):
    json.dump(result, out, indent=2, sort_keys=False, default=str)
    out.write("\n")


def _color(level):
    return {"high": C.RED, "medium": C.YELLOW}.get(level, C.DIM)


def render_terminal(result, out, verbose=False):
    out.write("%sagentwall keywatch %s%s %s\n" % (C.BOLD, result["command"], C.NC, result["version"]))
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
            out.write("  %s%-6s%s %s\n" % (_color(f["level"]), f["level"], C.NC, _headline(f)))
            if kind in ("leak", "key-in-log"):
                if f.get("preview") and verbose:
                    out.write("         %s\n" % f["preview"])
            else:
                for s in f.get("signals", [])[1:4]:
                    out.write("         - %s\n" % s["detail"])
    lv = result["levels"]
    out.write("\n%d high, %d medium, %d low.\n" % (lv["high"], lv["medium"], lv["low"]))


def _headline(f):
    k = f["kind"]
    if k in ("leak", "key-in-log"):
        where = f.get("path", "-")
        if f.get("commit"):
            where += " @" + f["commit"]
        extra = []
        if f.get("endpoint"):
            extra.append("endpoint " + f["endpoint"])
        if f.get("client"):
            extra.append("from " + f["client"])
        if f.get("verified"):
            extra.append("verify: " + f["verified"])
        if not f.get("context", True):
            extra.append("no provider context")
        if f.get("demo"):
            extra.append("demo")
        return "%s %s %s %s  %s:%s%s" % (f["provider"], f.get("what_kind", "key"), f["redacted"], f["digest"], where,
                                         f.get("line"), (" (" + ", ".join(extra) + ")") if extra else "")
    return f["signals"][0]["detail"] if f.get("signals") else f.get("key", "")


def when(t):
    if not isinstance(t, (int, float)):
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))
