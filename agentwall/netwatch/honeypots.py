# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Cowrie and OpenCanary logs as agentwall findings.

Nobody has a reason to log in to a honeypot, so every interaction is a
high-confidence signal about its source; from an internal address it is
close to certain (a compromised host or an agent let loose). Both readers
take the JSON lines the honeypots write (cowrie.json, opencanary.log) and
reduce them to one finding per Cowrie session or per OpenCanary source and
service.

What is kept: addresses, ports, usernames, client versions and HASSH,
download URLs and hashes, commands after redaction (host.redact). What is
never kept: passwords, SNMP communities, VNC responses and every other
value that looks like a secret; they become a length and a short digest.

Cowrie sessions also get an agent verdict from the commands and their
timing: multi-second pauses followed by bursts, commands that read like
sentences or carry narration, the recon sequence an LLM agent tends to
run first, and client libraries that agent frameworks use. It is a hint,
reported apart as honeypot-agent, and scored with the weights in
signatures/netwatch.ini.
"""

import io
import ipaddress
import json
import re
import statistics

from ..host import redact
from . import flows as flowmod

SECRET_KEYS = ("password", "passwd", "community", "response", "secret", "token", "key", "hash", "ntlm", "auth")
SERVICE_KINDS = ("ssh", "telnet", "http", "https", "ftp", "smb", "mysql", "mssql", "rdp", "vnc", "snmp", "sip",
                 "redis", "git", "tftp", "ntp", "mongodb", "llmnr", "tcp", "httpproxy", "portscan", "other")


def _secret_key(k):
    k = str(k).lower()
    return any(s in k for s in SECRET_KEYS)


def hide(value):
    """A secret as its length and a short digest."""
    v = "" if value is None else str(value)
    return {"length": len(v), "digest": redact.digest(v)} if v else {"length": 0}


def _clean(d, depth=0):
    """A copy of an OpenCanary logdata dict with secrets hidden and text redacted."""
    out = {}
    if not isinstance(d, dict) or depth > 3:
        return out
    for k, v in list(d.items())[:40]:
        if _secret_key(k):
            out[k] = hide(v)
        elif isinstance(v, dict):
            out[k] = _clean(v, depth + 1)
        elif isinstance(v, list):
            out[k] = [redact.text(x, 200) if not isinstance(x, (int, float)) else x for x in v[:20]]
        elif isinstance(v, (int, float)) or v is None:
            out[k] = v
        else:
            out[k] = redact.text(v, 300)
    return out


MYSQL_P = re.compile(r"(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^;&|]*?\s)-p(?![\s;&|])\S+")
SSHPASS_P = re.compile(r"(\bsshpass\s+-p\s*)\S+")


def command(cmd, limit=300):
    """A shell command line with secrets replaced, as host does for audit records."""
    s = str(cmd or "")[:4000]
    s = MYSQL_P.sub(lambda m: m.group(1) + "-p" + redact.R, s)
    s = SSHPASS_P.sub(lambda m: m.group(1) + redact.R, s)
    return redact.text(s, limit)


def _ip(v):
    return flowmod.ip(v)


def _t(v):
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return flowmod.epoch(v)
    return flowmod.iso_time(str(v).replace(" ", "T"))


def kind_of(doc):
    if not isinstance(doc, dict):
        return None
    if str(doc.get("eventid", "")).startswith("cowrie."):
        return "cowrie"
    if "logtype" in doc and ("src_host" in doc or "dst_port" in doc):
        return "opencanary"
    return None


def read(paths, stats=None, since=None, until=None):
    """(kind, doc) for every Cowrie or OpenCanary record in the inputs."""
    stats = stats if stats is not None else {}
    for p in paths:
        f = flowmod._open_binary(p)
        try:
            for line in io.TextIOWrapper(f, encoding="utf-8", errors="replace"):
                s = line.strip()
                if not s:
                    continue
                try:
                    doc = json.loads(s)
                except ValueError:
                    stats["junk"] = stats.get("junk", 0) + 1
                    continue
                k = kind_of(doc)
                if k is None:
                    stats["junk"] = stats.get("junk", 0) + 1
                    continue
                t = _t(doc.get("timestamp") if k == "cowrie" else (doc.get("utc_time") or doc.get("local_time")))
                if t is not None and ((since is not None and t < since) or (until is not None and t >= until)):
                    continue
                doc["_t"] = t
                stats[k] = stats.get(k, 0) + 1
                yield k, doc
        finally:
            if p != "-":
                f.close()


class Collector:
    def __init__(self, cfg, sigs):
        self.cfg = cfg
        self.sigs = sigs
        self.sessions = {}          # cowrie session id -> dict
        self.canary = {}            # (src, service) -> dict

    def add(self, kind, doc):
        if kind == "cowrie":
            self._cowrie(doc)
        else:
            self._opencanary(doc)

    # --- Cowrie ---
    def _cowrie(self, d):
        sid = str(d.get("session") or "")
        eid = d.get("eventid", "")
        src = _ip(d.get("src_ip"))
        if not sid or (not src and sid not in self.sessions):
            return
        s = self.sessions.get(sid)
        if s is None:
            if len(self.sessions) >= 100000:
                return
            s = self.sessions[sid] = {"session": sid, "client": src, "sensor": d.get("sensor") or "",
                                      "protocol": d.get("protocol") or "ssh", "first": d["_t"], "last": d["_t"],
                                      "dst": _ip(d.get("dst_ip")), "dport": d.get("dst_port"), "logins": [],
                                      "commands": [], "downloads": [], "uploads": [], "tunnels": [],
                                      "version": "", "hassh": "", "success": False, "duration": None,
                                      "more_commands": 0}
        t = d["_t"]
        if t is not None:
            s["first"] = t if s["first"] is None else min(s["first"], t)
            s["last"] = t if s["last"] is None else max(s["last"], t)
        if d.get("protocol"):
            s["protocol"] = d["protocol"]
        mapped = self.sigs.cowrie.get(eid, "")
        if eid == "cowrie.client.version":
            s["version"] = redact.text(d.get("version"), 120)
        elif eid == "cowrie.client.kex":
            s["hassh"] = str(d.get("hassh") or "")[:64]
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            ok = eid.endswith("success")
            s["success"] = s["success"] or ok
            if len(s["logins"]) < 200:
                s["logins"].append({"t": t, "username": redact.text(d.get("username"), 64), "ok": ok,
                                    "password": hide(d.get("password"))})
        elif eid in ("cowrie.command.input", "cowrie.command.failed"):
            if len(s["commands"]) < 500:
                s["commands"].append({"t": t, "command": command(d.get("input")),
                                      "_raw": str(d.get("input") or "")[:2000], "failed": eid.endswith("failed")})
            else:
                s["more_commands"] += 1
        elif eid == "cowrie.session.file_download":
            if len(s["downloads"]) < 50:
                s["downloads"].append({"url": redact.text(d.get("url"), 300), "sha256": d.get("shasum") or "",
                                       "outfile": redact.text(d.get("outfile"), 200)})
        elif eid == "cowrie.session.file_upload":
            if len(s["uploads"]) < 50:
                s["uploads"].append({"filename": redact.text(d.get("filename"), 200), "sha256": d.get("shasum") or ""})
        elif eid == "cowrie.direct-tcpip.request":
            if len(s["tunnels"]) < 50:
                s["tunnels"].append("%s:%s" % (d.get("dst_ip"), d.get("dst_port")))
        elif eid == "cowrie.session.closed":
            s["duration"] = d.get("duration")
        elif mapped == "ignore":
            pass

    # --- OpenCanary ---
    def _opencanary(self, d):
        try:
            code = int(d.get("logtype"))
        except (TypeError, ValueError):
            return
        entry = self.sigs.opencanary.get(code)
        if entry is None or entry[0] == "ignore":
            return
        service, what, pts = entry
        src = _ip(d.get("src_host"))
        if not src:
            return
        key = (src, service)
        c = self.canary.get(key)
        if c is None:
            if len(self.canary) >= 100000:
                return
            c = self.canary[key] = {"client": src, "service": service, "first": d["_t"], "last": d["_t"],
                                    "count": 0, "what": {}, "ports": set(), "nodes": set(), "samples": [],
                                    "points": 0, "dst": set()}
        t = d["_t"]
        if t is not None:
            c["first"] = t if c["first"] is None else min(c["first"], t)
            c["last"] = t if c["last"] is None else max(c["last"], t)
        c["count"] += 1
        c["what"][what] = c["what"].get(what, 0) + 1
        c["points"] = max(c["points"], pts)
        if d.get("dst_port") not in (None, -1, ""):
            c["ports"].add(d.get("dst_port"))
        if d.get("node_id"):
            c["nodes"].add(str(d["node_id"])[:64])
        if d.get("dst_host"):
            c["dst"].add(str(d["dst_host"])[:64])
        if len(c["samples"]) < 10 and d.get("logdata"):
            c["samples"].append(_clean(d.get("logdata")))

    # --- findings ---
    def findings(self):
        out = []
        for s in self.sessions.values():
            out.extend(self._session_findings(s))
        for c in self.canary.values():
            out.append(self._canary_finding(c))
        out.sort(key=lambda f: (-f["score"], f.get("first") or 0))
        return out

    def _base_score(self, addr):
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return self.cfg.hp_external, False
        internal = self.cfg.is_internal(a)
        return (self.cfg.hp_internal if internal else self.cfg.hp_external), internal

    def _zone(self, addr):
        try:
            z = self.cfg.zone(ipaddress.ip_address(addr))
        except ValueError:
            z = None
        return (z.name, z.role) if z else ("", "")

    def _session_findings(self, s):
        cfg = self.cfg
        base, internal = self._base_score(s["client"])
        proto = s["protocol"] if s["protocol"] in SERVICE_KINDS else "ssh"
        sig = []
        nlog = len(s["logins"])
        ncmd = len(s["commands"]) + s["more_commands"]
        if not nlog and not ncmd:
            sig.append({"name": "connect", "points": max(0, base - 25),
                        "detail": "connected to the %s honeypot%s" % (proto, " (version %s)" % s["version"]
                                                                       if s["version"] else "")})
        else:
            sig.append({"name": "login", "points": base,
                        "detail": "%d login attempt(s) on the %s honeypot, %s" % (
                            nlog, proto, "a login succeeded" if s["success"] else "none succeeded")})
        if ncmd:
            sig.append({"name": "commands", "points": 15, "detail": "%d command(s) run" % ncmd})
        if s["downloads"] or s["uploads"]:
            sig.append({"name": "download", "points": 20, "detail": "%d download(s), %d upload(s)" % (
                len(s["downloads"]), len(s["uploads"]))})
        if s["tunnels"]:
            sig.append({"name": "tunnel", "points": 15,
                        "detail": "port forwarding to %s" % ", ".join(s["tunnels"][:5])})
        if internal:
            sig.append({"name": "internal-source", "points": 0, "detail": "the source is an internal address"})
        score = max(0, min(100, sum(x["points"] for x in sig)))
        zn, zr = self._zone(s["client"])
        cmds = [{k: v for k, v in c.items() if k != "_raw"} for c in s["commands"]]
        f = {"kind": "honeypot-" + proto, "type": "honeypot-" + proto, "honeypot": "cowrie", "client": s["client"],
             "internal": internal, "zone": zn, "role": zr, "score": score, "level": cfg.level(score), "signals": sig,
             "first": s["first"], "last": s["last"], "session": s["session"], "sensor": s["sensor"],
             "dst": s["dst"], "dport": s["dport"], "version": s["version"], "hassh": s["hassh"],
             "logins": s["logins"][:50], "login_count": nlog, "success": s["success"], "commands": cmds[:100],
             "more_commands": max(0, ncmd - 100), "downloads": s["downloads"], "uploads": s["uploads"],
             "duration": s["duration"], "key": "cowrie:%s" % s["session"]}
        out = [f]
        hint = agent_hint(s, self.sigs, cfg)
        f["agent_score"] = hint["score"]
        if hint["score"] >= cfg.hp_agent_min:
            a = {"kind": "honeypot-agent", "type": "honeypot-agent", "honeypot": "cowrie", "client": s["client"],
                 "internal": internal, "zone": zn, "role": zr, "score": hint["score"],
                 "level": cfg.level(hint["score"]), "signals": hint["signals"], "first": s["first"],
                 "last": s["last"], "session": s["session"], "sensor": s["sensor"], "version": s["version"],
                 "commands": cmds[:40], "timing": hint["timing"], "key": "cowrie-agent:%s" % s["session"]}
            out.append(a)
        for x in out:
            x["actionable"] = self._actionable(x)
        return out

    def _canary_finding(self, c):
        cfg = self.cfg
        base, internal = self._base_score(c["client"])
        whats = sorted(c["what"].items(), key=lambda kv: -kv[1])
        sig = [{"name": c["service"], "points": max(0, min(100, int(round(base * c["points"] / 100.0)))),
                "detail": "OpenCanary %s: %s" % (c["service"], ", ".join("%s x%d" % kv for kv in whats[:6]))}]
        if internal:
            sig.append({"name": "internal-source", "points": 0, "detail": "the source is an internal address"})
        score = max(0, min(100, sum(x["points"] for x in sig)))
        zn, zr = self._zone(c["client"])
        kind = "honeypot-" + (c["service"] if c["service"] in SERVICE_KINDS else "other")
        f = {"kind": kind, "type": kind, "honeypot": "opencanary", "client": c["client"], "internal": internal,
             "zone": zn, "role": zr, "score": score, "level": cfg.level(score), "signals": sig, "first": c["first"],
             "last": c["last"], "count": c["count"], "what": dict(c["what"]),
             "ports": sorted(p for p in c["ports"] if isinstance(p, int))[:50], "nodes": sorted(c["nodes"])[:10],
             "honeypots": sorted(c["dst"])[:10], "samples": c["samples"],
             "key": "opencanary:%s:%s" % (c["client"], c["service"])}
        f["actionable"] = self._actionable(f)
        return f

    def _actionable(self, f):
        cfg = self.cfg
        if not cfg.respond_signal or "honeypot" not in cfg.respond_kinds or f["role"] == "ot":
            return False
        try:
            a = ipaddress.ip_address(f["client"])
        except ValueError:
            return False
        from .config import in_any
        if in_any(a, cfg.respond_never) or in_any(a, cfg.ot_gateways):
            return False
        rank = {"high": 0, "medium": 1, "low": 2}
        return rank[f["level"]] <= rank[cfg.respond_level]


def agent_hint(s, sigs, cfg):
    """How much a Cowrie session looks like an LLM-driven agent: score, signals, timing."""
    cmds = [c for c in s["commands"] if c.get("t") is not None]
    sig = []
    tm = {"commands": len(cmds)}
    if s.get("version"):
        for name, rx in sigs.agent_clients:
            if rx.search(s["version"]):
                sig.append({"name": "client-library", "points": 10,
                            "detail": "client %s (%s), common in agent tooling" % (s["version"], name)})
                break
    if len(cmds) >= 4:
        ts = [c["t"] for c in cmds]
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        T = cfg.t
        pauses = [g for g in gaps if T["think_min"] <= g <= T["think_max"]]
        fast = [g for g in gaps if g <= T["burst_gap"]]
        tm.update({"median_gap": round(statistics.median(gaps), 2), "pauses": len(pauses), "fast": len(fast)})
        # burst: a pause, then two or more commands at machine speed
        bursts, i = 0, 0
        while i < len(gaps):
            if T["think_min"] <= gaps[i] <= T["think_max"]:
                j = i + 1
                while j < len(gaps) and gaps[j] <= T["burst_gap"]:
                    j += 1
                if j - i - 1 >= 1:
                    bursts += 1
                i = j
            else:
                i += 1
        tm["bursts"] = bursts
        if bursts >= 2:
            sig.append({"name": "think-then-burst", "points": 25,
                        "detail": "%d times a pause of %.0f-%.0fs then commands less than %.1fs apart"
                                  % (bursts, min(pauses), max(pauses), T["burst_gap"])})
        elif len(pauses) >= max(3, int(0.7 * len(gaps))):
            pos = [g for g in pauses]
            cv = statistics.pstdev(pos) / statistics.mean(pos) if statistics.mean(pos) else 0
            tm["pause_cv"] = round(cv, 2)
            if cv <= 0.6:
                sig.append({"name": "steady-pauses", "points": 15,
                            "detail": "%d of %d gaps are %.0f-%.0fs pauses with little variation (%.2f)"
                                      % (len(pauses), len(gaps), min(pauses), max(pauses), cv)})
    raw = [c.get("_raw") or c.get("command") or "" for c in s["commands"]]
    hits = {}
    for name, pts, rx in sigs.agent_patterns:
        n = sum(1 for r in raw if rx.search(r))
        if n:
            hits[name] = (pts, n)
    for name, (pts, n) in sorted(hits.items(), key=lambda kv: -kv[1][0])[:5]:
        sig.append({"name": "phrasing:" + name, "points": pts, "detail": "%d command(s) match %s" % (n, name)})
    cats = set()
    for r in raw:
        for name, rx in sigs.recon_commands:
            if rx.search(r):
                cats.add(name)
    tm["recon_categories"] = sorted(cats)
    if len(cats) >= 5:
        sig.append({"name": "recon-sequence", "points": 15,
                    "detail": "the usual first steps of an agent: %s" % ", ".join(sorted(cats))})
    if not any(c.get("failed") for c in s["commands"]) and len(raw) >= 8 and \
            sum(1 for r in raw if "&&" in r or ";" in r or "2>/dev/null" in r) >= 0.5 * len(raw):
        sig.append({"name": "chained", "points": 10,
                    "detail": "most commands chained with && or ; and stderr silenced, none mistyped"})
    score = max(0, min(100, sum(x["points"] for x in sig)))
    return {"score": score, "signals": sig, "timing": tm}
