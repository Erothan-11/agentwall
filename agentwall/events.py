# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The shared event format: one JSON object per line.

Every module that sees something (traps, canary, later respond) writes the
same fields, so one reader handles them all:

    ts        ISO 8601 UTC time with milliseconds
    source    "traps", "canary", "exposure", "vpatch", "guard", "host", "backup",
              "mcp-audit", "keywatch", "netwatch", "decoys", "guardrails" or "egress"
    type      what happened: trap, maze, ack, asset, form, challenge-issued,
              challenge-passed, challenge-failed, tarpit, canary-http,
              canary-dns, canary-tcp, mcp-call; exposure-finding (a file or
              endpoint of your own site found public) and vpatch-match (an
              installed component matched a known vulnerability). The last
              two have no client: they describe your site, not a visitor,
              and score 0 so they never count as automation.
    client    the client address, after trusted proxy handling
    peer      the address of the TCP peer (the proxy, behind one)
    forwarded_for  the X-Forwarded-For chain as received (only when present)
    signal    short name of the signal for scoring (bait, maze, shibboleth, canary)
    score     how much this one event says about automation, 0-100
    evidence  free-form details, always a JSON object

plus, when they apply: method, host, path, ua, trap, family, variant, id
(the response or token id), ref (the id this event refers to) and elapsed
(seconds since the referenced response was served).
"""

import gzip
import io
import ipaddress
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

SCHEMA = "agentwall-event/1"

# Points per event type for scoring (detect/policy simulate --events, phase 4).
SCORES = {
    "trap": 50, "maze": 30, "tarpit": 20, "ack": 90, "form": 70, "asset": 0,
    "challenge-issued": 0, "challenge-passed": 0, "challenge-failed": 10,
    "canary-http": 100, "canary-dns": 100, "canary-tcp": 100, "mcp-call": 100,
    "exposure-finding": 0, "vpatch-match": 0,
}
SIGNALS = {
    "trap": "bait", "maze": "maze", "tarpit": "tarpit", "ack": "shibboleth", "form": "bait",
    "asset": "asset", "challenge-issued": "challenge", "challenge-passed": "challenge",
    "challenge-failed": "challenge", "canary-http": "canary", "canary-dns": "canary",
    "canary-tcp": "canary", "mcp-call": "canary", "exposure-finding": "exposure", "vpatch-match": "vpatch",
}
# guard (phase 6): findings carry their own score. guard-<kind> for an
# address has the address in 'client', for a network the /24 or /48 (signal
# guard-net); account, session and domain findings carry only the HMAC in
# 'account', 'session' or 'domain' and no client. The WordPress bridge
# writes its raw observations with source "wp-guard" (docs/guard.md).
GUARD_KINDS = ("stuffing", "spraying", "login-failures", "brute-force", "account-attack", "xmlrpc-stuffing",
               "card-testing", "coupon-guessing", "signup-abuse", "signup-burst", "reset-flood", "takeover-risk")
SCORES.update({"guard-" + k: 0 for k in GUARD_KINDS})
SIGNALS.update({"guard-" + k: "guard" for k in GUARD_KINDS})
# host (phase 7): findings about the server itself, written with source "host",
# no client and their own score: a honeytoken file read or changed, a recon
# burst on a shell, AI API egress, an AI agent started with approvals off or
# by an unexpected parent, a changed agent or MCP config (docs/host.md).
HOST_KINDS = ("honeytoken", "enum", "agent-egress", "agent-exec", "agent-config")
SCORES.update({"host-" + k: 0 for k in HOST_KINDS})
SIGNALS.update({"host-" + k: "host" for k in HOST_KINDS})
# backup (phase 7): findings about a backup set or its destination, never
# about a client, so no client and score 0 (docs/backup.md).
BACKUP_KINDS = ("backup-changed", "backup-content", "backup-admin", "backup-schedule", "backup-manifest",
                "backup-stale", "backup-target")
SCORES.update({k: 0 for k in BACKUP_KINDS})
SIGNALS.update({k: "backup" for k in BACKUP_KINDS})
# mcp-audit (phase 8): findings about agent and MCP configs (mcp-config), tool
# descriptions (mcp-tool) and description pins (mcp-pin); source "mcp-audit",
# no client, their own score (docs/mcp-audit.md). Not to be confused with
# mcp-call, a call to the trap MCP endpoint.
MCP_AUDIT_KINDS = ("mcp-config", "mcp-tool", "mcp-pin")
SCORES.update({k: 0 for k in MCP_AUDIT_KINDS})
SIGNALS.update({k: "mcp-audit" for k in MCP_AUDIT_KINDS})
# keywatch (phase 8): leaked AI provider keys and usage alarms, source
# "keywatch", score 0. keywatch-key-in-log carries the client that sent or
# logged the key when the log says (docs/keywatch.md).
KEYWATCH_KINDS = ("leak", "key-in-log", "spend", "spike", "tokens", "retired-key", "new-key", "new-model", "odd-hours")
SCORES.update({"keywatch-" + k: 0 for k in KEYWATCH_KINDS})
SIGNALS.update({"keywatch-" + k: "keywatch" for k in KEYWATCH_KINDS})
# netwatch (phase 9): scans, sweeps, lateral movement and reaches into OT
# zones seen in firewall and flow logs (netwatch-<kind>, signal netwatch),
# and Cowrie/OpenCanary interactions (honeypot-<service>, honeypot-agent,
# signal honeypot). Source "netwatch", the scanning address in 'client',
# their own score; evidence.actionable says whether respond may act
# (docs/netwatch.md).
NETWATCH_KINDS = ("hscan", "vscan", "block", "slow", "sweep", "lateral", "ot")
HONEYPOT_KINDS = ("ssh", "telnet", "http", "https", "ftp", "smb", "mysql", "mssql", "rdp", "vnc", "snmp", "sip",
                  "redis", "git", "tftp", "ntp", "mongodb", "llmnr", "tcp", "httpproxy", "portscan", "other", "agent")
SCORES.update({"netwatch-" + k: 0 for k in NETWATCH_KINDS})
SIGNALS.update({"netwatch-" + k: "netwatch" for k in NETWATCH_KINDS})
SCORES.update({"honeypot-" + k: 0 for k in HONEYPOT_KINDS})
SIGNALS.update({"honeypot-" + k: "honeypot" for k in HONEYPOT_KINDS})
# decoys (phase 9): a client talked to a decoy service. One event per
# request (http, mcp) or per connection (ssh, smb, modbus), with the decoy
# name in 'decoy', its own score and evidence.high for the interactions that
# alone justify action (a login attempt, a tool call, a Modbus write).
# decoy-ack: the client followed a decoy's agent notice (docs/decoys.md).
DECOY_KINDS = ("ssh", "http", "mcp", "smb", "modbus")
SCORES.update({"decoy-" + k: 80 for k in DECOY_KINDS})
SIGNALS.update({"decoy-" + k: "decoy" for k in DECOY_KINDS})
SCORES["decoy-ack"] = 90
SIGNALS["decoy-ack"] = "shibboleth"
# guardrails (phase 10): an agent you run had a tool call refused or sent
# for confirmation, a tool result looked like injected instructions, or the
# audit log was found changed. Source "guardrails", no client, score 0,
# the tool in 'tool' (docs/guardrails.md).
GUARDRAIL_KINDS = ("deny", "ask", "injection", "tamper")
SCORES.update({"guardrail-" + k: 0 for k in GUARDRAIL_KINDS})
SIGNALS.update({"guardrail-" + k: "guardrails" for k in GUARDRAIL_KINDS})
# egress (phase 10): one record per request through the egress proxy, source
# "egress", the agent's address in 'client', the destination in 'host',
# profile, decision, reason and byte counts in evidence. egress-ssrf: a
# metadata address, or a name that resolved into a denied range
# (docs/egress.md). About your own agents, so score 0.
EGRESS_KINDS = ("allow", "deny", "ssrf")
SCORES.update({"egress-" + k: 0 for k in EGRESS_KINDS})
SIGNALS.update({"egress-" + k: "egress" for k in EGRESS_KINDS})
MAX_FIELD = 1024


def iso(t=None):
    t = time.time() if t is None else t
    dt = datetime.fromtimestamp(t, timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


def parse_ts(text):
    """Seconds since the epoch from an event 'ts', or None."""
    try:
        s = text.rstrip("Z")
        if "." in s:
            base, frac = s.split(".", 1)
        else:
            base, frac = s, "0"
        dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.timestamp() + float("0." + (frac or "0"))
    except (ValueError, AttributeError):
        return None


def clip(value, n=MAX_FIELD):
    """Strings from the network are cut to a bounded length before logging."""
    if value is None:
        return None
    s = str(value)
    return s if len(s) <= n else s[:n] + "...(%d more)" % (len(s) - n)


def anonymise(ip_s, mode):
    """'full' keeps the address, 'network' keeps its /24 or /48."""
    if mode != "network" or not ip_s:
        return ip_s
    try:
        ip = ipaddress.ip_address(ip_s)
    except ValueError:
        return ip_s
    plen = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network("%s/%d" % (ip, plen), strict=False))


def make(source, etype, client, **fields):
    ev = {"ts": iso(fields.pop("t", None)), "source": source, "type": etype, "client": client}
    ev["signal"] = fields.pop("signal", SIGNALS.get(etype, etype))
    ev["score"] = fields.pop("score", SCORES.get(etype, 0))
    evidence = fields.pop("evidence", None) or {}
    for k, v in fields.items():
        if v is None or v == [] or v == "":
            continue
        ev[k] = clip(v) if isinstance(v, str) else v
    ev["evidence"] = evidence
    return ev


class EventWriter:
    """Appends events to a file, rotating by size: FILE, FILE.1 ... FILE.N.

    Thread safe. With path None or '-' events go to stdout. Memory use is
    constant; disk use is bounded by max_bytes * (backups + 1).
    """

    def __init__(self, path, max_bytes=10 * 1024 * 1024, backups=5, ip_mode="full", sink=None):
        self.path = None if path in (None, "", "-") else os.path.expanduser(path)
        self.max_bytes = max(4096, int(max_bytes))
        self.backups = max(0, int(backups))
        self.ip_mode = ip_mode
        self.sink = sink            # optional callable(event), used for alerts
        self.lock = threading.Lock()
        self._f = None
        if self.path:
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, exist_ok=True)

    def _open(self):
        if self._f is None:
            self._f = open(self.path, "a", encoding="utf-8", newline="\n")
        return self._f

    def _rotate(self):
        self._f.close()
        self._f = None
        for i in range(self.backups, 0, -1):
            src = self.path if i == 1 else "%s.%d" % (self.path, i - 1)
            dst = "%s.%d" % (self.path, i)
            if os.path.exists(src):
                os.replace(src, dst)
        if self.backups == 0 and os.path.exists(self.path):
            os.remove(self.path)

    def write(self, ev):
        for k in ("client", "peer"):
            if ev.get(k):
                ev[k] = anonymise(ev[k], self.ip_mode)
        if ev.get("forwarded_for") and self.ip_mode == "network":
            ev["forwarded_for"] = [anonymise(x, "network") for x in ev["forwarded_for"]]
        line = json.dumps(ev, ensure_ascii=True, sort_keys=False, separators=(",", ":")) + "\n"
        with self.lock:
            if self.path is None:
                sys.stdout.write(line)
                sys.stdout.flush()
            else:
                f = self._open()
                f.write(line)
                f.flush()
                if f.tell() >= self.max_bytes:
                    self._rotate()
        if self.sink is not None:
            try:
                self.sink(ev)
            except Exception:  # an alert problem must never stop logging
                pass

    def close(self):
        with self.lock:
            if self._f is not None:
                self._f.close()
                self._f = None


def _open_text(path):
    if path == "-":
        return io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def read(paths, stats=None):
    """Yield the events of one or more JSON lines files (.gz allowed, '-' for stdin)."""
    for p in paths:
        f = _open_text(p)
        try:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    if stats is not None:
                        stats["bad"] = stats.get("bad", 0) + 1
                    continue
                if not isinstance(ev, dict) or "type" not in ev or "ts" not in ev:
                    if stats is not None:
                        stats["bad"] = stats.get("bad", 0) + 1
                    continue
                ev["_t"] = parse_ts(ev["ts"])
                if ev["_t"] is None:
                    continue
                if stats is not None:
                    stats["events"] = stats.get("events", 0) + 1
                yield ev
        finally:
            if p != "-":
                f.close()


def by_client(events):
    """{client address: [events in time order]}."""
    out = {}
    for ev in events:
        c = ev.get("client")
        if c:
            out.setdefault(c, []).append(ev)
    for evs in out.values():
        evs.sort(key=lambda e: e["_t"])
    return out
