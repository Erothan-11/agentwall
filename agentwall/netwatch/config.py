# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""netwatch.ini (the site) and signatures/netwatch.ini (ports, honeypot codes, agent hints).

The site file names the network: zones with their CIDRs and roles, known
scanners and busy servers, thresholds, alerts and whether respond may act.
Every key has a default, so netwatch runs without one; unknown sections
and keys are errors, as in host.ini. See examples/netwatch.ini.
"""

import configparser
import ipaddress
import os
import re

from ..respond.config import parse_duration

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SIGNATURES = os.path.join(ROOT, "signatures", "netwatch.ini")
LEVELS = ("high", "medium", "low", "none")
ROLES = ("it", "user", "server", "dmz", "mgmt", "ot", "guest", "lab", "other")

# Always internal: RFC 1918, CGNAT, loopback, link local, ULA. Zones and
# [internal] networks add to this.
PRIVATE = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10"))
NOISE = tuple(ipaddress.ip_network(n) for n in ("224.0.0.0/4", "255.255.255.255/32", "0.0.0.0/32", "ff00::/8",
                                                 "240.0.0.0/4"))

THRESHOLDS = {
    "window": "10m",        # sliding window for fast scans
    "hscan_hosts": 20,      # one port, this many hosts
    "vscan_ports": 15,      # one host, this many ports
    "block_hosts": 8,       # block scan: at least this many hosts ...
    "block_ports": 6,       # ... and this many ports in one window
    "slow_window": "24h",   # long window for slow scans
    "slow_targets": 40,     # distinct host:port pairs in the long window
    "sweep_hosts": 5,       # hosts reached on management or OT ports
    "lateral_peers": 20,    # internal peers in one window
    "lateral_ratio": 4.0,   # peak against the source's usual windows
    "failed_ratio": 0.6,    # denied or unanswered share that counts
    "fast_gap": 0.25,       # median seconds between new targets at or below this: machine speed
    "regular_cv": 0.3,      # gap variation below this: machine-regular
    "min_gaps": 12,         # gaps needed to judge timing
    "think_min": 2.0,       # pause between bursts that looks like a model thinking
    "think_max": 90.0,
    "burst_gap": 0.6,       # gaps inside a burst
    "min_bursts": 3,
}
WEIGHTS = {
    "hscan": 50, "vscan": 50, "block": 60, "slow": 45, "sweep": 55, "lateral": 40, "ot": 70,
    "extra_targets": 20, "failed": 15, "management": 10, "ot_ports": 15, "fast": 10, "regular": 10,
    "paced": 10, "sudden": 25, "initiator": 15, "answered": 25,
}
KNOWN = {
    "netwatch": ("signatures", "events_out", "alert", "high", "fail_on", "hostname", "max_flows",
                 "max_per_source"),
    "sources": ("logs", "format", "year", "honeypot_logs"),
    "internal": ("networks",),
    "allow": ("scanners", "monitoring", "busy", "destinations", "pairs", "ot_gateways", "ignore_ports"),
    "thresholds": tuple(THRESHOLDS),
    "score": tuple(WEIGHTS),
    "respond": ("signal", "min_level", "never", "kinds"),
    "honeypots": ("internal_score", "external_score", "agent_min", "sensors"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port", "level",
               "min_interval", "max_per_hour"),
}
ZONE_KEYS = ("cidrs", "role", "note")


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


def _nets(items, what):
    out = []
    for item in items:
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ValueError("%s: not an address or network: %r" % (what, item))
    return out


def in_any(addr, nets):
    return any(addr.version == n.version and addr in n for n in nets)


class Zone:
    def __init__(self, name, nets, role, note=""):
        self.name = name
        self.nets = nets
        self.role = role
        self.note = note


class Signatures:
    def __init__(self, path=None):
        self.path = path or DEFAULT_SIGNATURES
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None, delimiters=("=",),
                                       strict=False)
        cp.optionxform = str
        with open(self.path, encoding="utf-8") as f:
            cp.read_file(f)
        self.cp = cp
        self.port_names = {}
        self.management = set()
        self.ot = set()
        for k, v in (cp.items("management-ports") if cp.has_section("management-ports") else []):
            self.management.add(int(k))
            self.port_names[int(k)] = v.strip()
        for k, v in (cp.items("ot-ports") if cp.has_section("ot-ports") else []):
            self.ot.add(int(k))
            self.port_names[int(k)] = v.strip()
        for k, v in (cp.items("port-names") if cp.has_section("port-names") else []):
            self.port_names.setdefault(int(k), v.strip())
        self.discovery = set(int(p) for p in _words(cp.get("noise", "ports", fallback="")))
        self.opencanary = {}
        for k, v in (cp.items("opencanary") if cp.has_section("opencanary") else []):
            parts = [p.strip() for p in v.split("|")]
            if len(parts) != 3:
                raise ValueError("%s: [opencanary] %s needs 'service | what | points'" % (self.path, k))
            self.opencanary[int(k)] = (parts[0], parts[1], int(parts[2]))
        self.cowrie = {k: v.strip() for k, v in cp.items("cowrie")} if cp.has_section("cowrie") else {}
        self.agent_patterns = []
        for k, v in (cp.items("agent-commands") if cp.has_section("agent-commands") else []):
            if "|" not in v:
                raise ValueError("%s: [agent-commands] %s needs 'points | regex'" % (self.path, k))
            pts, rx = v.split("|", 1)
            try:
                self.agent_patterns.append((k, int(pts), re.compile(rx.strip())))
            except re.error as e:
                raise ValueError("%s: [agent-commands] %s: %s" % (self.path, k, e))
        self.recon_commands = []
        for k, v in (cp.items("recon-commands") if cp.has_section("recon-commands") else []):
            try:
                self.recon_commands.append((k, re.compile(v.strip())))
            except re.error as e:
                raise ValueError("%s: [recon-commands] %s: %s" % (self.path, k, e))
        self.agent_clients = [(k, re.compile(v.strip(), re.I)) for k, v in cp.items("agent-clients")] \
            if cp.has_section("agent-clients") else []

    def name(self, p):
        return self.port_names.get(p, str(p))


class Config:
    def __init__(self, path=None, text=None):
        self.path = path
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
        cp.optionxform = str.lower
        if text is not None:
            cp.read_string(text, source=path or "<string>")
        elif path:
            with open(path, encoding="utf-8") as f:
                cp.read_file(f)
        problems = []
        for s in cp.sections():
            if s.startswith("zone:"):
                for k in cp[s]:
                    if k not in ZONE_KEYS:
                        problems.append("unknown key %r in [%s]" % (k, s))
                continue
            if s not in KNOWN:
                problems.append("unknown section [%s]" % s)
                continue
            for k in cp[s]:
                if k not in KNOWN[s]:
                    problems.append("unknown key %r in [%s]" % (k, s))
        if problems:
            raise ValueError("%s: %s" % (path or "config", "; ".join(problems)))
        self.cp = cp
        self.base = os.path.dirname(os.path.abspath(path)) if path else os.getcwd()
        self._load()

    def get(self, section, key, default=""):
        if self.cp.has_option(section, key):
            v = self.cp.get(section, key).strip()
            return v if v else default
        return default

    def num(self, section, key, default, cast=float):
        v = self.get(section, key, "")
        if not v:
            return default
        try:
            return cast(v)
        except ValueError:
            raise ValueError("[%s] %s must be a number, not %r" % (section, key, v))

    def words(self, section, key, default=""):
        return _words(self.get(section, key, default))

    def path_value(self, section, key, default=""):
        v = self.get(section, key, "") or default
        if not v or v == "-":
            return v
        v = os.path.expanduser(v)
        return v if os.path.isabs(v) else os.path.join(self.base, v)

    def paths(self, section, key):
        out = []
        for p in self.words(section, key):
            p = os.path.expanduser(p)
            out.append(p if os.path.isabs(p) else os.path.join(self.base, p))
        return out

    def _load(self):
        n = "netwatch"
        self.signatures_path = self.path_value(n, "signatures", DEFAULT_SIGNATURES)
        self.events_out = self.path_value(n, "events_out", "")
        self.alert = int(self.num(n, "alert", 60, int))
        self.high = int(self.num(n, "high", 80, int))
        self.fail_on = self.get(n, "fail_on", "medium")
        if self.fail_on not in LEVELS:
            raise ValueError("[netwatch] fail_on must be one of %s" % ", ".join(LEVELS))
        self.hostname = self.get(n, "hostname", "")
        self.max_flows = int(self.num(n, "max_flows", 5000000, int))
        self.max_per_source = int(self.num(n, "max_per_source", 200000, int))

        s = "sources"
        self.logs = self.paths(s, "logs")
        self.format = self.get(s, "format", "auto")
        self.year = int(self.num(s, "year", 0, int)) or None
        self.honeypot_logs = self.paths(s, "honeypot_logs")

        self.internal = list(PRIVATE) + _nets(self.words("internal", "networks"), "[internal] networks")
        self.zones = []
        for sec in self.cp.sections():
            if not sec.startswith("zone:"):
                continue
            role = self.get(sec, "role", "it").lower()
            if role not in ROLES:
                raise ValueError("[%s] role must be one of %s" % (sec, ", ".join(ROLES)))
            nets = _nets(self.words(sec, "cidrs"), "[%s] cidrs" % sec)
            if not nets:
                raise ValueError("[%s] needs cidrs" % sec)
            self.zones.append(Zone(sec[5:], nets, role, self.get(sec, "note", "")))
            self.internal += nets
        # most specific network first
        self._zone_nets = sorted(((net, z) for z in self.zones for net in z.nets),
                                 key=lambda nz: -nz[0].prefixlen)

        a = "allow"
        self.scanners = _nets(self.words(a, "scanners"), "[allow] scanners")
        self.monitoring = _nets(self.words(a, "monitoring"), "[allow] monitoring")
        self.busy = _nets(self.words(a, "busy"), "[allow] busy")
        self.destinations = _nets(self.words(a, "destinations"), "[allow] destinations")
        self.ot_gateways = _nets(self.words(a, "ot_gateways"), "[allow] ot_gateways")
        self.ignore_ports = set()
        for p in self.words(a, "ignore_ports"):
            try:
                self.ignore_ports.add(int(p))
            except ValueError:
                raise ValueError("[allow] ignore_ports: not a port: %r" % p)
        self.pairs = []
        for item in self.words(a, "pairs"):
            m = re.match(r"^([^>]+)>([^:]+|\[[^\]]+\])(?::(\d+|\*))?$", item)
            if not m:
                raise ValueError("[allow] pairs: use SOURCE>DESTINATION[:PORT], not %r" % item)
            sn = _nets([m.group(1)], "[allow] pairs")[0]
            dn = _nets([m.group(2).strip("[]")], "[allow] pairs")[0]
            p = m.group(3)
            self.pairs.append((sn, dn, None if p in (None, "*") else int(p)))

        t = "thresholds"
        self.t = {}
        for k, v in THRESHOLDS.items():
            if k in ("window", "slow_window"):
                self.t[k] = parse_duration(self.get(t, k, v), "[thresholds] " + k)
            else:
                self.t[k] = self.num(t, k, v)
        self.w = {k: self.num("score", k, v) for k, v in WEIGHTS.items()}

        r = "respond"
        self.respond_signal = self.get(r, "signal", "no").lower() in ("yes", "true", "1", "on")
        self.respond_level = self.get(r, "min_level", "high")
        if self.respond_level not in ("high", "medium"):
            raise ValueError("[respond] min_level must be high or medium")
        self.respond_never = _nets(self.words(r, "never"), "[respond] never")
        self.respond_kinds = set(self.words(r, "kinds", "hscan vscan block sweep honeypot"))

        h = "honeypots"
        self.hp_internal = int(self.num(h, "internal_score", 95, int))
        self.hp_external = int(self.num(h, "external_score", 65, int))
        self.hp_agent_min = int(self.num(h, "agent_min", 50, int))
        self.hp_sensors = self.words(h, "sensors")

        al = "alerts"
        self.alert_level = self.get(al, "level", "high")
        if self.alert_level not in LEVELS:
            raise ValueError("[alerts] level must be one of %s" % ", ".join(LEVELS))

    def signatures(self):
        return Signatures(self.signatures_path)

    # --- lookups ---
    def zone(self, addr):
        for net, z in self._zone_nets:
            if addr.version == net.version and addr in net:
                return z
        return None

    def is_internal(self, addr):
        return in_any(addr, self.internal)

    def allowed_pair(self, src, dst, dport):
        for sn, dn, p in self.pairs:
            if in_any(src, (sn,)) and in_any(dst, (dn,)) and (p is None or p == dport):
                return True
        return False

    def level(self, score):
        if score >= self.high:
            return "high"
        if score >= self.alert:
            return "medium"
        return "low"

    def failing(self, findings, level=None):
        level = level or self.fail_on
        if level == "none":
            return False
        rank = {"high": 0, "medium": 1, "low": 2}
        return any(rank[f["level"]] <= rank[level] for f in findings)
