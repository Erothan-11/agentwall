# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""AI agents running on the host: who started them, with which flags, and
which AI APIs the host talks to.

exec    AI command line agents (signatures/host.ini [cli:*]) found in /proc
        or in auditd EXECVE events, scored up when they run with a flag that
        turns approvals or the sandbox off, as a web server or service user,
        under a web server, PHP-FPM, cron or a container's PID 1.
egress  DNS queries for AI API hosts (dnsmasq, Pi-hole, BIND query log,
        Unbound, systemd-resolved debug log), and established TCP
        connections to their addresses (/proc/net/tcp and tcp6, or saved
        'ss -tnp' output). Addresses are tied to API hosts through the DNS
        log replies, [egress] addresses, or live lookups with resolve = yes.

This is a detector. It reads; it never stops a process or a connection.
"""

import fnmatch
import ipaddress
import os
import re
import socket
import time
from datetime import datetime, timezone

from . import redact
from .audit import UNSET


# --- /proc -----------------------------------------------------------------

class Proc:
    __slots__ = ("pid", "ppid", "uid", "user", "comm", "exe", "argv", "nspid", "start")

    def __init__(self, pid, ppid="", uid="", user="", comm="", exe="", argv=None, nspid=None):
        self.pid, self.ppid, self.uid, self.user = str(pid), str(ppid), str(uid), user or str(uid)
        self.comm, self.exe = comm, exe
        self.argv = argv or []
        self.nspid = nspid or []
        self.start = None


def read_passwd(path):
    users = {}
    if not path or not os.path.exists(path):
        return users
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split(":")
            if len(parts) >= 7 and parts[2].isdigit():
                users[parts[2]] = parts[0]
    return users


def _read(path, binary=False):
    try:
        with open(path, "rb" if binary else "r", **({} if binary else {"encoding": "utf-8", "errors": "replace"})) as f:
            return f.read()
    except OSError:
        return None


def scan_proc(root="/proc", users=None):
    """{pid: Proc} from a /proc tree (a real one, or a copy in tests)."""
    users = users or {}
    out = {}
    try:
        names = os.listdir(root)
    except OSError:
        return out
    for pid in names:
        if not pid.isdigit():
            continue
        d = os.path.join(root, pid)
        status = _read(os.path.join(d, "status"))
        if status is None:
            continue
        f = {}
        for line in status.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                f[k.strip()] = v.strip()
        uid = (f.get("Uid", "").split() or [""])[0]
        raw = _read(os.path.join(d, "cmdline"), binary=True) or b""
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0")]
        while argv and argv[-1] == "":
            argv.pop()
        try:
            exe = os.readlink(os.path.join(d, "exe"))
        except OSError:
            exe = (_read(os.path.join(d, "exe")) or "").strip()   # fake trees in tests store it as text
        comm = (_read(os.path.join(d, "comm")) or f.get("Name", "")).strip()
        out[pid] = Proc(pid, f.get("PPid", ""), uid, users.get(uid, uid), comm, exe, argv, f.get("NSpid", "").split())
    return out


def socket_owners(root="/proc"):
    """{socket inode: pid} from /proc/*/fd (needs root to see other users)."""
    out = {}
    try:
        names = os.listdir(root)
    except OSError:
        return out
    for pid in names:
        if not pid.isdigit():
            continue
        fdd = os.path.join(root, pid, "fd")
        try:
            fds = os.listdir(fdd)
        except OSError:
            continue
        for fd in fds:
            p = os.path.join(fdd, fd)
            try:
                target = os.readlink(p)
            except OSError:
                target = (_read(p) or "").strip()
            m = re.match(r"^socket:\[(\d+)\]$", target or "")
            if m:
                out.setdefault(m.group(1), pid)
    return out


# --- exec ------------------------------------------------------------------

def _children(procs):
    kids = {}
    for p in procs.values():
        kids.setdefault(p.ppid, []).append(p)
    return kids


def judge_exec(argv, user, parent_comm, parent_user, container_init, sigs, cfg):
    """(cli, score, reasons) for one command line, or None when it is not an AI CLI."""
    cli = sigs.cli_for(argv)
    if cli is None or cli.name in cfg.exec_allow_clis:
        return None
    if user in cfg.exec_allow_users:
        return None
    if parent_comm and any(fnmatch.fnmatchcase(parent_comm, p) for p in cfg.exec_allow_parents):
        return None
    reasons = []
    score = 30 if cli.kind == "agent" else 15
    reasons.append(("running", score, "%s (%s) is running on this host" % (cli.name, cli.kind)))
    flags = cli.bypass_flags(argv)
    if flags:
        reasons.append(("bypass", 45, "approval bypass: %s" % " ".join(flags)))
    if user in sigs.unexpected_users:
        reasons.append(("service-user", 35, "runs as service user %s" % user))
    if parent_comm and sigs.unexpected_comm(parent_comm):
        reasons.append(("unexpected-parent", 35, "started by %s" % parent_comm))
    elif parent_user and parent_user in sigs.unexpected_users and parent_user != user:
        reasons.append(("unexpected-parent", 35, "parent runs as %s" % parent_user))
    if container_init:
        reasons.append(("container-init", 25, "started by a container's PID 1"))
    score = min(100, sum(r[1] for r in reasons))
    return cli, score, reasons


def exec_from_proc(procs, sigs, cfg):
    findings = []
    kids = _children(procs)
    for p in procs.values():
        if not p.argv:
            continue
        parent = procs.get(p.ppid)
        if parent is not None and parent.argv and sigs.cli_for(parent.argv) is sigs.cli_for(p.argv):
            continue                # a worker of an agent already reported
        cinit = parent is not None and len(parent.nspid) > 1 and parent.nspid[-1] == "1"
        r = judge_exec(p.argv, p.user, parent.comm if parent else "", parent.user if parent else "", cinit, sigs, cfg)
        if r is None:
            continue
        cli, score, reasons = r
        findings.append(_exec_finding(cfg, cli, score, reasons, "proc", p.argv, p.user, p.pid, p.ppid, p.exe,
                                      parent.comm if parent else "", parent.exe if parent else "",
                                      children=sorted({k.comm for k in kids.get(p.pid, [])})[:10]))
    return findings


def exec_from_audit(events, sigs, cfg, users=None):
    users = users or {}
    findings = []
    seen_pid = {}
    for ev in events:
        if "EXECVE" in ev.types:
            seen_pid[(ev.node, ev.pid)] = ev
    for ev in seen_pid.values():
        argv = ev.command()
        parent = seen_pid.get((ev.node, ev.ppid))
        pcomm = parent.comm if parent else ""
        user = _name(ev.user("uid"), users)
        r = judge_exec(argv, user, pcomm, _name(parent.user("uid"), users) if parent else "", False, sigs, cfg)
        if r is None:
            continue
        cli, score, reasons = r
        f = _exec_finding(cfg, cli, score, reasons, "auditd", argv, user, ev.pid, ev.ppid, ev.exe, pcomm,
                          parent.exe if parent else "")
        f["first"] = f["last"] = ev.ts
        if ev.auid and ev.auid != UNSET:
            f["auid"] = _name(ev.user("auid"), users)
        findings.append(f)
    return findings


def _name(uid, users):
    return users.get(uid, uid) if uid and uid.isdigit() else uid


def _exec_finding(cfg, cli, score, reasons, how, argv, user, pid, ppid, exe, pcomm, pexe, children=None):
    f = {"kind": "agent-exec", "type": "host-agent-exec", "score": score, "level": cfg.level(score), "how": how,
         "cli": cli.name, "cli_kind": cli.kind, "user": user, "pid": pid, "ppid": ppid, "exe": exe,
         "parent": {"comm": pcomm, "exe": pexe} if (pcomm or pexe) else None,
         "command": redact.argv(argv, 300),
         "signals": [{"name": n, "points": p, "detail": d} for n, p, d in reasons],
         "key": "%s:%s:%s" % (cli.name, user, pid)}
    if children:
        f["children"] = children
    return f


# --- egress: DNS logs ------------------------------------------------------

MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov",
                                      "dec"), 1)}
SYSLOG_TS = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})")
ISO_TS = re.compile(r"^(?:<\d+>)?(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?")
BIND_TS = re.compile(r"^(\d{2})-([A-Z][a-z]{2})-(\d{4}) (\d{2}):(\d{2}):(\d{2})(\.\d+)?")
DNS_PATTERNS = [
    ("dnsmasq", re.compile(r"query\[(?P<qtype>[A-Z0-9]+)\] (?P<name>\S+) from (?P<client>[0-9A-Fa-f.:]+)")),
    ("bind", re.compile(r"client (?:@\S+ )?(?P<client>[0-9A-Fa-f.:]+)#\d+ \((?P<name>[^)]+)\): (?:view \S+: )?"
                        r"query: \S+ IN (?P<qtype>[A-Z0-9]+)")),
    ("unbound", re.compile(r"info: (?P<client>[0-9A-Fa-f.:]+) (?P<name>\S+?)\.? (?P<qtype>[A-Z0-9]+) IN\b")),
    ("resolved", re.compile(r"Looking up RR for (?P<name>\S+?)\.? IN (?P<qtype>[A-Z0-9]+)")),
]
REPLY_RE = re.compile(r"(?:reply|cached) (?P<name>\S+) is (?P<addr>[0-9A-Fa-f.:]+)$")
NOT_QUERY = re.compile(r"\b(forwarded|reply|cached|config|validation|NODATA|NXDOMAIN)\b")
HOST_TOKEN = re.compile(r"(?<![A-Za-z0-9.-])((?:[a-z0-9-]+\.)+[a-z]{2,})\.?(?![A-Za-z0-9-])", re.I)


def parse_ts(line, year=0):
    m = ISO_TS.match(line)
    if m:
        y, mo, d, h, mi, s, frac, tz = m.groups()
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=timezone.utc)
        t = dt.timestamp() + (float(frac) if frac else 0.0)
        if tz and tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            hh, mm = int(tz[1:3]), int(tz[-2:])
            t -= sign * (hh * 3600 + mm * 60)
        return t
    m = BIND_TS.match(line)
    if m:
        d, mon, y, h, mi, s, frac = m.groups()
        dt = datetime(int(y), MONTHS.get(mon.lower(), 1), int(d), int(h), int(mi), int(s))
        return time.mktime(dt.timetuple()) + (float(frac) if frac else 0.0)
    m = SYSLOG_TS.match(line)
    if m:
        mon, d, h, mi, s = m.groups()
        y = year or time.localtime().tm_year
        try:
            dt = datetime(y, MONTHS.get(mon.lower(), 1), int(d), int(h), int(mi), int(s))
        except ValueError:
            return None
        return time.mktime(dt.timetuple())
    return None


def dns_queries(lines, sigs, year=0, resolved=None):
    """[(ts, name, operator, client, qtype, format)] for AI API hosts. Fills resolved {address: name}."""
    out = []
    for line in lines:
        line = line.rstrip("\r\n")
        if not line:
            continue
        m = REPLY_RE.search(line)
        if m and resolved is not None:
            name = m.group("name").rstrip(".").lower()
            if sigs.endpoint(name):
                resolved[m.group("addr")] = name
            continue
        hit = None
        for fmt, rx in DNS_PATTERNS:
            m = rx.search(line)
            if m:
                hit = (fmt, m.group("name").rstrip(".").lower(), m.groupdict().get("client") or "",
                       m.groupdict().get("qtype") or "")
                break
        if hit is None and not NOT_QUERY.search(line):
            for tok in HOST_TOKEN.findall(line):
                if sigs.endpoint(tok):
                    hit = ("generic", tok.lower(), "", "")
                    break
        if hit is None:
            continue
        fmt, name, client, qtype = hit
        op = sigs.endpoint(name)
        if op is None:
            continue
        out.append((parse_ts(line, year), name, op, client, qtype, fmt))
    return out


def egress_from_dns(queries, cfg):
    groups = {}
    for ts, name, op, client, qtype, fmt in queries:
        if client and cfg.egress_allowed_client(client):
            continue
        k = (op, name, client)
        g = groups.get(k)
        if g is None:
            g = groups[k] = {"kind": "agent-egress", "type": "host-agent-egress", "how": "dns:" + fmt, "operator": op,
                             "host": name, "client": client or "", "count": 0, "first": ts, "last": ts, "qtypes": []}
        g["count"] += 1
        if qtype and qtype not in g["qtypes"]:
            g["qtypes"].append(qtype)
        if ts is not None:
            g["first"] = ts if g["first"] is None else min(g["first"], ts)
            g["last"] = ts if g["last"] is None else max(g["last"], ts)
    out = []
    for g in groups.values():
        s = cfg.egress_score
        g.update(score=s, level=cfg.level(s), key="%s:%s" % (g["host"], g["client"] or "local"),
                 signals=[{"name": "dns", "points": s, "detail": "%d queries for %s (%s)" % (g["count"], g["host"],
                                                                                             g["operator"])}])
        out.append(g)
    return out


# --- egress: sockets -------------------------------------------------------

def _hex_addr(h):
    addr, port = h.split(":")
    port = int(port, 16)
    raw = bytes.fromhex(addr)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1])), port
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    ip = ipaddress.IPv6Address(words)
    if ip.ipv4_mapped:
        return str(ip.ipv4_mapped), port
    return str(ip), port


def proc_net_tcp(root="/proc"):
    """[(local, lport, remote, rport, uid, inode)] for established and opening TCP connections."""
    out = []
    for name in ("tcp", "tcp6"):
        text = _read(os.path.join(root, "net", name))
        if not text:
            continue
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10 or parts[3] not in ("01", "02"):
                continue
            try:
                la, lp = _hex_addr(parts[1])
                ra, rp = _hex_addr(parts[2])
            except (ValueError, IndexError):
                continue
            out.append((la, lp, ra, rp, parts[7], parts[9]))
    return out


SS_ADDR = re.compile(r"(\[[0-9A-Fa-f:.%a-z0-9]+\]|[0-9.]+|[0-9A-Fa-f:]+(?:%\S+)?):(\d+|\*)")
SS_USER = re.compile(r'\("([^"]*)",pid=(\d+)')


def ss_connections(lines):
    """[(local, lport, remote, rport, comm, pid)] from 'ss -tnp' output."""
    out = []
    for line in lines:
        if not line.strip() or line.startswith(("State", "Netid", "Recv-Q")):
            continue
        if not re.match(r"^\s*(?:tcp\s+)?(?:ESTAB|SYN-SENT|\d)", line):
            continue
        addrs = SS_ADDR.findall(line)
        if len(addrs) < 2:
            continue
        (la, lp), (ra, rp) = addrs[0], addrs[1]
        la, ra = la.strip("[]").split("%")[0], ra.strip("[]").split("%")[0]
        if ra.startswith("::ffff:"):
            ra = ra[7:]
        u = SS_USER.search(line)
        out.append((la, int(lp) if lp.isdigit() else 0, ra, int(rp) if rp.isdigit() else 0,
                    u.group(1) if u else "", u.group(2) if u else ""))
    return out


def resolve_endpoints(sigs, timeout=3.0):
    """{address: host} by looking up every endpoint without a glob (network: only with resolve = yes)."""
    out = {}
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        for pat, _op in sigs.endpoints:
            if "*" in pat or "?" in pat:
                continue
            try:
                for info in socket.getaddrinfo(pat, 443, proto=socket.IPPROTO_TCP):
                    out[info[4][0]] = pat
            except OSError:
                continue
    finally:
        socket.setdefaulttimeout(old)
    return out


def _operator_for(addr, cfg, sigs, resolved):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None, None
    for net, op in cfg.egress_addresses.items():
        if ip.version == net.version and ip in net:
            return op, str(net)
    host = resolved.get(addr)
    if host:
        return sigs.endpoint(host), host
    return None, None


def egress_from_sockets(conns, cfg, sigs, resolved, procs=None, owners=None, how="proc", users=None):
    """conns from proc_net_tcp (owners maps inodes) or ss_connections (comm, pid inline)."""
    procs = procs or {}
    owners = owners or {}
    groups = {}
    for c in conns:
        la, lp, ra, rp, x, y = c
        op, host = _operator_for(ra, cfg, sigs, resolved)
        if op is None:
            continue
        if how == "proc":
            pid = owners.get(y, "")
            p = procs.get(pid)
            comm, exe, user = (p.comm, p.exe, p.user) if p else ("", "", (users or {}).get(x, x))
        else:
            pid, comm = y, x
            p = procs.get(pid)
            exe, user = (p.exe, p.user) if p else ("", "")
        if user and user in cfg.egress_allow_users:
            continue
        if any(fnmatch.fnmatchcase(v, pat) for pat in cfg.egress_allow_exes for v in (exe, comm) if v):
            continue
        k = (op, host, ra, pid or comm or user)
        g = groups.get(k)
        if g is None:
            g = groups[k] = {"kind": "agent-egress", "type": "host-agent-egress", "how": how, "operator": op,
                             "host": host, "address": ra, "port": rp, "pid": pid, "comm": comm, "exe": exe,
                             "user": user, "count": 0}
        g["count"] += 1
    out = []
    for g in groups.values():
        sigl = [{"name": "connection", "points": cfg.egress_score,
                 "detail": "%d connection(s) to %s (%s)" % (g["count"], g["host"], g["operator"])}]
        p = procs.get(g["pid"]) if g["pid"] else None
        if g["user"] in sigs.unexpected_users:
            sigl.append({"name": "service-user", "points": 30, "detail": "from service user %s" % g["user"]})
        if p is not None:
            cli = sigs.cli_for(p.argv)
            if cli is not None:
                g["cli"] = cli.name
                sigl.append({"name": "agent", "points": 0, "detail": "process is %s" % cli.name})
            g["command"] = redact.argv(p.argv, 200)
        s = min(100, sum(x["points"] for x in sigl))
        g.update(score=s, level=cfg.level(s), signals=sigl,
                 key="%s:%s:%s" % (g["host"], g["address"], g["pid"] or g["comm"] or g["user"] or "?"))
        out.append(g)
    return out

