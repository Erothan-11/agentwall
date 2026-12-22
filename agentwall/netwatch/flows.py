# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Firewall and flow log parsers: one Flow per connection attempt.

Text formats, one record per line (syslog headers of any kind are read
first, so lines can come from a central syslog server with vendors mixed):

  netfilter    Linux iptables/nftables LOG target lines (kernel log, syslog
               or 'journalctl -k' text): IN= OUT= SRC= DST= PROTO= SPT= DPT=
  filterlog    pfSense and OPNsense filterlog CSV
  fortigate    FortiGate traffic logs (key=value)
  paloalto     PAN-OS traffic logs (syslog CSV, or a CSV export with header)
  stormshield  Stormshield SNS filter, connection and alarm logs (key=value)
  checkpoint   Check Point Log Exporter syslog (key:"value"; ...) or key=value
  cef          generic CEF, and LEEF (Check Point, QRadar style exports)
  zeek         Zeek conn.log, TSV with #fields header or JSON lines
  aws-vpc      AWS VPC Flow Logs, default version 2 format or with a header
  gcp-vpc      Google Cloud VPC flow logs and firewall rule logs (JSON)
  azure-nsg    Azure NSG flow logs v1/v2 and VNet flow logs (JSON documents)
  nfdump-csv   'nfdump -o csv' output

NetFlow v5, v9 and IPFIX datagrams are binary and handled in netflow.py.

Everything here is pure parsing: a file is read once, as a stream (gzip
allowed), and nothing is contacted. Times are seconds since the epoch;
syslog times without a zone are taken as UTC, and lines without a year get
the year passed in (or the current one).
"""

import csv
import gzip
import io
import ipaddress
import json
import re
import sys
import time
from datetime import datetime, timedelta, timezone

from .. import logparse

FORMATS = ("netfilter", "filterlog", "fortigate", "paloalto", "stormshield", "checkpoint", "cef", "zeek",
           "aws-vpc", "gcp-vpc", "azure-nsg", "nfdump-csv", "netflow")
DENY_WORDS = ("deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected", "refuse", "discard",
              "reset-client", "reset-server", "reset-both", "fail", "prevent")
ALLOW_WORDS = ("accept", "accepted", "allow", "allowed", "pass", "permit", "permitted", "close", "established")
PROTO_NAMES = {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmp6", "132": "sctp",
               "t": "tcp", "u": "udp", "tcp": "tcp", "udp": "udp", "icmp": "icmp", "ipv6-icmp": "icmp6",
               "icmp6": "icmp6", "icmpv6": "icmp6", "sctp": "sctp"}
MAX_JSON_DOC = 256 * 1024 * 1024
MONTHS = {m: i + 1 for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                          "nov", "dec"))}


class Flow:
    """One connection attempt: who, to what, when, and whether it got anywhere.

    action  'allow', 'deny' or None when the log does not say
    failed  True when the attempt was denied, rejected or never answered,
            False when it was answered, None when the log cannot tell
    syn     True for a TCP attempt that carried only SYN (a probe)
    """
    __slots__ = ("t", "src", "dst", "sport", "dport", "proto", "action", "failed", "syn", "fmt", "device",
                 "szone", "dzone", "app")

    def __init__(self, t, src, dst, sport=None, dport=None, proto="", action=None, failed=None, syn=None, fmt="",
                 device="", szone="", dzone="", app=""):
        self.t = t
        self.src = src
        self.dst = dst
        self.sport = sport
        self.dport = dport
        self.proto = proto
        self.action = action
        self.failed = failed
        self.syn = syn
        self.fmt = fmt
        self.device = device
        self.szone = szone
        self.dzone = dzone
        self.app = app

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__slots__ if getattr(self, k) not in (None, "")}

    def __repr__(self):
        return "Flow(%s %s:%s -> %s:%s %s %s)" % (self.t, self.src, self.sport, self.dst, self.dport, self.proto,
                                                 self.action)


# --- small helpers -----------------------------------------------------------

def ip(value):
    """A normalised address string, or None."""
    if value is None:
        return None
    v = str(value).strip().strip('"[]')
    if not v or v == "-":
        return None
    if "%" in v:                        # fe80::1%eth0
        v = v.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None


def port(value):
    try:
        p = int(str(value).strip().strip('"'))
    except (TypeError, ValueError):
        return None
    return p if 0 <= p <= 65535 else None


def proto(value):
    v = str(value or "").strip().strip('"').lower()
    return PROTO_NAMES.get(v, v)


def num(value):
    try:
        return int(float(str(value).strip().strip('"')))
    except (TypeError, ValueError):
        return None


def action_of(text):
    """'deny', 'allow' or None from a vendor action word."""
    a = str(text or "").strip().strip('"').lower()
    if not a:
        return None
    if any(a.startswith(w) or ("-" + w) in a for w in DENY_WORDS):
        return "deny"
    if any(a.startswith(w) for w in ALLOW_WORDS):
        return "allow"
    return None


def epoch(value):
    """Seconds from an epoch value in s, ms, us or ns."""
    try:
        v = float(str(value).strip().strip('"'))
    except (TypeError, ValueError):
        return None
    if v > 1e17:
        return v / 1e9
    if v > 1e14:
        return v / 1e6
    if v > 1e11:
        return v / 1e3
    return v


def iso_time(text, default_tz=timezone.utc):
    if not text:
        return None
    s = str(text).strip().strip('"').replace("/", "-")
    dt = logparse.parse_iso_time(s, default_tz)
    if dt is None and len(s) > 26 and "." in s:            # nanoseconds and a zone
        m = re.match(r"^(.*\.\d{6})\d*(.*)$", s)
        if m:
            dt = logparse.parse_iso_time(m.group(1) + m.group(2), default_tz)
    return dt.timestamp() if dt else None


def tz_offset(text):
    """A timezone from '+0100', '+01:00', '-0500' or None."""
    m = re.match(r"^\s*([+-])(\d{2}):?(\d{2})\s*$", str(text or "").strip('"'))
    if not m:
        return None
    d = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return timezone(d if m.group(1) == "+" else -d)


KV_RE = re.compile(r'([A-Za-z_][\w.\-]*)=("(?:[^"\\]|\\.)*"|\S*)')
KV_COLON_RE = re.compile(r'([A-Za-z_][\w.\-]*):"((?:[^"\\]|\\.)*)"')


def kv(text):
    """key=value pairs, values optionally double-quoted."""
    out = {}
    for m in KV_RE.finditer(text):
        v = m.group(2)
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1].replace('\\"', '"')
        out[m.group(1).lower()] = v
    return out


# --- syslog header -------------------------------------------------------------

PRI_RE = re.compile(r"^<\d{1,3}>")
BSD_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s+(\S+)\s+(.*)$")
ISO_HDR_RE = re.compile(r"^(?:1\s+)?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
                        r"(\S+)\s+(.*)$")


def syslog(line, year=None):
    """(time or None, host, message) with any syslog header removed."""
    s = PRI_RE.sub("", line.strip(), count=1)
    m = BSD_RE.match(s)
    if m:
        mon = MONTHS.get(m.group(1).lower())
        if mon:
            y = year or time.gmtime().tm_year
            try:
                t = datetime(y, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)),
                             tzinfo=timezone.utc).timestamp()
            except ValueError:
                t = None
            return t, m.group(6), m.group(7)
    m = ISO_HDR_RE.match(s)
    if m:
        return iso_time(m.group(1)), m.group(2), m.group(3)
    return None, "", s


def _after_tag(msg):
    """The message after 'tag[pid]: ' or an RFC 5424 'app procid msgid SD'."""
    m = re.match(r"^([\w./-]+)(?:\[\d+\])?:\s?(.*)$", msg)
    if m:
        return m.group(1), m.group(2)
    m = re.match(r"^([\w./-]+)\s+(\S+)\s+(\S+)\s+(-|\[.*?\])\s?(.*)$", msg)
    if m:
        return m.group(1), m.group(5) if m.group(4) == "-" else m.group(4) + " " + m.group(5)
    return "", msg


# --- netfilter -----------------------------------------------------------------

NF_FLAGS = ("SYN", "ACK", "FIN", "RST", "PSH", "URG", "CWR", "ECE")


def parse_netfilter(line, year=None):
    if " SRC=" not in line or " DST=" not in line:
        return None
    t, host, msg = syslog(line, year)
    i = msg.find("IN=")
    head = msg[:i] if i >= 0 else ""
    head = re.sub(r"^.*?kernel:\s*(\[\s*[\d.]+\]\s*)?", "", head)
    body = msg[i:] if i >= 0 else msg
    f = {}
    flags = set()
    for tok in body.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            f.setdefault(k, v)
        elif tok in NF_FLAGS:
            flags.add(tok)
    src, dst = ip(f.get("SRC")), ip(f.get("DST"))
    if not src or not dst:
        return None
    pr = proto(f.get("PROTO"))
    act = action_of(re.sub(r"[^A-Za-z-]+", " ", head).strip().split(" ")[-1] if head.strip() else "")
    if act is None:
        low = head.lower()
        act = "deny" if any(w in low for w in ("drop", "reject", "deny", "block")) else \
            ("allow" if any(w in low for w in ("accept", "allow", "pass")) else None)
    syn = (pr == "tcp" and flags == {"SYN"}) or None
    return Flow(t, src, dst, port(f.get("SPT")), port(f.get("DPT")), pr, act, True if act == "deny" else None,
                syn, "netfilter", host, f.get("IN", ""), f.get("OUT", ""))


# --- pfSense / OPNsense filterlog ----------------------------------------------

def parse_filterlog(line, year=None):
    if "filterlog" not in line:
        return None
    t, host, msg = syslog(line, year)
    tag, rest = _after_tag(msg)
    if tag != "filterlog":
        return None
    rest = rest.strip()
    if rest.startswith("["):             # RFC 5424 structured data before the CSV
        rest = rest.split("]", 1)[-1].strip()
    c = next(csv.reader([rest]), [])
    if len(c) < 20:
        return None
    iface, act, ver = c[4], c[6], c[8]
    try:
        if ver == "4":
            pr, src, dst, k = c[16], c[18], c[19], 20
        elif ver == "6":
            pr, src, dst, k = c[12], c[15], c[16], 17
        else:
            return None
    except IndexError:
        return None
    pr = proto(pr)
    sp = dp = None
    syn = None
    if pr in ("tcp", "udp") and len(c) > k + 1:
        sp, dp = port(c[k]), port(c[k + 1])
        if pr == "tcp" and len(c) > k + 3:
            syn = (c[k + 3] == "S") or None
    a = action_of(act)
    src, dst = ip(src), ip(dst)
    if not src or not dst:
        return None
    return Flow(t, src, dst, sp, dp, pr, a, True if a == "deny" else None, syn, "filterlog", host, iface)


# --- FortiGate ---------------------------------------------------------------------

def parse_fortigate(line, year=None):
    if "srcip=" not in line or "dstip=" not in line:
        return None
    t0, host, msg = syslog(line, year)
    f = kv(msg)
    if f.get("type") and f["type"] != "traffic":
        return None
    src, dst = ip(f.get("srcip")), ip(f.get("dstip"))
    if not src or not dst:
        return None
    t = epoch(f["eventtime"]) if f.get("eventtime") else None
    if t is None and f.get("date") and f.get("time"):
        tz = tz_offset(f.get("tz")) or timezone.utc
        t = iso_time("%sT%s" % (f["date"], f["time"]), tz)
    if t is None:
        t = t0
    act = (f.get("action") or "").lower()
    rcvd = num(f.get("rcvdpkt"))
    if act in ("deny", "ip-conn", "blocked"):
        a, failed = "deny", True
    elif act == "server-rst" and (rcvd or 0) <= 1:
        a, failed = "allow", True       # the server answered with a reset: closed port
    elif act in ("timeout",) and not rcvd:
        a, failed = "allow", True       # nothing came back
    else:
        a = action_of(act) or ("allow" if act else None)
        failed = False if rcvd else None
    return Flow(t, src, dst, port(f.get("srcport")), port(f.get("dstport")), proto(f.get("proto")), a, failed,
                None, "fortigate", f.get("devname") or host, f.get("srcintf", ""), f.get("dstintf", ""),
                f.get("app") or f.get("service", ""))


# --- Palo Alto -----------------------------------------------------------------------

PAN_HEADER = {"receive time": "time", "generated time": "gtime", "source address": "src",
              "destination address": "dst", "source port": "sport", "destination port": "dport",
              "ip protocol": "proto", "protocol": "proto", "action": "action", "packets received": "rpkts",
              "session end reason": "reason", "source zone": "szone", "destination zone": "dzone",
              "application": "app", "type": "type", "threat/content type": "subtype", "device name": "device",
              "serial #": "serial", "serial number": "serial"}


def _pan_time(text):
    return iso_time(str(text or "").replace("/", "-"))


def _pan_flow(r, host=""):
    src, dst = ip(r.get("src")), ip(r.get("dst"))
    if not src or not dst:
        return None
    act = (r.get("action") or "").lower()
    rp = num(r.get("rpkts"))
    reason = (r.get("reason") or "").lower()
    app = (r.get("app") or "").lower()
    a = action_of(act)
    failed = None
    if a == "deny" or (r.get("subtype") or "").lower() in ("deny", "drop"):
        a, failed = "deny", True
    elif rp == 0 and (reason in ("aged-out", "tcp-rst-from-server") or app in ("incomplete", "not-applicable")):
        failed = True
    elif rp:
        failed = False
    return Flow(_pan_time(r.get("gtime")) or _pan_time(r.get("time")), src, dst, port(r.get("sport")),
                port(r.get("dport")), proto(r.get("proto")), a, failed, None, "paloalto",
                r.get("device") or r.get("serial") or host, r.get("szone", ""), r.get("dzone", ""), r.get("app", ""))


def parse_paloalto(line, year=None):
    if "TRAFFIC" not in line:
        return None
    t, host, msg = syslog(line, year)
    i = msg.find(",")
    if i < 0:
        return None
    c = next(csv.reader([msg]), [])
    # the first field is FUTURE_USE, often '1'; a syslog tag may stick to it
    if len(c) < 47 or c[3] != "TRAFFIC":
        return None
    r = {"time": c[1], "serial": c[2], "type": c[3], "subtype": c[4], "gtime": c[6], "src": c[7], "dst": c[8],
         "szone": c[16], "dzone": c[17], "app": c[14], "sport": c[24], "dport": c[25], "proto": c[29],
         "action": c[30], "rpkts": c[45], "reason": c[46]}
    if len(c) > 52:
        r["device"] = c[52]
    return _pan_flow(r, host)


# --- Stormshield ---------------------------------------------------------------------

def parse_stormshield(line, year=None):
    if "logtype=" not in line or "src=" not in line:
        return None
    t0, host, msg = syslog(line, year)
    f = kv(msg)
    lt = f.get("logtype", "")
    if lt not in ("filter", "connection", "alarm", "plugin") or "src" not in f or "dst" not in f:
        return None
    src, dst = ip(f.get("src")), ip(f.get("dst"))
    if not src or not dst:
        return None
    tz = tz_offset(f.get("tz")) or timezone.utc
    t = iso_time((f.get("time") or "").replace(" ", "T"), tz) if f.get("time") else t0
    a = action_of(f.get("action"))
    failed = True if a == "deny" else None
    if lt == "connection" and a != "deny":
        rcvd = num(f.get("rcvd"))
        failed = (rcvd == 0) if rcvd is not None else None
    return Flow(t, src, dst, port(f.get("srcport")), port(f.get("dstport")), proto(f.get("ipproto")), a, failed,
                None, "stormshield", f.get("fw") or host, f.get("srcifname") or f.get("srcif", ""),
                f.get("dstifname") or f.get("dstif", ""), f.get("proto", ""))


# --- Check Point ---------------------------------------------------------------------

def parse_checkpoint(line, year=None):
    low = line.lower()
    if "checkpoint" not in low.replace(" ", "") and "s_port" not in low and "origin" not in low:
        return None
    t0, host, msg = syslog(line, year)
    f = {m.group(1).lower(): m.group(2) for m in KV_COLON_RE.finditer(msg)}
    if not f:
        f = kv(msg)
    if "src" not in f or "dst" not in f:
        return None
    src, dst = ip(f.get("src")), ip(f.get("dst"))
    if not src or not dst:
        return None
    t = epoch(f["time"]) if f.get("time", "").isdigit() else (iso_time(f.get("time")) or t0)
    a = action_of(f.get("action"))
    dp = port(f.get("service")) if f.get("service") is not None else port(f.get("dst_port"))
    return Flow(t, src, dst, port(f.get("s_port")), dp, proto(f.get("proto")), a, True if a == "deny" else None,
                None, "checkpoint", f.get("origin") or f.get("orig") or host, f.get("ifname", ""), "",
                f.get("service_id") or f.get("product", ""))


# --- CEF and LEEF ----------------------------------------------------------------------

CEF_KEY_RE = re.compile(r"(?:^|\s)([A-Za-z0-9_.\[\]]+)=")


def _cef_split_header(s, n):
    """Split on unescaped '|' into n fields plus the rest."""
    parts, cur, i = [], [], 0
    while i < len(s) and len(parts) < n:
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            cur.append(s[i + 1])
            i += 2
            continue
        if ch == "|":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if len(parts) < n:
        return None, ""
    return parts, s[i:]


def cef_extension(ext):
    """CEF extension: key=value where values may hold spaces; '\\=' and '\\\\' unescaped."""
    out = {}
    keys = [(m.start(1), m.end(1), m.group(1)) for m in CEF_KEY_RE.finditer(ext)
            if not (m.start(1) > 0 and ext[m.start(1) - 1] == "\\")]
    good = []
    for st, en, k in keys:          # skip '=' that were escaped inside values
        if en < len(ext) and ext[en] == "=" and not (en > 0 and ext[en - 1] == "\\"):
            good.append((st, en, k))
    for i, (st, en, k) in enumerate(good):
        end = good[i + 1][0] if i + 1 < len(good) else len(ext)
        v = ext[en + 1:end].strip()
        v = v.replace("\\=", "=").replace("\\n", "\n").replace("\\\\", "\\")
        out[k] = v
    return out


def _cef_time(v):
    if v is None or str(v).strip() == "":
        return None
    v = str(v).strip()
    if re.match(r"^\d{10,}(\.\d+)?$", v):
        return epoch(v)
    t = iso_time(v)
    if t is not None:
        return t
    for fmt in ("%b %d %Y %H:%M:%S", "%b %d %Y %H:%M:%S.%f", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(v, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def parse_cef(line, year=None):
    i = line.find("CEF:")
    j = line.find("LEEF:")
    if i < 0 and j < 0:
        return None
    t0, host, _msg = syslog(line, year)
    if i >= 0:
        hdr, ext = _cef_split_header(line[i:], 7)
        if hdr is None:
            return None
        vendor, product, name = hdr[1], hdr[2], hdr[5]
        f = cef_extension(ext)
        src, dst = ip(f.get("src") or f.get("sourceTranslatedAddress")), ip(f.get("dst"))
        sp, dp = port(f.get("spt")), port(f.get("dpt"))
        pr = proto(f.get("proto"))
        act_text = f.get("act") or f.get("deviceAction") or (name if action_of(name) else "")
        t = _cef_time(f.get("rt")) or _cef_time(f.get("start")) or _cef_time(f.get("end")) or t0
        dev = f.get("dvchost") or f.get("deviceExternalId") or host
    else:
        s = line[j:]
        ver = s[5:8]
        hdr, rest = _cef_split_header(s, 5)
        if hdr is None:
            return None
        vendor, product = hdr[1], hdr[2]
        name = hdr[4]
        delim = "\t"
        if ver.startswith("2"):
            d, rest2 = _cef_split_header(rest, 1)
            if d is not None:
                dv = d[0]
                if dv.lower().startswith(("0x", "x")):
                    try:
                        dv = chr(int(dv.lower().lstrip("x").replace("0x", ""), 16))
                    except ValueError:
                        dv = "\t"
                delim = dv or "\t"
                rest = rest2
        f = {}
        for part in rest.split(delim):
            if "=" in part:
                k, v = part.split("=", 1)
                f[k.strip()] = v.strip()
        src, dst = ip(f.get("src")), ip(f.get("dst"))
        sp, dp = port(f.get("srcPort")), port(f.get("dstPort"))
        pr = proto(f.get("proto"))
        act_text = f.get("action") or (name if action_of(name) else "")
        t = _cef_time(f.get("devTime")) or t0
        dev = f.get("origin") or f.get("identHostName") or host
    if not src or not dst:
        return None
    a = action_of(act_text)
    fmt = "checkpoint" if "check point" in (vendor or "").lower() else "cef"
    return Flow(t, src, dst, sp, dp, pr, a, True if a == "deny" else None, None, fmt, dev, "", "", product)


# --- Zeek conn.log ------------------------------------------------------------------------

ZEEK_FAILED = {"S0": True, "REJ": True, "RSTOS0": True, "SH": True, "SHR": True, "OTH": None, "S1": False,
               "SF": False, "S2": False, "S3": False, "RSTO": False, "RSTR": False, "RSTRH": None}


def zeek_flow(r):
    src, dst = ip(r.get("id.orig_h")), ip(r.get("id.resp_h"))
    if not src or not dst:
        return None
    state = r.get("conn_state") or ""
    hist = r.get("history") or ""
    pr = proto(r.get("proto"))
    failed = ZEEK_FAILED.get(state)
    if pr == "udp" and state == "S0":
        failed = None                   # a UDP request without answer is often normal (syslog, SNMP traps)
    syn = (pr == "tcp" and hist in ("S", "Sr", "SR")) or None
    a = "deny" if state == "REJ" else None
    try:
        t = float(r.get("ts"))
    except (TypeError, ValueError):
        t = iso_time(r.get("ts"))
    return Flow(t, src, dst, port(r.get("id.orig_p")), port(r.get("id.resp_p")), pr, a, failed, syn, "zeek",
                "", "", "", r.get("service") or "")


# --- AWS VPC Flow Logs --------------------------------------------------------------------

AWS_DEFAULT = ("version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
               "packets", "bytes", "start", "end", "action", "log-status")


def aws_flow(r):
    if (r.get("log-status") or "OK") not in ("OK", "-"):
        return None
    src, dst = ip(r.get("pkt-srcaddr") if r.get("pkt-srcaddr") not in (None, "-") else r.get("srcaddr")), \
        ip(r.get("pkt-dstaddr") if r.get("pkt-dstaddr") not in (None, "-") else r.get("dstaddr"))
    if not src or not dst:
        return None
    a = action_of(r.get("action"))
    flags = num(r.get("tcp-flags"))
    syn = (flags == 2) or None if flags is not None else None
    return Flow(epoch(r.get("start")), src, dst, port(r.get("srcport")), port(r.get("dstport")),
                proto(r.get("protocol")), a, True if a == "deny" else None, syn, "aws-vpc",
                r.get("interface-id") or "", r.get("subnet-id") or "", "", "")


# --- Google Cloud ---------------------------------------------------------------------------

def gcp_flow(doc):
    p = doc.get("jsonPayload", doc)
    c = p.get("connection") if isinstance(p, dict) else None
    if not isinstance(c, dict):
        return None
    src, dst = ip(c.get("src_ip")), ip(c.get("dest_ip"))
    if not src or not dst:
        return None
    disp = (p.get("disposition") or "").upper()
    a = "deny" if disp == "DENIED" else ("allow" if disp == "ALLOWED" else None)
    t = iso_time(p.get("start_time")) or iso_time(doc.get("timestamp")) or iso_time(doc.get("receiveTimestamp"))
    inst = p.get("src_instance") or p.get("instance") or {}
    return Flow(t, src, dst, port(c.get("src_port")), port(c.get("dest_port")), proto(c.get("protocol")), a,
                True if a == "deny" else None, None, "gcp-vpc", p.get("reporter") or "",
                (inst.get("vm_name") or "") if isinstance(inst, dict) else "", "",
                ((p.get("rule_details") or {}).get("reference") or "") if isinstance(p.get("rule_details"), dict)
                else "")


# --- Azure NSG and VNet flow logs -----------------------------------------------------------

def azure_flows(doc):
    """Flows from an Azure flow log document: {"records": [...]}."""
    recs = doc.get("records") if isinstance(doc, dict) else None
    if recs is None and isinstance(doc, dict) and ("properties" in doc or "flowRecords" in doc):
        recs = [doc]
    for rec in recs or []:
        if not isinstance(rec, dict):
            continue
        dev = str(rec.get("macAddress") or "")
        if isinstance(rec.get("flowRecords"), dict):                     # VNet flow logs
            for fl in rec["flowRecords"].get("flows") or []:
                for g in fl.get("flowGroups") or []:
                    for tup in g.get("flowTuples") or []:
                        f = _vnet_tuple(tup, dev, g.get("rule", ""))
                        if f:
                            yield f
            continue
        props = rec.get("properties") or {}
        for fl in props.get("flows") or []:                              # NSG flow logs v1/v2
            rule = fl.get("rule", "")
            for inner in fl.get("flows") or []:
                for tup in inner.get("flowTuples") or []:
                    f = _nsg_tuple(tup, inner.get("mac") or dev, rule)
                    if f:
                        yield f


def _nsg_tuple(tup, dev, rule):
    c = str(tup).split(",")
    if len(c) < 8:
        return None
    state = c[8] if len(c) > 8 else "B"
    if state not in ("B", ""):
        return None                     # C and E repeat a flow already counted
    src, dst = ip(c[1]), ip(c[2])
    if not src or not dst:
        return None
    a = "deny" if c[7] == "D" else ("allow" if c[7] == "A" else None)
    return Flow(epoch(c[0]), src, dst, port(c[3]), port(c[4]), proto(c[5]), a, True if a == "deny" else None,
                None, "azure-nsg", dev, "", "", rule)


def _vnet_tuple(tup, dev, rule):
    c = str(tup).split(",")
    if len(c) < 9:
        return None
    state = c[7]
    if state not in ("B", "D"):
        return None
    src, dst = ip(c[1]), ip(c[2])
    if not src or not dst:
        return None
    a = "deny" if state == "D" else "allow"
    return Flow(epoch(c[0]), src, dst, port(c[3]), port(c[4]), proto(c[5]), a, True if a == "deny" else None,
                None, "azure-nsg", dev, "", "", rule)


# --- nfdump CSV ----------------------------------------------------------------------------------

def nfdump_flow(r):
    src, dst = ip(r.get("sa")), ip(r.get("da"))
    if not src or not dst:
        return None
    pr = proto(r.get("pr"))
    flg = (r.get("flg") or "").strip()
    syn = None
    if pr == "tcp" and flg:
        letters = set(flg.replace(".", ""))
        syn = (letters == {"S"}) or None
        if letters and "R" in letters and "A" not in letters and "S" not in letters:
            syn = None
    t = iso_time((r.get("ts") or "").replace(" ", "T"))
    return Flow(t, src, dst, port(r.get("sp")), port(r.get("dp")), pr, None, None, syn, "nfdump-csv",
                r.get("ra") or "", r.get("in") or "", r.get("out") or "")


# --- dispatch ---------------------------------------------------------------------------------------

LINE_PARSERS = (("filterlog", parse_filterlog), ("netfilter", parse_netfilter), ("fortigate", parse_fortigate),
                ("paloalto", parse_paloalto), ("cef", parse_cef), ("stormshield", parse_stormshield),
                ("checkpoint", parse_checkpoint))


def json_flows(doc):
    """Flows from one JSON value of a flow log: Zeek, GCP or Azure."""
    if not isinstance(doc, dict):
        return []
    if "id.orig_h" in doc:
        f = zeek_flow(doc)
        return [f] if f else []
    if "records" in doc or "flowRecords" in doc:
        return list(azure_flows(doc))
    if "jsonPayload" in doc or "connection" in doc:
        f = gcp_flow(doc)
        return [f] if f else []
    return []


class Reader:
    """Reads one input and yields Flows. Holds the state header-based formats need."""

    def __init__(self, name, fmt="auto", year=None, stats=None):
        self.name = name
        self.fmt = fmt
        self.year = year
        self.stats = stats if stats is not None else {}
        self.zeek_fields = None
        self.zeek_sep = "\t"
        self.csv_header = None          # nfdump or Palo Alto export
        self.csv_kind = None
        self.aws_fields = None
        self.formats = {}

    def _count(self, fmt):
        self.formats[fmt] = self.formats.get(fmt, 0) + 1

    def line(self, line):
        s = line.strip()
        if not s:
            return []
        if s.startswith("#"):
            return self._zeek_header(s)
        if self.zeek_fields and (self.fmt in ("auto", "zeek")):
            vals = s.split(self.zeek_sep)
            if len(vals) == len(self.zeek_fields):
                f = zeek_flow(dict(zip(self.zeek_fields, vals)))
                return self._ok(f, "zeek")
        if s.startswith("{"):
            try:
                doc = json.loads(s)
            except ValueError:
                return None
            fl = json_flows(doc)
            for f in fl:
                self._count(f.fmt)
            return fl if fl else None
        if self.csv_header is not None and "," in s:
            return self._csv_row(s)
        if self._maybe_header(s):
            return []
        if self.aws_fields or (self.fmt in ("auto", "aws-vpc") and re.match(r"^[2-9] \S+ \S+ ", s)):
            vals = s.split()
            fields = self.aws_fields or AWS_DEFAULT
            if len(vals) == len(fields):
                return self._ok(aws_flow(dict(zip(fields, vals))), "aws-vpc")
        for name, fn in LINE_PARSERS:
            if self.fmt not in ("auto", name) and not (self.fmt == "checkpoint" and name == "cef"):
                continue
            try:
                f = fn(s, self.year)
            except (ValueError, IndexError):
                f = None
            if f is not None:
                self._count(f.fmt)
                return [f]
        return None

    def _ok(self, f, fmt):
        if f is None:
            return None
        self._count(fmt)
        return [f]

    def _zeek_header(self, s):
        if s.startswith("#separator"):
            sep = s.split(" ", 1)[1].strip() if " " in s else "\\x09"
            self.zeek_sep = sep.encode("ascii").decode("unicode_escape") if sep.startswith("\\x") else sep
        elif s.startswith("#fields"):
            self.zeek_fields = s.split(self.zeek_sep)[1:] if self.zeek_sep in s else s.split()[1:]
        return []

    def _maybe_header(self, s):
        low = s.lower()
        if low.startswith("ts,te,td,sa,da,sp,dp,pr"):
            self.csv_header, self.csv_kind = [h.strip() for h in s.split(",")], "nfdump"
            return True
        if "source address" in low and "destination address" in low and "," in s:
            hdr = next(csv.reader([s]))
            self.csv_header, self.csv_kind = [h.strip().lower() for h in hdr], "paloalto"
            return True
        if low.startswith("version ") and "srcaddr" in low and "dstaddr" in low:
            self.aws_fields = tuple(s.split())
            return True
        if low.startswith(("account-id ", "interface-id ", "srcaddr ")) and "dstaddr" in low:
            self.aws_fields = tuple(s.split())
            return True
        return False

    def _csv_row(self, s):
        vals = next(csv.reader([s]), [])
        if self.csv_kind == "nfdump":
            if len(vals) < 8 or vals[0].lower().startswith("summary"):
                return None
            return self._ok(nfdump_flow(dict(zip(self.csv_header, vals))), "nfdump-csv")
        r = {}
        for h, v in zip(self.csv_header, vals):
            k = PAN_HEADER.get(h)
            if k and k not in r:
                r[k] = v
        if (r.get("type") or "traffic").lower() != "traffic":
            return None
        return self._ok(_pan_flow(r), "paloalto")


def _open_binary(path):
    if path == "-":
        raw = sys.stdin.buffer
        if not hasattr(raw, "peek"):
            raw = io.BufferedReader(raw)
        if raw.peek(2)[:2] == b"\x1f\x8b":
            raw = gzip.GzipFile(fileobj=raw, mode="rb")
        return raw
    with open(path, "rb") as f:
        gz = f.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rb") if gz else open(path, "rb")


def iter_flows(paths, fmt="auto", stats=None, since=None, until=None, year=None):
    """Flows from every input, in file order. stats gets lines, parsed, junk and formats."""
    from . import netflow
    stats = stats if stats is not None else {}
    stats.setdefault("files", [])
    for path in paths:
        info = {"name": "<stdin>" if path == "-" else path, "lines": 0, "flows": 0, "junk": 0, "formats": {}}
        stats["files"].append(info)
        raw = _open_binary(path)
        try:
            head = raw.peek(8)[:8] if hasattr(raw, "peek") else b""
            if fmt in ("auto", "netflow") and netflow.looks_binary(head):
                nst = {}
                for f in netflow.read(raw, nst):
                    info["flows"] += 1
                    if _in_time(f, since, until):
                        yield f
                info["formats"] = {"netflow": info["flows"]}
                info.update({k: v for k, v in nst.items() if k != "notes"})
                stats.setdefault("notes", []).extend(nst.get("notes", []))
                continue
            text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
            rd = Reader(info["name"], fmt, year, stats)
            first = True
            for line in text:
                if first:
                    first = False
                    line = line.lstrip("\ufeff")
                    if fmt in ("auto", "azure-nsg") and _starts_document(line.strip()):
                        for f in _whole_doc(line + text.read(MAX_JSON_DOC), info):
                            info["flows"] += 1
                            if _in_time(f, since, until):
                                yield f
                        break
                info["lines"] += 1
                got = rd.line(line)
                if got is None:
                    info["junk"] += 1
                    continue
                for f in got:
                    info["flows"] += 1
                    if _in_time(f, since, until):
                        yield f
            for k, v in rd.formats.items():
                info["formats"][k] = info["formats"].get(k, 0) + v
        finally:
            if path != "-":
                raw.close()


def _in_time(f, since, until):
    if f.t is None:
        return True
    return (since is None or f.t >= since) and (until is None or f.t < until)


def _starts_document(st):
    """True for the first line of a pretty-printed JSON document (Azure blobs)."""
    if st in ("{", "["):
        return True
    if not st.startswith(("{", "[")):
        return False
    try:
        json.loads(st)
        return False
    except ValueError:
        return True


def _whole_doc(text, info):
    try:
        doc = json.loads(text)
    except ValueError:
        info["junk"] += 1
        return
    docs = doc if isinstance(doc, list) else [doc]
    for d in docs:
        info["lines"] += 1
        for f in json_flows(d):
            info["formats"][f.fmt] = info["formats"].get(f.fmt, 0) + 1
            yield f
