# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Access log parsing: nginx/Apache combined and common, Traefik CLF and JSON."""

import glob
import gzip
import io
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

FORMATS = ("combined", "common", "traefik-clf", "traefik-json")

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

# A quoted field; nginx escapes '"' as \x22, Apache as \".
_Q = r'"((?:[^"\\]|\\.)*)"'
CLF_RE = re.compile(
    r'^(\S+) \S+ (\S+|"[^"]*") \[([^\]]+)\] ' + _Q + r' (\d{3}|-) (\d+|-)(.*)$')
COMBINED_TAIL_RE = re.compile(r'^ ' + _Q + r' ' + _Q + r'(.*)$')
# Traefik CLF appends: <request count> "<router>" "<backend url>" <duration>ms
TRAEFIK_TAIL_RE = re.compile(r'^ (\d+) "[^"]*" "[^"]*" (\d+)ms\s*$')
CLF_TIME_RE = re.compile(
    r'^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-])(\d{2})(\d{2}))?$')
ISO_RE = re.compile(
    r'^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$')
RELATIVE_RE = re.compile(r'^(\d+)\s*([mhdw])$')


class Record:
    """One parsed request."""

    __slots__ = ("ip", "ts", "method", "path", "status", "size", "referer",
                 "ua", "host", "duration")

    def __init__(self, ip, ts, method, path, status, size, referer="", ua="",
                 host="", duration=None):
        self.ip = ip
        self.ts = ts              # timezone-aware datetime, offset as logged
        self.method = method
        self.path = path
        self.status = status      # int, 0 when the log has "-"
        self.size = size          # int bytes
        self.referer = referer
        self.ua = ua
        self.host = host
        self.duration = duration  # seconds (float) or None

    def __repr__(self):
        return "Record(%s %s %s %s %d)" % (self.ip, self.ts.isoformat(), self.method,
                                           self.path, self.status)


class ParseStats:
    def __init__(self):
        self.lines = 0
        self.parsed = 0
        self.junk = 0
        self.filtered = 0
        self.files = []   # dicts: name, format, lines, parsed, junk

    def as_dict(self):
        return {"lines": self.lines, "parsed": self.parsed, "junk": self.junk,
                "filtered_by_time": self.filtered, "files": self.files}


def _unescape(s):
    if "\\" not in s:
        return s
    s = s.replace("\\x22", '"').replace('\\"', '"')
    return s.replace("\\\\", "\\")


def parse_clf_time(s):
    m = CLF_TIME_RE.match(s.strip())
    if not m:
        return None
    day, mon, year, hh, mm, ss, sign, oh, om = m.groups()
    month = MONTHS.get(mon.capitalize())
    if not month:
        return None
    tz = timezone.utc
    if sign:
        delta = timedelta(hours=int(oh), minutes=int(om))
        tz = timezone(delta if sign == "+" else -delta)
    try:
        return datetime(int(year), month, int(day), int(hh), int(mm), int(ss), tzinfo=tz)
    except ValueError:
        return None


def parse_iso_time(s, default_tz=timezone.utc):
    m = ISO_RE.match(s.strip())
    if not m:
        return None
    year, mon, day, hh, mm, ss, frac, tzs = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    tz = default_tz
    if tzs == "Z":
        tz = timezone.utc
    elif tzs:
        tzs = tzs.replace(":", "")
        delta = timedelta(hours=int(tzs[1:3]), minutes=int(tzs[3:5]))
        tz = timezone(delta if tzs[0] == "+" else -delta)
    try:
        return datetime(int(year), int(mon), int(day), int(hh), int(mm), int(ss), micro, tzinfo=tz)
    except ValueError:
        return None


def _split_request(req):
    parts = req.split(" ")
    if len(parts) == 3 and parts[0].isalpha() and parts[0].isupper():
        return parts[0], parts[1]
    if len(parts) == 2 and parts[0].isalpha() and parts[0].isupper():
        return parts[0], parts[1]
    return "-", ""


def _strip_port(addr):
    addr = addr.strip()
    if addr.startswith("["):
        end = addr.find("]")
        return addr[1:end] if end > 0 else addr
    if addr.count(":") == 1:
        return addr.split(":", 1)[0]
    return addr


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def parse_clf_line(line):
    """Return (format, Record) for CLF-family lines, or (None, None)."""
    m = CLF_RE.match(line)
    if not m:
        return None, None
    ip, _user, ts_s, req, status, size, tail = m.groups()
    ts = parse_clf_time(ts_s)
    if ts is None:
        return None, None
    method, path = _split_request(_unescape(req))
    referer = ua = ""
    duration = None
    fmt = "common"
    tail = tail.rstrip("\r\n")
    if tail.strip():
        t = COMBINED_TAIL_RE.match(tail)
        if not t:
            return None, None
        referer, ua, rest = _unescape(t.group(1)), _unescape(t.group(2)), t.group(3)
        fmt = "combined"
        tm = TRAEFIK_TAIL_RE.match(rest)
        if tm:
            fmt = "traefik-clf"
            duration = int(tm.group(2)) / 1000.0
    if referer == "-":
        referer = ""
    if ua == "-":
        ua = ""
    rec = Record(ip, ts, method, path, _int(status), _int(size), referer, ua, "", duration)
    return fmt, rec


def parse_traefik_json(line):
    s = line.strip()
    if not s.startswith("{"):
        return None, None
    try:
        d = json.loads(s)
    except ValueError:
        return None, None
    if not isinstance(d, dict) or not ("ClientHost" in d or "ClientAddr" in d):
        return None, None
    ip = d.get("ClientHost") or _strip_port(str(d.get("ClientAddr", "")))
    ts = None
    for key in ("StartUTC", "StartLocal", "time"):
        if d.get(key):
            ts = parse_iso_time(str(d[key]))
            if ts:
                break
    if ts is None:
        return None, None
    path = str(d.get("RequestPath") or "")
    dur = d.get("Duration")
    duration = dur / 1e9 if isinstance(dur, (int, float)) else None
    status = d.get("DownstreamStatus", d.get("OriginStatus", 0))
    ua = str(d.get("request_User-Agent") or "")
    referer = str(d.get("request_Referer") or "")
    rec = Record(str(ip), ts, str(d.get("RequestMethod") or "-"), path, _int(status),
                 _int(d.get("DownstreamContentSize", 0)), "" if referer == "-" else referer,
                 "" if ua == "-" else ua, str(d.get("RequestHost") or ""), duration)
    return "traefik-json", rec


def parse_line(line):
    """Parse one log line in any supported format. Returns (format, Record)."""
    if line.lstrip().startswith("{"):
        return parse_traefik_json(line)
    return parse_clf_line(line)


def expand_inputs(args):
    """Expand globs (the Windows shell does not), keep '-' for stdin."""
    out = []
    for a in args:
        if a == "-":
            out.append(a)
            continue
        if any(ch in a for ch in "*?["):
            matches = sorted(glob.glob(a))
            if not matches:
                raise FileNotFoundError("no file matches %s" % a)
            out.extend(m for m in matches if os.path.isfile(m))
        else:
            if not os.path.isfile(a):
                raise FileNotFoundError("no such file: %s" % a)
            out.append(a)
    return out


def open_text(path):
    """Open a file or stdin as text, transparently gunzipping."""
    if path == "-":
        raw = sys.stdin.buffer
        if not hasattr(raw, "peek"):
            raw = io.BufferedReader(raw)
        if raw.peek(2)[:2] == b"\x1f\x8b":
            raw = gzip.GzipFile(fileobj=raw, mode="rb")
    else:
        with open(path, "rb") as f:
            gz = f.read(2) == b"\x1f\x8b"
        raw = gzip.open(path, "rb") if gz else open(path, "rb")
    return io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")


def parse_time_arg(value, now=None):
    """Accept ISO dates/times or relative values like 30m, 24h, 7d, 2w."""
    if value is None:
        return None
    now = now or datetime.now(timezone.utc)
    m = RELATIVE_RE.match(value.strip())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n),
                 "d": timedelta(days=n), "w": timedelta(weeks=n)}[unit]
        return now - delta
    v = value.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", v):
        v += "T00:00:00"
    ts = parse_iso_time(v)
    if ts is None:
        raise ValueError("cannot read time %r (use 2026-12-01, 2026-12-01T10:00 or 24h)" % value)
    return ts


def iter_records(paths, fmt="auto", since=None, until=None, stats=None):
    """Yield Records from every input. Junk lines are counted, not raised."""
    stats = stats if stats is not None else ParseStats()
    for path in paths:
        info = {"name": "<stdin>" if path == "-" else path, "format": None,
                "lines": 0, "parsed": 0, "junk": 0}
        seen = {}
        fh = open_text(path)
        try:
            for line in fh:
                if not line.strip():
                    continue
                info["lines"] += 1
                f, rec = parse_line(line)
                if rec is None or (fmt != "auto" and f != fmt):
                    info["junk"] += 1
                    continue
                seen[f] = seen.get(f, 0) + 1
                info["parsed"] += 1
                if (since and rec.ts < since) or (until and rec.ts >= until):
                    stats.filtered += 1
                    continue
                yield rec
        finally:
            if path != "-":
                fh.close()
        if seen:
            info["format"] = max(seen.items(), key=lambda kv: kv[1])[0]
        stats.lines += info["lines"]
        stats.parsed += info["parsed"]
        stats.junk += info["junk"]
        stats.files.append(info)
