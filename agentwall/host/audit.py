# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reader for the Linux audit log (/var/log/audit/audit.log).

One kernel event is several records sharing a serial number:

    type=SYSCALL msg=audit(1797847200.123:4567): arch=c000003e syscall=257 ... ppid=1200 pid=1234
        auid=1000 uid=1000 ... ses=3 comm="cat" exe="/usr/bin/cat" key="agentwall_honey"
    type=CWD msg=audit(1797847200.123:4567): cwd="/root"
    type=PATH msg=audit(1797847200.123:4567): item=0 name="/root/.aws/credentials" ...
    type=EXECVE msg=audit(...): argc=2 a0="cat" a1=2F726F6F742F612062
    type=PROCTITLE msg=audit(...): proctitle=636174002F726F6F74

Values that contain spaces or other special bytes are written as unquoted
hex; long EXECVE arguments are split into a1[0], a1[1]... with a1_len. The
ENRICHED format adds the translated names after a 0x1d byte, and a 'node='
prefix appears with remote logging. 'ausearch -i' output (interpreted
times and names) is read too. Records are grouped into events by node and
serial; an EOE record or the end of the input closes an event.
"""

import gzip
import io
import os
import re
import sys
import time
from datetime import datetime

UNSET = "4294967295"
REC_RE = re.compile(r"^(?:node=(\S+)\s+)?type=(\S+)\s+msg=audit\(([^)]*?):(\d+)\):\s?(.*)$")
FIELD_RE = re.compile(r'([A-Za-z0-9_\[\]]+)=("(?:[^"\\]|\\.)*"|\S*)')
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
HEX_FIELDS = {"name", "cwd", "comm", "exe", "proctitle", "key", "data", "cmd"}
MAX_OPEN = 4000


class Event:
    __slots__ = ("node", "ts", "serial", "types", "fields", "paths", "cwd", "argv", "proctitle", "names")

    def __init__(self, node, ts, serial):
        self.node = node
        self.ts = ts
        self.serial = serial
        self.types = []
        self.fields = {}        # from the SYSCALL record (or the first record with pid=)
        self.paths = []         # PATH names, as logged
        self.cwd = ""
        self.argv = []          # from EXECVE
        self.proctitle = []
        self.names = {}         # enriched or interpreted names: UID, AUID...

    def get(self, k, default=""):
        return self.fields.get(k, default)

    @property
    def key(self):
        return self.fields.get("key", "")

    @property
    def pid(self):
        return self.fields.get("pid", "")

    @property
    def ppid(self):
        return self.fields.get("ppid", "")

    @property
    def uid(self):
        return self.fields.get("uid", "")

    @property
    def auid(self):
        return self.fields.get("auid", "")

    @property
    def ses(self):
        return self.fields.get("ses", "")

    @property
    def comm(self):
        return self.fields.get("comm", "")

    @property
    def exe(self):
        return self.fields.get("exe", "")

    def command(self):
        """argv from EXECVE, else from PROCTITLE."""
        return self.argv or self.proctitle

    def full_paths(self):
        """PATH names made absolute with CWD where they were relative."""
        out = []
        for n in self.paths:
            if not n or n == "(null)":
                continue
            if not n.startswith("/") and self.cwd:
                n = self.cwd.rstrip("/") + "/" + n
            out.append(_norm(n))
        return out

    def user(self, which="uid"):
        """The name when the log has it (ENRICHED, ausearch -i), else the number."""
        v = self.names.get(which.upper()) or self.fields.get(which, "")
        return v


def _norm(p):
    parts = []
    for x in p.split("/"):
        if x in ("", "."):
            continue
        if x == "..":
            if parts:
                parts.pop()
            continue
        parts.append(x)
    return "/" + "/".join(parts)


def _unquote(v):
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1], True
    return v, False


def _hex(v):
    try:
        return bytes.fromhex(v).decode("utf-8", "replace")
    except ValueError:
        return v


def decode(name, raw, arg=False):
    """A field value: quoted text as is, unquoted hex decoded for the fields that use it."""
    v, quoted = _unquote(raw)
    if quoted or v in ("(null)", "?", "(none)"):
        return v
    if (arg or name in HEX_FIELDS) and HEX_RE.match(v) and len(v) % 2 == 0:
        return _hex(v)
    return v


def parse_time(text):
    """'1797847200.123' or the 'ausearch -i' form '12/21/2026 10:00:00.123' (local time)."""
    try:
        return float(text)
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y %H:%M:%S.%f", "%m/%d/%y %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S"):
        try:
            return time.mktime(datetime.strptime(text.strip(), fmt).timetuple()) + \
                (float("0." + text.rsplit(".", 1)[1]) if "." in text else 0.0)
        except ValueError:
            continue
    return None


def parse_line(line):
    """(node, type, ts, serial, fields dict, enriched dict) or None."""
    line = line.rstrip("\r\n")
    enriched = {}
    if "\x1d" in line:
        line, extra = line.split("\x1d", 1)
        for k, v in FIELD_RE.findall(extra):
            enriched[k] = _unquote(v)[0]
    m = REC_RE.match(line)
    if not m:
        return None
    node, rtype, ts_s, serial, rest = m.groups()
    ts = parse_time(ts_s)
    if ts is None:
        return None
    fields = {}
    for k, v in FIELD_RE.findall(rest):
        if k == "msg" and v.startswith("'"):
            continue
        fields[k] = v
    return node or "", rtype, ts, serial, fields, enriched


def _execve_argv(fields):
    try:
        argc = int(fields.get("argc", "0"))
    except ValueError:
        argc = 0
    argv = []
    for i in range(min(argc, 4096)):
        k = "a%d" % i
        if k in fields:
            argv.append(decode(k, fields[k], arg=True))
            continue
        parts = []
        j = 0
        while "%s[%d]" % (k, j) in fields:
            parts.append(decode(k, fields["%s[%d]" % (k, j)], arg=True))
            j += 1
        argv.append("".join(parts))
    return argv


def _add(ev, rtype, fields, enriched):
    ev.types.append(rtype)
    if rtype in ("SYSCALL", "USER_CMD") or (not ev.fields and "pid" in fields):
        for k, v in fields.items():
            ev.fields[k] = decode(k, v)
        for k, v in enriched.items():
            ev.names[k] = v
        if rtype == "SYSCALL" and enriched == {} and not fields.get("uid", "0").isdigit():
            # ausearch -i: names in place of numbers
            ev.names["UID"] = ev.fields.get("uid", "")
            ev.names["AUID"] = ev.fields.get("auid", "")
    elif rtype == "PATH":
        if "name" in fields:
            ev.paths.append(decode("name", fields["name"]))
    elif rtype == "CWD":
        ev.cwd = decode("cwd", fields.get("cwd", ""))
    elif rtype == "EXECVE":
        ev.argv = _execve_argv(fields)
    elif rtype == "PROCTITLE":
        raw = fields.get("proctitle", "")
        v, quoted = _unquote(raw)
        if quoted:
            ev.proctitle = v.split(" ")
        elif HEX_RE.match(v) and len(v) % 2 == 0:
            ev.proctitle = [a for a in bytes.fromhex(v).decode("utf-8", "replace").split("\x00")]
        else:
            ev.proctitle = v.split(" ")


def _open(path):
    if path == "-":
        return io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def iter_lines(paths):
    for p in paths:
        f = _open(p)
        try:
            for line in f:
                yield line
        finally:
            if p != "-":
                f.close()


def events(lines, since=None, until=None, stats=None):
    """Grouped events, roughly in log order."""
    open_ev = {}
    for line in lines:
        r = parse_line(line)
        if r is None:
            if stats is not None and line.strip():
                stats["bad"] = stats.get("bad", 0) + 1
            continue
        node, rtype, ts, serial, fields, enriched = r
        if stats is not None:
            stats["records"] = stats.get("records", 0) + 1
        k = (node, serial, ts)
        if rtype == "EOE":
            ev = open_ev.pop(k, None)
            if ev is not None and _keep(ev, since, until):
                yield ev
            continue
        ev = open_ev.get(k)
        if ev is None:
            ev = open_ev[k] = Event(node, ts, serial)
            if len(open_ev) > MAX_OPEN:
                oldest = next(iter(open_ev))
                old = open_ev.pop(oldest)
                if _keep(old, since, until):
                    yield old
        _add(ev, rtype, fields, enriched)
    for ev in open_ev.values():
        if _keep(ev, since, until):
            yield ev


def _keep(ev, since, until):
    if since is not None and ev.ts < since:
        return False
    if until is not None and ev.ts >= until:
        return False
    return True


def read(paths, since=None, until=None, stats=None):
    return events(iter_lines(paths), since, until, stats)


def default_logs():
    base = "/var/log/audit/audit.log"
    out = [base] if os.path.exists(base) else []
    for i in range(1, 10):
        if os.path.exists("%s.%d" % (base, i)):
            out.append("%s.%d" % (base, i))
    return list(reversed(out))
