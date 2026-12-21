# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Scheduled tasks found inside file backups: crontabs, cron directories,
anacron, systemd timers and at jobs.

Nothing is run. Each task becomes a record with a stable id (file, user,
schedule and command), so the next backup can say which tasks are new.
Commands are kept with obvious secrets masked (-pPASSWORD, password=,
token=, Authorization headers) and cut to 300 characters.
"""

import hashlib
import re

from .config import GlobSet

CRONTAB_SYSTEM = GlobSet(["etc/crontab", "etc/cron.d/*", "etc/anacrontab"])
CRONTAB_USER = GlobSet(["var/spool/cron/crontabs/*", "var/spool/cron/*", "var/spool/cron/tabs/*"])
CRON_DIRS = GlobSet(["etc/cron.hourly/*", "etc/cron.daily/*", "etc/cron.weekly/*", "etc/cron.monthly/*"])
TIMERS = GlobSet(["etc/systemd/system/*.timer", "etc/systemd/system/**/*.timer", "lib/systemd/system/*.timer",
                  "usr/lib/systemd/system/*.timer", "**/.config/systemd/user/*.timer"])
UNITS = GlobSet(["etc/systemd/system/*.service", "etc/systemd/system/**/*.service",
                 "**/.config/systemd/user/*.service"])
AT_JOBS = GlobSet(["var/spool/cron/atjobs/*", "var/spool/at/*", "var/spool/atjobs/*"])
ALL = (CRONTAB_SYSTEM, CRONTAB_USER, CRON_DIRS, TIMERS, UNITS, AT_JOBS)

ENV_RE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=")
SPECIAL = ("@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly")
SECRET_RES = [
    (re.compile(r"(\s-p)(?!\s)\S+"), r"\1***"),
    (re.compile(r"((?:--)?(?:password|passwd|pass|pwd|token|secret|api[_-]?key|key)\s*[=:]\s*)\S+", re.I), r"\1***"),
    (re.compile(r"(Authorization:\s*\w+\s+)\S+", re.I), r"\1***"),
    (re.compile(r"(://[^/\s:@]+:)[^@\s]+@"), r"\1***@"),
]


def wanted(path):
    """Is this file kept in memory for parsing (it is small anyway)?"""
    return any(g.match(path) for g in ALL)


def redact(cmd, n=300):
    for rx, rep in SECRET_RES:
        cmd = rx.sub(rep, cmd)
    cmd = cmd.strip()
    return cmd if len(cmd) <= n else cmd[:n] + "..."


def _id(*parts):
    return hashlib.sha256("\0".join(str(p) for p in parts).encode("utf-8", "replace")).hexdigest()[:16]


class Task:
    __slots__ = ("kind", "file", "user", "when", "command", "raw", "id")

    def __init__(self, kind, file, user, when, command, raw=None):
        self.kind = kind
        self.file = file
        self.user = user
        self.when = when
        self.raw = raw if raw is not None else command
        self.command = redact(command)
        self.id = _id(kind, file, user, when, self.raw)

    def as_dict(self):
        return {"kind": self.kind, "file": self.file, "user": self.user, "when": self.when,
                "command": self.command, "id": self.id}


def _crontab(path, text, system, kind="cron"):
    out = []
    user = None if system else path.rsplit("/", 1)[-1]
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ENV_RE.match(s):
            continue
        parts = s.split()
        if parts[0].lower() in SPECIAL:
            when, rest = parts[0], parts[1:]
        elif path.endswith("anacrontab"):
            if len(parts) < 4:
                continue
            when, rest = " ".join(parts[:3]), parts[3:]
            out.append(Task("anacron", path, "root", when, " ".join(rest), s))
            continue
        else:
            if len(parts) < 6:
                continue
            when, rest = " ".join(parts[:5]), parts[5:]
        u = user
        if system:
            if not rest:
                continue
            u, rest = rest[0], rest[1:]
        if not rest:
            continue
        out.append(Task(kind, path, u, when, " ".join(rest), s))
    return out


def _timer(path, text):
    when = []
    unit = path.rsplit("/", 1)[-1][:-len(".timer")] + ".service"
    for line in text.splitlines():
        s = line.strip()
        k, _, v = s.partition("=")
        k = k.strip()
        if k in ("OnCalendar", "OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnUnitInactiveSec", "OnActiveSec"):
            when.append("%s=%s" % (k, v.strip()))
        elif k == "Unit":
            unit = v.strip()
    return Task("systemd-timer", path, "", " ".join(when) or "?", "unit " + unit, text)


def _service(path, text):
    cmds = []
    user = "root"
    for line in text.splitlines():
        s = line.strip()
        k, _, v = s.partition("=")
        k = k.strip()
        if k in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop"):
            cmds.append(v.strip())
        elif k == "User":
            user = v.strip()
    if not cmds:
        return None
    return Task("systemd-service", path, user, "", " ; ".join(cmds), text)


def _at(path, text):
    # An at job is a shell script: environment set-up, 'cd', then the commands.
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith("#")]
    body = []
    marker = False
    for l in lines:
        if l.startswith("cd ") and "||" in l:
            marker = True
            continue
        if marker:
            body.append(l.strip())
    if not body:
        body = [l.strip() for l in lines if not ENV_RE.match(l) and not l.startswith("export ")][-5:]
    m = re.search(r"#\s*atrun uid=(\d+)", text)
    return Task("at", path, "uid %s" % m.group(1) if m else "", "once", " ; ".join(body), text)


def parse(path, data):
    """[Task] of one kept file."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    if CRONTAB_SYSTEM.match(path):
        return _crontab(path, text, True)
    if AT_JOBS.match(path):
        if path.rsplit("/", 1)[-1].startswith("."):
            return []
        return [_at(path, text)]
    if CRONTAB_USER.match(path):
        return _crontab(path, text, False)
    if CRON_DIRS.match(path):
        name = path.rsplit("/", 1)[-1]
        if name.startswith(".") or name == "0anacron":
            return []
        period = path.rsplit("/", 2)[-2][len("cron."):]
        body = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        return [Task("cron-script", path, "root", period, " ; ".join(body)[:2000], text)]
    if TIMERS.match(path):
        return [_timer(path, text)]
    if UNITS.match(path):
        t = _service(path, text)
        return [t] if t else []
    return []


def wp_args_hash(ev):
    return _id("wp-cron-args", ev.args_text, ev.objects)


def wp_task_id(ev):
    return _id("wp-cron", ev.site, ev.hook, ev.schedule, wp_args_hash(ev))
