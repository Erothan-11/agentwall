# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fast automated enumeration on a shell.

An agent or a script that lands on a shell runs the same first steps as a
person (id, uname -a, cat /etc/passwd, sudo -l, find / -perm -4000, env,
ss -tlnp, curl to the cloud metadata address, a search for keys and .env
files), but it runs them in seconds, at an even pace, and across more
categories than anyone typing by hand. This module groups executed commands
by session, slides a window over each session and scores:

  recon       at least min_commands recon commands in the window
  categories  at least min_categories distinct recon categories
  fast        median gap between commands at or below fast_gap seconds
  regular     gap variation (stdev / mean) below regular_cv
  sensitive   at least sensitive_min distinct commands in the sensitive
              categories (privesc, cloud, secrets, users by default)
  listing     at least dirs_min distinct directories listed

Inputs: auditd EXECVE events (the best source: every exec, with pid, parent,
session and user), shell history files with timestamps (bash HISTTIMEFORMAT
'#<epoch>' lines, zsh extended history) and process accounting (acct v3,
/var/account/pacct or /var/log/account/pacct: names only, one-second
times). Commands that run inside one pipeline (execs less than 50 ms apart)
count once for the timing. Nothing is ever acted on; the findings are
events and a report. Command lines are redacted before they are kept.
"""

import os
import re
import shlex
import statistics
import struct

from . import redact
from .audit import UNSET

WRAPPERS = {"sudo", "doas", "timeout", "nice", "nohup", "ionice", "stdbuf", "xargs", "command", "exec", "busybox",
            "time", "strace", "script", "setsid", "chroot", "runuser", "su"}
LISTERS = {"ls", "dir", "tree", "find"}
OPT_WITH_ARG = {"sudo": {"-u", "-g", "-p", "-C", "-h", "-U", "-D", "-r", "-t"}, "doas": {"-u", "-C"},
                "timeout": {"-s", "-k", "--signal", "--kill-after"}, "nice": {"-n"}, "ionice": {"-c", "-n"},
                "stdbuf": {"-i", "-o", "-e"}, "xargs": {"-I", "-n", "-P", "-d", "-L", "-s", "-a", "-E"},
                "strace": {"-o", "-e", "-p", "-s"}, "runuser": {"-u", "-g"}, "chroot": set()}
PIPELINE_GAP = 0.05


class Exec:
    __slots__ = ("ts", "pid", "ppid", "uid", "auid", "ses", "comm", "exe", "argv", "cwd", "tty", "node", "source",
                 "user", "group")

    def __init__(self, ts, argv, source, pid="", ppid="", uid="", auid="", ses="", comm="", exe="", cwd="",
                 tty="", node="", user="", group=None):
        self.ts = float(ts)
        self.argv = [str(a) for a in argv]
        self.source = source
        self.pid, self.ppid, self.uid, self.auid, self.ses = str(pid), str(ppid), str(uid), str(auid), str(ses)
        self.comm, self.exe, self.cwd, self.tty, self.node = comm, exe, cwd, tty, node
        self.user = user or str(uid)
        self.group = group

    @property
    def base(self):
        a0 = self.argv[0] if self.argv else (self.comm or "")
        return os.path.basename(a0.replace("\\", "/"))


# --- inputs ----------------------------------------------------------------

def from_audit(events):
    out = []
    for ev in events:
        if "EXECVE" not in ev.types:
            continue
        argv = ev.command() or [ev.comm]
        out.append(Exec(ev.ts, argv, "auditd", ev.pid, ev.ppid, ev.uid, ev.auid, ev.ses, ev.comm, ev.exe, ev.cwd,
                        ev.get("tty"), ev.node, user=ev.user("uid")))
    return out


HIST_TS = re.compile(r"^#(\d{9,11})\s*$")
ZSH_TS = re.compile(r"^: (\d{9,11}):\d+;(.*)$")


def from_history(path, stats=None):
    """Commands of a bash (with HISTTIMEFORMAT) or zsh extended history; [] without timestamps."""
    out = []
    ts = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = HIST_TS.match(line)
            if m:
                ts = int(m.group(1))
                continue
            m = ZSH_TS.match(line)
            if m:
                ts, line = int(m.group(1)), m.group(2)
            if ts is None or not line.strip():
                continue
            for part in re.split(r"\s*(?:&&|\|\||;|\|)\s*", line):
                try:
                    argv = shlex.split(part, comments=False)
                except ValueError:
                    argv = part.split()
                if argv:
                    out.append(Exec(ts, argv, "history", group=("history", path)))
            ts = None
    if not out and stats is not None:
        stats.setdefault("notes", []).append("%s: no timestamps (bash needs HISTTIMEFORMAT); skipped" % path)
    return out


ACCT_V3 = struct.Struct("<BBHIIIIIIf8H16s")


def from_pacct(path, stats=None):
    """acct v3 records (Linux process accounting): command name, pid, ppid, uid, start second."""
    out = []
    with open(path, "rb") as f:
        data = f.read()
    n = ACCT_V3.size
    bad = 0
    for i in range(0, len(data) - n + 1, n):
        rec = ACCT_V3.unpack_from(data, i)
        flag, version, tty, exitcode, uid, gid, pid, ppid, btime = rec[:9]
        if version & 0x7f != 3:
            bad += 1
            continue
        comm = rec[-1].split(b"\0", 1)[0].decode("utf-8", "replace")
        out.append(Exec(btime, [comm], "pacct", pid, ppid, uid, comm=comm))
    if bad and stats is not None:
        stats.setdefault("notes", []).append("%s: %d records not in acct v3 format" % (path, bad))
    return out


# --- classification -------------------------------------------------------

def _unwrap(argv):
    """The command a wrapper runs (sudo -u x cmd -> cmd), keeping 'sudo -l' itself."""
    a = list(argv)
    for _ in range(4):
        if not a:
            return a
        base = os.path.basename(a[0])
        if base == "env":
            rest = [x for x in a[1:] if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", x) and not x.startswith("-")]
            if not rest:
                return a
            a = a[a.index(rest[0]):]
            continue
        if base not in WRAPPERS:
            return a
        if base in ("sudo", "doas") and any(x in ("-l", "-ll", "--list") for x in a[1:3]):
            return a
        if base == "su":
            return []
        i = 1
        while i < len(a) and a[i].startswith("-"):
            i += 2 if a[i] in OPT_WITH_ARG.get(base, ()) else 1
        if base == "timeout" and i < len(a):
            i += 1
        a = a[i:]
    return a


def classify(argv, sigs):
    """(category, line) for a recon command, or (None, line)."""
    inner = _unwrap(argv)
    line = " ".join(argv)
    for _name, cat, rx in sigs.recon_patterns:
        if rx.search(line):
            return cat, line
    if not inner:
        return None, line
    base = os.path.basename(inner[0])
    if base in sigs.shells:
        return None, line
    if base == "env" and len(inner) > 1:
        return None, line
    if base in ("cat", "less", "more", "head", "tail", "grep", "curl", "wget"):
        return None, line
    cat = sigs.recon.get(base)
    return cat, line


def listed_dirs(e):
    if e.base not in LISTERS:
        return []
    inner = _unwrap(e.argv)
    args = [a for a in inner[1:] if not a.startswith("-")]
    if e.base == "find":
        args = args[:1]
    return args or [e.cwd or "."]


# --- grouping and scoring --------------------------------------------------

def _group_keys(execs, sigs):
    by_pid = {}
    for e in execs:
        if e.pid:
            by_pid[(e.node, e.pid)] = e
    for e in execs:
        if e.group is not None:
            continue
        if e.source == "auditd" and e.ses and e.ses != UNSET:
            e.group = ("ses", e.node, e.ses, e.auid)
            continue
        anc = e.ppid
        for _ in range(4):
            p = by_pid.get((e.node, anc))
            if p is None or p.base not in sigs.shells or not p.ppid:
                break
            anc = p.ppid
        e.group = ("ppid", e.node, e.uid, anc)


def _timing(ts):
    starts = []
    for t in ts:
        if not starts or t - starts[-1] > PIPELINE_GAP:
            starts.append(t)
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    return starts, gaps


def score_window(items, cfg, sigs):
    """items: [(exec, category, line)] in time order. Returns (score, signals, details)."""
    t = cfg.recon
    w = cfg.recon_w
    n = len(items)
    if n < t["min_commands"]:
        return 0, [], {}
    cats = {}
    for _e, c, _l in items:
        cats[c] = cats.get(c, 0) + 1
    _starts, gaps = _timing([e.ts for e, _c, _l in items])
    sensitive = {l for _e, c, l in items if c in sigs.sensitive}
    dirs = set()
    for e, _c, _l in items:
        dirs.update(listed_dirs(e))
    signals = []
    mc = t["min_commands"]
    signals.append(("recon", round(w["recon"] * min(1.0, 0.5 + 0.5 * (n - mc) / max(1.0, mc))),
                    "%d recon commands" % n))
    if len(cats) >= t["min_categories"]:
        full = len(cats) >= t["min_categories"] + 2
        signals.append(("categories", round(w["categories"] * (1.0 if full else 0.6)),
                        "%d categories: %s" % (len(cats), ", ".join(sorted(cats)))))
    med = statistics.median(gaps) if gaps else None
    cv = None
    if len(gaps) >= 2:
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean > 0 else 0.0
    if med is not None and len(gaps) >= t["min_gaps"] and med <= t["fast_gap"]:
        signals.append(("fast", w["fast"], "median gap %.2fs" % med))
    if cv is not None and len(gaps) >= t["min_gaps"] and cv < t["regular_cv"]:
        signals.append(("regular", w["regular"], "gap variation %.2f" % cv))
    if len(sensitive) >= t["sensitive_min"]:
        signals.append(("sensitive", w["sensitive"], "%d sensitive commands" % len(sensitive)))
    if len(dirs) >= t["dirs_min"]:
        signals.append(("listing", w["listing"], "%d directories listed" % len(dirs)))
    score = min(100, int(sum(s[1] for s in signals)))
    details = {"commands": n, "categories": cats, "median_gap": None if med is None else round(med, 3),
               "gap_cv": None if cv is None else round(cv, 3), "gaps": len(gaps), "sensitive": len(sensitive),
               "dirs": len(dirs)}
    return score, signals, details


def analyse(execs, cfg, sigs):
    """Findings, one per session with a burst, best window first."""
    _group_keys(execs, sigs)
    groups = {}
    for e in execs:
        if e.user in cfg.recon_allow_users or e.uid in cfg.recon_allow_users or \
                (e.auid and e.auid in cfg.recon_allow_auids):
            continue
        groups.setdefault(e.group, []).append(e)
    by_pid = {(e.node, e.pid): e for e in execs if e.pid}
    findings = []
    win = cfg.recon["window"]
    for key, evs in groups.items():
        evs.sort(key=lambda e: e.ts)
        items = []
        for e in evs:
            if e.source == "auditd" and (e.base in WRAPPERS or e.base == "env") and _unwrap(e.argv) != e.argv:
                continue        # the wrapped command has its own EXECVE record
            cat, line = classify(e.argv, sigs)
            if cat:
                items.append((e, cat, line))
        if len(items) < cfg.recon["min_commands"]:
            continue
        best = None
        i = 0
        for j in range(len(items)):
            while items[j][0].ts - items[i][0].ts > win:
                i += 1
            if j - i + 1 < cfg.recon["min_commands"]:
                continue
            sc, sig, det = score_window(items[i:j + 1], cfg, sigs)
            if best is None or sc > best[0] or (sc == best[0] and j - i > best[2] - best[1]):
                best = (sc, i, j, sig, det)
        if best is None or best[0] < cfg.alert // 2:
            continue
        sc, i, j, sig, det = best
        window = items[i:j + 1]
        first = window[0][0]
        parent = by_pid.get((first.node, first.ppid))
        # the user who ran most of the burst: a login session starts with root's MOTD scripts
        counts = {}
        for e, _c, _l in window:
            counts[(e.user, e.uid)] = counts.get((e.user, e.uid), 0) + 1
        main_user, main_uid = max(counts, key=lambda k: (counts[k], k == (first.user, first.uid)))
        others = sorted(set(str(u) for u, _uid in counts if u != main_user and u is not None))
        findings.append({
            "kind": "enum", "type": "host-enum", "score": sc, "level": cfg.level(sc),
            "key": "%s:%s" % (key[0], ":".join(str(x) for x in key[1:] if x)),
            "source": first.source, "user": main_user, "uid": main_uid, "other_users": others or None,
            "auid": first.auid, "ses": first.ses,
            "tty": first.tty, "node": first.node, "ppid": first.ppid,
            "parent": {"comm": parent.comm, "exe": parent.exe} if parent else None,
            "first": first.ts, "last": window[-1][0].ts, "signals": [{"name": n, "points": p, "detail": d}
                                                                     for n, p, d in sig],
            "details": det,
            "commands": [{"t": round(e.ts - first.ts, 3), "category": c, "command": redact.argv(e.argv, 200)}
                         for e, c, _l in window[:25]],
            "more_commands": max(0, len(window) - 25),
        })
    findings.sort(key=lambda f: (-f["score"], f["first"]))
    return findings
