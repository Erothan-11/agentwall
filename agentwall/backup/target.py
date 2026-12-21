# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'backup check-target': can whoever runs here destroy the backups, and are
they still coming in?

Read-only. Nothing is created, renamed or deleted, not even a test file:

  - writability with os.access() on the directory and on each backup;
  - the immutable (i) and append-only (a) attributes, read with 'lsattr'
    on Linux when it is installed (the command is injectable for tests);
  - the mount holding the target, from /proc/self/mounts: read-only or
    not, and whether it is a snapshotting file system (zfs, btrfs);
  - retention per series (a backup name without its date): age of the
    newest copy, gaps between copies, sudden size drops, empty files.
"""

import fnmatch
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

from .analysis import Finding
from .manifest import series

NAME_TIME_RE = re.compile(r"(?<!\d)(\d{4})[-_.]?(\d{2})[-_.]?(\d{2})"
                          r"(?:[T_.-]?(\d{2})[:_.-]?(\d{2})(?:[:_.-]?(\d{2}))?)?(?!\d)")
SNAPSHOT_FS = ("zfs", "btrfs", "bcachefs", "nilfs2")


def name_time(name):
    """Seconds since the epoch from a date in a file name (UTC), or None."""
    for m in NAME_TIME_RE.finditer(name):
        y, mo, d, h, mi, s = m.groups()
        try:
            dt = datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(s or 0), tzinfo=timezone.utc)
        except ValueError:
            continue
        if 2000 <= dt.year <= 2100:
            return dt.timestamp()
    return None


def parse_lsattr(text):
    """{path: set of attribute letters} from 'lsattr' output."""
    out = {}
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line.strip() or line.startswith("lsattr:"):
            continue
        flags, _, path = line.partition(" ")
        if not path or not re.match(r"^[A-Za-z-]+$", flags):
            continue
        out[path.strip()] = {c for c in flags if c != "-"}
    return out


def run_lsattr(paths, runner=None):
    """lsattr -d on paths; None when not available (not Linux, not installed, or it fails)."""
    if runner is not None:
        return runner(paths)
    if not sys.platform.startswith("linux") or not shutil.which("lsattr") or not paths:
        return None
    out = {}
    for i in range(0, len(paths), 200):
        try:
            p = subprocess.run(["lsattr", "-d", "--"] + paths[i:i + 200], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return None
        out.update(parse_lsattr(p.stdout))
    return out


def find_mount(path, mounts_file="/proc/self/mounts"):
    """(mount point, fs type, options) of the mount holding path, or None."""
    try:
        with open(mounts_file, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    best = None
    ap = os.path.abspath(path)
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        mp = parts[1].replace("\\040", " ")
        if ap == mp or ap.startswith(mp.rstrip("/") + "/") or mp == "/":
            if best is None or len(mp) > len(best[0]):
                best = (mp, parts[2], parts[3].split(","))
    return best


def list_backups(top, patterns, recursive=False):
    out = []
    if os.path.isfile(top):
        return [top]
    for root, dirs, files in os.walk(top, followlinks=False):
        dirs.sort()
        for n in sorted(files):
            if any(fnmatch.fnmatch(n.lower(), p.lower()) for p in patterns):
                out.append(os.path.join(root, n))
        if not recursive:
            break
    return out


def check(top, cfg, now=None, lsattr=None, mounts_file="/proc/self/mounts", access=os.access):
    """(findings, report dict)."""
    now = now or time.time()
    if not os.path.exists(top):
        raise ValueError("%s does not exist" % top)
    out = []
    rep = {"target": os.path.abspath(top), "checked_at": int(now), "user": _user()}
    is_dir = os.path.isdir(top)
    files = list_backups(top, cfg.pattern, cfg.recursive)
    rep["files"] = len(files)

    # writability
    dir_w = access(top, os.W_OK) if is_dir else access(os.path.dirname(os.path.abspath(top)) or ".", os.W_OK)
    writable = [f for f in files if access(f, os.W_OK)]
    rep["directory_writable"] = bool(dir_w)
    rep["files_writable"] = len(writable)

    # attributes
    attrs = run_lsattr([top] + files, lsattr)
    rep["lsattr"] = attrs is not None
    immutable = append_only = 0
    if attrs is not None:
        immutable = sum(1 for f in files if "i" in attrs.get(f, ()))
        append_only = sum(1 for f in files if "a" in attrs.get(f, ()))
        rep["directory_attributes"] = sorted(attrs.get(top, ()))
    rep["immutable"] = immutable
    rep["append_only"] = append_only
    dir_protected = attrs is not None and bool({"i", "a"} & set(attrs.get(top, ())))

    mount = find_mount(top, mounts_file)
    ro = False
    if mount:
        ro = "ro" in mount[2]
        rep["mount"] = {"point": mount[0], "type": mount[1], "read_only": ro}

    if ro:
        pass
    elif dir_w and not dir_protected:
        out.append(Finding("medium", "backup-target", "target-writable",
                           "this user (%s) can delete or replace the backups here: a compromised job or agent "
                           "running as it can wipe every copy; prefer a pull-only host, append-only repository, "
                           "object lock or snapshots (docs/backup.md)" % rep["user"], path=rep["target"]))
    unprotected = [f for f in writable if not (attrs and {"i", "a"} & set(attrs.get(f, ())))]
    if unprotected and not ro:
        out.append(Finding("medium" if dir_w else "low", "backup-target", "files-writable",
                           "%d of %d backup file(s) can be modified by this user" % (len(unprotected), len(files)),
                           path=rep["target"], count=len(unprotected), examples=[os.path.basename(f) for f in
                                                                                 unprotected[:10]]))
    if mount and mount[1] in SNAPSHOT_FS:
        out.append(Finding("info", "backup-target", "snapshot-fs", "on %s (%s): read-only snapshots are available "
                           "(docs/backup.md)" % (mount[0], mount[1]), path=rep["target"]))

    # retention
    rep["series"] = {}
    groups = {}
    for f in files:
        try:
            st = os.stat(f)
        except OSError:
            continue
        t = name_time(os.path.basename(f)) or st.st_mtime
        groups.setdefault(series(os.path.basename(f)), []).append((t, st.st_size, f))
    if not files:
        out.append(Finding("high", "backup-stale", "no-backups", "no backup files matching %s" %
                           " ".join(cfg.pattern[:6]) + (" ..." if len(cfg.pattern) > 6 else ""), path=rep["target"]))
    for name, items in sorted(groups.items()):
        items.sort()
        newest_t, newest_size, newest_f = items[-1]
        age = now - newest_t
        info = {"copies": len(items), "newest": os.path.basename(newest_f), "age_hours": round(age / 3600, 1),
                "newest_size": newest_size}
        rep["series"][name] = info
        if age > cfg.max_age:
            out.append(Finding("high", "backup-stale", "stale", "newest copy is %.1f hours old (max_age %.1f h)"
                               % (age / 3600, cfg.max_age / 3600), name, os.path.basename(newest_f)))
        empty = [os.path.basename(f) for _t, s, f in items if s == 0]
        if empty:
            out.append(Finding("high", "backup-stale", "empty", "%d empty backup file(s)" % len(empty), name,
                               empty[-1], len(empty), empty[-10:]))
        if len(items) >= 3:
            gaps = [b[0] - a[0] for a, b in zip(items, items[1:])]
            usual = statistics.median(gaps)
            info["interval_hours"] = round(usual / 3600, 1)
            if usual > 0:
                big = [(items[i][2], items[i + 1][2], g) for i, g in enumerate(gaps) if g > cfg.gap_factor * usual]
                if big:
                    a, b, g = big[-1]
                    out.append(Finding("medium", "backup-stale", "gap", "%d gap(s) longer than %.0fx the usual "
                                       "%.1f h; last between %s and %s (%.1f h)" % (
                                           len(big), cfg.gap_factor, usual / 3600, os.path.basename(a),
                                           os.path.basename(b), g / 3600), name, os.path.basename(b), len(big)))
        if len(items) >= 2 and newest_size > 0:
            prev = [s for _t, s, _f in items[-1 - cfg.history:-1] if s > 0]
            if prev:
                base = statistics.median(prev)
                info["usual_size"] = int(base)
                if newest_size < cfg.drop_ratio * base:
                    out.append(Finding("high", "backup-stale", "size-drop", "newest copy is %d bytes, %d%% of the "
                                       "usual %d (data wiped or encrypted before the backup, or a broken job)" % (
                                           newest_size, int(100 * newest_size / base), int(base)),
                                       name, os.path.basename(newest_f)))
    return out, rep


def _user():
    try:
        import getpass
        u = getpass.getuser()
    except Exception:
        u = "?"
    if hasattr(os, "geteuid"):
        return "%s, uid %d" % (u, os.geteuid())
    return u
