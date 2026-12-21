# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a backup without extracting it: directories, tar (plain, gzip, xz,
bzip2), zip and SQL dumps (plain, gzip, xz, bzip2), or a tar or SQL stream
on stdin.

Every regular file is hashed with SHA-256 as it streams past; nothing is
written to disk and no member is ever extracted, so a hostile archive
cannot write anywhere. On top of that:

  - names are normalised ('\\' to '/', './' dropped); absolute names and
    '..' components are reported, never resolved;
  - symbolic links are recorded with their target and never followed
    (directories are walked with lstat and followlinks=False);
  - zip members whose declared size is more than max_ratio times their
    compressed size are not decompressed (zip bomb), and every read is
    bounded by max_file_bytes per file and max_total_bytes per source,
    whatever the headers claim;
  - SQL dumps inside an archive are parsed while they are hashed (gzip,
    xz and bzip2 are decompressed in memory, a chunk at a time).
"""

import bz2
import gzip
import hashlib
import io
import lzma
import os
import posixpath
import re
import stat
import sys
import tarfile
import zipfile
import zlib

from . import schedules, sqldump

CHUNK = 1024 * 1024
SQL_RE = re.compile(r"\.(?:sql|mysql|pgsql)(?:\.(gz|xz|bz2))?$", re.I)
TAR_RE = re.compile(r"\.(?:tar|tar\.gz|tgz|tar\.xz|txz|tar\.bz2|tbz2?|tar\.lzma)$", re.I)
UNSUPPORTED_RE = re.compile(r"\.(?:zst|tzst|7z|rar|lz4|br)$", re.I)


class LimitExceeded(Exception):
    def __init__(self, what):
        super().__init__(what)
        self.what = what


RATIO_FLOOR = 64 * 1024 * 1024


class Budget:
    """Bytes and entries read from one source. With ref (the stream of the
    compressed archive), decompressed bytes may not outgrow it by more than
    max_ratio once past 64 MiB."""

    def __init__(self, limits, ref=None):
        self.limits = limits
        self.total = 0
        self.entries = 0
        self.ref = ref

    def add(self, n):
        self.total += n
        if self.total > self.limits.max_total_bytes:
            raise LimitExceeded("total")
        if self.ref is not None and self.total > RATIO_FLOOR and \
                self.total > self.limits.max_ratio * max(self.ref.n, 1):
            raise LimitExceeded("ratio")


class _RatioTee(io.RawIOBase):
    """Decompressed side of a compressed file: bounded by max_ratio times the compressed bytes."""

    def __init__(self, f, ref, max_ratio, cap):
        self.f = f
        self.ref = ref
        self.max_ratio = max_ratio
        self.cap = cap
        self.n = 0

    def readable(self):
        return True

    def readinto(self, b):
        data = self.f.read(len(b))
        if not data:
            return 0
        k = len(data)
        self.n += k
        if self.n > self.cap or (self.n > RATIO_FLOOR and self.n > self.max_ratio * max(self.ref.n, 1)):
            raise LimitExceeded("file-ratio")
        b[:k] = data
        return k


class _Tee(io.RawIOBase):
    """A raw stream that hashes and counts what is read through it."""

    def __init__(self, f, hasher=None, cap=None, budget=None):
        self.f = f
        self.h = hasher
        self.cap = cap
        self.budget = budget
        self.n = 0

    def readable(self):
        return True

    def readinto(self, b):
        data = self.f.read(len(b))
        if not data:
            return 0
        k = len(data)
        self.n += k
        if self.cap is not None and self.n > self.cap:
            raise LimitExceeded("file")
        if self.budget is not None:
            self.budget.add(k)
        if self.h is not None:
            self.h.update(data)
        b[:k] = data
        return k

    def drain(self):
        while True:
            data = self.f.read(CHUNK)
            if not data:
                return
            self.n += len(data)
            if self.cap is not None and self.n > self.cap:
                raise LimitExceeded("file")
            if self.budget is not None:
                self.budget.add(len(data))
            if self.h is not None:
                self.h.update(data)


def safe_name(name):
    """(normalised path, [problems]) for a name from an archive."""
    n = name.replace("\\", "/")
    problems = []
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        problems.append("absolute name")
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if ".." in parts:
        problems.append("'..' in the name")
    if any(ord(c) < 32 for c in n):
        problems.append("control character in the name")
    return "/".join(parts), problems


def link_escapes(path, target):
    """Does a symbolic link point outside the backup root?"""
    if target.startswith("/") or re.match(r"^[A-Za-z]:", target):
        return True
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(path), target.replace("\\", "/")))
    return joined == ".." or joined.startswith("../")


class Entry:
    __slots__ = ("type", "size", "mode", "mtime", "sha256", "link")

    def __init__(self, etype, size=0, mode=0, mtime=0, sha256=None, link=None):
        self.type = etype
        self.size = size
        self.mode = mode
        self.mtime = mtime
        self.sha256 = sha256
        self.link = link

    def as_list(self):
        return [self.type, self.size, self.mode, self.mtime, self.sha256, self.link]

    @classmethod
    def from_list(cls, v):
        return cls(v[0], v[1], v[2], v[3], v[4], v[5] if len(v) > 5 else None)


class Problem:
    __slots__ = ("severity", "kind", "path", "message")

    def __init__(self, severity, kind, path, message):
        self.severity = severity
        self.kind = kind
        self.path = path
        self.message = message


class SourceScan:
    def __init__(self, label, path, kind):
        self.label = label
        self.path = path
        self.kind = kind
        self.size = None
        self.sha256 = None
        self.entries = {}
        self.problems = []
        self.hits = {}            # path -> [(pattern, severity)]
        self.magic = {}           # path -> executable format
        self.kept = {}            # path -> bytes, scheduled task files
        self.dumps = []           # [(path, sqldump.Dump)]
        self.strip = ""
        self.complete = True

    def problem(self, severity, kind, path, message):
        if len(self.problems) < 5000:
            self.problems.append(Problem(severity, kind, path, message))

    def apply_strip(self, strip):
        """Drop leading directories: 'auto' drops one top directory shared by every entry."""
        if not self.entries or self.kind == "sql":
            return
        if strip == "auto":
            # One top directory with a digit in its name (site-2026-12-21/):
            # the name changes from one backup to the next, so it is dropped.
            if self.kind == "dir":
                return
            tops = {p.split("/", 1)[0] for p in self.entries}
            if len(tops) != 1:
                return
            top = tops.pop()
            if not any(c.isdigit() for c in top):
                return
            if self.entries.get(top) is not None and self.entries[top].type != "dir":
                return
            if not any("/" in p for p in self.entries):
                return
            n = 1
        else:
            n = int(strip)
            if n <= 0:
                return
        cut = {}
        prefixes = set()
        for p in self.entries:
            parts = p.split("/")
            if len(parts) > n:
                cut[p] = "/".join(parts[n:])
                prefixes.add("/".join(parts[:n]))
        self.strip = ", ".join(sorted(prefixes))[:200]

        def ren(d):
            return {cut[k]: v for k, v in d.items() if k in cut}
        self.entries = ren(self.entries)
        self.hits = ren(self.hits)
        self.magic = ren(self.magic)
        self.kept = ren(self.kept)
        self.dumps = [(cut.get(p, p), d) for p, d in self.dumps]
        for pr in self.problems:
            if pr.path in cut:
                pr.path = cut[pr.path]


def detect_kind(path, fmt=None):
    if fmt:
        return fmt
    if path == "-":
        raise ValueError("reading stdin needs --format tar or --format sql")
    if os.path.isdir(path):
        return "dir"
    name = os.path.basename(path)
    if UNSUPPORTED_RE.search(name):
        raise ValueError("%s: this compression is not in the Python standard library; decompress it on the fly, "
                         "e.g. 'zstd -dc %s | agentwall backup ... --format tar -'" % (path, name))
    if SQL_RE.search(name):
        return "sql"
    if name.lower().endswith(".zip"):
        return "zip"
    if TAR_RE.search(name):
        return "tar"
    with open(path, "rb") as f:
        head = f.read(512)
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head[257:262] == b"ustar" or head[:2] == b"\x1f\x8b" or head[:6] == b"\xfd7zXZ\x00" or head[:3] == b"BZh":
        return "tar"
    low = head.lower()
    if b"mysql dump" in low or b"mariadb dump" in low or b"postgresql database dump" in low or \
            b"create table" in low or b"insert into" in low:
        return "sql"
    if head.startswith(b"PGDMP"):
        raise ValueError("%s is a pg_dump custom-format archive: convert it with 'pg_restore -f dump.sql %s'"
                         % (path, path))
    raise ValueError("%s: not a directory, tar, zip or SQL dump" % path)


class Scanner:
    def __init__(self, rules, limits, want, log=None):
        self.fileobj = None
        self.rules = rules
        self.limits = limits
        self.want = want
        self.log = log or (lambda msg: None)

    # ------------------------------------------------------------- content
    def _classify(self, path, head, size, sc):
        name = path.rsplit("/", 1)[-1].lower()
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        groups = []
        if ext in self.rules.script_ext or b"<?php" in head[:65536]:
            groups.append("php")
        if name in self.rules.config_names:
            groups.append("config")
        if ext in self.rules.image_ext:
            groups.append("image")
        if groups:
            text = head.decode("latin-1")
            found = []
            for g in groups:
                for p in self.rules.content[g]:
                    if p.rx.search(text):
                        found.append((p.name, p.severity))
            if found:
                sc.hits[path] = found
        for magic, label in self.rules.magic:
            if head.startswith(magic):
                if label == "PE" and (len(head) < 64 or b"PE\0\0" not in head[:1024]):
                    continue
                sc.magic[path] = label
                break
        if schedules.wanted(path) and size <= self.limits.keep_bytes:
            sc.kept[path] = bytes(head[:self.limits.keep_bytes])

    def _file(self, sc, path, stream, budget):
        """Hash one regular file; (sha256 or None, bytes read)."""
        if SQL_RE.search(path):
            return self._sql(sc, path, stream, budget)
        h = hashlib.sha256()
        head = bytearray()
        keep = max(self.rules.scan_bytes, self.limits.keep_bytes if schedules.wanted(path) else 0)
        n = 0
        try:
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                n += len(chunk)
                if n > self.limits.max_file_bytes:
                    raise LimitExceeded("file")
                budget.add(len(chunk))
                h.update(chunk)
                if len(head) < keep:
                    head += chunk[:keep - len(head)]
        except LimitExceeded as e:
            if e.what != "file":
                raise
            sc.problem("medium", "file-too-large", path, "more than max_file_bytes (%d), hash not taken"
                       % self.limits.max_file_bytes)
            return None, n
        self._classify(path, bytes(head), n, sc)
        return h.hexdigest(), n

    def _sql(self, sc, path, stream, budget):
        h = hashlib.sha256()
        tee = _Tee(stream, h, self.limits.max_file_bytes, budget)
        raw = io.BufferedReader(tee, CHUNK)
        m = SQL_RE.search(path)
        comp = (m.group(1) or "").lower() if m else ""
        try:
            if comp == "gz":
                inner = gzip.GzipFile(fileobj=raw, mode="rb")
            elif comp == "xz":
                inner = lzma.LZMAFile(raw)
            elif comp == "bz2":
                inner = bz2.BZ2File(raw)
            else:
                inner = raw
            if inner is not raw:
                inner = io.BufferedReader(_RatioTee(inner, tee, self.limits.max_ratio,
                                                    self.limits.max_file_bytes), CHUNK)
            peek = inner.peek(5)[:5] if hasattr(inner, "peek") else b""
            if peek.startswith(b"PGDMP"):
                sc.problem("low", "sql-unreadable", path, "pg_dump custom format: convert with 'pg_restore -f'")
            else:
                text = io.TextIOWrapper(inner, encoding="utf-8", errors="replace", newline="")
                dump = sqldump.read_dump(text, self.want, self.limits.max_statement)
                sc.dumps.append((path, dump))
                text.detach()
            tee.drain()
        except LimitExceeded as e:
            if e.what not in ("file", "file-ratio"):
                raise
            sc.problem("high", "archive-bomb" if e.what == "file-ratio" else "file-too-large", path,
                       "SQL dump larger than the limit (or max_ratio times its compressed size) once "
                       "decompressed; reading stopped")
            return None, tee.n
        except (OSError, EOFError, lzma.LZMAError, ValueError) as e:
            sc.problem("medium", "sql-unreadable", path, "cannot decompress or read: %s" % e)
            try:
                tee.drain()
            except LimitExceeded:
                return None, tee.n
        return h.hexdigest(), tee.n

    # ------------------------------------------------------------- sources
    def scan(self, path, label, fmt=None, strip="auto", fileobj=None):
        """Scan one source. fileobj: read a tar or SQL stream from it instead of path (stdin, tests)."""
        kind = detect_kind(path, fmt or (None if fileobj is None else "tar"))
        sc = SourceScan(label, path, kind)
        self.fileobj = fileobj
        budget = Budget(self.limits)
        try:
            if kind == "dir":
                self._dir(sc, path, budget)
            elif kind == "zip":
                self._zip(sc, path, budget)
            elif kind == "tar":
                self._tar(sc, path, budget)
            elif kind == "sql":
                self._sql_source(sc, path, budget)
            else:
                raise ValueError("unknown format %r" % kind)
        except LimitExceeded as e:
            sc.complete = False
            why = {"total": "more than max_total_bytes (%d) read" % self.limits.max_total_bytes,
                   "ratio": "decompressed data over max_ratio (%d) times the archive" % self.limits.max_ratio,
                   "entries": "more than max_entries (%d) entries" % self.limits.max_entries}.get(e.what, e.what)
            sc.problem("high", "archive-bomb" if e.what in ("total", "ratio") else "limit", "",
                       "reading stopped: %s; the rest of the backup was not checked" % why)
        sc.apply_strip(strip)
        return sc

    def _count(self, sc, budget):
        budget.entries += 1
        if budget.entries > self.limits.max_entries:
            raise LimitExceeded("entries")

    def _add(self, sc, raw_name, entry):
        name, problems = safe_name(raw_name)
        if problems:
            sc.problem("high", "unsafe-path", name or raw_name,
                       "%s (an extracting tool could write outside the target)" % ", ".join(problems))
        if not name:
            return None
        if name in sc.entries and entry.type != "dir":
            sc.problem("medium", "duplicate-entry", name,
                       "the archive holds this path more than once (the last copy wins on extraction)")
        sc.entries[name] = entry
        return name

    def _sql_source(self, sc, path, budget):
        from .manifest import series
        stream = self.fileobj if self.fileobj is not None else (sys.stdin.buffer if path == "-" else None)
        name = "-" if path == "-" else series(os.path.basename(path))
        if stream is not None:
            f = stream
            st = None
        else:
            f = open(path, "rb")
            st = os.stat(path)
        try:
            outer = hashlib.sha256()
            tee = _Tee(f, outer)
            if not SQL_RE.search(name):
                name = name + ".sql"
            sha, n = self._sql(sc, name, io.BufferedReader(tee, CHUNK), budget)
            tee.drain()
        finally:
            if stream is None:
                f.close()
        sc.size = tee.n
        sc.sha256 = outer.hexdigest()
        sc.entries[name] = Entry("file", n, stat.S_IMODE(st.st_mode) if st else 0, int(st.st_mtime) if st else 0,
                                 sha)

    def _dir(self, sc, top, budget):
        top = os.path.abspath(top)
        for root, dirs, files in os.walk(top, followlinks=False):
            dirs.sort()
            rel_root = os.path.relpath(root, top).replace(os.sep, "/")
            rel_root = "" if rel_root == "." else rel_root
            names = sorted(dirs + files)
            keep_dirs = []
            for n in names:
                full = os.path.join(root, n)
                rel = (rel_root + "/" + n) if rel_root else n
                self._count(sc, budget)
                try:
                    st = os.lstat(full)
                except OSError as e:
                    sc.problem("low", "unreadable", rel, str(e))
                    continue
                mode = stat.S_IMODE(st.st_mode)
                mtime = int(st.st_mtime)
                if stat.S_ISLNK(st.st_mode):
                    try:
                        target = os.readlink(full)
                    except OSError:
                        target = "?"
                    self._add(sc, rel, Entry("symlink", 0, mode, mtime, None, target))
                elif stat.S_ISDIR(st.st_mode):
                    self._add(sc, rel, Entry("dir", 0, mode, mtime))
                    keep_dirs.append(n)
                elif stat.S_ISREG(st.st_mode):
                    try:
                        with open(full, "rb") as f:
                            sha, size = self._file(sc, rel, f, budget)
                    except OSError as e:
                        sc.problem("low", "unreadable", rel, str(e))
                        continue
                    self._add(sc, rel, Entry("file", size, mode, mtime, sha))
                else:
                    self._add(sc, rel, Entry("other", 0, mode, mtime))
            dirs[:] = [d for d in dirs if d in keep_dirs]

    def _zip(self, sc, path, budget):
        with open(path, "rb") as f:
            h = hashlib.sha256()
            n = 0
            for chunk in iter(lambda: f.read(CHUNK), b""):
                h.update(chunk)
                n += len(chunk)
        sc.sha256 = h.hexdigest()
        sc.size = n
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                self._count(sc, budget)
                mode = (info.external_attr >> 16) & 0o177777
                mtime = _zip_time(info.date_time)
                if info.is_dir():
                    self._add(sc, info.filename, Entry("dir", 0, stat.S_IMODE(mode), mtime))
                    continue
                if mode and stat.S_ISLNK(mode):
                    with zf.open(info) as m:
                        target = m.read(4096).decode("utf-8", "replace")
                    self._add(sc, info.filename, Entry("symlink", 0, stat.S_IMODE(mode), mtime, None, target))
                    continue
                name, _p = safe_name(info.filename)
                if info.flag_bits & 0x1:
                    sc.problem("low", "encrypted-member", name, "encrypted zip member, content not checked")
                    self._add(sc, info.filename, Entry("file", info.file_size, stat.S_IMODE(mode), mtime))
                    continue
                if info.file_size > 1024 * 1024 and \
                        info.file_size > self.limits.max_ratio * max(info.compress_size, 1):
                    sc.problem("high", "archive-bomb", name, "declared size %d is %d times the compressed size; "
                               "not decompressed" % (info.file_size, info.file_size // max(info.compress_size, 1)))
                    self._add(sc, info.filename, Entry("file", info.file_size, stat.S_IMODE(mode), mtime))
                    continue
                try:
                    with zf.open(info) as m:
                        sha, size = self._file(sc, name, m, budget)
                except (zipfile.BadZipFile, OSError, NotImplementedError, EOFError) as e:
                    sc.problem("medium", "corrupt-member", name, str(e))
                    sha, size = None, info.file_size
                self._add(sc, info.filename, Entry("file", size, stat.S_IMODE(mode), mtime, sha))

    def _tar(self, sc, path, budget):
        stream = self.fileobj if self.fileobj is not None else (sys.stdin.buffer if path == "-" else None)
        if stream is not None:
            f = stream
            st_size = None
        else:
            f = open(path, "rb")
            st_size = os.path.getsize(path)
        outer = hashlib.sha256()
        tee = _Tee(f, outer)
        budget.ref = tee
        try:
            try:
                tf = tarfile.open(fileobj=io.BufferedReader(tee, CHUNK), mode="r|*")
            except tarfile.ReadError as e:
                raise ValueError("%s: not a readable tar archive (%s)" % (path, e))
            try:
                for m in tf:
                    self._count(sc, budget)
                    mode = m.mode & 0o7777
                    if m.isreg():
                        name, _p = safe_name(m.name)
                        member = tf.extractfile(m)
                        sha, size = self._file(sc, name, member, budget)
                        self._add(sc, m.name, Entry("file", size, mode, int(m.mtime), sha))
                    elif m.isdir():
                        self._add(sc, m.name, Entry("dir", 0, mode, int(m.mtime)))
                    elif m.issym():
                        self._add(sc, m.name, Entry("symlink", 0, mode, int(m.mtime), None, m.linkname))
                    elif m.islnk():
                        self._add(sc, m.name, Entry("hardlink", 0, mode, int(m.mtime), None, m.linkname))
                        _n, probs = safe_name(m.linkname)
                        if probs:
                            sc.problem("high", "unsafe-path", m.linkname, "hard link target: %s" % ", ".join(probs))
                    else:
                        self._add(sc, m.name, Entry("other", 0, mode, int(m.mtime)))
            except (tarfile.TarError, EOFError, OSError, lzma.LZMAError, zlib.error) as e:
                sc.complete = False
                sc.problem("high", "corrupt-archive", "", "the archive ends early or is damaged: %s" % e)
            tee.drain()
        finally:
            if stream is None:
                f.close()
        sc.sha256 = outer.hexdigest()
        sc.size = tee.n if st_size is None else st_size


def _zip_time(dt):
    import calendar
    try:
        return int(calendar.timegm(tuple(dt) + (0, 0, 0)))
    except (TypeError, ValueError, OverflowError):
        return 0
