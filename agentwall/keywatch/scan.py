# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Where keywatch looks: files, directories, git history, staged changes,
container image tars and logs.

Everything here is read-only and local. Git is run as a subprocess with
'log -p' or 'diff --cached' and never changes the repository. Archives are
streamed member by member, never extracted to disk. Binary files are
skipped. Long files are read in batches, so memory stays bounded.
"""

import fnmatch
import gzip
import io
import os
import subprocess
import sys
import tarfile

BATCH = 5000
OVERLAP = 10
SKIP_DIRS = (".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
             ".pytest_cache", ".cache")
MAX_DEPTH = 3


class Stats(dict):
    def add(self, k, n=1):
        self[k] = self.get(k, 0) + n


def _split(text_stream):
    for line in text_stream:
        yield line.rstrip("\r\n")


def scan_iter(detector, lines, origin, hook=None):
    """Findings for an iterator of lines, in batches with overlap for context."""
    out = []
    buf = []
    base = 1
    done = 0

    def run(hi):
        for f in detector.scan_lines(buf, base, hook, lo=done, hi=hi):
            f.update(origin)
            out.append(f)

    for line in lines:
        buf.append(line)
        if len(buf) >= BATCH + 2 * OVERLAP:
            run(len(buf) - OVERLAP)
            drop = len(buf) - 2 * OVERLAP
            buf = buf[drop:]
            base += drop
            done = OVERLAP
    run(len(buf))
    return out


def _is_binary(head):
    return b"\x00" in head[:8192]


def _tar_magic(head):
    return len(head) > 262 and head[257:262] == b"ustar"


def _text_lines(raw):
    return _split(io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline=""))


class Scanner:
    def __init__(self, detector, hook=None, max_bytes=100 * 1024 * 1024, exclude=(), stats=None):
        self.det = detector
        self.hook = hook
        self.max_bytes = max_bytes
        self.exclude = list(exclude)
        self.stats = stats if stats is not None else Stats()

    def _excluded(self, path):
        p = path.replace("\\", "/")
        base = p.rsplit("/", 1)[-1]
        return any(fnmatch.fnmatch(p, g) or fnmatch.fnmatch(base, g) for g in self.exclude)

    # --- files and directories ---------------------------------------------

    def path(self, p, source=None):
        if p == "-":
            raw = sys.stdin.buffer
            self.stats.add("inputs")
            return scan_iter(self.det, _text_lines(raw), {"path": "-", "source": source or "stdin"}, self.hook)
        if os.path.isdir(p):
            return self.directory(p, source)
        if not os.path.exists(p):
            raise FileNotFoundError("no such file or directory: %s" % p)
        return self.file(p, p, source)

    def directory(self, root, source=None):
        out = []
        for d, dirs, files in os.walk(root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not self._excluded(os.path.join(d, x)))
            for name in sorted(files):
                fp = os.path.join(d, name)
                if os.path.islink(fp) or self._excluded(fp):
                    continue
                out.extend(self.file(fp, fp, source))
        return out

    def file(self, fp, label, source=None):
        try:
            size = os.path.getsize(fp)
        except OSError:
            self.stats.add("unreadable")
            return []
        if size > self.max_bytes:
            self.stats.add("too large, skipped")
            return []
        try:
            with open(fp, "rb") as f:
                head = f.read(8192)
        except OSError:
            self.stats.add("unreadable")
            return []
        if head[:2] == b"\x1f\x8b":
            try:
                with gzip.open(fp, "rb") as g:
                    inner = g.read(8192)
            except (OSError, EOFError):
                self.stats.add("unreadable")
                return []
            if _tar_magic(inner):
                return self.archive(fp, label)
            if _is_binary(inner):
                self.stats.add("binary, skipped")
                return []
            self.stats.add("files")
            with gzip.open(fp, "rb") as g:
                return scan_iter(self.det, _text_lines(g), {"path": label, "source": source or "file"}, self.hook)
        if _tar_magic(head):
            return self.archive(fp, label)
        if _is_binary(head):
            self.stats.add("binary, skipped")
            return []
        self.stats.add("files")
        with open(fp, "rb") as f:
            return scan_iter(self.det, _text_lines(f), {"path": label, "source": source or "file"}, self.hook)

    # --- archives and container images ----------------------------------------

    def archive(self, fp, label):
        self.stats.add("archives")
        try:
            with tarfile.open(fp, "r:*") as tf:
                return self._tar(tf, label, 0)
        except (tarfile.TarError, OSError, EOFError):
            self.stats.add("unreadable")
            return []

    def _tar(self, tf, label, depth):
        out = []
        for m in tf:
            if not m.isfile():
                continue
            name = m.name.lstrip("./")
            if os.path.basename(name).startswith(".wh."):
                continue                    # overlay whiteout
            if self._excluded(name):
                continue
            if m.size > self.max_bytes:
                self.stats.add("too large, skipped")
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            data = f.read(8192)
            sub_label = "%s!%s" % (label, name)
            nested = _tar_magic(data) or (data[:2] == b"\x1f\x8b" and (name.endswith((".tar.gz", ".tgz", "layer.tar"))
                                                                       or "/blobs/" in "/" + name))
            if nested and depth < MAX_DEPTH:
                rest = f.read()
                blob = io.BytesIO(data + rest)
                try:
                    with tarfile.open(fileobj=blob, mode="r:*") as inner:
                        out.extend(self._tar(inner, sub_label, depth + 1))
                    self.stats.add("layers")
                    continue
                except (tarfile.TarError, OSError, EOFError):
                    blob.seek(0)
                    data = blob.read(8192)
                    f = blob
                    f.seek(0)
            else:
                f = _Prefixed(data, f)
            if data[:2] == b"\x1f\x8b":
                self.stats.add("binary, skipped")
                continue
            if _is_binary(data):
                self.stats.add("binary, skipped")
                continue
            self.stats.add("files")
            if isinstance(f, _Prefixed):
                f = io.BufferedReader(f)
            out.extend(scan_iter(self.det, _text_lines(f), {"path": sub_label, "source": "image"}, self.hook))
        return out

    # --- git -----------------------------------------------------------------

    def git_history(self, repo, since=None, all_refs=True):
        args = ["git", "-C", repo, "log", "-p", "--no-color", "--no-ext-diff", "--no-textconv", "-U0",
                "--format=%x00commit %H %ct"]
        if all_refs:
            args.insert(4, "--all")
        if since:
            args.append("--since=" + since)
        return self._git(args, "git")

    def git_staged(self, repo):
        args = ["git", "-C", repo, "diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"]
        return self._git(args, "staged")

    def _git(self, args, source):
        try:
            p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
        except OSError as e:
            raise OSError("cannot run git: %s" % e)
        try:
            out = parse_diff(self.det, _text_lines(p.stdout), source, self.hook, self.stats)
        finally:
            p.stdout.close()
            err = p.stderr.read().decode("utf-8", "replace").strip()
            p.stderr.close()
            rc = p.wait()
        if rc != 0:
            raise ValueError("git failed (%d): %s" % (rc, err.splitlines()[-1] if err else "no output"))
        return out


class _Prefixed(io.RawIOBase):
    """A stream that first returns bytes already read, then the rest."""

    def __init__(self, head, rest):
        self.head = head
        self.rest = rest

    def readable(self):
        return True

    def readinto(self, b):
        if self.head:
            n = min(len(b), len(self.head))
            b[:n] = self.head[:n]
            self.head = self.head[n:]
            return n
        data = self.rest.read(len(b))
        n = len(data)
        b[:n] = data
        return n


def parse_diff(detector, lines, source, hook=None, stats=None):
    """Added lines of a unified diff (git log -p or diff --cached), with their place.

    Each hunk is scanned on its own with its added lines as context, so a
    key and the word that names its provider on the line above are seen
    together when they were added together.
    """
    out = []
    commit = ctime = None
    path = None
    hunk = []
    start = 0
    header = False

    def flush():
        if hunk and path:
            origin = {"path": path, "source": source}
            if commit:
                origin["commit"] = commit[:12]
                origin["commit_time"] = ctime
            numbers = [n for n, _ in hunk]
            for f in detector.scan_lines([t for _, t in hunk], 1, hook):
                f["line"] = numbers[f["line"] - 1]
                f.update(origin)
                out.append(f)
        del hunk[:]

    for line in lines:
        if line.startswith("\x00commit "):
            flush()
            parts = line[1:].split()
            commit = parts[1] if len(parts) > 1 else None
            ctime = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
            if stats is not None:
                stats.add("commits")
            path = None
            continue
        if line.startswith("diff --git "):
            flush()
            path = None
            header = True
            continue
        if header and line.startswith("+++ "):
            flush()
            p = line[4:].strip()
            if p == "/dev/null":
                path = None
            else:
                path = p[2:] if p.startswith(("b/", "w/", "i/")) else p
                if stats is not None:
                    stats.add("files")
            continue
        if header and line.startswith("--- "):
            continue
        if line.startswith("@@"):
            flush()
            header = False
            try:
                plus = line.split("+", 1)[1].split(" ", 1)[0]
                start = int(plus.split(",")[0])
            except (IndexError, ValueError):
                start = 0
            continue
        if line.startswith("+") and path:
            hunk.append((start, line[1:]))
            start += 1
        elif line.startswith(" "):
            start += 1
    flush()
    return out
