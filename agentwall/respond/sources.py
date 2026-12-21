# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Inputs for the respond engine: access logs, event files and stdin.

Files are followed like 'tail -F': the follower notices when the file at the
path is replaced (logrotate's default create mode, or nginx reopening after
a rename) and finishes the old file before switching, and it notices when
the file shrinks (copytruncate) and starts again from the top. By default a
follower starts at the end of the file, so a restart does not replay a day
of logs; the daemon passes the saved position back in when the file is
still the same one.

Every source runs in its own thread and puts parsed items into one bounded
queue. When the engine falls behind, the queue fills up and the readers
wait, so memory stays bounded and nothing is dropped.
"""

import io
import json
import os
import queue
import sys
import threading
import time

from .. import events as evmod
from .. import logparse

LOG, EVENT = "log", "event"
MAX_LINE = 64 * 1024


def parse_event_line(line):
    """An event dict (with '_t') from one JSON line, or None."""
    s = line.strip()
    if not s.startswith("{"):
        return None
    try:
        ev = json.loads(s)
    except ValueError:
        return None
    if not isinstance(ev, dict) or "type" not in ev or "ts" not in ev:
        return None
    ev["_t"] = evmod.parse_ts(ev["ts"])
    return ev if ev["_t"] is not None else None


def parse_any(line, kind, fmt="auto"):
    """(LOG, Record) or (EVENT, dict) or (None, None) for one line."""
    if kind in (EVENT, "auto"):
        ev = parse_event_line(line)
        if ev is not None and ("source" in ev or kind == EVENT):
            return EVENT, ev
        if kind == EVENT:
            return None, None
    f, rec = logparse.parse_line(line)
    if rec is None or (fmt != "auto" and f != fmt):
        return None, None
    return LOG, rec


class Follower:
    """Follow one file by path. Not thread safe; one thread calls poll()."""

    def __init__(self, path, kind=LOG, fmt="auto", from_start=False, resume=None):
        self.path = path
        self.kind = kind
        self.fmt = fmt
        self.from_start = from_start
        self.resume = resume or {}      # {"dev", "ino", "offset"} from a previous run
        self.f = None
        self.ident = None
        self.pos = 0
        self.buf = b""
        self.lines = 0
        self.parsed = 0
        self.junk = 0
        self.rotations = 0
        self.truncations = 0
        self.opened_once = False
        self.tried = False
        self.error = None

    @property
    def name(self):
        return self.path

    def _open(self, first):
        try:
            f = open(self.path, "rb")
        except OSError as e:
            self.error = str(e)
            return False
        st = os.fstat(f.fileno())
        self.f = f
        self.ident = (st.st_dev, st.st_ino)
        self.buf = b""
        self.error = None
        r = self.resume
        if first and r and (r.get("dev"), r.get("ino")) == self.ident and 0 <= r.get("offset", -1) <= st.st_size:
            self.pos = r["offset"]
        elif first and not self.from_start:
            self.pos = st.st_size
        else:
            self.pos = 0
        f.seek(self.pos)
        self.opened_once = True
        return True

    def position(self):
        if self.ident is None:
            return None
        return {"dev": self.ident[0], "ino": self.ident[1], "offset": self.pos - len(self.buf)}

    def _read_lines(self, limit):
        out = []
        while len(out) < limit:
            chunk = self.f.read(65536)
            if not chunk:
                break
            self.pos += len(chunk)
            data = self.buf + chunk
            parts = data.split(b"\n")
            self.buf = parts.pop()
            if len(self.buf) > MAX_LINE:     # a runaway line is cut, not kept in memory
                self.buf = b""
            out.extend(parts)
        return out

    def poll(self, limit=5000):
        """New complete lines as text, following rotation and truncation."""
        if self.f is None:
            first = not self.tried
            self.tried = True
            # A file that did not exist at start is new: read it from the top.
            if not self._open(first=first):
                return []
        lines = self._read_lines(limit)
        if lines:
            return self._decode(lines)
        # Nothing new: has the file been replaced or truncated?
        try:
            st = os.stat(self.path)
        except OSError:
            return []          # moved away and not recreated yet: keep the old handle
        if (st.st_dev, st.st_ino) != self.ident:
            rest = self._read_lines(limit)   # whatever was written before the rename
            if self.buf:
                rest.append(self.buf)
                self.buf = b""
            self.f.close()
            self.f = None
            self.rotations += 1
            if self._open(first=False):
                rest.extend(self._read_lines(limit))
            return self._decode(rest)
        if st.st_size < self.pos:
            self.truncations += 1
            self.pos = 0
            self.buf = b""
            self.f.seek(0)
            return self._decode(self._read_lines(limit))
        return []

    def _decode(self, raw):
        out = []
        for b in raw:
            s = b.decode("utf-8", errors="replace").rstrip("\r")
            if s.strip():
                out.append(s)
        return out

    def items(self, limit=5000):
        out = []
        for line in self.poll(limit):
            self.lines += 1
            kind, item = parse_any(line, self.kind, self.fmt)
            if item is None:
                self.junk += 1
                continue
            self.parsed += 1
            out.append((kind, item))
        return out

    def close(self):
        if self.f is not None:
            self.f.close()
            self.f = None

    def status(self):
        return {"name": self.path, "kind": self.kind, "lines": self.lines, "parsed": self.parsed,
                "junk": self.junk, "rotations": self.rotations, "truncations": self.truncations,
                "offset": self.pos, "error": self.error}


class StreamSource:
    """Lines from a text stream (stdin): access log lines and events mixed."""

    def __init__(self, stream=None, name="<stdin>", fmt="auto"):
        self.stream = stream
        self.path = name
        self.kind = "auto"
        self.fmt = fmt
        self.lines = self.parsed = self.junk = 0
        self.done = False

    def status(self):
        return {"name": self.path, "kind": self.kind, "lines": self.lines, "parsed": self.parsed,
                "junk": self.junk, "eof": self.done}

    def position(self):
        return None

    def run(self, put, stop):
        stream = self.stream
        if stream is None:
            buf = getattr(sys.stdin, "buffer", None)
            stream = io.TextIOWrapper(buf, encoding="utf-8", errors="replace") if buf else sys.stdin
        try:
            for line in stream:
                if stop.is_set():
                    break
                if not line.strip():
                    continue
                self.lines += 1
                kind, item = parse_any(line, "auto", self.fmt)
                if item is None:
                    self.junk += 1
                    continue
                self.parsed += 1
                if not put((kind, item)):
                    break
        finally:
            self.done = True


class Sources:
    """Runs every source in a thread; items arrive in one bounded queue."""

    def __init__(self, followers=(), streams=(), queue_size=10000, poll_interval=0.5):
        self.followers = list(followers)
        self.streams = list(streams)
        self.q = queue.Queue(maxsize=max(100, int(queue_size)))
        self.poll_interval = poll_interval
        self.stop_event = threading.Event()
        self.threads = []

    def _put(self, item):
        while not self.stop_event.is_set():
            try:
                self.q.put(item, timeout=0.5)
                return True
            except queue.Full:
                continue
        return False

    def _follow(self, fl):
        while not self.stop_event.is_set():
            try:
                got = fl.items()
            except Exception as e:  # a broken file must not kill the other sources
                fl.error = str(e)
                fl.close()
                got = []
            for it in got:
                if not self._put(it):
                    return
            if not got:
                self.stop_event.wait(self.poll_interval)
        fl.close()

    def start(self):
        for fl in self.followers:
            t = threading.Thread(target=self._follow, args=(fl,), name="aw-follow", daemon=True)
            t.start()
            self.threads.append(t)
        for s in self.streams:
            t = threading.Thread(target=s.run, args=(self._put, self.stop_event), name="aw-stream",
                                 daemon=True)
            t.start()
            self.threads.append(t)

    def get(self, timeout=0.5):
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_batch(self, max_items=500, timeout=0.5):
        first = self.get(timeout)
        if first is None:
            return []
        out = [first]
        while len(out) < max_items:
            try:
                out.append(self.q.get_nowait())
            except queue.Empty:
                break
        return out

    def streams_done(self):
        return bool(self.streams) and all(s.done for s in self.streams) and not self.followers

    def stop(self, wait=2.0):
        self.stop_event.set()
        deadline = time.time() + wait
        for t in self.threads:
            t.join(max(0.0, deadline - time.time()))

    def status(self):
        return [s.status() for s in self.followers + self.streams]

    def positions(self):
        return {fl.path: fl.position() for fl in self.followers if fl.position()}


def build(cfg, stdin=False, from_start=None, resume=None):
    """Sources from the [sources] section of respond.ini."""
    fs = cfg.from_start if from_start is None else from_start
    resume = resume or {}
    followers = [Follower(p, LOG, cfg.log_format, fs, resume.get(p)) for p in cfg.access_logs]
    followers += [Follower(p, EVENT, "auto", fs, resume.get(p)) for p in cfg.event_files]
    streams = [StreamSource(fmt=cfg.log_format)] if (stdin or cfg.stdin) else []
    return Sources(followers, streams, cfg.queue_size, cfg.poll_interval)
