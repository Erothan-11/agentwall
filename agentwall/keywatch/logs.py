# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""AI keys in web logs and request events.

Two things end up here: a key someone posted to your site (in a URL, a form
body that the trap server or the WordPress bridge recorded, a header that a
debug log kept), and your own key written into your logs by your own code
(an Authorization header logged by a proxy, a client that puts the key in
the query string). Both are reported the same way, one finding per key and
client, redacted like every other keywatch finding.

Access logs in the formats agentwall reads (combined, Traefik JSON) give the
client, time and request; agentwall event files (JSON lines) give the event
type and client; any other line is scanned as text.
"""

import json
import os
import time

from .. import logparse

CONTEXT = 3


def _meta(line):
    s = line.lstrip()
    if s.startswith("{"):
        try:
            ev = json.loads(s)
        except ValueError:
            ev = None
        if isinstance(ev, dict) and "type" in ev and "ts" in ev:
            from ..events import parse_ts
            return {"client": ev.get("client"), "t": parse_ts(ev.get("ts")), "event": ev.get("type"),
                    "event_source": ev.get("source")}
    try:
        parsed = logparse.parse_line(line)
    except Exception:
        parsed = None
    if parsed and parsed[1] is not None:
        rec = parsed[1]
        return {"client": rec.ip, "t": rec.ts.timestamp() if rec.ts else None, "method": rec.method,
                "status": rec.status}
    return {}


def _where(line, col):
    low = line.lower()
    before = low[:max(0, col - 1)]
    if "authorization" in before[-80:] or "x-api-key" in before[-80:] or "api-key:" in before[-80:]:
        return "header"
    q = before.rfind("?")
    if q >= 0 and " " not in before[q:]:
        return "url"
    if '"path"' in before or "requestpath" in before:
        return "url"
    return "line"


class LogWatch:
    """Scans log lines, aggregating one finding per (key digest, client)."""

    def __init__(self, detector):
        self.det = detector
        self.found = {}
        self.lines = 0

    def feed(self, lines, path):
        new = []
        window = []
        for n, line in enumerate(lines, 1):
            self.lines += 1
            window.append(line)
            if len(window) > CONTEXT + 1:
                del window[0]
            hits = self.det.scan_lines(window, n - len(window) + 1, lo=len(window) - 1)
            if not hits:
                continue
            meta = _meta(line)
            for f in hits:
                k = (f["digest"], meta.get("client") or "")
                cur = self.found.get(k)
                t = meta.get("t")
                if cur is None:
                    f.update({"path": path, "source": "log", "count": 1, "where": _where(line, f["column"])})
                    for mk in ("client", "event", "event_source", "method", "status"):
                        if meta.get(mk) not in (None, ""):
                            f[mk] = meta[mk]
                    if t:
                        f["first"] = f["last"] = f["t"] = t
                    self.found[k] = f
                    new.append(f)
                else:
                    cur["count"] += 1
                    if t:
                        cur["first"] = min(cur.get("first", t), t)
                        cur["last"] = max(cur.get("last", t), t)
                        cur["t"] = cur["last"]
        return new

    def file(self, path):
        with logparse.open_text(path) as f:
            return self.feed((line.rstrip("\r\n") for line in f), path)

    def findings(self):
        return list(self.found.values())


def follow(watch, paths, on_new, interval=1.0, iterations=None, from_start=False):
    """Follow files like tail -F: new lines as they come, rotation handled.

    on_new(findings) is called with the findings that are new in each round.
    iterations limits the rounds (tests); None runs until interrupted.
    """
    pos = {}
    for p in paths:
        try:
            st = os.stat(p)
            pos[p] = (0 if from_start else st.st_size, _ident(st))
        except OSError:
            pos[p] = (0, None)
    rounds = 0
    while iterations is None or rounds < iterations:
        rounds += 1
        for p in paths:
            try:
                st = os.stat(p)
            except OSError:
                continue
            off, ident = pos[p]
            if _ident(st) != ident or st.st_size < off:
                off = 0                     # rotated or truncated
            if st.st_size == off:
                pos[p] = (off, _ident(st))
                continue
            with open(p, "rb") as f:
                f.seek(off)
                data = f.read()
            last_nl = data.rfind(b"\n")
            if last_nl < 0:
                continue                    # wait for the end of the line
            chunk = data[:last_nl + 1].decode("utf-8", "replace")
            pos[p] = (off + last_nl + 1, _ident(st))
            new = watch.feed(chunk.splitlines(), p)
            if new:
                on_new(new)
        if iterations is None or rounds < iterations:
            time.sleep(interval)


def _ident(st):
    return (getattr(st, "st_dev", 0), getattr(st, "st_ino", 0)) if getattr(st, "st_ino", 0) else None
