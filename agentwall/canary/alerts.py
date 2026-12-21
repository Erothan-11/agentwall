# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Alerts for canary events: ntfy and a JSON webhook.

Sending happens on one background thread with a small bounded queue, so a
slow or dead alert endpoint never slows the listeners. Repeated alerts for
the same token and client are suppressed for min_interval seconds, and at
most max_per_hour alerts go out in total. Nothing is sent unless an ntfy
URL or a webhook is configured.
"""

import json
import queue
import threading
import time
import urllib.request

ALERT_TYPES = ("canary-http", "canary-dns", "canary-tcp", "mcp-call")


class Notifier:
    def __init__(self, ntfy="", webhook="", ntfy_token="", min_interval=60, max_per_hour=30, timeout=10):
        if ntfy and "://" not in ntfy:
            ntfy = "https://ntfy.sh/" + ntfy
        self.ntfy = ntfy
        self.webhook = webhook
        self.ntfy_token = ntfy_token
        self.min_interval = float(min_interval)
        self.max_per_hour = int(max_per_hour)
        self.timeout = float(timeout)
        self.q = queue.Queue(maxsize=100)
        self.last = {}
        self.sent = []
        self.dropped = 0
        self.lock = threading.Lock()
        self.thread = None
        if self.enabled:
            self.thread = threading.Thread(target=self._run, name="agentwall-alerts", daemon=True)
            self.thread.start()

    @property
    def enabled(self):
        return bool(self.ntfy or self.webhook)

    def __call__(self, ev):
        """Event sink: decide whether this event deserves an alert."""
        if not self.enabled or ev.get("type") not in ALERT_TYPES:
            return
        if ev.get("evidence", {}).get("revoked") or not ev.get("token"):
            return
        now = time.time()
        key = (ev.get("token"), ev.get("client"))
        with self.lock:
            if now - self.last.get(key, -1e9) < self.min_interval:
                return
            self.sent = [t for t in self.sent if now - t < 3600]
            if len(self.sent) >= self.max_per_hour:
                self.dropped += 1
                return
            self.last[key] = now
            if len(self.last) > 10000:
                self.last.clear()
            self.sent.append(now)
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            self.dropped += 1

    def _run(self):
        while True:
            ev = self.q.get()
            if ev is None:
                return
            try:
                self.send(ev)
            except Exception:
                pass

    def send(self, ev):
        ttype = ev.get("evidence", {}).get("token_type", "")
        title = "agentwall canary: %s %s" % (ttype or "token", ev.get("type", ""))
        where = ev.get("evidence", {}).get("placement") or ev.get("evidence", {}).get("issued_by") or "-"
        body = "token %s (%s) used from %s\nplacement: %s\n%s" % (
            ev.get("token"), ttype or "?", ev.get("client"), where, ev.get("path") or ev.get("evidence", {}).get("query", ""))
        if self.ntfy:
            req = urllib.request.Request(self.ntfy, data=body.encode("utf-8"), method="POST")
            req.add_header("Title", title)
            req.add_header("Priority", "high")
            req.add_header("Tags", "warning")
            if self.ntfy_token:
                req.add_header("Authorization", "Bearer " + self.ntfy_token)
            urllib.request.urlopen(req, timeout=self.timeout).close()
        if self.webhook:
            data = json.dumps({"title": title, "message": body, "event": ev}).encode("utf-8")
            req = urllib.request.Request(self.webhook, data=data, method="POST")
            req.add_header("Content-Type", "application/json")
            urllib.request.urlopen(req, timeout=self.timeout).close()

    def close(self, wait=2.0):
        if self.thread is not None:
            deadline = time.time() + wait
            while not self.q.empty() and time.time() < deadline:
                time.sleep(0.02)
            try:
                self.q.put_nowait(None)
            except queue.Full:
                pass
            self.thread.join(max(0.0, deadline - time.time()) + 0.5)
