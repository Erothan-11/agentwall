# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Alerts for respond: ntfy, webhook and mail, built on the canary notifier.

The queue, the background thread, the per-key deduplication and the hourly
cap come from canary.alerts.Notifier. On top of it:

  each    one message per new ban (the default)
  digest  bans are collected and sent as one message every digest_minutes
  off     no ban messages

Circuit breaker trips and backend failures are always sent at once, also
in digest mode and above the hourly cap.
"""

import json
import os
import queue
import smtplib
import threading
import time
import urllib.request
from email.message import EmailMessage

from ..canary.alerts import Notifier


class RespondNotifier(Notifier):
    def __init__(self, ntfy="", webhook="", ntfy_token="", mail_to=None, mail_from="", smtp_host="",
                 smtp_port=25, smtp_user="", smtp_password="", smtp_starttls=False, mode="each",
                 digest_minutes=60, on=None, min_interval=60, max_per_hour=30, timeout=10, sender=None):
        self.mail_to = list(mail_to or [])
        self.mail_from = mail_from or "agentwall@localhost"
        self.smtp = (smtp_host, int(smtp_port or 25), smtp_user, smtp_password, smtp_starttls)
        self.sender = sender            # tests: callable(message dict) instead of the network
        self.mode = mode
        self.digest_seconds = float(digest_minutes) * 60
        self.on = set(on or ("ban", "breaker", "backend-failure", "authenticated"))
        self.digest = []
        self.digest_lock = threading.Lock()
        self.last_digest = time.time()
        self.sent_messages = 0
        super().__init__(ntfy, webhook, ntfy_token, min_interval, max_per_hour, timeout)

    @property
    def enabled(self):
        return bool(self.ntfy or self.webhook or (self.mail_to and self.smtp[0]) or self.sender)

    @classmethod
    def from_config(cls, c, sender=None):
        a = "alerts"
        return cls(ntfy=c.get(a, "ntfy"), webhook=c.get(a, "webhook"), ntfy_token=c.get(a, "ntfy_token"),
                   mail_to=c.list(a, "mail_to"), mail_from=c.get(a, "mail_from"), smtp_host=c.get(a, "smtp_host"),
                   smtp_port=c.int(a, "smtp_port", 25), smtp_user=c.get(a, "smtp_user"),
                   smtp_password=os.environ.get(c.get(a, "smtp_password_env", "AGENTWALL_SMTP_PASSWORD"), ""),
                   smtp_starttls=c.bool(a, "smtp_starttls", False), mode=c.alert_mode,
                   digest_minutes=c.digest_minutes, on=c.alert_on, min_interval=c.float(a, "min_interval", 60),
                   max_per_hour=c.int(a, "max_per_hour", 30), timeout=c.float(a, "timeout", 10), sender=sender)

    def __call__(self, kind, title, body, data=None, force=False):
        """Queue one message. kind: ban, decision, authenticated, breaker, backend-failure."""
        if not self.enabled:
            return False
        urgent = kind in ("breaker", "backend-failure")
        if kind not in self.on and not urgent:
            return False
        if kind == "ban" and self.mode == "off":
            return False
        if kind == "ban" and self.mode == "digest":
            with self.digest_lock:
                if len(self.digest) < 500:
                    self.digest.append(body)
            return True
        return self._queue({"title": title, "message": body, "data": data or {},
                            "priority": "urgent" if urgent else "default"}, (kind, title), force or urgent)

    def _queue(self, msg, key, force):
        now = time.time()
        with self.lock:
            if not force and now - self.last.get(key, -1e9) < self.min_interval:
                return False
            self.sent = [t for t in self.sent if now - t < 3600]
            if not force and len(self.sent) >= self.max_per_hour:
                self.dropped += 1
                return False
            self.last[key] = now
            if len(self.last) > 10000:
                self.last.clear()
            self.sent.append(now)
        try:
            self.q.put_nowait(msg)
            return True
        except queue.Full:
            self.dropped += 1
            return False

    def tick(self, now=None):
        """Send the digest when it is due."""
        now = now or time.time()
        if self.mode != "digest" or now - self.last_digest < self.digest_seconds:
            return False
        with self.digest_lock:
            items, self.digest = self.digest, []
        self.last_digest = now
        if not items:
            return False
        body = "%d decision(s) in the last %d minutes:\n%s" % (len(items), self.digest_seconds // 60,
                                                              "\n".join(items[:100]))
        if len(items) > 100:
            body += "\n(+%d more; see 'agentwall respond bans')" % (len(items) - 100)
        return self._queue({"title": "agentwall respond: digest", "message": body, "data": {},
                            "priority": "default"}, ("digest", now), True)

    def send(self, msg):
        if "message" not in msg:          # a canary event, from the parent class
            return super().send(msg)
        self.sent_messages += 1
        if self.sender is not None:
            self.sender(msg)
            return
        if self.ntfy:
            req = urllib.request.Request(self.ntfy, data=msg["message"].encode("utf-8"), method="POST")
            req.add_header("Title", msg["title"])
            req.add_header("Priority", "urgent" if msg["priority"] == "urgent" else "default")
            req.add_header("Tags", "no_entry" if msg["priority"] != "urgent" else "rotating_light")
            if self.ntfy_token:
                req.add_header("Authorization", "Bearer " + self.ntfy_token)
            urllib.request.urlopen(req, timeout=self.timeout).close()
        if self.webhook:
            data = json.dumps({"title": msg["title"], "message": msg["message"], "data": msg["data"]}).encode("utf-8")
            req = urllib.request.Request(self.webhook, data=data, method="POST")
            req.add_header("Content-Type", "application/json")
            urllib.request.urlopen(req, timeout=self.timeout).close()
        if self.mail_to and self.smtp[0]:
            host, port, user, pw, tls = self.smtp
            m = EmailMessage()
            m["Subject"] = msg["title"]
            m["From"] = self.mail_from
            m["To"] = ", ".join(self.mail_to)
            m.set_content(msg["message"])
            with smtplib.SMTP(host, port, timeout=self.timeout) as s:
                if tls:
                    s.starttls()
                if user:
                    s.login(user, pw)
                s.send_message(m)
