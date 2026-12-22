# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Alerts for decoy events through the respond notifier (ntfy, webhook, mail).

Only high-confidence events alert: a login attempt, an SSH handshake, an
MCP tool call, an NTLM logon, a Modbus write or scan, and every notice
acknowledgement. The notifier suppresses repeats of the same decoy, client
and action for min_interval seconds and sends at most max_per_hour.
"""

import os

from ..respond.alerts import RespondNotifier
from .report import _what


class DecoyAlerts:
    def __init__(self, notifier):
        self.notifier = notifier

    @classmethod
    def from_config(cls, cfg, sender=None):
        a = "alerts"
        n = RespondNotifier(ntfy=cfg.get(a, "ntfy"), webhook=cfg.get(a, "webhook"), ntfy_token=cfg.get(a, "ntfy_token"),
                            mail_to=cfg.list(a, "mail_to"), mail_from=cfg.get(a, "mail_from"),
                            smtp_host=cfg.get(a, "smtp_host"), smtp_port=cfg.int(a, "smtp_port", 25),
                            smtp_user=cfg.get(a, "smtp_user"),
                            smtp_password=os.environ.get(cfg.get(a, "smtp_password_env", "AGENTWALL_SMTP_PASSWORD"), ""),
                            smtp_starttls=cfg.bool(a, "smtp_starttls", False), mode="each", on=("decoy",),
                            min_interval=cfg.float(a, "min_interval", 300), max_per_hour=cfg.int(a, "max_per_hour", 30),
                            timeout=cfg.float(a, "timeout", 10), sender=sender)
        return cls(n)

    @property
    def enabled(self):
        return self.notifier.enabled

    def __call__(self, ev):
        if ev.get("source") != "decoys":
            return False
        evd = ev.get("evidence") or {}
        if not (evd.get("high") or ev.get("type") == "decoy-ack"):
            return False
        what = _what(ev)
        title = "agentwall decoy %s: %s from %s" % (ev.get("decoy") or "-", what.split(" ")[0], ev.get("client"))
        lines = ["%s %s decoy (port %s): %s" % (ev.get("client"), ev.get("decoy"), evd.get("local_port", "-"), what)]
        for k in ("user", "tool", "client_version", "hassh", "dialect", "flags", "fill_seconds", "notice_decoy"):
            if evd.get(k) not in (None, "", []):
                lines.append("%s: %s" % (k, evd[k]))
        if ev.get("elapsed") is not None:
            lines.append("seconds since the notice: %s" % ev["elapsed"])
        lines.append("Nothing legitimate talks to a decoy. Details: agentwall decoys report EVENTS")
        return self.notifier("decoy", title, "\n".join(lines), data={"event": ev})

    def close(self):
        self.notifier.close()
