# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""CrowdSec Local API: push decisions as a machine (watcher).

Setup on the CrowdSec host:

    sudo cscli machines add agentwall-respond --password 'long random value' -f /dev/null
    export AGENTWALL_CROWDSEC_PASSWORD='long random value'   # or password_file

respond logs in at POST /v1/watchers/login, sends each batch of bans as
alerts with one decision each to POST /v1/alerts (the way 'cscli decisions
add' does), and on unban deletes them with DELETE /v1/decisions?ip=...&
scenario=... (or range=), so only its own decisions are touched. Every
bouncer connected to that LAPI then enforces them: firewall, nginx, Traefik,
Cloudflare. Durations are passed to CrowdSec, which expires them itself.

ban becomes decision type 'ban'; challenge becomes 'captcha', which the
bouncers that support it show instead of blocking.
"""

import time
import urllib.parse

from . import Backend, CommandError, all_failed, all_ok, env_secret, register


@register
class Crowdsec(Backend):
    name = "crowdsec"
    supports = ("ban", "challenge")
    self_expiring = True

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.url = section.get("url", "http://127.0.0.1:8080").rstrip("/")
        self.machine = section.get("machine_id", "agentwall-respond")
        self.password_env = section.get("password_env", "AGENTWALL_CROWDSEC_PASSWORD")
        self.password_file = section.path("password_file", "")
        self.origin = section.get("origin", "cscli")
        self.prefix = section.get("scenario_prefix", "agentwall/")
        self.token = None
        self.token_until = 0.0

    def _password(self):
        if self.password_file:
            with open(self.password_file, encoding="utf-8") as f:
                return f.read().strip()
        return env_secret(self.password_env)

    def _login(self):
        if self.token and time.time() < self.token_until - 60:
            return self.token
        if self.runner.dry_run:
            self.runner.http("POST", self.url + "/v1/watchers/login",
                             {"machine_id": self.machine, "password": "<redacted>", "scenarios": []})
            self.token = "dry-run"
            self.token_until = time.time() + 3600
            return self.token
        pw = self._password()
        if not pw:
            raise CommandError("no CrowdSec machine password (set $%s or password_file)" % self.password_env)
        code, data = self.runner.http("POST", self.url + "/v1/watchers/login",
                                      {"machine_id": self.machine, "password": pw, "scenarios": []},
                                      timeout=self.timeout, show_body=False)
        if code != 200 or not data.get("token"):
            raise CommandError("CrowdSec login failed (HTTP %d): %s" % (code, data.get("message", data)))
        self.token = data["token"]
        self.token_until = time.time() + 3000
        return self.token

    def scenario(self, it):
        return self.prefix + (it.rule or "manual")

    def alert(self, it, now):
        scope = "Range" if it.is_net else "Ip"
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        msg = ("agentwall respond: %s" % it.reason)[:500]
        dtype = "captcha" if it.action == "challenge" else "ban"
        src = {"scope": scope, "value": it.target}
        if not it.is_net:
            src["ip"] = it.target
        else:
            src["range"] = it.target
        return {
            "scenario": self.scenario(it), "scenario_hash": "", "scenario_version": "",
            "message": msg, "events_count": 1, "events": [], "start_at": stamp, "stop_at": stamp,
            "capacity": 0, "leakspeed": "0", "simulated": False, "remediation": True, "source": src,
            "decisions": [{"duration": "%ds" % it.ttl, "origin": self.origin, "scenario": self.scenario(it),
                           "scope": scope, "type": dtype, "value": it.target}],
        }

    def _headers(self):
        return {"Authorization": "Bearer " + self._login()}

    def _apply(self, items):
        try:
            hdr = self._headers()
            now = time.time()
            code, data = self.runner.http("POST", self.url + "/v1/alerts", [self.alert(it, now) for it in items],
                                          hdr, timeout=self.timeout)
            if code == 401:
                self.token = None
                code, data = self.runner.http("POST", self.url + "/v1/alerts",
                                              [self.alert(it, now) for it in items], self._headers(),
                                              timeout=self.timeout)
            if code not in (200, 201):
                return all_failed(items, "POST /v1/alerts: HTTP %d %s" % (code, str(data)[:200]))
            return all_ok(items, "decision pushed")
        except (CommandError, OSError) as e:
            return all_failed(items, e)

    def _remove(self, items):
        out = {}
        try:
            hdr = self._headers()
        except (CommandError, OSError) as e:
            return all_failed(items, e)
        for it in items:
            q = urllib.parse.urlencode({("range" if it.is_net else "ip"): it.target, "scenario": self.scenario(it)})
            try:
                code, data = self.runner.http("DELETE", self.url + "/v1/decisions?" + q, None, hdr,
                                              timeout=self.timeout)
                if code == 200:
                    out[it.ban_id] = ("applied", "deleted %s decision(s)" % data.get("nbDeleted", "?"))
                else:
                    out[it.ban_id] = ("failed", "DELETE /v1/decisions: HTTP %d" % code)
            except CommandError as e:
                out[it.ban_id] = ("failed", str(e))
        return out

