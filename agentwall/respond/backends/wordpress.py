# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""WordPress bridge through the WP-CLI commands of wp-probe-guard.

    wp probe-guard ban <ip> --minutes=<n>
    wp probe-guard unban <ip>...
    wp probe-guard status --format=json

Locally (command = wp, path = /var/www/html) or inside containers:

    docker exec -u www-data <container> wp probe-guard ban 203.0.113.7 --minutes=60

With several containers (one per shop), each ban goes to all of them. The
plugin bans single addresses only, so network bans are left to the other
backends. It keeps its own expiry (minutes, rounded up), so a ban ends there
even if respond is down; respond still unbans at the TTL to stay in step.
The plugin answers banned addresses with 403 before WordPress loads themes,
which helps where a firewall is not available (shared hosting, managed
containers).
"""

import json
import re
import shlex

from . import Backend, CommandError, register

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


@register
class Wordpress(Backend):
    name = "wordpress"
    supports = ("ban",)
    self_expiring = True

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.wp = shlex.split(section.get("command", "wp"))
        self.path = section.get("path", "")
        self.docker = shlex.split(section.get("docker", "docker"))
        self.containers = section.list("containers", "")
        for c in self.containers:
            if not NAME_RE.match(c):
                raise ValueError("[backend:wordpress] containers: bad name %r" % c)
        self.user = section.get("user", "www-data")
        self.extra = shlex.split(section.get("extra_args", ""))

    def refuse(self, item):
        why = super().refuse(item)
        if not why and item.is_net:
            return "wp-probe-guard bans single addresses only"
        return why

    def targets(self):
        """One argv prefix per WordPress install."""
        base = list(self.wp) + (["--path=%s" % self.path] if self.path else []) + self.extra
        if not self.containers:
            return [("local", base)]
        return [(c, self.docker + ["exec", "-u", self.user, c] + base) for c in self.containers]

    def _each(self, items, build):
        out = {}
        for it in items:
            errs, ok = [], 0
            for where, prefix in self.targets():
                try:
                    self.run(prefix + build(it))
                    ok += 1
                except CommandError as e:
                    errs.append("%s: %s" % (where, e))
            if errs:
                out[it.ban_id] = ("failed", "; ".join(errs)[:300] + (" (%d ok)" % ok if ok else ""))
            else:
                out[it.ban_id] = ("applied", "%d install(s)" % ok)
        return out

    def _apply(self, items):
        return self._each(items, lambda it: ["probe-guard", "ban", it.target,
                                             "--minutes=%d" % max(1, -(-it.ttl // 60))])

    def _remove(self, items):
        return self._each(items, lambda it: ["probe-guard", "unban", it.target])

    def current(self):
        found = None
        for _where, prefix in self.targets():
            _rc, out, _e = self.run(prefix + ["probe-guard", "status", "--format=json"], readonly=True)
            try:
                data = json.loads(out or "[]")
            except ValueError:
                return None
            rows = data.get("bans", data) if isinstance(data, dict) else data
            ips = {str(r.get("ip")) for r in rows if isinstance(r, dict) and r.get("ip")}
            found = ips if found is None else (found & ips)
        return found
