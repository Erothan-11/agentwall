# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""fail2ban: ban and unban through a dedicated jail.

    fail2ban-client set <jail> banip <ip> [<ip> ...]
    fail2ban-client set <jail> unbanip <ip> [<ip> ...]

fail2ban has no per-ban duration on the command line: the jail's bantime
applies. Set it to at least [safety] max_ttl (examples/fail2ban/ has a jail
with bantime = 30d) and respond lifts each ban itself when its TTL ends.
The jail's action decides how the ban is enforced (nftables, iptables,
Cloudflare ...), which is the point of going through fail2ban.
"""

import re
import shlex

from . import Backend, CommandError, all_failed, all_ok, register


@register
class Fail2ban(Backend):
    name = "fail2ban"
    supports = ("ban",)
    self_expiring = False

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.cmd = shlex.split(section.get("command", "fail2ban-client"))
        self.jail = section.get("jail", "agentwall")
        if not re.match(r"^[A-Za-z0-9_.-]+$", self.jail):
            raise ValueError("[backend:fail2ban] jail: bad name %r" % self.jail)

    def _batch(self, verb, items):
        out = {}
        for i in range(0, len(items), 50):
            chunk = items[i:i + 50]
            try:
                self.run(self.cmd + ["set", self.jail, verb] + [it.target for it in chunk])
                out.update(all_ok(chunk, verb))
            except CommandError as e:
                out.update(all_failed(chunk, e))
        return out

    def _apply(self, items):
        return self._batch("banip", items)

    def _remove(self, items):
        return self._batch("unbanip", items)

    def current(self):
        _rc, out, _e = self.run(self.cmd + ["status", self.jail], readonly=True)
        for line in out.splitlines():
            if "Banned IP list:" in line:
                return set(line.split("Banned IP list:", 1)[1].split())
        return set()
