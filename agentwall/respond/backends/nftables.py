# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""nftables: four timeout sets in table inet agentwall_respond and drop rules.

    respond_v4, respond_v6          single addresses (flags timeout)
    respond_net_v4, respond_net_v6  networks (flags interval, timeout)

The kernel removes every element when its timeout runs out, so a ban ends
even if respond is not running. The chains are respond_input (hook input)
and, with docker = yes, respond_forward (hook forward): ports published by
Docker are DNATed in prerouting and forwarded to the container, so they
never pass the input hook. The forward rules match the port the client
connected to (ct original proto-dst), which is the published port, not the
container port.

The table is its own (default agentwall_respond), separate from the
'inet agentwall' table that 'policy build --target nftables' writes: that
file starts with 'delete table inet agentwall', and reloading it must not
remove the live bans. If something does flush the ruleset, the daemon
recreates the table on its next change, and 'agentwall respond sync' (also
run at daemon start) puts the active bans back.
"""

import json
import re
import shlex

from . import Backend, CommandError, all_failed, all_ok, register

SAFE_COMMENT = re.compile(r"[^A-Za-z0-9 _.:/@+-]")


def _ports(text, where="[backend:nftables]"):
    from ..sshguard import parse_ports
    return parse_ports(text or "80, 443", where)


@register
class Nftables(Backend):
    name = "nftables"
    supports = ("ban",)
    self_expiring = True

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.nft = shlex.split(section.get("command", "nft"))
        self.family = section.get("family", "inet")
        self.table = section.get("table", "agentwall_respond")
        self.ports = _ports(section.get("ports", "80, 443"))
        self.docker = section.bool("docker", False)
        self.priority = section.int("priority", -10)

    def set_for(self, item):
        v6 = ":" in item.target
        if "/" in item.target:
            return "respond_net_v6" if v6 else "respond_net_v4"
        return "respond_v6" if v6 else "respond_v4"

    def sets(self):
        return ("respond_v4", "respond_v6", "respond_net_v4", "respond_net_v6")

    def ruleset(self):
        t = "%s %s" % (self.family, self.table)
        o = ["add table %s" % t]
        for name in self.sets():
            typ = "ipv6_addr" if name.endswith("v6") else "ipv4_addr"
            flags = "interval, timeout" if "_net_" in name else "timeout"
            o.append("add set %s %s { type %s; flags %s; }" % (t, name, typ, flags))
        chains = [("respond_input", "input", False)]
        if self.docker:
            chains.append(("respond_forward", "forward", True))
        for chain, hook, fwd in chains:
            o.append("add chain %s %s { type filter hook %s priority %d; policy accept; }"
                     % (t, chain, hook, self.priority))
            o.append("flush chain %s %s" % (t, chain))
            if self.ports is None:
                match = ""
            elif fwd:
                match = " meta l4proto tcp ct original proto-dst { %s }" % ", ".join(self.ports)
            else:
                match = " tcp dport { %s }" % ", ".join(self.ports)
            for name in self.sets():
                fam = "ip6" if name.endswith("v6") else "ip"
                o.append('add rule %s %s %s saddr @%s%s counter drop comment "agentwall respond"'
                         % (t, chain, fam, name, match))
        return "\n".join(o) + "\n"

    def ensure(self):
        self.run(self.nft + ["-f", "-"], self.ruleset())
        self.ready = True

    def _elem(self, it, with_timeout=True):
        if not with_timeout:
            return it.target
        comment = SAFE_COMMENT.sub("", ("%s %s" % (it.rule, it.ban_id or "")).strip())[:100]
        e = "%s timeout %ds" % (it.target, it.ttl)
        if comment:
            e += ' comment "%s"' % comment
        return e

    def _script(self, verb, items, with_timeout=True):
        groups = {}
        for it in items:
            groups.setdefault(self.set_for(it), []).append(self._elem(it, with_timeout))
        return "".join("%s element %s %s %s { %s }\n" % (verb, self.family, self.table, name, ", ".join(elems))
                       for name, elems in sorted(groups.items()))

    def _nft(self, script):
        try:
            self.run(self.nft + ["-f", "-"], script)
        except CommandError as e:
            if "No such file" in str(e) or "does not exist" in str(e):
                self.ensure()          # the table was deleted (policy reload, flush): recreate and retry
                self.run(self.nft + ["-f", "-"], script)
            else:
                raise

    def _apply(self, items):
        try:
            present = self.current() if not self.runner.dry_run else set()
            # An element's timeout cannot be changed in place: refresh = delete, then add.
            again = [it for it in items if present and it.target in present]
            if again:
                self._nft(self._script("delete", again, with_timeout=False))
            self._nft(self._script("add", items))
            return all_ok(items, "%s timeout" % ("refreshed" if again else "added with"))
        except CommandError as e:
            return all_failed(items, e)

    def _remove(self, items):
        try:
            present = self.current() if not self.runner.dry_run else None
            gone = [it for it in items if present is None or it.target in present]
            if gone:
                self._nft(self._script("delete", gone, with_timeout=False))
            out = all_ok(gone, "deleted")
            out.update({it.ban_id: ("applied", "already gone") for it in items if it not in gone})
            return out
        except CommandError as e:
            return all_failed(items, e)

    def current(self):
        found = set()
        for name in self.sets():
            try:
                _rc, out, _err = self.run(self.nft + ["-j", "list", "set", self.family, self.table, name], readonly=True)
            except CommandError as e:
                if "No such file" in str(e) or "does not exist" in str(e):
                    continue
                raise
            found.update(parse_elements(out))
        return found


def parse_elements(text):
    """Addresses and networks in the JSON of 'nft -j list set'."""
    out = set()
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return out
    for obj in data.get("nftables", []):
        s = obj.get("set")
        if not s:
            continue
        for e in s.get("elem", []) or []:
            val = e.get("elem", {}).get("val") if isinstance(e, dict) and "elem" in e else e
            if isinstance(val, str):
                out.add(val)
            elif isinstance(val, dict) and "prefix" in val:
                out.add("%s/%d" % (val["prefix"]["addr"], val["prefix"]["len"]))
            elif isinstance(val, dict) and "range" in val:
                out.add("%s-%s" % tuple(val["range"]))
    return out
