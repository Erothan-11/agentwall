# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""ipset + iptables, for hosts that still use the iptables front end.

Two hash:net sets with per-entry timeouts (agentwall_v4, agentwall_v6) and
one DROP rule per chain that references them. 'ipset add ... timeout N
-exist' refreshes the timeout of an entry that is already there, so a
repeated ban only extends it.

Chains: INPUT by default. On Docker hosts add DOCKER-USER (docker = yes),
the chain Docker leaves for your own rules in front of the published ports.
After DNAT the destination port is the container's, so the DOCKER-USER
rules match the published port with '-m conntrack --ctorigdstport'. This
works with iptables-legacy and with iptables-nft, which both support the
set match.
"""

import re
import shlex

from . import Backend, CommandError, all_failed, all_ok, register
from .nftables import _ports


@register
class Ipset(Backend):
    name = "ipset"
    supports = ("ban",)
    self_expiring = True

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.ipset = shlex.split(section.get("ipset", "ipset"))
        self.iptables = shlex.split(section.get("iptables", "iptables"))
        self.ip6tables = shlex.split(section.get("ip6tables", "ip6tables"))
        self.set_v4 = section.get("set_v4", "agentwall_v4")
        self.set_v6 = section.get("set_v6", "agentwall_v6")
        self.chains = section.list("chains", "INPUT")
        if section.bool("docker", False) and "DOCKER-USER" not in self.chains:
            self.chains.append("DOCKER-USER")
        self.ports = _ports(section.get("ports", "80, 443"))

    def _set(self, it):
        return self.set_v6 if ":" in it.target else self.set_v4

    def rules(self, chain, setname):
        """iptables rule specs (without -A/-I chain) for one chain and set."""
        base = ["-m", "set", "--match-set", setname, "src"]
        if self.ports is None:
            return [base + ["-m", "comment", "--comment", "agentwall respond", "-j", "DROP"]]
        if chain == "DOCKER-USER":
            out = []
            for p in self.ports:
                out.append(base + ["-p", "tcp", "-m", "conntrack", "--ctorigdstport", p.replace("-", ":"),
                                   "-m", "comment", "--comment", "agentwall respond", "-j", "DROP"])
            return out
        return [base + ["-p", "tcp", "-m", "multiport", "--dports", ",".join(p.replace("-", ":") for p in self.ports),
                        "-m", "comment", "--comment", "agentwall respond", "-j", "DROP"]]

    def ensure(self):
        self.run(self.ipset + ["create", self.set_v4, "hash:net", "family", "inet", "timeout", "0", "-exist"])
        self.run(self.ipset + ["create", self.set_v6, "hash:net", "family", "inet6", "timeout", "0", "-exist"])
        for tool, setname in ((self.iptables, self.set_v4), (self.ip6tables, self.set_v6)):
            for chain in self.chains:
                for spec in self.rules(chain, setname):
                    rc, _o, _e = self.run(tool + ["-C", chain] + spec, check=False) if not self.runner.dry_run \
                        else (1, "", "")
                    if rc != 0:
                        self.run(tool + ["-I", chain, "1"] + spec)
        self.ready = True

    def _restore(self, lines):
        self.run(self.ipset + ["-exist", "restore"], "".join(lines))

    def _apply(self, items):
        lines = ["add %s %s timeout %d\n" % (self._set(it), it.target, it.ttl) for it in items]
        try:
            self._restore(lines)
            return all_ok(items, "added (timeout %ss)" % ("/".join(sorted({str(i.ttl) for i in items}))[:40]))
        except CommandError as e:
            return all_failed(items, e)

    def _remove(self, items):
        lines = ["del %s %s\n" % (self._set(it), it.target) for it in items]
        try:
            self._restore(lines)
            return all_ok(items, "deleted")
        except CommandError as e:
            return all_failed(items, e)

    def current(self):
        found = set()
        for s in (self.set_v4, self.set_v6):
            try:
                _rc, out, _e = self.run(self.ipset + ["list", s, "-output", "save"], readonly=True)
            except CommandError:
                continue
            for line in out.splitlines():
                m = re.match(r"^add \S+ (\S+)", line)
                if m:
                    t = m.group(1)
                    found.add(t[:-3] if t.endswith("/32") else (t[:-4] if t.endswith("/128") else t))
        return found
