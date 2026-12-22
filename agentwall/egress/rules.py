# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Firewall rules that leave an agent no way out but the egress proxy.

A proxy set in HTTPS_PROXY is advice: any process can ignore the variable
and open a socket. The rules here make it binding for one dedicated agent
user (owner match on the socket uid) or one cgroup (a systemd unit or a
container's cgroup): their outgoing connections may reach the proxy port on
loopback, optionally a DNS resolver, and nothing else.

Generated text is printed. Only nftables output can be applied, and only
with --apply: the file is checked with 'nft -c -f' first, then loaded. The
rules match locally generated traffic of that uid or cgroup only (the
output hook), never input, and first of all return for packets whose
source port is an SSH port, so a login session of the agent user (sshd's
session process runs under that uid) is never cut. Root (uid 0) is
refused: its sockets include sshd itself.
"""

import os
import re
import subprocess
import tempfile

from ..respond import sshguard

TABLE = "agentwall_egress"
CGROUP_RE = re.compile(r"^[A-Za-z0-9_.@:/-]+$")


def _ports(ssh_ports):
    return ", ".join(str(p) for p in sorted(ssh_ports))


def ssh_ports(extra=(), files=None):
    """22, the sshd_config ports and the extra ones."""
    ports = {22} | sshguard.sshd_ports(files)
    for p in extra or ():
        p = int(p)
        if not 0 < p < 65536:
            raise ValueError("bad SSH port %r" % p)
        ports.add(p)
    return ports


def _who(uid, cgroup):
    if (uid is None) == (not cgroup):
        raise ValueError("give exactly one of --uid or --cgroup")
    if uid is not None:
        uid = int(uid)
        if uid == 0:
            raise ValueError("uid 0 is refused: root's sockets include sshd; run the agent as its own user")
        if uid < 0:
            raise ValueError("bad uid")
        return uid, None
    cg = cgroup.strip().strip("/")
    if not cg or not CGROUP_RE.match(cg) or ".." in cg.split("/"):
        raise ValueError("bad cgroup path %r (like system.slice/agent.service)" % cgroup)
    return None, cg


def nftables(proxy_port, uid=None, cgroup=None, dns=(), ssh=(22,), allow_loopback=(), log=True):
    """nftables ruleset (inet family) for one uid or cgroup v2 path."""
    uid, cg = _who(uid, cgroup)
    match = "meta skuid %d" % uid if uid is not None else 'socket cgroupv2 level %d "%s"' % (len(cg.split("/")), cg)
    who = "uid %d" % uid if uid is not None else "cgroup %s" % cg
    lo_ports = sorted(set([int(proxy_port)] + [int(p) for p in allow_loopback]))
    lp = ", ".join(str(p) for p in lo_ports)
    lines = [
        "#!/usr/sbin/nft -f",
        "# agentwall egress: %s may only reach the egress proxy (127.0.0.1/::1 port %d)." % (who, int(proxy_port)),
        "# Output hook only: no input rule, no other user's traffic, SSH source ports always returned.",
        "# Remove with: nft delete table inet %s" % TABLE,
        "table inet %s" % TABLE,
        "delete table inet %s" % TABLE,
        "table inet %s {" % TABLE,
        "    chain output {",
        "        type filter hook output priority filter; policy accept;",
        "        %s jump agent" % match,
        "    }",
        "    chain agent {",
        "        tcp sport { %s } return comment \"SSH sessions are never touched\"" % _ports(ssh),
        "        oifname \"lo\" ip daddr 127.0.0.1 tcp dport { %s } accept" % lp,
        "        oifname \"lo\" ip6 daddr ::1 tcp dport { %s } accept" % lp,
    ]
    for d in dns:
        fam = "ip6" if ":" in d else "ip"
        lines.append("        %s daddr %s udp dport 53 accept" % (fam, d))
        lines.append("        %s daddr %s tcp dport 53 accept" % (fam, d))
    if log:
        lines.append('        limit rate 10/minute log prefix "agentwall-egress-drop " level info')
    lines += ["        meta l4proto tcp reject with tcp reset",
              "        reject with icmpx type admin-prohibited",
              "    }",
              "}"]
    return "\n".join(lines) + "\n"


def iptables(proxy_port, uid=None, cgroup=None, dns=(), ssh=(22,), allow_loopback=(), log=True):
    """iptables and ip6tables commands (print only)."""
    uid, cg = _who(uid, cgroup)
    match = "-m owner --uid-owner %d" % uid if uid is not None else "-m cgroup --path %s" % cg
    lo_ports = sorted(set([int(proxy_port)] + [int(p) for p in allow_loopback]))
    out = ["# agentwall egress: the agent may only reach the egress proxy on loopback.",
           "# Output chain only; SSH source ports return first. Review, then run as root."]
    chain = "AGENTWALL_EGRESS"
    for tool, lo in (("iptables", "127.0.0.1"), ("ip6tables", "::1")):
        out += ["%s -N %s" % (tool, chain),
                "%s -A %s -p tcp -m multiport --sports %s -j RETURN" % (tool, chain,
                                                                     ",".join(str(p) for p in sorted(ssh))),
                "%s -A %s -o lo -d %s -p tcp -m multiport --dports %s -j ACCEPT" % (
                    tool, chain, lo, ",".join(str(p) for p in lo_ports))]
        for d in dns:
            if (":" in d) == (tool == "ip6tables"):
                out += ["%s -A %s -d %s -p udp --dport 53 -j ACCEPT" % (tool, chain, d),
                        "%s -A %s -d %s -p tcp --dport 53 -j ACCEPT" % (tool, chain, d)]
        if log:
            out.append('%s -A %s -m limit --limit 10/min -j LOG --log-prefix "agentwall-egress-drop "' % (tool, chain))
        out += ["%s -A %s -p tcp -j REJECT --reject-with tcp-reset" % (tool, chain),
                "%s -A %s -j REJECT" % (tool, chain),
                "%s -A OUTPUT %s -j %s" % (tool, match, chain)]
    out.append("# Remove: iptables -D OUTPUT %s -j %s; iptables -F %s; iptables -X %s (and the same with ip6tables)"
               % (match, chain, chain, chain))
    return "\n".join(out) + "\n"


def docker(proxy_port, policy_path="/etc/agentwall/egress.ini", image="python:3.12-slim"):
    """A compose file: the agent on an internal network whose only exit is the proxy container."""
    return """# agentwall egress: Docker setup. The agent container is only on 'agent-internal',
# a network with no route out (internal: true); the egress container is on both
# networks and is the agent's only way to the Internet. No host firewall change.
services:
  egress:
    image: %(image)s
    working_dir: /opt/agentwall
    command: ["python", "-m", "agentwall", "egress", "proxy", "--policy", "/etc/agentwall/egress.ini",
              "--listen", "0.0.0.0:%(port)d"]
    volumes:
      - ./agentwall-src:/opt/agentwall:ro
      - %(policy)s:/etc/agentwall/egress.ini:ro
      - ./egress-logs:/var/log/agentwall
    networks: [agent-internal, outside]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
  agent:
    image: your-agent-image
    environment:
      HTTPS_PROXY: http://egress:%(port)d
      HTTP_PROXY: http://egress:%(port)d
      NO_PROXY: ""
    networks: [agent-internal]
    # no 'ports:' and no other network: nothing else is reachable
networks:
  agent-internal:
    internal: true
  outside: {}
""" % {"image": image, "port": int(proxy_port), "policy": policy_path}


def apply_nft(text, nft="nft", runner=None):
    """Check then load an nftables ruleset. runner(argv) -> (returncode, output); tests pass their own."""
    if os.name != "posix":
        raise ValueError("--apply needs Linux with nftables")
    if TABLE not in text or "hook input" in text:
        raise ValueError("refusing to apply a ruleset that was not generated by 'egress rules'")
    if runner is None:
        def runner(argv):
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            return p.returncode, p.stdout
    fd, path = tempfile.mkstemp(prefix="agentwall-egress-", suffix=".nft")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        rc, out = runner([nft, "-c", "-f", path])
        if rc != 0:
            raise ValueError("nft -c refused the ruleset: %s" % (out or "").strip()[:500])
        rc, out = runner([nft, "-f", path])
        if rc != 0:
            raise ValueError("nft -f failed: %s" % (out or "").strip()[:500])
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    return True
