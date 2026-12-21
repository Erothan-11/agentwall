# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""nftables: sets of verified crawler ranges and a deny set with timeouts.

The firewall cannot see User-Agents or paths, so this target only carries
what is known by address: verified ranges (never dropped here) and the
spoofers and high-score clients of a detect run, which expire on their own.
"""

DEFAULT_PORTS = "80, 443"


def _set(o, name, family, nets, timeout=None, comment=""):
    typ = "ipv4_addr" if family == 4 else "ipv6_addr"
    o.append("    set %s {" % name)
    if comment:
        o.append("        # %s" % comment)
    o.append("        type %s" % typ)
    o.append("        flags interval%s" % (", timeout" if timeout else ""))
    if timeout:
        o.append("        timeout %s" % timeout)
    if nets:
        o.append("        elements = {")
        for i, n in enumerate(nets):
            o.append("            %s%s" % (n, "," if i < len(nets) - 1 else ""))
        o.append("        }")
    o.append("    }")


def ruleset(ctx):
    pol = ctx.policy
    timeout = ctx.options.get("nft_timeout") or "24h"
    ports = ctx.options.get("nft_ports") or DEFAULT_PORTS
    verified = []
    for l in ctx.all_verified_nets():
        verified.extend(l["nets"])
    from ..build import collapse
    verified = collapse(verified)
    deny_flags = []
    if pol.defaults["spoofed"] in ("deny", "challenge", "tarpit"):
        deny_flags.append("spoofed")
    if pol.deny_above:
        deny_flags.append("score-deny")
    deny = collapse([n for f in deny_flags for n in ctx.flags.by_flag(f)])
    o = ctx.header("nftables").rstrip("\n").split("\n") + [
        "#",
        "# Load with: nft -f agentwall.nft   (check first with: nft -c -f agentwall.nft)",
        "# Own table, so it can be reloaded or deleted without touching other rules:",
        "#   nft delete table inet agentwall",
        "# Deny set: %s from the detect run, each entry expires after %s." % (
            " and ".join(deny_flags) or "nothing", timeout),
        "# Live bans from 'agentwall respond' are in their own table (inet agentwall_respond),",
        "# so reloading this file does not remove them.",
        "",
        "table inet agentwall",
        "delete table inet agentwall",
        "",
        "table inet agentwall {",
    ]
    v4 = [n for n in verified if n.version == 4]
    v6 = [n for n in verified if n.version == 6]
    _set(o, "verified_v4", 4, v4, comment="published ranges of verified crawlers")
    _set(o, "verified_v6", 6, v6)
    d4 = [n for n in deny if n.version == 4]
    d6 = [n for n in deny if n.version == 6]
    _set(o, "deny_v4", 4, d4, timeout=timeout, comment="spoofed bots and high-score clients")
    _set(o, "deny_v6", 6, d6, timeout=timeout)
    o += [
        "",
        "    # prerouting sees the public port before Docker's DNAT, so published",
        "    # container ports are covered as well as local services.",
        "    chain prerouting {",
        "        type filter hook prerouting priority mangle - 5; policy accept;",
        "        ip saddr @verified_v4 return",
        "        ip6 saddr @verified_v6 return",
        "        ip saddr @deny_v4 tcp dport { %s } counter drop" % ports,
        "        ip6 saddr @deny_v6 tcp dport { %s } counter drop" % ports,
        "    }",
        "}",
    ]
    return "\n".join(o) + "\n"


def build(ctx):
    return {"nftables/agentwall.nft": ruleset(ctx)}
