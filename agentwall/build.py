# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared state for the policy compilers: ranges, flagged addresses, headers, output."""

import difflib
import hashlib
import ipaddress
import json
import os

from . import __version__
from .policy import bot_class, request_class, make_key
from .verify import VERIFIED, UNVERIFIABLE, parse_ip


class FlagTable:
    """Addresses and networks flagged by a detect run, longest prefix wins."""

    def __init__(self, entries):
        # entries: list of (ip_network, flag, reason), any order
        self.entries = sorted(entries, key=lambda e: (e[0].version, e[0].network_address,
                                                      e[0].prefixlen, e[1]))
        self._by_len = {}
        for net, flag, _ in self.entries:
            self._by_len.setdefault((net.version, net.prefixlen), {})[net] = flag
        self._cache = {}

    def __len__(self):
        return len(self.entries)

    def lookup(self, ip_s):
        if ip_s in self._cache:
            return self._cache[ip_s]
        flag = ""
        ip = parse_ip(ip_s)
        if ip is not None:
            for (version, plen) in sorted(self._by_len, key=lambda k: -k[1]):
                if version != ip.version:
                    continue
                net = ipaddress.ip_network("%s/%d" % (ip, plen), strict=False)
                if net in self._by_len[(version, plen)]:
                    flag = self._by_len[(version, plen)][net]
                    break
        self._cache[ip_s] = flag
        return flag

    def by_flag(self, flag):
        return [e[0] for e in self.entries if e[1] == flag]


def _add(entries, net_s, flag, reason):
    try:
        net = ipaddress.ip_network(net_s, strict=False)
    except ValueError:
        return
    prev = entries.get(net)
    order = {"spoofed": 0, "score-deny": 1, "score-limit": 2}
    if prev is None or order[flag] < order[prev[0]]:
        entries[net] = (flag, reason)


def flags_from_detect(data, policy):
    """FlagTable from the JSON written by 'agentwall detect --json'."""
    entries = {}
    for s in data.get("spoofers", []):
        _add(entries, s["ip"], "spoofed", "claims %s" % s.get("claims", "a bot"))
    for c in data.get("clients", []):
        flag = policy.score_flag(c.get("score"))
        if flag:
            _add(entries, c["ip"], flag, "score %s" % c["score"])
    for n in data.get("high_score_networks", []):
        flag = policy.score_flag(n.get("score"))
        if flag:
            _add(entries, n["network"], flag, "network score %s" % n["score"])
    return FlagTable([(net, f, r) for net, (f, r) in entries.items()])


def flags_from_classification(cl, policy):
    """The FlagTable a detect run over the same logs would produce."""
    entries = {}
    for (r, s), st in zip(cl.matched, cl.statuses):
        if st == "spoofed":
            _add(entries, r.ip, "spoofed", "claims %s" % s.name)
    for ip, sc in cl.ip_scores.items():
        flag = policy.score_flag(sc.score if sc.scored else None)
        if flag:
            _add(entries, ip, flag, "score %d" % sc.score)
    for net in cl.flagged_nets:
        flag = policy.score_flag(cl.net_scores[net].score)
        if flag:
            _add(entries, net, flag, "network score %d" % cl.net_scores[net].score)
    return FlagTable([(net, f, r) for net, (f, r) in entries.items()])


def request_keys(cl, flags):
    """Policy key for every classified request."""
    keys = []
    for (r, s), st in zip(cl.matched, cl.statuses):
        flag = flags.lookup(r.ip)
        cat, vstate = request_class(s, st, flag)
        bot = s.name if s is not None else ""
        keys.append(make_key(flag, cat, vstate, bot, r.method, r.path))
    return keys


class BuildContext:
    def __init__(self, policy, signatures, cache, flags=None, detect_label=None, options=None):
        self.policy = policy
        self.sigs = signatures
        self.traffic = [s for s in signatures if s.regex is not None]
        self.bots = [s for s in self.traffic if not s.is_library]
        self.libraries = [s for s in self.traffic if s.is_library]
        self.cache = cache
        self.flags = flags or FlagTable([])
        self.detect_label = detect_label
        self.options = options or {}
        self.warnings = []
        self._load_ranges()

    def _load_ranges(self):
        self.lists = []
        self.bot_lists = {}
        index, missing = {}, []
        for sig in self.bots:
            if "ranges" not in sig.verify:
                continue
            idxs = []
            for url in sig.ranges:
                if url not in index:
                    nets = self.cache.networks(url) if self.cache else None
                    if nets is None:
                        if url not in missing:
                            missing.append(url)
                        continue
                    index[url] = len(self.lists)
                    fetched = self.cache.fetched(url)
                    self.lists.append({"url": url, "nets": collapse(nets), "index": index[url],
                                       "fetched": fetched.strftime("%Y-%m-%d") if fetched else "unknown"})
                idxs.append(index[url])
            if idxs:
                self.bot_lists[sig.name] = idxs
        if missing:
            names = sorted({s.name for s in self.bots for u in s.ranges if u in missing})
            self.warnings.append("%d range list(s) not in the cache, so %s cannot be verified by address "
                                 "and count as unverifiable; run 'agentwall update-ranges'"
                                 % (len(missing), ", ".join(names)))

    def verifiable(self, sig):
        return sig.name in self.bot_lists

    def bot_nets(self, sig):
        nets = []
        for i in self.bot_lists.get(sig.name, []):
            nets.extend(self.lists[i]["nets"])
        return collapse(nets)

    def classes(self, sig):
        """(class when verified or None, class otherwise) for a bot signature."""
        if sig.forged:
            return None, ("spoofed", "spoofed")
        if self.verifiable(sig):
            return bot_class(sig, VERIFIED), ("spoofed", "spoofed")
        return None, bot_class(sig, UNVERIFIABLE)

    def honest_class(self, sig):
        """The class a bot gets when it really is who it says (used for robots.txt)."""
        if sig.regex is None or sig.verify or sig.forged:
            cat, vstate = bot_class(sig, VERIFIED)
        else:
            cat, vstate = bot_class(sig, UNVERIFIABLE)
        return cat, vstate

    def all_verified_nets(self):
        out = {}
        for sig in self.bots:
            if self.verifiable(sig):
                for i in self.bot_lists[sig.name]:
                    out.setdefault(i, self.lists[i])
        return [out[i] for i in sorted(out)]

    def header(self, target, prefix="#"):
        pol = self.policy
        digest = hashlib.sha256(pol.text.replace("\r\n", "\n").encode("utf-8")).hexdigest()[:16]
        lines = [
            "Generated by agentwall %s 'policy build --target %s'." % (__version__, target),
            "Policy: %s (sha256 %s)%s" % (os.path.basename(pol.path), digest,
                                          ", " + pol.name if pol.name else ""),
        ]
        if self.lists:
            dates = sorted(l["fetched"] for l in self.lists)
            lines.append("Verified ranges: %d list(s) from the local cache, fetched %s%s."
                         % (len(self.lists), dates[0], "" if dates[0] == dates[-1] else " to " + dates[-1]))
        else:
            lines.append("Verified ranges: none cached; every bot counts as unverifiable.")
        if self.detect_label:
            lines.append("Flagged addresses: %d from %s." % (len(self.flags), self.detect_label))
        else:
            lines.append("Flagged addresses: none (pass --detect REPORT.json to add a detect run).")
        lines.append("Do not edit by hand: change the policy and build again.")
        return "\n".join(("%s %s" % (prefix, l)).rstrip() for l in lines) + "\n"


def collapse(nets):
    v4 = sorted({n for n in nets if n.version == 4})
    v6 = sorted({n for n in nets if n.version == 6})
    return list(ipaddress.collapse_addresses(v4)) + list(ipaddress.collapse_addresses(v6))


def write_outputs(files, out_dir):
    """files: {relative path: text}. Writes with LF endings. Returns the paths written."""
    written = []
    for rel in sorted(files):
        path = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(files[rel])
        os.replace(tmp, path)
        written.append(path)
    return written


def diff_outputs(files, out_dir):
    """Unified diff between generated files and what is in out_dir."""
    chunks = []
    for rel in sorted(files):
        path = os.path.join(out_dir, rel)
        old = ""
        if os.path.isfile(path):
            with open(path, encoding="utf-8", newline="") as f:
                old = f.read().replace("\r\n", "\n")
        if old == files[rel]:
            continue
        chunks.extend(difflib.unified_diff(old.splitlines(True), files[rel].splitlines(True),
                                           "a/" + rel.replace(os.sep, "/"), "b/" + rel.replace(os.sep, "/")))
    return "".join(c if c.endswith("\n") else c + "\n" for c in chunks)


def load_detect(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get("tool") != "agentwall":
        raise ValueError("%s is not a report from 'agentwall detect --json'" % path)
    return data

