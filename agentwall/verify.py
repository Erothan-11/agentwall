# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bot verification: published IP ranges (cached locally) and forward-confirmed rDNS."""

import ipaddress
import json
import os
import queue
import re
import socket
import threading
import time
import urllib.request
from collections import deque
from datetime import datetime, timezone

VERIFIED, SPOOFED, UNVERIFIABLE, NOT_A_BOT = "verified", "spoofed", "unverifiable", "not-a-bot"

USER_AGENT = "agentwall-update-ranges/0.1 (+https://github.com/Erothan-11/agentwall)"
MAX_RANGE_BYTES = 8 * 1024 * 1024


def default_cache_dir():
    env = os.environ.get("AGENTWALL_CACHE_DIR")
    if env:
        return env
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "agentwall")


# Addresses that cannot be a crawler on the Internet: when one claims a bot,
# a proxy, NAT or a container gateway (Docker's userland proxy, for one) is
# hiding the real client, so the claim can be neither confirmed nor refuted.
INTERNAL = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"))


def is_internal(ip):
    return any(ip.version == n.version and ip in n for n in INTERNAL)


def parse_ip(value):
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except (ValueError, AttributeError):
        return None


def _as_network(value):
    v = value.strip()
    if not v or not any(c.isdigit() for c in v) or ("." not in v and ":" not in v):
        return None
    try:
        return ipaddress.ip_network(v, strict=False)
    except ValueError:
        return None


def extract_prefixes(text):
    """Return the IP networks found in a published range document.

    Handles the Google-style {"prefixes": [{"ipv4Prefix": ...}, {"ipv6Prefix": ...}]}
    layout and its variants (bare addresses instead of CIDRs, plain lists, other
    key names) by walking every string value of the JSON. Plain text with one
    CIDR per line is accepted too. HTML is rejected.
    """
    text = text.strip()
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text or text.startswith("<"):
        return []
    nets = []
    try:
        data = json.loads(text)
    except ValueError:
        data = None
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            for tok in re.split(r"[\s,;]+", line):
                n = _as_network(tok)
                if n is not None:
                    nets.append(n)
    if data is not None:
        pending = deque([data])
        while pending:
            item = pending.popleft()
            if isinstance(item, dict):
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
            elif isinstance(item, str):
                n = _as_network(item)
                if n is not None:
                    nets.append(n)
    seen, out = set(), []
    for n in nets:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _safe_name(url):
    name = re.sub(r"^https?://", "", url)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")
    name = name[:150]
    return name if name.endswith(".json") else name + ".json"


def _fmt_time(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_time(s):
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def http_get(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json, text/plain"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_RANGE_BYTES + 1)
        if len(data) > MAX_RANGE_BYTES:
            raise ValueError("response larger than %d bytes" % MAX_RANGE_BYTES)
        charset = resp.headers.get_content_charset() or "utf-8"
        return data.decode(charset, errors="replace")


class RangeCache:
    """Local copies of published range lists plus an index with fetch dates."""

    def __init__(self, cache_dir=None):
        self.dir = cache_dir or default_cache_dir()
        self.ranges_dir = os.path.join(self.dir, "ranges")
        self.index_path = os.path.join(self.dir, "index.json")
        self.index = {"version": 1, "sources": {}}
        if os.path.isfile(self.index_path):
            with open(self.index_path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict) and isinstance(loaded.get("sources"), dict):
                self.index = loaded
        self._nets = {}

    def entry(self, url):
        return self.index["sources"].get(url)

    def fetched(self, url):
        e = self.entry(url)
        return _read_time(e.get("fetched")) if e else None

    def networks(self, url):
        """Networks for url from the cache, or None if it was never fetched."""
        if url in self._nets:
            return self._nets[url]
        e = self.entry(url)
        nets = None
        if e and e.get("file"):
            path = os.path.join(self.ranges_dir, e["file"])
            if os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as f:
                    nets = extract_prefixes(f.read())
        self._nets[url] = nets
        return nets

    def store(self, url, text, fetched=None, note=None):
        nets = extract_prefixes(text)
        if not nets:
            raise ValueError("no IP prefixes found (not a range list?)")
        os.makedirs(self.ranges_dir, exist_ok=True)
        name = _safe_name(url)
        tmp = os.path.join(self.ranges_dir, name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, os.path.join(self.ranges_dir, name))
        entry = {"file": name, "fetched": _fmt_time(fetched or datetime.now(timezone.utc)),
                 "prefixes": len(nets)}
        if note:
            entry["note"] = note
        self.index["sources"][url] = entry
        self._nets[url] = nets
        return len(nets)

    def save(self):
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.index_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.index, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, self.index_path)

    def update(self, urls, timeout=20.0, getter=None):
        """Download every URL. Failures keep the previous copy."""
        getter = getter or http_get
        results = []
        for url in urls:
            try:
                count = self.store(url, getter(url, timeout))
                results.append({"url": url, "ok": True, "prefixes": count, "error": None})
            except Exception as e:  # network, HTTP and parse errors all end up here
                prev = self.entry(url)
                results.append({"url": url, "ok": False, "prefixes": prev.get("prefixes") if prev else None,
                                "error": str(e) or e.__class__.__name__})
        self.save()
        return results


class ReverseDNS:
    """Forward-confirmed reverse DNS with a thread pool, a deadline and a cache."""

    def __init__(self, timeout=2.0, workers=16, gethostbyaddr=None, getaddrinfo=None):
        self.timeout = timeout
        self.workers = max(1, workers)
        self._gethostbyaddr = gethostbyaddr or socket.gethostbyaddr
        self._getaddrinfo = getaddrinfo or socket.getaddrinfo
        self.cache = {}

    def _one(self, ip):
        try:
            host = self._gethostbyaddr(ip)[0].rstrip(".").lower()
        except (socket.herror, socket.gaierror, OSError):
            return (None, False, "no PTR record")
        try:
            infos = self._getaddrinfo(host, None)
        except (socket.gaierror, OSError):
            return (host, False, "PTR %s does not resolve" % host)
        target = parse_ip(ip)
        forward = {parse_ip(i[4][0].split("%", 1)[0]) for i in infos}
        if target in forward:
            return (host, True, None)
        return (host, False, "PTR %s does not resolve back to %s" % (host, ip))

    def lookup_many(self, ips):
        pending = [ip for ip in dict.fromkeys(ips) if ip not in self.cache]
        if pending:
            q = queue.Queue()
            for ip in pending:
                q.put(ip)
            results = {}
            lock = threading.Lock()

            def worker():
                while True:
                    try:
                        ip = q.get_nowait()
                    except queue.Empty:
                        return
                    r = self._one(ip)
                    with lock:
                        results[ip] = r

            threads = [threading.Thread(target=worker, daemon=True)
                       for _ in range(min(self.workers, len(pending)))]
            for t in threads:
                t.start()
            rounds = -(-len(pending) // len(threads))
            deadline = time.monotonic() + self.timeout * rounds + 1.0
            for t in threads:
                t.join(max(0.0, deadline - time.monotonic()))
            with lock:
                for ip in pending:
                    self.cache[ip] = results.get(ip, (None, False, "lookup timed out"))
        return {ip: self.cache[ip] for ip in ips}


def host_matches(host, suffixes):
    host = (host or "").lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in suffixes)


class Verifier:
    def __init__(self, cache, rdns=False, rdns_timeout=2.0, rdns_workers=16,
                 max_age_days=7, now=None, resolver=None):
        self.cache = cache
        self.rdns_enabled = rdns
        self.resolver = resolver or ReverseDNS(rdns_timeout, rdns_workers)
        self.max_age_days = max_age_days
        self.now = now or datetime.now(timezone.utc)
        self.warnings = []
        self._sets = {}
        self._missing = set()
        self._stale = {}

    def _rangeset(self, sig):
        if sig.name in self._sets:
            return self._sets[sig.name]
        nets, any_cached = [], False
        for url in sig.ranges:
            n = self.cache.networks(url)
            if n is None:
                self._missing.add(url)
                continue
            any_cached = True
            nets.extend((net, url) for net in n)
            fetched = self.cache.fetched(url)
            if fetched is not None:
                age = (self.now - fetched).total_seconds() / 86400.0
                if age > self.max_age_days:
                    self._stale[url] = age
        result = nets if any_cached else None
        self._sets[sig.name] = result
        return result

    @staticmethod
    def _in(ip, nets):
        for net, url in nets:
            if net.version == ip.version and ip in net:
                return net, url
        return None

    def verify(self, pairs):
        """pairs: iterable of (ip string, Signature). Returns {(ip, name): (status, detail)}."""
        out, need_rdns = {}, {}
        for ip_s, sig in pairs:
            key = (ip_s, sig.name)
            if key in out:
                continue
            if getattr(sig, "forged", False):
                out[key] = (SPOOFED, "%s is a robots.txt token only; the operator never sends it "
                                     "as a User-Agent" % sig.name)
                continue
            if not sig.verify:
                out[key] = (UNVERIFIABLE, "operator publishes no way to verify")
                continue
            ip = parse_ip(ip_s)
            if ip is None:
                out[key] = (UNVERIFIABLE, "client address is not an IP")
                continue
            if is_internal(ip):
                out[key] = (UNVERIFIABLE, "internal address: a proxy or container gateway hides the client")
                continue
            nets = self._rangeset(sig) if "ranges" in sig.verify else None
            can_rdns = "rdns" in sig.verify and self.rdns_enabled
            if nets is not None:
                hit = self._in(ip, nets)
                if hit:
                    out[key] = (VERIFIED, "in published range %s" % hit[0])
                    continue
                if can_rdns:
                    need_rdns[key] = (sig, "not in %d published ranges" % len(nets))
                else:
                    out[key] = (SPOOFED, "not in %d published ranges" % len(nets))
                continue
            if can_rdns:
                need_rdns[key] = (sig, None)
            elif "ranges" in sig.verify:
                out[key] = (UNVERIFIABLE, "range list not cached, run update-ranges")
            else:
                out[key] = (UNVERIFIABLE, "needs reverse DNS, use --rdns")
        if need_rdns:
            lookups = self.resolver.lookup_many([k[0] for k in need_rdns])
            for key, (sig, range_note) in need_rdns.items():
                host, confirmed, err = lookups[key[0]]
                prefix = range_note + "; " if range_note else ""
                if confirmed and host_matches(host, sig.rdns):
                    out[key] = (VERIFIED, "rDNS %s confirmed" % host)
                elif confirmed:
                    out[key] = (SPOOFED, "%srDNS %s is not under %s" % (prefix, host, ", ".join(sig.rdns)))
                elif err == "lookup timed out" and not range_note:
                    out[key] = (UNVERIFIABLE, "rDNS lookup timed out")
                else:
                    out[key] = (SPOOFED, prefix + "rDNS: " + err)
        self._build_warnings()
        return out

    def _build_warnings(self):
        self.warnings = []
        if self._missing:
            self.warnings.append("%d range list(s) not in cache %s; run 'agentwall update-ranges'"
                                 % (len(self._missing), self.cache.dir))
        if self._stale:
            oldest = max(self._stale.values())
            self.warnings.append("%d range list(s) older than %d days (oldest %.0f days); "
                                 "run 'agentwall update-ranges'"
                                 % (len(self._stale), self.max_age_days, oldest))
