# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Egress allowlist policy: which hosts, ports and schemes an agent may reach.

One INI file (examples/egress.ini, docs/egress.md) with an [egress] section
for the proxy, [events] and [alerts] like the other modules, and one
[profile:NAME] section per agent profile:

    hosts               api.example.com (exact), *.example.org (any subdomain,
                        not the apex), .example.net (apex and subdomains);
                        HOST:PORT allows that host on that port only
    deny_hosts          the same patterns, refused even when hosts matches
    ports               allowed ports (default 443); ranges like 8000-8100
    schemes             https, http (default https); CONNECT counts as https
    cidrs               networks allowed by address, also inside the deny
                        ranges (an internal API); never a metadata address
    methods             allowed methods for plain HTTP (default: any)
    max_request_bytes   upload cap per connection (default 10 MiB)
    max_response_bytes  download cap per connection (default 100 MiB)
    rate                requests per host: N/second, N/minute or N/hour
                        (default 120/minute)
    require_tls         CONNECT tunnels must start with a TLS ClientHello
    check_sni           the ClientHello SNI must be the CONNECT host
    listen              port (or address:port) the proxy serves this profile on

The functions other code can call (the guardrails proxy, an in-house agent):

    load(path=None, text=None) -> Policy
    Policy.decide(url, profile="default", addresses=None) -> Decision
    Policy.check_addresses(profile, addresses) -> Decision or None
    check_url(url, path=None, profile="default", resolve=False) -> Decision

A Decision is (allowed, kind, reason, scheme, host, port, profile, address);
kind is "allow", "deny" or "ssrf". decide() without addresses judges the
host name only: the address check happens when the proxy has resolved the
name, on the very address it then connects to (no second lookup, so a DNS
answer that changes between check and connect, rebinding, cannot slip past).
"""

import fnmatch
import ipaddress
import os
import socket
import threading
import time
from urllib.parse import urlsplit

from ..dconfig import Config

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SIGNATURES = os.path.join(ROOT, "signatures", "egress.ini")
DEFAULT_PORT = 3128

PROFILE_KEYS = ("hosts", "deny_hosts", "ports", "schemes", "cidrs", "methods", "max_request_bytes",
                "max_response_bytes", "rate", "require_tls", "check_sni", "listen")


class _Known(dict):
    """Section names for Config: fixed ones plus any profile:NAME."""

    def __contains__(self, s):
        return dict.__contains__(self, s) or (isinstance(s, str) and s.startswith("profile:") and len(s) > 8)

    def __getitem__(self, s):
        if not dict.__contains__(self, s) and isinstance(s, str) and s.startswith("profile:"):
            return PROFILE_KEYS
        return dict.__getitem__(self, s)


KNOWN = _Known({
    "egress": ("listen", "default_profile", "signatures", "log", "allow_events", "max_connections",
               "connect_timeout", "idle_timeout", "max_seconds", "max_header_bytes"),
    "events": ("file", "max_bytes", "backups", "client_ip"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port", "smtp_user",
               "smtp_password_env", "smtp_starttls", "min_interval", "max_per_hour", "timeout", "on"),
})

RATE_UNITS = {"s": 1, "sec": 1, "second": 1, "m": 60, "min": 60, "minute": 60, "h": 3600, "hour": 3600}


class Decision:
    __slots__ = ("allowed", "kind", "reason", "scheme", "host", "port", "profile", "address")

    def __init__(self, allowed, kind, reason, scheme="", host="", port=0, profile="", address=""):
        self.allowed, self.kind, self.reason = allowed, kind, reason
        self.scheme, self.host, self.port, self.profile, self.address = scheme, host, port, profile, address

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}

    def __repr__(self):
        return "Decision(%s %s %s:%s %s)" % (self.kind, self.scheme, self.host, self.port, self.reason)


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


def parse_rate(text):
    """'120/minute' -> (120, 60.0); '' or 'none' -> None."""
    t = (text or "").strip().lower()
    if t in ("", "none", "off", "0"):
        return None
    n, _sep, unit = t.partition("/")
    try:
        count = int(n)
    except ValueError:
        raise ValueError("rate %r: use N/second, N/minute or N/hour" % text)
    unit = unit.strip() or "minute"
    unit = unit[:-1] if unit.endswith("s") and unit[:-1] in RATE_UNITS else unit
    if unit not in RATE_UNITS or count <= 0:
        raise ValueError("rate %r: use N/second, N/minute or N/hour" % text)
    return count, float(RATE_UNITS[unit])


def parse_ports(text):
    out = []
    for p in _words(text):
        lo, _sep, hi = p.partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            raise ValueError("bad port %r" % p)
        if not (0 < a <= b < 65536):
            raise ValueError("bad port %r" % p)
        out.append((a, b))
    return out


def _in_ports(ports, port):
    return any(a <= port <= b for a, b in ports)


def normalise_host(host):
    """Lower case, no trailing dot, brackets removed; ValueError for non-ASCII or empty names."""
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    h = h.rstrip(".").lower()
    if not h:
        raise ValueError("empty host")
    try:
        h.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("non-ASCII host name (use its punycode form)")
    if any(c in h for c in " /\\@?#\t\r\n"):
        raise ValueError("bad character in host name")
    return h


def literal_ip(host):
    """The address a host string denotes as an IP literal, legacy forms included, or None.

    '2852039166', '0xa9fea9fe' and '0251.0376.0251.0376' all mean
    169.254.169.254 to inet_aton and to many resolvers, so they are read
    the same way here.
    """
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if host and all(c in "0123456789abcdefx." for c in host) and any(c.isdigit() for c in host):
        try:
            return ipaddress.ip_address(socket.inet_aton(host))
        except (OSError, ValueError):
            return None
    return None


def embedded_v4(ip):
    """The IPv4 address carried inside an IPv6 one (mapped, NAT64, 6to4), or None."""
    if ip.version != 6:
        return None
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        return ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour:
        return ip.sixtofour
    return None


def host_matches(pattern, host):
    """api.example.com exact, *.example.com subdomains, .example.com apex and subdomains."""
    p = pattern.lower().rstrip(".")
    if p.startswith("."):
        return host == p[1:] or host.endswith(p)
    if p.startswith("*."):
        return host.endswith(p[1:]) and host != p[2:]
    if any(c in p for c in "*?["):
        return fnmatch.fnmatchcase(host, p)
    return host == p


class Signatures:
    def __init__(self, path=None):
        import configparser
        self.path = path or DEFAULT_SIGNATURES
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None, delimiters=("=",))
        cp.optionxform = str
        with open(self.path, encoding="utf-8") as f:
            cp.read_file(f)
        self.deny = []
        for name, v in (cp.items("deny-networks") if cp.has_section("deny-networks") else []):
            for n in _words(v):
                try:
                    self.deny.append((name, ipaddress.ip_network(n, strict=False)))
                except ValueError:
                    raise ValueError("%s: [deny-networks] %s: bad network %r" % (self.path, name, n))
        try:
            self.metadata = set(ipaddress.ip_address(a) for a in _words(cp.get("metadata", "addresses",
                                                                                 fallback="")))
        except ValueError as e:
            raise ValueError("%s: [metadata] addresses: %s" % (self.path, e))
        self.metadata_hosts = set(h.lower() for h in _words(cp.get("metadata", "hosts", fallback="")))

    def deny_reason(self, ip):
        """(kind, name) for an address that must not be reached: ('ssrf', 'metadata'), ('deny', 'private'), or None."""
        cands = [ip]
        v4 = embedded_v4(ip)
        if v4 is not None:
            cands.append(v4)
        for a in cands:
            if a in self.metadata:
                return "ssrf", "metadata"
        for a in cands:
            for name, net in self.deny:
                if a.version == net.version and a in net:
                    return "deny", name
        return None


class Profile:
    def __init__(self, name, cfg, section):
        self.name = name
        g = lambda k, d="": cfg.get(section, k, d)  # noqa: E731
        try:
            self.hosts = _words(g("hosts"))
            self.deny_hosts = _words(g("deny_hosts"))
            self.ports = parse_ports(g("ports", "443"))
            self.schemes = set(s.lower() for s in _words(g("schemes", "https")))
            self.cidrs = [ipaddress.ip_network(c, strict=False) for c in _words(g("cidrs"))]
            self.methods = set(m.upper() for m in _words(g("methods")))
            self.rate = parse_rate(g("rate", "120/minute"))
        except ValueError as e:
            raise ValueError("[%s] %s" % (section, e))
        bad = self.schemes - {"http", "https"}
        if bad:
            raise ValueError("[%s] schemes: only http and https, not %s" % (section, ", ".join(sorted(bad))))
        self.max_request_bytes = cfg.int(section, "max_request_bytes", 10 * 1024 * 1024)
        self.max_response_bytes = cfg.int(section, "max_response_bytes", 100 * 1024 * 1024)
        self.require_tls = cfg.bool(section, "require_tls", True)
        self.check_sni = cfg.bool(section, "check_sni", True)
        self.listen = g("listen")
        self.host_ports = []
        plain = []
        for h in self.hosts:
            if h.count(":") == 1 and not h.startswith("["):
                name, port = h.rsplit(":", 1)
                try:
                    self.host_ports.append((name.lower(), parse_ports(port)))
                except ValueError as e:
                    raise ValueError("[%s] hosts %r: %s" % (section, h, e))
            else:
                plain.append(h.lower())
        self.hosts = plain

    def cidr_allows(self, ip):
        cands = [ip]
        v4 = embedded_v4(ip)
        if v4 is not None:
            cands.append(v4)
        return any(a.version == n.version and a in n for a in cands for n in self.cidrs)


class RateLimiter:
    """Token bucket per (profile, host). Thread safe; bounded memory."""

    def __init__(self, clock=time.monotonic, max_keys=10000):
        self.clock = clock
        self.max_keys = max_keys
        self.buckets = {}
        self.lock = threading.Lock()

    def allow(self, key, rate):
        if rate is None:
            return True
        count, per = rate
        now = self.clock()
        with self.lock:
            tokens, last = self.buckets.get(key, (float(count), now))
            tokens = min(float(count), tokens + (now - last) * count / per)
            if tokens < 1.0:
                self.buckets[key] = (tokens, now)
                return False
            if len(self.buckets) >= self.max_keys and key not in self.buckets:
                self.buckets.clear()
            self.buckets[key] = (tokens - 1.0, now)
            return True


class Policy(Config):
    known = KNOWN

    def __init__(self, path=None, text=None):
        Config.__init__(self, path, text)
        self.sigs = Signatures(self.path_value("egress", "signatures", "") or None)
        self.profiles = {}
        for s in self.cp.sections():
            if s.startswith("profile:"):
                name = s[8:].strip()
                self.profiles[name] = Profile(name, self, s)
        self.default_profile = self.get("egress", "default_profile", "default")
        if not self.profiles:
            self.profiles["default"] = Profile("default", self, "profile:default")
        if self.default_profile not in self.profiles:
            raise ValueError("[egress] default_profile %r: no [profile:%s] section" % (self.default_profile,
                                                                                    self.default_profile))
        self.rates = RateLimiter()

    def profile(self, name=None):
        name = name or self.default_profile
        p = self.profiles.get(name)
        if p is None:
            raise ValueError("no profile %r (have: %s)" % (name, ", ".join(sorted(self.profiles))))
        return p

    # --- decisions --------------------------------------------------------

    def decide_target(self, scheme, host, port, profile=None, method=None, addresses=None):
        """Decision for one destination. scheme 'https' for CONNECT tunnels."""
        p = self.profile(profile)
        scheme = (scheme or "").lower()

        def out(allowed, kind, reason, address=""):
            return Decision(allowed, kind, reason, scheme, host, port, p.name, address)

        try:
            host = normalise_host(host)
        except ValueError as e:
            return out(False, "deny", str(e))
        try:
            port = int(port)
        except (TypeError, ValueError):
            return out(False, "deny", "bad port")
        if not 0 < port < 65536:
            return out(False, "deny", "bad port")
        if host in self.sigs.metadata_hosts:
            return out(False, "ssrf", "metadata host name")
        ip = literal_ip(host)
        if ip is not None and (self.sigs.deny_reason(ip) or ("",))[0] == "ssrf":
            return out(False, "ssrf", "metadata address", str(ip))
        if scheme not in p.schemes:
            return out(False, "deny", "scheme %s not allowed" % (scheme or "?"))
        if method and p.methods and method.upper() not in p.methods and method.upper() != "CONNECT":
            return out(False, "deny", "method %s not allowed" % method.upper())
        if ip is not None:
            if not p.cidr_allows(ip):
                return out(False, "deny", "address %s not in the profile cidrs" % ip, str(ip))
            if not _in_ports(p.ports, port):
                return out(False, "deny", "port %d not allowed" % port, str(ip))
            return self._addresses(p, out, addresses) if addresses else out(True, "allow", "cidr", str(ip))
        for pat in p.deny_hosts:
            if host_matches(pat, host):
                return out(False, "deny", "deny_hosts %s" % pat)
        matched = None
        for pat, ports in p.host_ports:
            if host_matches(pat, host) and _in_ports(ports, port):
                matched = pat
                break
        if matched is None:
            hit = next((pat for pat in p.hosts if host_matches(pat, host)), None)
            if hit is None:
                return out(False, "deny", "host not in the allowlist")
            if not _in_ports(p.ports, port):
                return out(False, "deny", "port %d not allowed" % port)
            matched = hit
        if addresses:
            return self._addresses(p, out, addresses, "host %s" % matched)
        return out(True, "allow", "host %s" % matched)

    def _addresses(self, p, out, addresses, why="cidr"):
        """Every resolved address must pass: one bad answer fails the request (rebinding)."""
        first = ""
        for a in addresses:
            try:
                ip = ipaddress.ip_address(str(a).split("%", 1)[0])
            except ValueError:
                return out(False, "deny", "bad resolved address %r" % a)
            r = self.sigs.deny_reason(ip)
            if r and r[0] == "ssrf":
                return out(False, "ssrf", "resolves to a metadata address", str(ip))
            if r and not p.cidr_allows(ip):
                return out(False, "ssrf", "resolves to a %s address %s" % (r[1], ip), str(ip))
            first = first or str(ip)
        return out(True, "allow", why, first)

    def check_addresses(self, profile, addresses):
        """None when every address may be reached, else the refusing Decision."""
        p = self.profile(profile)
        d = self._addresses(p, lambda a, k, r, address="": Decision(a, k, r, "", "", 0, p.name, address), addresses)
        return None if d.allowed else d

    def decide(self, url, profile=None, addresses=None, method=None):
        """Decision for a URL (http, https). addresses: what the host resolved to, if known."""
        try:
            u = urlsplit(url.strip())
            scheme = u.scheme.lower()
            host = u.hostname or ""
            port = u.port or {"http": 80, "https": 443}.get(scheme, 0)
        except ValueError as e:
            return Decision(False, "deny", "bad URL: %s" % e, profile=profile or self.default_profile)
        if u.username or u.password:
            return Decision(False, "deny", "credentials in the URL", scheme, host, port,
                            profile or self.default_profile)
        return self.decide_target(scheme, host, port, profile, method, addresses)

    def rate_ok(self, profile, host):
        p = self.profile(profile)
        return self.rates.allow((p.name, host.lower()), p.rate)

    # --- proxy settings ---------------------------------------------------

    def listeners(self, override=None):
        """[(profile name, host, port)]: the default profile on [egress] listen (or override), others on their own."""
        out = []
        base = override or self.get("egress", "listen", "127.0.0.1:%d" % DEFAULT_PORT)
        for name, p in sorted(self.profiles.items(), key=lambda kv: kv[0] != self.default_profile):
            spec = base if name == self.default_profile and (override or not p.listen) else p.listen
            if not spec:
                continue
            out.append((name,) + parse_listen(spec))
        seen = set()
        for _n, h, port in out:
            if (h, port) in seen and port:
                raise ValueError("two profiles listen on %s:%d" % (h, port))
            seen.add((h, port))
        return out


def parse_listen(spec, default_host="127.0.0.1"):
    s = spec.strip()
    if s.isdigit():
        return default_host, int(s)
    if s.startswith("["):
        h, _sep, rest = s[1:].partition("]")
        port = rest.lstrip(":")
    else:
        h, _sep, port = s.rpartition(":")
    try:
        ipaddress.ip_address(h)
        port_n = int(port)
    except ValueError:
        raise ValueError("listen %r: use ADDRESS:PORT with an IP address" % spec)
    if not 0 <= port_n < 65536:
        raise ValueError("listen %r: bad port" % spec)
    return h, port_n


def load(path=None, text=None):
    """The policy in a file (or text). Without either: one empty default profile that allows nothing."""
    return Policy(path, text)


def check_url(url, path=None, profile=None, resolve=False, method=None):
    """Decision for a URL under a policy file; resolve=True looks the name up (DNS) first."""
    pol = load(path)
    addrs = None
    if resolve:
        d = pol.decide(url, profile, method=method)
        if not d.allowed:
            return d
        if literal_ip(d.host) is None:
            try:
                addrs = sorted(set(ai[4][0] for ai in socket.getaddrinfo(d.host, d.port, type=socket.SOCK_STREAM)))
            except OSError as e:
                return Decision(False, "deny", "cannot resolve: %s" % e, d.scheme, d.host, d.port, d.profile)
    return pol.decide(url, profile, addresses=addrs, method=method)
