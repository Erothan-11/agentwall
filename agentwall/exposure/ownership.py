# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Proof that the operator controls a host before anything is scanned.

'exposure init HOST' makes a random token and keeps it in the token file
(~/.local/share/agentwall/exposure-tokens.json). The operator then puts it
in one of two places:

    file  https://HOST/.well-known/agentwall-<token>.txt containing the token
    dns   a TXT record "agentwall-verify=<token>" on HOST or _agentwall.HOST

Before each scan the proof is checked again, live, against the same
address the scan will use; a host that fails is refused. '--i-own-this'
skips the proof only when every address of the host is loopback, private or
link-local (a lab), never for a public address.

DNS TXT lookups use a tiny UDP client (no packages): the resolver comes from
--dns-server, [exposure] dns_server or the first nameserver in
/etc/resolv.conf. Without one, use the file method.
"""

import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import time

from ..canary.dns import DNSError, encode_name, parse_name
from ..dconfig import STATE_DIR

TOKEN_RE = re.compile(r"^[a-f0-9]{32}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
LAB = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10"))


def default_token_file():
    return os.path.join(os.path.expanduser(STATE_DIR), "exposure-tokens.json")


def normalise_host(host):
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    if not HOST_RE.match(h):
        raise ValueError("not a host name: %r" % host)
    return h


def source_address(ip, port=443):
    """The local address this host uses towards ip (no packet is sent: a UDP
    socket is connected, which only picks a route). None if there is no route."""
    try:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_DGRAM)
        try:
            s.connect((ip, port or 443))
            return s.getsockname()[0]
        finally:
            s.close()
    except (OSError, ValueError):
        return None


def allowlist_hint(src, target_ip):
    """Lines telling the operator how to keep respond from banning this scan."""
    if not src:
        return []
    if src == target_ip:
        return ["scanning from %s, the site's own address: respond never bans this host's addresses" % src,
                "(allow_own_addresses = yes, the default), so nothing to allowlist."]
    if is_lab_address(src) and not is_lab_address(target_ip):
        return ["scanning from %s, a private address: the site sees your router's public address instead." % src,
                "If 'agentwall respond' runs there, add that public address to [safety] allowlist for the scan,",
                "or run the scan from a host with a fixed address (the server itself, a second VPS)."]
    net = "%s/%d" % (src, 128 if ":" in src else 32)
    return ["scanning from %s. If 'agentwall respond' protects this site, allowlist it first:" % src,
            "  [safety]", "  allowlist = 127.0.0.0/8 ::1 %s" % net]


def is_lab_address(ip):
    a = ipaddress.ip_address(ip)
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a.version == n.version and a in n for n in LAB)


class Tokens:
    def __init__(self, path=None):
        self.path = path or default_token_file()
        self.data = {}
        if os.path.isfile(self.path):
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                self.data = d.get("hosts", {})

    def get(self, host):
        e = self.data.get(normalise_host(host))
        return e.get("token") if e else None

    def new(self, host, force=False):
        h = normalise_host(host)
        if h in self.data and not force:
            return self.data[h]["token"], False
        tok = secrets.token_hex(16)
        self.data[h] = {"token": tok, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        self.save()
        return tok, True

    def save(self):
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "hosts": self.data}, f, indent=2, sort_keys=True)
            f.write("\n")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)


def instructions(host, token):
    return (
        "Prove that you control %s with one of these, then run 'agentwall exposure scan %s':\n"
        "\n"
        "  file  serve https://%s/.well-known/agentwall-%s.txt with this content:\n"
        "            %s\n"
        "  dns   add a TXT record on %s (or _agentwall.%s):\n"
        "            agentwall-verify=%s\n"
        "\n"
        "The proof is checked again before every scan. Remove it when you stop scanning.\n"
        % (host, host, host, token, token, host, host, token))


def well_known_path(token):
    return "/.well-known/agentwall-%s.txt" % token


def file_proof_ok(body, token):
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else (body or "")
    return any(line.strip() == token for line in text.splitlines()[:5])


# ----------------------------------------------------------------- DNS TXT

PUBLIC_RESOLVERS = ("1.1.1.1", "9.9.9.9", "8.8.8.8")
_IP_TOKEN = re.compile(r"^[0-9A-Fa-f:.]+(?:%\w+)?$")


def _is_ip(text):
    try:
        ipaddress.ip_address(text.split("%", 1)[0])
        return True
    except ValueError:
        return False


def resolv_conf_servers(path="/etc/resolv.conf"):
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and _is_ip(parts[1]) and parts[1] not in out:
                    out.append(parts[1])
    except OSError:
        pass
    return out


def parse_ipconfig(text):
    """DNS servers from 'ipconfig /all' output, any display language: the line
    whose label mentions DNS and whose value is an address, plus the address-only
    lines that follow it."""
    out, inside = [], False
    for line in (text or "").splitlines():
        if ":" in line and "." in line.split(":", 1)[0] and " : " in line:
            label, _, value = line.partition(" : ")
            value = value.strip()
            inside = "DNS" in label.upper() and _is_ip(value) and "SUFFIX" not in label.upper() \
                and "SUFIJO" not in label.upper()
            if inside and value not in out:
                out.append(value)
            continue
        v = line.strip()
        if inside and v and _IP_TOKEN.match(v) and _is_ip(v):
            if v not in out:
                out.append(v)
        else:
            inside = False
    # Windows lists these site-local placeholders when no IPv6 resolver is set.
    return [s.split("%", 1)[0] for s in out if not s.lower().startswith("fec0:0:0:ffff::")]


def windows_servers(runner=None):
    """Resolvers of this Windows host, from the read-only 'ipconfig /all'."""
    import subprocess
    try:
        if runner:
            text = runner(["ipconfig", "/all"])
        else:
            text = subprocess.run(["ipconfig", "/all"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  stdin=subprocess.DEVNULL, timeout=10).stdout.decode("utf-8", "replace")
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    return parse_ipconfig(text)


def system_resolvers(path="/etc/resolv.conf"):
    servers = resolv_conf_servers(path)
    if not servers and os.name == "nt":
        servers = windows_servers()
    return servers


def system_resolver(path="/etc/resolv.conf"):
    s = system_resolvers(path)
    return s[0] if s else None


def resolvers(explicit=None, public=False, path="/etc/resolv.conf"):
    """Resolvers to ask, in order: --dns-server (comma separated) or [exposure]
    dns_server, else the system ones; the well-known public resolvers are
    added only when the operator opts in (--dns-public)."""
    out = []
    for item in explicit or []:
        for s in str(item).replace(",", " ").split():
            if s not in out:
                out.append(s)
    if not out:
        out = system_resolvers(path)
    if public:
        out += [s for s in PUBLIC_RESOLVERS if s not in out]
    return out


def _query(name, qtype=16, qid=None):
    qid = secrets.randbits(16) if qid is None else qid
    return qid, struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack(">HH", qtype, 1)


def parse_txt_answer(data, qid):
    """TXT strings of the answer section (each record's strings joined)."""
    if len(data) < 12:
        raise DNSError("short answer")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if rid != qid or not flags & 0x8000:
        raise DNSError("not our answer")
    rcode = flags & 0xF
    if rcode == 3:
        return []
    if rcode != 0:
        raise DNSError("resolver answered rcode %d" % rcode)
    off = 12
    for _ in range(qd):
        _n, off = parse_name(data, off)
        off += 4
    out = []
    for _ in range(an):
        _n, off = parse_name(data, off)
        if off + 10 > len(data):
            raise DNSError("short record")
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype != 16:
            continue
        parts, i = [], 0
        while i < len(rdata):
            n = rdata[i]
            parts.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
        out.append("".join(parts))
    return out


def _truncated(data):
    return len(data) >= 4 and bool(struct.unpack(">H", data[2:4])[0] & 0x0200)


def txt_lookup_tcp(name, server, port=53, timeout=3.0):
    """The same query over TCP (RFC 7766), used when the UDP answer is truncated."""
    qid, pkt = _query(name)
    with socket.create_connection((server, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack(">H", len(pkt)) + pkt)
        head = b""
        while len(head) < 2:
            chunk = s.recv(2 - len(head))
            if not chunk:
                raise DNSError("TCP answer closed early")
            head += chunk
        n = struct.unpack(">H", head)[0]
        data = b""
        while len(data) < n:
            chunk = s.recv(n - len(data))
            if not chunk:
                raise DNSError("TCP answer closed early")
            data += chunk
    return parse_txt_answer(data, qid)


def txt_lookup(name, server, port=53, timeout=3.0, tcp_fallback=True):
    qid, pkt = _query(name)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(pkt, (server, port))
        deadline = time.time() + timeout
        while time.time() < deadline:
            data, addr = s.recvfrom(4096)
            if addr[0] != server:
                continue
            try:
                answer = parse_txt_answer(data, qid)
            except DNSError as e:
                if "not our answer" in str(e):
                    continue
                raise
            if _truncated(data) and tcp_fallback:
                return txt_lookup_tcp(name, server, port, timeout)
            return answer
        raise socket.timeout("no answer")
    finally:
        s.close()


def dns_proof_ok(host, token, servers, port=53, timeout=3.0, detail=None):
    """(True, name) when any resolver returns the token on host or _agentwall.host.

    servers: one address or a list, asked in order. detail, if a list, gets one
    line per resolver that failed, so a refusal can say why."""
    want = "agentwall-verify=" + token
    if isinstance(servers, str):
        servers = [servers]
    for server in servers:
        answered = False
        for name in (host, "_agentwall." + host):
            try:
                txts = txt_lookup(name, server, port, timeout)
                answered = True
                if any(t.strip() == want for t in txts):
                    return True, name
            except (OSError, DNSError) as e:
                if detail is not None:
                    detail.append("%s: %s" % (server, str(e) or e.__class__.__name__))
        if answered and detail is not None:
            detail.append("%s: answered without the token" % server)
    return False, None


# ------------------------------------------------------------- target file

def parse_target_file(text):
    """[(url, method or None, token or None)]. Lines:
        https://www.example.com   verified-by file:TOKEN
        https://shop.example.org  verified-by dns:TOKEN
        http://127.0.0.1:8080     verified-by lab
        https://blog.example.net  (token from the token file)
    """
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        url, method, token = parts[0], None, None
        rest = parts[1:]
        if rest:
            if rest[0] in ("verified-by", "verified-by:", "verified_by") and len(rest) >= 2:
                spec = rest[1]
            elif rest[0].startswith("verified-by="):
                spec = rest[0].split("=", 1)[1]
            else:
                raise ValueError("target file line %d: expected 'verified-by METHOD[:TOKEN]'" % n)
            method, _, token = spec.partition(":")
            if method not in ("file", "dns", "lab"):
                raise ValueError("target file line %d: verified-by must be file, dns or lab" % n)
            token = token or None
            if token and not TOKEN_RE.match(token):
                raise ValueError("target file line %d: token must be 32 hex characters" % n)
        out.append((url, method, token))
    return out
