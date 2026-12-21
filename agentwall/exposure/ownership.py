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

def system_resolver(path="/etc/resolv.conf"):
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return None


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


def txt_lookup(name, server, port=53, timeout=3.0):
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
                return parse_txt_answer(data, qid)
            except DNSError as e:
                if "not our answer" in str(e):
                    continue
                raise
        raise socket.timeout("no answer")
    finally:
        s.close()


def dns_proof_ok(host, token, server, port=53, timeout=3.0):
    want = "agentwall-verify=" + token
    for name in (host, "_agentwall." + host):
        try:
            if any(t.strip() == want for t in txt_lookup(name, server, port, timeout)):
                return True, name
        except (OSError, DNSError):
            continue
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
