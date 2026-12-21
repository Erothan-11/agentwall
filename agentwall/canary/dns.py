# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A minimal authoritative DNS listener for one delegated zone (UDP only).

It answers A, AAAA and TXT for names inside the zone and logs every query
whose labels contain a canary id. Everything else is refused. ANY queries
are refused and answers are rate limited per source, so the listener cannot
be used to amplify traffic. Queries arrive from the resolver of whoever
used the token, not from the client itself: the logged address is that
resolver's.
"""

import ipaddress
import socket
import struct
import threading
import time

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}
NOERROR, FORMERR, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 3, 4, 5


class DNSError(ValueError):
    pass


def parse_name(data, offset):
    """(name, offset after the name in the original position). Follows compression safely."""
    labels = []
    jumps = 0
    end = None
    total = 0
    while True:
        if offset >= len(data):
            raise DNSError("name runs past the packet")
        n = data[offset]
        if n == 0:
            offset += 1
            break
        if n & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DNSError("bad pointer")
            ptr = ((n & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > 16 or ptr >= len(data):
                raise DNSError("pointer loop")
            offset = ptr
            continue
        if n & 0xC0:
            raise DNSError("bad label type")
        offset += 1
        label = data[offset:offset + n]
        if len(label) != n:
            raise DNSError("label runs past the packet")
        total += n + 1
        if total > 255:
            raise DNSError("name too long")
        labels.append(label.decode("ascii", "replace"))
        offset += n
    return ".".join(labels), (end if end is not None else offset)


def parse_query(data):
    """{'id', 'flags', 'name', 'qtype', 'qclass', 'question'} for a standard query."""
    if len(data) < 12:
        raise DNSError("short packet")
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    if flags & 0x8000:
        raise DNSError("not a query")
    if qd != 1:
        raise DNSError("expected one question")
    name, off = parse_name(data, 12)
    if off + 4 > len(data):
        raise DNSError("short question")
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    return {"id": qid, "flags": flags, "name": name, "qtype": qtype, "qclass": qclass,
            "question": data[12:off + 4], "opcode": (flags >> 11) & 0xF}


def encode_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if label:
            b = label.encode("ascii")
            out += bytes([len(b)]) + b
    return out + b"\x00"


def response(q, rcode, answers=(), aa=True):
    """answers: list of (qtype, ttl, rdata bytes) for the question name."""
    flags = 0x8000 | (q["opcode"] << 11) | (0x0400 if aa else 0) | (q["flags"] & 0x0100) | rcode
    out = struct.pack(">HHHHHH", q["id"], flags, 1, len(answers), 0, 0) + q["question"]
    for qtype, ttl, rdata in answers:
        out += b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, ttl, len(rdata)) + rdata
    return out


def txt(text):
    b = text.encode("ascii", "replace")[:255]
    return bytes([len(b)]) + b


class Zone:
    def __init__(self, zone, answer_a="192.0.2.10", answer_aaaa="2001:db8::10", ttl=60):
        self.zone = zone.strip(".").lower()
        self.a = ipaddress.IPv4Address(answer_a).packed if answer_a else None
        self.aaaa = ipaddress.IPv6Address(answer_aaaa).packed if answer_aaaa else None
        self.ttl = int(ttl)

    def contains(self, name):
        n = name.lower().strip(".")
        return n == self.zone or n.endswith("." + self.zone)

    def answer(self, q):
        """(response bytes, in zone) for a parsed query."""
        if q["opcode"] != 0:
            return response(q, NOTIMP), False
        if not self.contains(q["name"]) or q["qclass"] not in (1, 255):
            return response(q, REFUSED, aa=False), False
        t = q["qtype"]
        if t == 255:
            return response(q, REFUSED), True
        if t == 1 and self.a:
            return response(q, NOERROR, [(1, self.ttl, self.a)]), True
        if t == 28 and self.aaaa:
            return response(q, NOERROR, [(28, self.ttl, self.aaaa)]), True
        if t == 16:
            return response(q, NOERROR, [(16, self.ttl, txt("ok"))]), True
        return response(q, NOERROR), True


class DNSListener:
    """UDP listener; calls on_query(client, name, qtype) for queries inside the zone."""

    def __init__(self, addr, zone, on_query, max_per_minute=120):
        self.zone = zone
        self.on_query = on_query
        self.max_per_minute = int(max_per_minute)
        fam = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
        self.sock = socket.socket(fam, socket.SOCK_DGRAM)
        self.sock.bind(addr)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.counts = {}
        self.window = int(time.time() // 60)
        self.running = False
        self.thread = None

    def _allowed(self, ip):
        w = int(time.time() // 60)
        if w != self.window:
            self.window, self.counts = w, {}
        n = self.counts.get(ip, 0) + 1
        if len(self.counts) < 50000:
            self.counts[ip] = n
        return n <= self.max_per_minute

    def handle(self, data, src):
        try:
            q = parse_query(data)
        except DNSError:
            return None
        if not self._allowed(src[0]):
            return None
        out, in_zone = self.zone.answer(q)
        if in_zone:
            try:
                self.on_query(src[0], q["name"], QTYPES.get(q["qtype"], str(q["qtype"])))
            except Exception:
                pass
        return out

    def serve(self):
        self.running = True
        while self.running:
            try:
                data, src = self.sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                if not self.running:
                    break
                continue
            out = self.handle(data, src)
            if out is not None:
                try:
                    self.sock.sendto(out[:512], src)
                except OSError:
                    pass

    def start(self):
        self.thread = threading.Thread(target=self.serve, name="agentwall-dns", daemon=True)
        self.thread.start()
        return self

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(2)
        self.sock.close()
