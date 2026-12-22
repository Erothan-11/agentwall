# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""NetFlow v5, NetFlow v9 (RFC 3954) and IPFIX (RFC 7011) from captured files.

Two containers are read:

  pcap     a classic libpcap file ('tcpdump -i any -w flows.pcap udp port
           2055'), microsecond or nanosecond, either byte order; link types
           Ethernet (with 802.1Q tags), raw IP, Linux cooked v1 and v2 and
           BSD loopback. The UDP payloads are the export datagrams, and the
           exporter address keeps templates apart.
  raw      export datagrams written one after the other (what a 'socat -u
           UDP-RECV:2055 OPEN:flows.bin,append' style capture keeps). v5 and
           IPFIX carry their length; v9 does not, so a raw v9 stream is
           walked flowset by flowset and is best kept as pcap.

nfcapd files are out of scope: run 'nfdump -r FILE -o csv' and read that.
Templates are kept per exporter and observation domain; data sets that
arrive before their template are counted and skipped, as a collector would.
"""

import ipaddress
import struct

from .flows import Flow

PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
              b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
PROTO = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6", 132: "sctp"}
MAX_TEMPLATES = 4096

# Information elements read (same numbers in v9 and IPFIX for these).
IE = {1: "bytes", 2: "pkts", 4: "proto", 6: "flags", 7: "sport", 8: "src4", 11: "dport", 12: "dst4",
      10: "in_if", 14: "out_if", 21: "last_up", 22: "first_up", 27: "src6", 28: "dst6", 150: "start_s",
      151: "end_s", 152: "start_ms", 153: "end_ms", 160: "init_ms", 136: "end_reason"}


def looks_binary(head):
    """True when the first bytes are a pcap header or a NetFlow/IPFIX header."""
    if len(head) < 4:
        return False
    if head[:4] in PCAP_MAGIC:
        return True
    v = struct.unpack(">H", head[:2])[0]
    if v == 5:
        count = struct.unpack(">H", head[2:4])[0]
        return 1 <= count <= 30
    if v == 9:
        count = struct.unpack(">H", head[2:4])[0]
        return 1 <= count <= 2000
    if v == 10:
        length = struct.unpack(">H", head[2:4])[0]
        return 16 <= length <= 65535
    return False


def _proto(n):
    return PROTO.get(n, str(n))


def _flags(proto, flags):
    if proto != 6 or flags is None:
        return None
    return (flags & 0x3F) == 0x02 or None        # SYN without ACK, FIN or RST


class Decoder:
    def __init__(self, stats):
        self.templates = {}
        self.stats = stats

    def _bump(self, k, n=1):
        self.stats[k] = self.stats.get(k, 0) + n

    def datagram(self, data, exporter=""):
        """Flows from one export datagram; returns (flows, bytes used)."""
        if len(data) < 4:
            return [], len(data)
        v = struct.unpack(">H", data[:2])[0]
        if v == 5:
            return self._v5(data, exporter)
        if v == 9:
            return self._v9(data, exporter)
        if v == 10:
            return self._ipfix(data, exporter)
        self._bump("unknown datagrams")
        return [], len(data)

    # --- v5 ---
    def _v5(self, data, exporter):
        if len(data) < 24:
            return [], len(data)
        _v, count, uptime, secs, nsecs = struct.unpack(">HHIII", data[:16])
        need = 24 + 48 * count
        out = []
        if len(data) < need:
            self._bump("truncated datagrams")
            count = (len(data) - 24) // 48
        for i in range(count):
            r = data[24 + 48 * i: 72 + 48 * i]
            (src, dst, _nh, in_if, out_if, pkts, octets, first, _last, sport, dport, _p1, flags, prot,
             _tos) = struct.unpack(">4s4s4sHHIIIIHHBBBB", r[:40])
            t = secs + nsecs / 1e9 - (uptime - first) / 1000.0
            out.append(Flow(t, str(ipaddress.IPv4Address(src)), str(ipaddress.IPv4Address(dst)), sport, dport,
                            _proto(prot), None, None, _flags(prot, flags), "netflow", exporter, str(in_if),
                            str(out_if), "v5"))
        self._bump("v5 records", len(out))
        return out, min(len(data), need)

    # --- v9 ---
    def _v9(self, data, exporter):
        if len(data) < 20:
            return [], len(data)
        _v, count, uptime, secs, _seq, source = struct.unpack(">HHIIII", data[:20])
        pos, seen, out = 20, 0, []
        while pos + 4 <= len(data) and seen < count:
            fsid, flen = struct.unpack(">HH", data[pos:pos + 4])
            if flen < 4 or pos + flen > len(data):
                self._bump("truncated datagrams")
                pos = len(data)
                break
            body = data[pos + 4:pos + flen]
            if fsid == 0:
                seen += self._templates(body, (exporter, 9, source), ipfix=False)
            elif fsid == 1:
                seen += 1               # options template: not needed
            elif fsid >= 256:
                key = (exporter, 9, source, fsid)
                tpl = self.templates.get(key)
                if tpl is None:
                    self._bump("data before template")
                    seen += 1
                else:
                    recs = self._records(body, tpl, {"uptime": uptime, "secs": secs}, exporter, "v9")
                    seen += max(1, len(recs))
                    out.extend(recs)
            pos += flen
        self._bump("v9 records", len(out))
        return out, pos

    # --- IPFIX ---
    def _ipfix(self, data, exporter):
        if len(data) < 16:
            return [], len(data)
        _v, length, export_time, _seq, domain = struct.unpack(">HHIII", data[:16])
        end = min(length, len(data))
        if length > len(data):
            self._bump("truncated datagrams")
        pos, out = 16, []
        while pos + 4 <= end:
            sid, slen = struct.unpack(">HH", data[pos:pos + 4])
            if slen < 4 or pos + slen > end:
                break
            body = data[pos + 4:pos + slen]
            if sid == 2:
                self._templates(body, (exporter, 10, domain), ipfix=True)
            elif sid >= 256:
                tpl = self.templates.get((exporter, 10, domain, sid))
                if tpl is None:
                    self._bump("data before template")
                else:
                    out.extend(self._records(body, tpl, {"secs": export_time}, exporter, "ipfix"))
            pos += slen
        self._bump("ipfix records", len(out))
        return out, max(end, 16)

    def _templates(self, body, base, ipfix):
        pos, n = 0, 0
        while pos + 4 <= len(body):
            tid, fcount = struct.unpack(">HH", body[pos:pos + 4])
            pos += 4
            if tid < 256 or fcount == 0:
                break
            fields = []
            for _ in range(fcount):
                if pos + 4 > len(body):
                    return n
                ftype, flen = struct.unpack(">HH", body[pos:pos + 4])
                pos += 4
                ent = False
                if ipfix and ftype & 0x8000:
                    ent = True
                    ftype &= 0x7FFF
                    pos += 4            # enterprise number: elements we do not read
                fields.append((None if ent else ftype, flen))
            if len(self.templates) >= MAX_TEMPLATES:
                self.templates.clear()
            self.templates[base + (tid,)] = fields
            n += 1
            self._bump("templates")
        return n

    def _records(self, body, fields, hdr, exporter, ver):
        fixed = all(l != 0xFFFF for _t, l in fields)
        size = sum(l for _t, l in fields) if fixed else None
        pos, out = 0, []
        while pos < len(body):
            if fixed and (size == 0 or pos + size > len(body)):
                break                    # padding
            r = {}
            ok = True
            for ftype, flen in fields:
                if flen == 0xFFFF:
                    if pos >= len(body):
                        ok = False
                        break
                    flen = body[pos]
                    pos += 1
                    if flen == 255:
                        if pos + 2 > len(body):
                            ok = False
                            break
                        flen = struct.unpack(">H", body[pos:pos + 2])[0]
                        pos += 2
                if pos + flen > len(body):
                    ok = False
                    break
                name = IE.get(ftype)
                if name:
                    raw = body[pos:pos + flen]
                    if name in ("src4", "dst4") and flen == 4:
                        r[name] = str(ipaddress.IPv4Address(raw))
                    elif name in ("src6", "dst6") and flen == 16:
                        r[name] = str(ipaddress.IPv6Address(raw))
                    elif flen <= 8:
                        r[name] = int.from_bytes(raw, "big")
                pos += flen
            if not ok:
                break
            f = self._flow(r, hdr, exporter, ver)
            if f is not None:
                out.append(f)
        return out

    def _flow(self, r, hdr, exporter, ver):
        src = r.get("src4") or r.get("src6")
        dst = r.get("dst4") or r.get("dst6")
        if not src or not dst:
            return None
        if "start_ms" in r:
            t = r["start_ms"] / 1000.0
        elif "start_s" in r:
            t = float(r["start_s"])
        elif "first_up" in r and "uptime" in hdr:
            t = hdr["secs"] - (hdr["uptime"] - r["first_up"]) / 1000.0
        elif "first_up" in r and "init_ms" in r:
            t = (r["init_ms"] + r["first_up"]) / 1000.0
        else:
            t = float(hdr["secs"])
        prot = r.get("proto", 0)
        return Flow(t, src, dst, r.get("sport"), r.get("dport"), _proto(prot), None, None,
                    _flags(prot, r.get("flags")), "netflow", exporter, str(r.get("in_if", "")),
                    str(r.get("out_if", "")), ver)


def _udp_payload(frame, link):
    """(source address, payload) of a UDP datagram in one captured frame, or None."""
    off = 0
    if link == 1:                               # Ethernet
        if len(frame) < 14:
            return None
        et = struct.unpack(">H", frame[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(frame) >= off + 4:
            et = struct.unpack(">H", frame[off + 2:off + 4])[0]
            off += 4
    elif link == 113:                           # Linux cooked v1
        if len(frame) < 16:
            return None
        et, off = struct.unpack(">H", frame[14:16])[0], 16
    elif link == 276:                           # Linux cooked v2
        if len(frame) < 20:
            return None
        et, off = struct.unpack(">H", frame[0:2])[0], 20
    elif link == 0:                             # BSD loopback
        if len(frame) < 4:
            return None
        fam = struct.unpack("<I", frame[:4])[0]
        et, off = (0x0800 if fam == 2 else 0x86DD), 4
    elif link in (101, 12, 14, 228, 229):       # raw IP
        et = 0x0800 if frame and frame[0] >> 4 == 4 else 0x86DD
    else:
        return None
    ipd = frame[off:]
    if et == 0x0800 and len(ipd) >= 20:
        ihl = (ipd[0] & 0x0F) * 4
        frag = struct.unpack(">H", ipd[6:8])[0]
        if ipd[9] != 17 or (frag & 0x1FFF) or (frag & 0x2000):
            return ("frag", None) if ipd[9] == 17 else None
        src = str(ipaddress.IPv4Address(ipd[12:16]))
        udp = ipd[ihl:]
    elif et == 0x86DD and len(ipd) >= 40:
        if ipd[6] != 17:
            return None
        src = str(ipaddress.IPv6Address(ipd[8:24]))
        udp = ipd[40:]
    else:
        return None
    if len(udp) < 8:
        return None
    ulen = struct.unpack(">H", udp[4:6])[0]
    return src, udp[8:ulen] if 8 <= ulen <= len(udp) else udp[8:]


def read(f, stats=None):
    """Flows from a binary stream: pcap or raw export datagrams."""
    stats = stats if stats is not None else {}
    dec = Decoder(stats)
    head = f.read(24)
    if head[:4] in PCAP_MAGIC:
        end, _div = PCAP_MAGIC[head[:4]]
        link = struct.unpack(end + "I", head[20:24])[0]
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            _s, _us, incl, _orig = struct.unpack(end + "IIII", rh)
            if incl > 262144:
                stats.setdefault("notes", []).append("pcap record larger than 256 KiB: stopped reading")
                break
            frame = f.read(incl)
            if len(frame) < incl:
                break
            got = _udp_payload(frame, link)
            if got is None:
                continue
            if got[0] == "frag":
                dec._bump("fragmented datagrams skipped")
                continue
            flows, _n = dec.datagram(got[1], got[0])
            for fl in flows:
                yield fl
        return
    buf = head
    while True:
        more = f.read(65536)
        if more:
            buf += more
        if len(buf) < 4:
            break
        flows, used = dec.datagram(buf, "")
        for fl in flows:
            yield fl
        if used <= 0:
            break
        buf = buf[used:]
        if not more and not buf:
            break
        if not more and used == 0:
            break


# --- writers, for tests and samples --------------------------------------------------------

def v5_datagram(flows, uptime=600000, secs=None, seq=0):
    """Encode (t, src, dst, sport, dport, proto, flags, pkts) tuples as one v5 datagram."""
    secs = int(secs if secs is not None else max(f[0] for f in flows) + 1)
    out = struct.pack(">HHIIIIBBH", 5, len(flows), uptime, secs, 0, seq, 0, 0, 0)
    for t, src, dst, sp, dp, prot, flags, pkts in flows:
        first = int(uptime - (secs - t) * 1000)
        out += struct.pack(">4s4s4sHHIIIIHHBBBBHHBBH", ipaddress.IPv4Address(src).packed,
                           ipaddress.IPv4Address(dst).packed, b"\0\0\0\0", 1, 2, pkts, pkts * 60, first, first,
                           sp, dp, 0, flags, prot, 0, 0, 0, 24, 24, 0)
    return out


TPL_FIELDS = ((8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 1), (2, 4), (152, 8))


def ipfix_datagram(flows, export_time, domain=1, tid=256, with_template=True, seq=0):
    """Encode flows as one IPFIX message (template set first when asked)."""
    sets = b""
    if with_template:
        tpl = struct.pack(">HH", tid, len(TPL_FIELDS)) + b"".join(struct.pack(">HH", a, b) for a, b in TPL_FIELDS)
        sets += struct.pack(">HH", 2, 4 + len(tpl)) + tpl
    recs = b""
    for t, src, dst, sp, dp, prot, flags, pkts in flows:
        recs += ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed + \
            struct.pack(">HHBBIQ", sp, dp, prot, flags, pkts, int(t * 1000))
    if recs:
        sets += struct.pack(">HH", tid, 4 + len(recs)) + recs
    return struct.pack(">HHIII", 10, 16 + len(sets), int(export_time), seq, domain) + sets


def v9_datagram(flows, secs, uptime=600000, source=1, tid=300, with_template=True, seq=0):
    v9_fields = ((8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 1), (2, 4), (22, 4))
    sets, count = b"", 0
    if with_template:
        tpl = struct.pack(">HH", tid, len(v9_fields)) + b"".join(struct.pack(">HH", a, b) for a, b in v9_fields)
        sets += struct.pack(">HH", 0, 4 + len(tpl)) + tpl
        count += 1
    recs = b""
    for t, src, dst, sp, dp, prot, flags, pkts in flows:
        recs += ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed + \
            struct.pack(">HHBBII", sp, dp, prot, flags, pkts, int(uptime - (secs - t) * 1000))
        count += 1
    if recs:
        pad = (4 - (4 + len(recs)) % 4) % 4
        sets += struct.pack(">HH", tid, 4 + len(recs) + pad) + recs + b"\0" * pad
    return struct.pack(">HHIIII", 9, count, uptime, int(secs), seq, source) + sets


def pcap_file(datagrams, exporter="192.0.2.1", collector="192.0.2.2", t=0):
    """A classic pcap (raw IP link type) holding the datagrams as UDP to port 2055."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    for i, d in enumerate(datagrams):
        udp = struct.pack(">HHHH", 40000, 2055, 8 + len(d), 0) + d
        iph = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), i & 0xFFFF, 0, 64, 17, 0,
                          ipaddress.IPv4Address(exporter).packed, ipaddress.IPv4Address(collector).packed)
        frame = iph + udp
        out += struct.pack("<IIII", int(t) + i, 0, len(frame), len(frame)) + frame
    return out
