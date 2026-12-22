# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""SMB decoy: negotiate, one NTLM exchange, logon failure, close.

Enough of SMB2 for a client to reveal itself, nothing more:

  SMB1 NEGOTIATE  the dialect strings are logged. If SMB 2 is offered the
                  decoy answers with an SMB2 negotiate response (as Windows
                  does); an SMB1-only client (old tools, some worm scanners)
                  is logged and dropped.
  SMB2 NEGOTIATE  dialects, security mode, capabilities, client GUID,
                  negotiate context types and the server name the client
                  asked for (3.1.1 netname context) are logged, with an
                  SMB fingerprint over them. The decoy picks a dialect and
                  offers NTLM through SPNEGO.
  SESSION_SETUP   the NTLMSSP NEGOTIATE (type 1) gets a CHALLENGE (type 2);
                  from the AUTHENTICATE (type 3) the user, domain and
                  workstation names are kept only as keyed pseudonyms, with
                  the NTLM response version (v1 if 24 bytes) and whether it was
                  an anonymous logon. The challenge responses themselves are
                  never stored, so nothing here can be cracked. Then
                  STATUS_LOGON_FAILURE and the connection is closed.

No tree connect, no file access, no signing, no encryption.
"""

import hashlib
import os
import struct
import time

SMB2_MAGIC = b"\xfeSMB"
SMB1_MAGIC = b"\xffSMB"
NEGOTIATE, SESSION_SETUP = 0, 1
STATUS_SUCCESS = 0
STATUS_MORE_PROCESSING = 0xC0000016
STATUS_LOGON_FAILURE = 0xC000006D
STATUS_NOT_SUPPORTED = 0xC00000BB
DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1", 0x02FF: "2.???"}
CONTEXTS = {1: "preauth", 2: "encryption", 3: "compression", 5: "netname", 6: "transport", 7: "rdma",
            8: "signing"}
OID_SPNEGO = b"\x06\x06\x2b\x06\x01\x05\x05\x02"
OID_NTLMSSP = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
NTLMSSP = b"NTLMSSP\x00"
NTLM_UNICODE = 0x00000001
NTLM_SERVER_FLAGS = 0xE2898215
FILETIME_EPOCH = 11644473600


def options(cfg):
    return {"server_name": cfg.get("smb", "server_name", "FILES01")[:15].upper(),
            "domain": cfg.get("smb", "domain", "CORP")[:15].upper()}


# --- encoding helpers --------------------------------------------------------

def der(tag, content):
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = b"\x81" + bytes([n])
    else:
        ln = b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + ln + content


def spnego_init():
    """negTokenInit offering NTLMSSP (the negotiate response security buffer)."""
    mechs = der(0xa0, der(0x30, OID_NTLMSSP))
    return der(0x60, OID_SPNEGO + der(0xa0, der(0x30, mechs)))


def spnego_resp(token):
    """negTokenResp: accept-incomplete, NTLMSSP, the challenge."""
    body = der(0xa0, b"\x0a\x01\x01") + der(0xa1, OID_NTLMSSP) + der(0xa2, der(0x04, token))
    return der(0xa1, der(0x30, body))


def filetime(t=None):
    return int(((t or time.time()) + FILETIME_EPOCH) * 10000000)


def netbios(payload):
    return struct.pack(">I", len(payload) & 0xFFFFFF) + payload


def smb2_header(command, status, message_id, session_id=0, credits=1):
    # protocol, size, credit charge, status, command, credits, flags (response), next, message id,
    # process id, tree id, session id, signature
    return struct.pack("<4sHHIHHIIQIIQ16s", SMB2_MAGIC, 64, 0, status, command, credits, 0x00000001, 0,
                       message_id, 0xFEFF, 0, session_id, b"\x00" * 16)


def error_body():
    return struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"


def utf16(s):
    return s.encode("utf-16-le")


def challenge_message(opts, client_flags):
    """NTLMSSP CHALLENGE (type 2) with a random server challenge and target info."""
    name, dom = opts["server_name"], opts["domain"]
    av = b""
    for avid, val in ((2, dom), (1, name), (4, dom.lower() + ".example.com"),
                      (3, name.lower() + "." + dom.lower() + ".example.com")):
        v = utf16(val)
        av += struct.pack("<HH", avid, len(v)) + v
    av += struct.pack("<HHQ", 7, 8, filetime()) + struct.pack("<HH", 0, 0)
    target = utf16(dom)
    flags = NTLM_SERVER_FLAGS & (client_flags | 0x00810205) if client_flags else NTLM_SERVER_FLAGS
    flags |= 0x00810201  # unicode, NTLM, target info, target type domain
    off = 56
    head = (NTLMSSP + struct.pack("<I", 2) + struct.pack("<HHI", len(target), len(target), off) +
            struct.pack("<I", flags) + os.urandom(8) + b"\x00" * 8 +
            struct.pack("<HHI", len(av), len(av), off + len(target)) + b"\x0a\x00\x63\x45\x00\x00\x00\x0f")
    return head + target + av


def _field(msg, off):
    n, _, o = struct.unpack("<HHI", msg[off:off + 8])
    if n == 0:
        return b""
    if o + n > len(msg) or n > 1024:
        raise ValueError("NTLMSSP field out of bounds")
    return msg[o:o + n]


def parse_ntlmssp(blob):
    """The fields of an NTLMSSP message inside a security blob (raw or SPNEGO), or None."""
    i = blob.find(NTLMSSP)
    if i < 0:
        return None
    msg = blob[i:]
    if len(msg) < 12:
        return None
    mtype = struct.unpack("<I", msg[8:12])[0]
    out = {"type": mtype}
    if mtype == 1 and len(msg) >= 32:
        flags = struct.unpack("<I", msg[12:16])[0]
        out["flags"] = flags
        out["domain"] = _field(msg, 16).decode("latin-1", "replace")
        out["workstation"] = _field(msg, 24).decode("latin-1", "replace")
        if flags & 0x02000000 and len(msg) >= 40:
            out["os_version"] = "%d.%d.%d" % (msg[32], msg[33], struct.unpack("<H", msg[34:36])[0])
    elif mtype == 3 and len(msg) >= 64:
        flags = struct.unpack("<I", msg[60:64])[0]
        enc = "utf-16-le" if flags & NTLM_UNICODE else "latin-1"
        out["flags"] = flags
        out["lm_len"] = len(_field(msg, 12))
        out["nt_len"] = len(_field(msg, 20))
        out["domain"] = _field(msg, 28).decode(enc, "replace")
        out["user"] = _field(msg, 36).decode(enc, "replace")
        out["workstation"] = _field(msg, 44).decode(enc, "replace")
        if flags & 0x02000000 and len(msg) >= 72:
            out["os_version"] = "%d.%d.%d" % (msg[64], msg[65], struct.unpack("<H", msg[66:68])[0])
    return out


# --- protocol --------------------------------------------------------------

async def read_message(s):
    head = await s.read_exactly(4)
    if head[0] != 0:
        raise ValueError("not a NetBIOS session message")
    n = struct.unpack(">I", b"\x00" + head[1:])[0]
    if n < 4 or n > 65536:
        raise ValueError("bad length")
    return await s.read_exactly(n)


def parse_smb1_negotiate(msg):
    if len(msg) < 35 or msg[4] != 0x72:
        return None
    wc = msg[32]
    off = 33 + wc * 2
    bc = struct.unpack("<H", msg[off:off + 2])[0]
    data = msg[off + 2:off + 2 + bc]
    return [d[1:].decode("latin-1", "replace")[:32] for d in data.split(b"\x00") if d[:1] == b"\x02"][:32]


def parse_negotiate(msg):
    body = msg[64:]
    size, count, secmode, _, caps, guid, ctx_off, ctx_count, _ = struct.unpack("<HHHHI16sIHH", body[:36])
    count = min(count, 64)
    dialects = list(struct.unpack("<%dH" % count, body[36:36 + 2 * count]))
    out = {"dialects": ["0x%04x" % d for d in dialects], "security_mode": secmode, "capabilities": "0x%08x" % caps,
           "client_guid": guid.hex(), "_dialects": dialects, "contexts": []}
    if 0x0311 in dialects and ctx_count and ctx_off < len(msg):
        off = ctx_off
        for _ in range(min(ctx_count, 16)):
            if off + 8 > len(msg):
                break
            ctype, dlen = struct.unpack("<HH", msg[off:off + 4])
            data = msg[off + 8:off + 8 + dlen]
            out["contexts"].append(CONTEXTS.get(ctype, "0x%04x" % ctype))
            if ctype == 5:
                out["netname"] = data.decode("utf-16-le", "replace")[:128]
            off += 8 + dlen
            off += (8 - off % 8) % 8
    fp = "%s|%d|%s|%s" % (",".join(out["dialects"]), secmode, out["capabilities"], ",".join(out["contexts"]))
    out["fingerprint"] = hashlib.md5(fp.encode("ascii")).hexdigest()
    return out


def negotiate_response(dialect, message_id, server_guid):
    sec = spnego_init()
    contexts = b""
    ctx_count, ctx_off = 0, 0
    if dialect == 0x0311:
        salt = os.urandom(32)
        data = struct.pack("<HHH", 1, 32, 1) + salt   # one hash algorithm (SHA-512), 32 byte salt
        contexts = struct.pack("<HHI", 1, len(data), 0) + data
        ctx_count = 1
        ctx_off = 128 + len(sec)
        pad = (8 - ctx_off % 8) % 8
        ctx_off += pad
        contexts = b"\x00" * pad + contexts
    now = filetime()
    body = struct.pack("<HHHH16sIIIIQQHHI", 65, 0x01, dialect, ctx_count, server_guid, 0x00000007,
                       0x00100000, 0x00100000, 0x00100000, now, 0, 128, len(sec), ctx_off)
    return smb2_header(NEGOTIATE, STATUS_SUCCESS, message_id) + body + sec + contexts


def choose(dialects):
    for d in (0x0311, 0x0302, 0x0300, 0x0210, 0x0202):
        if d in dialects:
            return d
    return None


async def handle(server, s, opts):
    info = {"stage": "connect"}
    s.summary = ("decoy-smb", 50, False, info, {})
    server_guid = os.urandom(16)
    session_id = struct.unpack("<Q", os.urandom(8))[0] | 1
    msg = await read_message(s)
    if msg[:4] == SMB1_MAGIC:
        dialects = parse_smb1_negotiate(msg) or []
        info.update(stage="smb1-negotiate", smb1_dialects=dialects)
        s.summary = ("decoy-smb", 70, False, info, {})
        if not any(d.startswith("SMB 2") for d in dialects):
            info["smb1_only"] = True
            return
        d = 0x02FF if "SMB 2.???" in dialects else 0x0202
        await s.send(netbios(negotiate_response(d, 0, server_guid)))
        if d == 0x0202:
            info["dialect"] = DIALECTS[d]
        msg = await read_message(s)
    for _ in range(6):
        if msg[:4] != SMB2_MAGIC or len(msg) < 64:
            info["stage"] = info.get("stage", "") + "+garbage"
            return
        command = struct.unpack("<H", msg[12:14])[0]
        message_id = struct.unpack("<Q", msg[24:32])[0]
        if command == NEGOTIATE:
            n = parse_negotiate(msg)
            dialects = n.pop("_dialects")
            info.update(n)
            info["stage"] = "negotiate"
            s.summary = ("decoy-smb", 70, False, info, {})
            d = choose(dialects)
            if d is None:
                await s.send(netbios(smb2_header(NEGOTIATE, STATUS_NOT_SUPPORTED, message_id) + error_body()))
                return
            info["dialect"] = DIALECTS[d]
            await s.send(netbios(negotiate_response(d, message_id, server_guid)))
        elif command == SESSION_SETUP:
            blob_off, blob_len = struct.unpack("<HH", msg[64 + 12:64 + 16])
            blob = msg[blob_off:blob_off + min(blob_len, 8192)]
            spnego = blob[:1] in (b"\x60", b"\xa1", b"\xa0")
            nt = parse_ntlmssp(blob)
            if nt is None:
                info["stage"] = "session-setup-unknown"
                info["security_blob"] = "kerberos-or-other" if blob else "empty"
                s.summary = ("decoy-smb", 80, True, info, {})
                await s.send(netbios(smb2_header(SESSION_SETUP, STATUS_LOGON_FAILURE, message_id) + error_body()))
                return
            if nt["type"] == 1:
                info["stage"] = "ntlm-negotiate"
                info["ntlm_flags"] = "0x%08x" % nt["flags"]
                if nt.get("os_version"):
                    info["os_version"] = nt["os_version"]
                s.summary = ("decoy-smb", 80, True, info, {})
                tok = challenge_message(opts, nt["flags"])
                buf = spnego_resp(tok) if spnego else tok
                body = struct.pack("<HHHH", 9, 0, 64 + 8, len(buf)) + buf
                await s.send(netbios(smb2_header(SESSION_SETUP, STATUS_MORE_PROCESSING, message_id, session_id) + body))
            elif nt["type"] == 3:
                user, dom, ws = nt["user"], nt["domain"], nt["workstation"]
                anonymous = not user and nt["nt_len"] == 0
                info.update(stage="ntlm-authenticate", anonymous=anonymous,
                            user=server.hasher.account(user) if user else "", user_length=len(user),
                            domain=server.hasher.account(dom) if dom else "",
                            workstation=server.hasher.account(ws) if ws else "",
                            ntlm_version="none" if nt["nt_len"] == 0 else ("v1" if nt["nt_len"] == 24 else "v2"))
                if nt.get("os_version"):
                    info["os_version"] = nt["os_version"]
                s.summary = ("decoy-smb", 100, True, info, {})
                server.check_in_band(s, user, dom, ws)
                await s.send(netbios(smb2_header(SESSION_SETUP, STATUS_LOGON_FAILURE, message_id, session_id)
                                     + error_body()))
                return
            else:
                return
        else:
            info["unexpected_command"] = command
            return
        msg = await read_message(s)
