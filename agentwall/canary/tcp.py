# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Decoy TCP listeners: just enough of each protocol to see who tries to log in.

  postgres  answers the startup message, asks for a cleartext password,
            logs user, database and application name (and the password,
            masked), then refuses with 28P01.
  mysql     sends a MySQL 8 handshake, logs the user name from the reply,
            then refuses with 1045. The password arrives scrambled and is
            not recoverable, so attribution relies on the user name.
  redis     reads up to four commands, logs AUTH or HELLO credentials,
            answers WRONGPASS / NOAUTH.
  ssh       exchanges version banners and reads the client KEXINIT, which
            is sent before encryption starts: logs the client version and a
            HASSH-style fingerprint of its algorithm lists. The user name
            is only sent after encryption, so it is not seen here.

Every connection is closed after the refusal. Reads are capped in size and
time, and the number of concurrent connections is bounded.
"""

import hashlib
import socket
import socketserver
import struct
import threading

from ..httpbase import ExclusiveBind

MAX_READ = 16384


class Conn:
    def __init__(self, sock, timeout):
        self.sock = sock
        self.sock.settimeout(timeout)
        self.buf = b""
        self.total = 0

    def _fill(self):
        if self.total >= MAX_READ:
            raise EOFError("read limit")
        data = self.sock.recv(4096)
        if not data:
            raise EOFError("closed")
        self.total += len(data)
        self.buf += data

    def read(self, n):
        if n > MAX_READ:
            raise EOFError("too long")
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def line(self, limit=1024):
        while b"\n" not in self.buf:
            if len(self.buf) > limit:
                raise EOFError("line too long")
            self._fill()
        i = self.buf.index(b"\n")
        out, self.buf = self.buf[:i + 1], self.buf[i + 1:]
        return out

    def send(self, data):
        self.sock.sendall(data)


def _cstr(data, off):
    end = data.find(b"\x00", off)
    if end < 0:
        return data[off:].decode("utf-8", "replace"), len(data)
    return data[off:end].decode("utf-8", "replace"), end + 1


# --- postgres ---------------------------------------------------------------

def postgres(c, info):
    for _ in range(3):
        n = struct.unpack(">I", c.read(4))[0]
        if n < 8 or n > 8192:
            return
        body = c.read(n - 4)
        code = struct.unpack(">I", body[:4])[0]
        if code in (80877103, 80877104):  # SSLRequest, GSSENCRequest: say no, plain text follows
            info["tls_requested"] = True
            c.send(b"N")
            continue
        if code == 80877102:
            info["cancel_request"] = True
            return
        info["protocol_version"] = "%d.%d" % (code >> 16, code & 0xffff)
        params, off = {}, 4
        while off < len(body) and body[off:off + 1] != b"\x00":
            k, off = _cstr(body, off)
            v, off = _cstr(body, off)
            if k in ("user", "database", "application_name", "client_encoding"):
                params[k] = v[:128]
        info.update(params)
        break
    else:
        return
    c.send(b"R" + struct.pack(">II", 8, 3))  # AuthenticationCleartextPassword
    try:
        t = c.read(1)
        if t == b"p":
            n = struct.unpack(">I", c.read(4))[0]
            if 4 < n <= 1024:
                pw, _ = _cstr(c.read(n - 4), 0)
                info["password"] = pw
    except (EOFError, socket.timeout):
        pass
    fields = b"SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00"
    c.send(b"E" + struct.pack(">I", len(fields) + 4) + fields)


# --- mysql ------------------------------------------------------------------

def _mysql_packet(seq, payload):
    return struct.pack("<I", len(payload))[:3] + bytes([seq]) + payload


def mysql(c, info):
    scramble = hashlib.sha256(b"%d" % id(c)).digest()[:20].replace(b"\x00", b"\x01")
    caps = 0x0000A20F | 0x00080000 | 0x00008000  # long password, found rows, connect with db, protocol 41, secure conn, plugin auth
    payload = (b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 1187) + scramble[:8] + b"\x00" +
               struct.pack("<H", caps & 0xffff) + b"\xff" + struct.pack("<H", 2) +
               struct.pack("<H", caps >> 16) + bytes([21]) + b"\x00" * 10 + scramble[8:] + b"\x00" +
               b"mysql_native_password\x00")
    c.send(_mysql_packet(0, payload))
    hdr = c.read(4)
    n = struct.unpack("<I", hdr[:3] + b"\x00")[0]
    body = c.read(min(n, 4096))
    if len(body) >= 32:
        ccaps = struct.unpack("<I", body[:4])[0]
        info["client_flags"] = "0x%08x" % ccaps
        if ccaps & 0x800 and len(body) == 32:
            info["tls_requested"] = True
        else:
            user, off = _cstr(body, 32)
            info["user"] = user[:128]
            if ccaps & 0x8 and off < len(body):
                # skip the auth response (one length byte for scrambles this short), then the database
                off += 1 + body[off]
                db, off = _cstr(body, off)
                if db:
                    info["database"] = db[:128]
    msg = b"\xff" + struct.pack("<H", 1045) + b"#28000" + b"Access denied"
    c.send(_mysql_packet(2, msg))


# --- redis ------------------------------------------------------------------

def _resp_command(c):
    first = c.line().rstrip(b"\r\n")
    if first.startswith(b"*"):
        n = int(first[1:] or 0)
        if n < 0 or n > 16:
            raise EOFError("bad array")
        args = []
        for _ in range(n):
            ln = c.line().rstrip(b"\r\n")
            if not ln.startswith(b"$"):
                raise EOFError("bad bulk")
            size = int(ln[1:])
            if size < 0 or size > 1024:
                raise EOFError("bulk too long")
            args.append(c.read(size + 2)[:size].decode("utf-8", "replace"))
        return args
    return first.decode("utf-8", "replace").split()[:16]


def redis(c, info):
    cmds = []
    for _ in range(4):
        args = _resp_command(c)
        if not args:
            continue
        name = args[0].upper()
        cmds.append(name[:16])
        if name == "AUTH":
            if len(args) >= 3:
                info["user"], info["password"] = args[1][:128], args[2]
            elif len(args) == 2:
                info["password"] = args[1]
            c.send(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
            break
        if name == "HELLO" and len(args) >= 5 and args[2].upper() == "AUTH":
            info["user"], info["password"] = args[3][:128], args[4]
            c.send(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
            break
        c.send(b"-NOAUTH Authentication required.\r\n")
    info["commands"] = cmds


# --- ssh --------------------------------------------------------------------

def _namelist(data, off):
    n = struct.unpack(">I", data[off:off + 4])[0]
    if n > 4096:
        raise EOFError("name list too long")
    return data[off + 4:off + 4 + n].decode("ascii", "replace"), off + 4 + n


def ssh(c, info):
    c.send(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
    for _ in range(5):
        ln = c.line(255).rstrip(b"\r\n")
        if ln.startswith(b"SSH-"):
            info["client_version"] = ln.decode("ascii", "replace")[:255]
            break
    else:
        return
    n = struct.unpack(">I", c.read(4))[0]
    if n < 20 or n > 8192:
        return
    pkt = c.read(n)
    pad = pkt[0]
    payload = pkt[1:n - pad]
    k = parse_kexinit(payload)
    if k is None:
        return
    info["kex"] = k["kex"][:512]
    info["hostkey"] = k["hostkey"][:512]
    info["hassh"] = k["hassh"]


KEXINIT_LISTS = ("kex", "hostkey", "enc_cs", "enc_sc", "mac_cs", "mac_sc", "comp_cs", "comp_sc",
                 "lang_cs", "lang_sc")


def parse_kexinit(payload):
    """The name lists of an SSH_MSG_KEXINIT payload and its HASSH, or None.

    HASSH is the MD5 of the client's kex;encryption;mac;compression lists
    (client to server), the fingerprint used by Salesforce's HASSH tools.
    Also used by the decoy SSH server (agentwall.decoys.ssh).
    """
    if not payload or payload[0] != 20 or len(payload) < 17:
        return None
    off = 17
    out = {}
    for name in KEXINIT_LISTS:
        out[name], off = _namelist(payload, off)
    out["first_kex_follows"] = bool(payload[off]) if off < len(payload) else False
    src = ";".join((out["kex"], out["enc_cs"], out["mac_cs"], out["comp_cs"]))
    out["hassh"] = hashlib.md5(src.encode("ascii")).hexdigest()
    return out


PROTOCOLS = {"postgres": postgres, "mysql": mysql, "redis": redis, "ssh": ssh}


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        info = {}
        c = Conn(self.request, srv.timeout_s)
        try:
            PROTOCOLS[srv.protocol](c, info)
        except (EOFError, socket.timeout, OSError, struct.error, ValueError, IndexError):
            pass
        try:
            srv.on_connect(self.client_address[0], srv.protocol, info)
        except Exception:
            pass


class TCPListener(ExclusiveBind, socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, addr, protocol, on_connect, timeout=5.0, max_connections=32):
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        if protocol not in PROTOCOLS:
            raise ValueError("unknown protocol %r" % protocol)
        self.protocol = protocol
        self.on_connect = on_connect
        self.timeout_s = float(timeout)
        self.slots = threading.BoundedSemaphore(int(max_connections))
        socketserver.ThreadingTCPServer.__init__(self, addr, _Handler)
        self.port = self.server_address[1]

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            socketserver.ThreadingTCPServer.process_request(self, request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            socketserver.ThreadingTCPServer.process_request_thread(self, request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass

    def start(self):
        t = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.2},
                             name="agentwall-%s" % self.protocol, daemon=True)
        t.start()
        return self

    def stop(self):
        self.shutdown()
        self.server_close()
