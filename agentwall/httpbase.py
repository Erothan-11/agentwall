# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A small, defensive HTTP server base for the trap and canary listeners.

Both run behind a reverse proxy and talk to untrusted clients, so the base
class caps everything that costs memory or time: concurrent connections,
request line and header size, body size, socket timeouts. Responses never
echo request input; handlers build them from templates and generated values.
HTTP/1.0 with Connection: close keeps the state per connection trivial.
"""

import http.client
import ipaddress
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .events import clip


class Limits:
    def __init__(self, max_connections=64, timeout=10.0, max_body=16384, max_header_bytes=16384,
                 max_headers=64, max_line=4096):
        self.max_connections = int(max_connections)
        self.timeout = float(timeout)
        self.max_body = int(max_body)
        self.max_header_bytes = int(max_header_bytes)
        self.max_headers = int(max_headers)
        self.max_line = int(max_line)


def parse_listen(text, default_port):
    """'127.0.0.1:8085', '[::1]:8085', ':8085' or '8085' -> (host, port)."""
    text = (text or "").strip()
    if not text:
        return "127.0.0.1", default_port
    if text.startswith("["):
        host, _, port = text[1:].partition("]")
        port = port.lstrip(":")
    elif text.count(":") == 1:
        host, port = text.split(":")
    elif text.isdigit():
        host, port = "127.0.0.1", text
    else:
        host, port = text, ""
    return host or "127.0.0.1", int(port) if port else default_port


def parse_networks(text):
    nets = []
    for part in (text or "").replace(",", " ").split():
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            raise ValueError("not an address or network: %r" % part)
    return nets


def _ip(text):
    try:
        return ipaddress.ip_address(text.strip().strip("[]"))
    except ValueError:
        return None


def resolve_client(peer, headers, trusted):
    """(client address, X-Forwarded-For chain) honouring only trusted proxies.

    The chain is read from right to left; the first address that is not a
    trusted proxy is the client. A client that is not behind a trusted proxy
    cannot set its own address with these headers.
    """
    peer_ip = _ip(peer)
    raw = []
    for v in headers.get_all("X-Forwarded-For") or []:
        raw.extend(x.strip() for x in v.split(",") if x.strip())
    chain = [clip(x, 64) for x in raw[:32]]
    if peer_ip is None or not any(peer_ip in n for n in trusted):
        return peer, chain
    for x in reversed(raw[:32]):
        ip = _ip(x)
        if ip is None:
            break
        if not any(ip in n for n in trusted):
            return str(ip), chain
    real = _ip(headers.get("X-Real-IP", "") or "")
    if real is not None:
        return str(real), chain
    return peer, chain


class ExclusiveBind:
    """Mixin for socketserver servers: a port in use is an error on every system.

    socketserver sets SO_REUSEADDR when allow_reuse_address is true. On Linux
    that only skips TIME_WAIT, but on Windows it lets a second socket bind a
    port another one is listening on, so two listeners would silently share
    it. There SO_EXCLUSIVEADDRUSE is set instead.
    """

    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class HardenedServer(ExclusiveBind, ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, addr, handler, limits=None, trusted=None, app=None):
        host = addr[0]
        if ":" in host:
            self.address_family = socket.AF_INET6
        self.limits = limits or Limits()
        self.trusted = trusted if trusted is not None else parse_networks("127.0.0.1 ::1")
        self.app = app
        self.slots = threading.BoundedSemaphore(self.limits.max_connections)
        ThreadingHTTPServer.__init__(self, addr, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                b"Connection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            ThreadingHTTPServer.process_request(self, request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            ThreadingHTTPServer.process_request_thread(self, request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass  # never print tracebacks for client-triggered errors

    @property
    def port(self):
        return self.server_address[1]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "nginx"
    sys_version = ""

    def setup(self):
        self.timeout = self.server.limits.timeout
        BaseHTTPRequestHandler.setup(self)

    def log_message(self, fmt, *args):
        pass

    def handle_one_request(self):
        lim = self.server.limits
        try:
            self.raw_requestline = self.rfile.readline(lim.max_line + 1)
            if len(self.raw_requestline) > lim.max_line:
                self.requestline, self.request_version, self.command = "", "", ""
                self.send_plain(414, "Request-URI Too Long\n")
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            hdr_bytes = sum(len(k) + len(v) + 4 for k, v in self.headers.items())
            if len(self.headers) > lim.max_headers or hdr_bytes > lim.max_header_bytes:
                self.send_plain(431, "Request Header Fields Too Large\n")
                return
            peer = self.client_address[0]
            self.client, self.forwarded_for = resolve_client(peer, self.headers, self.server.trusted)
            self.peer = peer
            self.dispatch()
            self.wfile.flush()
        except (socket.timeout, ConnectionError, BrokenPipeError, http.client.HTTPException):
            self.close_connection = True
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        # The stdlib page would include the reason; keep error bodies static.
        try:
            self.send_plain(code, "%d %s\n" % (code, self.responses.get(code, ("Error",))[0]))
        except OSError:
            pass

    def dispatch(self):
        raise NotImplementedError

    # --- helpers ---------------------------------------------------------

    def read_body(self):
        """The request body, or None after answering 411/413 for a bad one."""
        if self.headers.get("Transfer-Encoding"):
            self.send_plain(411, "Length Required\n")
            self._discard_input()
            return None
        cl = self.headers.get("Content-Length")
        if not cl:
            return b""
        try:
            n = int(cl)
        except ValueError:
            self.send_plain(400, "Bad Request\n")
            self._discard_input()
            return None
        if n < 0 or n > self.server.limits.max_body:
            self.send_plain(413, "Request Entity Too Large\n")
            self._discard_input()
            return None
        data = b""
        while len(data) < n:
            chunk = self.rfile.read(n - len(data))
            if not chunk:
                break
            data += chunk
        return data

    def _discard_input(self, limit=65536, seconds=0.5):
        """After refusing a body, read and drop what the client is still
        sending (bounded in bytes and time) before the connection closes.
        Closing a socket with unread data makes the stack send a reset, and
        the client can lose the error response it was about to read."""
        self.close_connection = True
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(seconds)
            left = limit
            while left > 0:
                chunk = self.connection.recv(min(8192, left))
                if not chunk:
                    break
                left -= len(chunk)
        except (OSError, ValueError):
            pass

    def send_bytes(self, status, body, ctype, headers=None, head_only=None):
        if head_only is None:
            head_only = getattr(self, "command", "") == "HEAD"
        self.send_response_only(status)
        self.send_header("Server", self.server_version)
        self.send_header("Date", self.date_time_string())
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            if isinstance(v, (list, tuple)):
                for item in v:
                    self.send_header(k, item)
            else:
                self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def send_plain(self, status, text, headers=None):
        self.send_bytes(status, text.encode("utf-8"), "text/plain; charset=utf-8", headers)

    def send_json(self, status, obj, headers=None):
        import json
        self.send_bytes(status, (json.dumps(obj, indent=2) + "\n").encode("utf-8"),
                        "application/json", headers)

    @property
    def target(self):
        return self.path

    @property
    def bare_path(self):
        return self.path.split("?", 1)[0].split("#", 1)[0]

    def header(self, name, n=512):
        v = self.headers.get(name)
        return clip(v, n) if v else None
