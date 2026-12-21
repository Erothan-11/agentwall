# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A polite HTTP client for one target, pinned to one address.

  - the host name is resolved once; ownership proof and every request use
    that address (no DNS changes in between), with the real Host header and
    TLS server name;
  - GET only, no redirects followed, no cookies, no authentication;
  - requests are spaced to at most `rate` per second over all workers, and
    `max_requests` is a hard cap for the whole scan (CapReached);
  - at most max_body bytes of each body are read; the rest is never
    downloaded (the size comes from Content-Length when sent).
"""

import http.client
import socket
import ssl
import threading
import time
import urllib.parse

from .. import __version__

USER_AGENT = "agentwall-exposure/%s (+https://github.com/Erothan-11/agentwall)" % __version__


class CapReached(RuntimeError):
    pass


class Response:
    __slots__ = ("path", "status", "reason", "headers", "body", "length", "truncated", "error", "elapsed")

    def __init__(self, path, status=0, reason="", headers=None, body=b"", length=0, truncated=False, error="",
                 elapsed=0.0):
        self.path = path
        self.status = status
        self.reason = reason
        self.headers = headers or {}
        self.body = body
        self.length = length
        self.truncated = truncated
        self.error = error
        self.elapsed = elapsed

    def header(self, name):
        return self.headers.get(name.lower(), "")

    @property
    def ctype(self):
        return self.header("content-type").split(";", 1)[0].strip().lower()

    def text(self):
        return self.body.decode("utf-8", "replace")


class Target:
    def __init__(self, url):
        if "://" not in url:
            url = "https://" + url
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https"):
            raise ValueError("%s: only http and https" % url)
        if not u.hostname:
            raise ValueError("%s: no host" % url)
        if u.username or u.password:
            raise ValueError("%s: credentials in the URL are not accepted" % url)
        self.scheme = u.scheme
        self.host = u.hostname.lower().rstrip(".")
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.url = "%s://%s" % (self.scheme, self.host_header)
        self.ip = None
        self.addresses = []

    @property
    def host_header(self):
        h = self.host if ":" not in self.host else "[%s]" % self.host
        default = 443 if self.scheme == "https" else 80
        return h if self.port == default else "%s:%d" % (h, self.port)

    def resolve(self, getaddrinfo=None):
        infos = (getaddrinfo or socket.getaddrinfo)(self.host, self.port, 0, socket.SOCK_STREAM)
        seen = []
        for i in infos:
            a = i[4][0].split("%", 1)[0]
            if a not in seen:
                seen.append(a)
        if not seen:
            raise ValueError("%s: does not resolve" % self.host)
        self.addresses = seen
        # Prefer IPv4 when both exist: fewer surprises with lab and container setups.
        v4 = [a for a in seen if ":" not in a]
        self.ip = (v4 or seen)[0]
        return seen


class _Conn(http.client.HTTPConnection):
    def __init__(self, ip, *a, **kw):
        self._ip = ip
        super().__init__(*a, **kw)

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _TLSConn(http.client.HTTPSConnection):
    def __init__(self, ip, sni, ctx, *a, **kw):
        self._ip = ip
        self._sni = sni
        self._ctx2 = ctx
        super().__init__(*a, context=ctx, **kw)

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._ctx2.wrap_socket(sock, server_hostname=self._sni)


class Client:
    def __init__(self, target, rate=2.0, max_requests=300, timeout=10.0, max_body=65536, user_agent=USER_AGENT,
                 clock=time.monotonic, sleep=time.sleep):
        self.t = target
        self.rate = max(0.05, float(rate))
        self.max_requests = int(max_requests)
        self.timeout = float(timeout)
        self.max_body = int(max_body)
        self.ua = user_agent
        self.count = 0
        self.lock = threading.Lock()
        self.next_slot = 0.0
        self.clock = clock
        self.sleep = sleep
        self.ctx = ssl.create_default_context()
        self.tls = None            # filled by probe_tls()
        self.started = []          # request start times (tests check the pacing)

    def _slot(self):
        with self.lock:
            if self.count >= self.max_requests:
                raise CapReached("request cap of %d reached" % self.max_requests)
            self.count += 1
            now = self.clock()
            slot = max(now, self.next_slot)
            self.next_slot = slot + 1.0 / self.rate
        if slot > now:
            self.sleep(slot - now)
        self.started.append(self.clock())

    def probe_tls(self):
        """Check the certificate once (one connection, counted). Afterwards a bad
        certificate no longer stops the scan: it is reported as a finding."""
        if self.t.scheme != "https":
            return None
        self._slot()
        info = {"verified": False, "error": "", "days": None, "not_after": "", "issuer": "", "subject": ""}
        try:
            sock = socket.create_connection((self.t.ip, self.t.port), self.timeout)
            with self.ctx.wrap_socket(sock, server_hostname=self.t.host) as s:
                cert = s.getpeercert()
            info["verified"] = True
            na = cert.get("notAfter")
            if na:
                ts = ssl.cert_time_to_seconds(na)
                info["not_after"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
                info["days"] = int((ts - time.time()) // 86400)
            for k in ("issuer", "subject"):
                for rdn in cert.get(k, ()):
                    for name, value in rdn:
                        if name in ("commonName", "organizationName") and not info[k]:
                            info[k] = value
        except ssl.SSLCertVerificationError as e:
            info["error"] = getattr(e, "verify_message", "") or str(e)
        except (OSError, ssl.SSLError) as e:
            info["error"] = "TLS handshake failed: %s" % e
        if not info["verified"]:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.ctx = ctx
        self.tls = info
        return info

    def get(self, path):
        self._slot()
        t0 = time.monotonic()
        if self.t.scheme == "https":
            conn = _TLSConn(self.t.ip, self.t.host, self.ctx, self.t.host, self.t.port, timeout=self.timeout)
        else:
            conn = _Conn(self.t.ip, self.t.host, self.t.port, timeout=self.timeout)
        try:
            conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", self.t.host_header)
            conn.putheader("User-Agent", self.ua)
            conn.putheader("Accept", "*/*")
            conn.putheader("Accept-Encoding", "identity")
            conn.putheader("Connection", "close")
            conn.endheaders()
            resp = conn.getresponse()
            body = resp.read(self.max_body + 1)
            truncated = len(body) > self.max_body
            body = body[:self.max_body]
            headers = {}
            for k, v in resp.getheaders():
                k = k.lower()
                headers[k] = (headers[k] + ", " + v) if k in headers else v
            try:
                length = int(headers.get("content-length", ""))
            except ValueError:
                length = len(body) if not truncated else -1
            return Response(path, resp.status, resp.reason, headers, body, length, truncated,
                            elapsed=time.monotonic() - t0)
        except (OSError, http.client.HTTPException) as e:
            return Response(path, error=str(e) or e.__class__.__name__, elapsed=time.monotonic() - t0)
        finally:
            conn.close()
