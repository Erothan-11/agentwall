# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP forward proxy that enforces the egress policy.

stdlib asyncio, one process, one listening port per profile (127.0.0.1 by
default). Agents use it through HTTPS_PROXY / HTTP_PROXY. Two kinds of
request:

  CONNECT host:port   a TLS tunnel, never decrypted. The host is checked
                      against the profile, resolved once, every answer
                      checked against the deny ranges, and the tunnel is
                      opened to that address. With require_tls the first
                      bytes must be a TLS ClientHello, with check_sni its
                      server name must be the CONNECT host.
  GET http://h/p      plain HTTP in absolute form. Same checks, then the
                      request is sent with Host set from the URL, hop-by-hop
                      and proxy headers removed, one request per connection
                      (a second request on the same connection could name
                      another virtual host behind the same address).

Every request, allowed or not, becomes one record in the event format
(source "egress", types egress-allow, egress-deny, egress-ssrf) in the
[egress] log; refusals also go to the [events] file and to alerts.

This is enforcement only if the agent cannot go around it: see
'agentwall egress rules' and docs/egress.md.
"""

import asyncio
import ipaddress
import socket
import struct
import threading
import time
from urllib.parse import urlsplit

from .. import events
from ..host import redact

HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "te",
       "trailer", "upgrade", "expect", "host"}
CHUNK = 65536


class Refused(Exception):
    def __init__(self, status, decision):
        Exception.__init__(self, decision.reason)
        self.status, self.decision = status, decision


def parse_client_hello(data):
    """Server name of a TLS ClientHello record: str, '' when it sends none; ValueError when not TLS."""
    if len(data) < 5 or data[0] != 0x16 or data[1] != 0x03:
        raise ValueError("not a TLS handshake")
    rec_len = struct.unpack("!H", data[3:5])[0]
    body = data[5:5 + rec_len]
    if len(body) < 4 or body[0] != 0x01:
        raise ValueError("not a ClientHello")
    hs_len = int.from_bytes(body[1:4], "big")
    b = body[4:4 + hs_len]
    try:
        i = 2 + 32
        i += 1 + b[i]                                       # session id
        i += 2 + struct.unpack("!H", b[i:i + 2])[0]         # cipher suites
        i += 1 + b[i]                                       # compression
        if i + 2 > len(b):
            return ""
        end = i + 2 + struct.unpack("!H", b[i:i + 2])[0]
        i += 2
        while i + 4 <= min(end, len(b)):
            etype, elen = struct.unpack("!HH", b[i:i + 4])
            ext = b[i + 4:i + 4 + elen]
            i += 4 + elen
            if etype != 0:
                continue
            j = 2
            while j + 3 <= len(ext):
                ntype, nlen = ext[j], struct.unpack("!H", ext[j + 1:j + 3])[0]
                name = ext[j + 3:j + 3 + nlen]
                j += 3 + nlen
                if ntype == 0:
                    return name.decode("ascii", "replace").rstrip(".").lower()
        return ""
    except (IndexError, struct.error):
        raise ValueError("truncated ClientHello")


def _split_authority(a, default_port):
    a = a.strip()
    if a.startswith("["):
        h, _s, rest = a[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif a.count(":") == 1:
        h, port = a.split(":", 1)
    else:
        h, port = a, ""
    return h, int(port) if port else default_port


def parse_head(head):
    """(method, target, version, [(name, value)]) from the bytes of a request head."""
    text = head.decode("latin-1")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        raise ValueError("bad request line")
    hdrs = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ":" not in ln or ln[0] in " \t":
            raise ValueError("bad header line")
        k, v = ln.split(":", 1)
        hdrs.append((k.strip(), v.strip()))
    return parts[0].upper(), parts[1], parts[2], hdrs


class EgressProxy:
    """The proxy for every profile of a policy.

    writer   events.EventWriter for refusals (and allows with allow_events)
    log      events.EventWriter that gets every request
    notifier callable(kind, title, body, data) (a RespondNotifier) or None
    resolver callable(host, port) -> [address strings], run in a thread;
             default socket.getaddrinfo. Tests pass their own.
    """

    def __init__(self, policy, writer=None, log=None, notifier=None, resolver=None, listen=None):
        self.policy = policy
        self.writer, self.log, self.notifier = writer, log, notifier
        self.resolver = resolver or self._getaddrinfo
        self.listen = listen
        self.allow_events = policy.bool("egress", "allow_events", False)
        self.connect_timeout = policy.float("egress", "connect_timeout", 10)
        self.idle_timeout = policy.float("egress", "idle_timeout", 120)
        self.max_seconds = policy.float("egress", "max_seconds", 3600)
        self.max_header = policy.int("egress", "max_header_bytes", 32768)
        self.sem_size = policy.int("egress", "max_connections", 256)
        self.servers, self.ports = [], {}
        self.loop = None
        self.thread = None
        self.counts = {"allow": 0, "deny": 0, "ssrf": 0}

    @staticmethod
    def _getaddrinfo(host, port):
        return sorted(set(ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))

    # --- lifecycle --------------------------------------------------------

    async def start_async(self):
        self.sem = asyncio.Semaphore(self.sem_size)
        for name, host, port in self.policy.listeners(self.listen):
            srv = await asyncio.start_server(lambda r, w, n=name: self._client(r, w, n), host, port,
                                             limit=self.max_header + 1024)
            self.servers.append(srv)
            self.ports[name] = srv.sockets[0].getsockname()[1]
        return self.ports

    def start(self):
        """Run in a background thread; returns {profile: port}."""
        ready = threading.Event()
        err = []

        def run():
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            try:
                self.loop.run_until_complete(self.start_async())
            except Exception as e:  # reported to the caller
                err.append(e)
                ready.set()
                self.loop.close()
                return
            ready.set()
            self.loop.run_forever()
            for s in self.servers:
                s.close()
            pending = [t for t in asyncio.all_tasks(self.loop) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                self.loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self.loop.run_until_complete(asyncio.gather(*[s.wait_closed() for s in self.servers],
                                                        return_exceptions=True))
            self.loop.close()

        self.thread = threading.Thread(target=run, name="agentwall-egress", daemon=True)
        self.thread.start()
        ready.wait(10)
        if err:
            raise err[0]
        return self.ports

    def stop(self):
        if self.loop is not None and self.thread is not None:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(10)

    # --- records ----------------------------------------------------------

    def _record(self, d, client, method, path="", status=0, up=0, down=0, t0=None, note=""):
        kind = d.kind if d.kind in ("allow", "deny", "ssrf") else "deny"
        self.counts[kind] = self.counts.get(kind, 0) + 1
        ev = events.make("egress", "egress-" + kind, client, method=method, host=d.host,
                         path=redact.text(path, 200) if path else None,
                         evidence={"profile": d.profile, "scheme": d.scheme, "port": d.port, "address": d.address,
                                   "decision": "allow" if d.allowed else "deny", "reason": d.reason,
                                   "status": status, "bytes_up": up, "bytes_down": down,
                                   "seconds": round(time.monotonic() - t0, 3) if t0 else 0, "note": note})
        if self.log is not None:
            self.log.write(dict(ev))
        if self.writer is not None and (kind != "allow" or self.allow_events):
            self.writer.write(dict(ev))
        if self.notifier is not None and kind != "allow":
            title = "agentwall egress %s: %s to %s" % ("SSRF attempt" if kind == "ssrf" else "denied",
                                                        d.profile, d.host)
            body = "%s %s %s:%s (%s) from %s: %s" % (d.profile, method, d.host, d.port, d.address or "-",
                                                     client, d.reason)
            try:
                self.notifier("egress-" + kind, title, body, {"event": ev})
            except Exception:
                pass
        return ev

    # --- connection handling -----------------------------------------------

    async def _client(self, reader, writer, profile):
        peer = writer.get_extra_info("peername") or ("", 0)
        client = peer[0]
        async with self.sem:
            try:
                await asyncio.wait_for(self._handle(reader, writer, profile, client), self.max_seconds)
            except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.IncompleteReadError,
                    asyncio.LimitOverrunError, ValueError):
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

    async def _answer(self, writer, status, reason, text):
        body = (text + "\n").encode("utf-8")
        writer.write(("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n"
                      "Connection: close\r\nX-Agentwall-Egress: %s\r\n\r\n" % (status, reason, len(body),
                                                                            text.replace("\r", " ")
                                                                            .replace("\n", " ")[:200]))
                     .encode("latin-1", "replace") + body)
        try:
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    async def _handle(self, reader, writer, profile, client):
        t0 = time.monotonic()
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.idle_timeout)
        except asyncio.LimitOverrunError:
            await self._answer(writer, 431, "Request Header Fields Too Large", "request head too large")
            return
        except asyncio.IncompleteReadError:
            return
        try:
            method, target, _version, hdrs = parse_head(head)
        except ValueError as e:
            await self._answer(writer, 400, "Bad Request", "agentwall egress: %s" % e)
            return
        if method == "CONNECT":
            try:
                host, port = _split_authority(target, 443)
            except ValueError:
                await self._answer(writer, 400, "Bad Request", "agentwall egress: bad CONNECT target")
                return
            d = self.policy.decide_target("https", host, port, profile, "CONNECT")
            await self._tunnel(reader, writer, d, client, t0)
            return
        if not target.lower().startswith("http://"):
            note = "https:// in absolute form is not proxied; use CONNECT" if target.lower().startswith("https://") \
                else "not a proxy request (absolute http:// URL or CONNECT expected)"
            await self._answer(writer, 400, "Bad Request", "agentwall egress: " + note)
            return
        d = self.policy.decide(target, profile, method=method)
        await self._forward(reader, writer, d, client, method, target, hdrs, t0)

    async def _resolve(self, d):
        """The decision with its address filled in, or a refusal; one lookup only."""
        try:
            ipaddress.ip_address(d.host)
            addrs = [d.host]
        except ValueError:
            loop = asyncio.get_running_loop()
            try:
                addrs = await asyncio.wait_for(loop.run_in_executor(None, self.resolver, d.host, d.port),
                                               self.connect_timeout)
            except (OSError, asyncio.TimeoutError) as e:
                d.allowed, d.kind, d.reason = False, "deny", "cannot resolve: %s" % (e or "timeout")
                return d
            if not addrs:
                d.allowed, d.kind, d.reason = False, "deny", "no address for the host"
                return d
        bad = self.policy.check_addresses(d.profile, addrs)
        if bad is not None:
            d.allowed, d.kind, d.reason, d.address = False, bad.kind, bad.reason, bad.address
            return d
        d.address = str(addrs[0]).split("%", 1)[0]
        return d

    async def _gate(self, writer, d, client, method, path, t0):
        """Policy, rate and address checks; answers and records a refusal. Returns True to go on."""
        if d.allowed and not self.policy.rate_ok(d.profile, d.host):
            d.allowed, d.kind, d.reason = False, "deny", "rate limit for this host"
            self._record(d, client, method, path, 429, t0=t0)
            await self._answer(writer, 429, "Too Many Requests", "agentwall egress: " + d.reason)
            return False
        if d.allowed:
            d = await self._resolve(d)
        if not d.allowed:
            self._record(d, client, method, path, 403, t0=t0)
            await self._answer(writer, 403, "Forbidden", "agentwall egress: %s (%s:%s)" % (d.reason, d.host, d.port))
            return False
        return True

    async def _open(self, writer, d, client, method, path, t0):
        try:
            return await asyncio.wait_for(asyncio.open_connection(d.address, d.port), self.connect_timeout)
        except (OSError, asyncio.TimeoutError) as e:
            self._record(d, client, method, path, 502, t0=t0, note="connect failed: %s" % (e or "timeout"))
            await self._answer(writer, 502, "Bad Gateway", "agentwall egress: cannot connect to %s:%s" %
                               (d.host, d.port))
            return None

    async def _pipe(self, src, dst, cap, counter, key):
        """Copy until EOF, the idle timeout or the byte cap (then counter['capped'] = key)."""
        while True:
            data = await asyncio.wait_for(src.read(CHUNK), self.idle_timeout)
            if not data:
                break
            if "head" not in counter:
                counter["head"] = data[:64]
            if counter[key] + len(data) > cap:
                data = data[:max(0, cap - counter[key])]
                counter[key] += len(data)
                if data:
                    dst.write(data)
                    await dst.drain()
                counter["capped"] = key
                break
            counter[key] += len(data)
            dst.write(data)
            await dst.drain()
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except (OSError, RuntimeError):
            pass

    async def _relay(self, reader, writer, ur, uw, p, c, first=b""):
        if first:
            c["up"] += len(first)
            uw.write(first)
            await uw.drain()
        up = asyncio.ensure_future(self._pipe(reader, uw, p.max_request_bytes, c, "up"))
        down = asyncio.ensure_future(self._pipe(ur, writer, p.max_response_bytes, c, "down"))
        done, pending = await asyncio.wait([up, down], return_when=asyncio.FIRST_COMPLETED)
        if c.get("capped") or down in done:
            for t in pending:
                t.cancel()
        else:
            try:
                await asyncio.wait_for(down, self.idle_timeout)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
        for t in (up, down):
            if not t.done():
                t.cancel()
        await asyncio.gather(up, down, return_exceptions=True)

    async def _tunnel(self, reader, writer, d, client, t0):
        target = "%s:%s" % (d.host, d.port)
        if not await self._gate(writer, d, client, "CONNECT", "", t0):
            return
        p = self.policy.profile(d.profile)
        first = b""
        uw = None
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        if p.require_tls or p.check_sni:
            try:
                first = await asyncio.wait_for(reader.read(5), self.idle_timeout)
                if len(first) == 5 and first[0] == 0x16:
                    need = 5 + struct.unpack("!H", first[3:5])[0]
                    while len(first) < min(need, 16389):
                        more = await asyncio.wait_for(reader.read(min(need, 16389) - len(first)), self.idle_timeout)
                        if not more:
                            break
                        first += more
                sni = parse_client_hello(first)
            except (ValueError, asyncio.TimeoutError) as e:
                sni = None
                if p.require_tls:
                    d.allowed, d.kind, d.reason = False, "deny", "tunnel is not TLS (%s)" % (str(e) or "timeout")
                    self._record(d, client, "CONNECT", "", 0, t0=t0)
                    return
            if sni is not None and p.check_sni and sni and sni != d.host.lower():
                sd = self.policy.decide_target("https", sni, d.port, d.profile, "CONNECT")
                d.allowed, d.kind = False, "ssrf" if sd.kind == "ssrf" else "deny"
                d.reason = "TLS server name %s is not the CONNECT host" % redact.text(sni, 100)
                self._record(d, client, "CONNECT", "", 0, t0=t0, note="sni %s" % redact.text(sni, 100))
                return
        opened = await self._open_quiet(d)
        if opened is None:
            self._record(d, client, "CONNECT", "", 502, t0=t0, note="connect failed")
            return
        ur, uw = opened
        c = {"up": 0, "down": 0}
        try:
            await self._relay(reader, writer, ur, uw, p, c, first)
        finally:
            uw.close()
        note = "%s cap reached" % c["capped"] if c.get("capped") else ""
        self._record(d, client, "CONNECT", "", 200, c["up"], c["down"], t0, note=note or target)

    async def _open_quiet(self, d):
        try:
            return await asyncio.wait_for(asyncio.open_connection(d.address, d.port), self.connect_timeout)
        except (OSError, asyncio.TimeoutError):
            return None

    async def _forward(self, reader, writer, d, client, method, target, hdrs, t0):
        u = urlsplit(target)
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        if not await self._gate(writer, d, client, method, path, t0):
            return
        p = self.policy.profile(d.profile)
        names = {k.lower(): v for k, v in hdrs}
        conn_tokens = set(t.strip().lower() for t in names.get("connection", "").split(","))
        clen = names.get("content-length")
        chunked = "chunked" in names.get("transfer-encoding", "").lower()
        length = 0
        if clen is not None and not chunked:
            try:
                length = int(clen)
                if length < 0:
                    raise ValueError
            except ValueError:
                await self._answer(writer, 400, "Bad Request", "agentwall egress: bad Content-Length")
                return
            if length > p.max_request_bytes:
                d.allowed, d.kind, d.reason = False, "deny", "request body over max_request_bytes"
                self._record(d, client, method, path, 413, t0=t0)
                await self._answer(writer, 413, "Payload Too Large", "agentwall egress: " + d.reason)
                return
        opened = await self._open(writer, d, client, method, path, t0)
        if opened is None:
            return
        ur, uw = opened
        authority = d.host if d.port == 80 else "%s:%d" % (d.host, d.port)
        if ":" in d.host and not d.host.startswith("["):
            authority = "[%s]" % d.host if d.port == 80 else "[%s]:%d" % (d.host, d.port)
        out = ["%s %s HTTP/1.1" % (method, path), "Host: " + authority]
        for k, v in hdrs:
            lk = k.lower()
            if lk in HOP or lk in conn_tokens:
                continue
            out.append("%s: %s" % (k, v))
        out.append("Connection: close")
        c = {"up": 0, "down": 0}
        try:
            uw.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1", "replace"))
            if chunked:
                ok = await self._chunked(reader, uw, p.max_request_bytes, c)
            else:
                ok = await self._body(reader, uw, length, c)
            if not ok:
                d.allowed, d.kind, d.reason = False, "deny", "request body over max_request_bytes"
                self._record(d, client, method, path, 413, c["up"], 0, t0)
                await self._answer(writer, 413, "Payload Too Large", "agentwall egress: " + d.reason)
                return
            await uw.drain()
            await self._pipe(ur, writer, p.max_response_bytes, c, "down")
        finally:
            uw.close()
        status = 0
        parts = c.get("head", b"").split(b" ", 2)
        if len(parts) >= 2 and parts[0].startswith(b"HTTP/") and parts[1].isdigit():
            status = int(parts[1])
        note = "down cap reached" if c.get("capped") else ""
        self._record(d, client, method, path, status, c["up"], c["down"], t0, note=note)

    async def _body(self, reader, uw, length, c):
        left = length
        while left > 0:
            data = await asyncio.wait_for(reader.read(min(CHUNK, left)), self.idle_timeout)
            if not data:
                break
            left -= len(data)
            c["up"] += len(data)
            uw.write(data)
            await uw.drain()
        return True

    async def _chunked(self, reader, uw, cap, c):
        """Relay a chunked body exactly (and stop there); False over the cap."""
        while True:
            line = await asyncio.wait_for(reader.readuntil(b"\r\n"), self.idle_timeout)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                raise ValueError("bad chunk size")
            if c["up"] + size > cap:
                return False
            uw.write(line)
            if size == 0:
                while True:          # trailers, up to the empty line
                    t = await asyncio.wait_for(reader.readuntil(b"\r\n"), self.idle_timeout)
                    uw.write(t)
                    if t == b"\r\n":
                        return True
            data = await asyncio.wait_for(reader.readexactly(size + 2), self.idle_timeout)
            c["up"] += size
            uw.write(data)
            await uw.drain()


def run_forever(proxy, stop_check=None):
    """Run the proxy in the calling thread until KeyboardInterrupt or stop_check() is true."""
    proxy.start()
    try:
        while proxy.thread.is_alive():
            proxy.thread.join(0.5)
            if stop_check is not None and stop_check():
                break
    finally:
        proxy.stop()
