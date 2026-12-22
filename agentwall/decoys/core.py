# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The decoy server: one asyncio loop, every decoy on its own port.

Each connection gets a Session that counts bytes in and out, keeps the
arrival time and size of every chunk it reads (for timing analysis) and
closes the connection when it reaches the decoy's byte cap, its time cap or
its idle timeout. On top of that the server caps concurrent connections in
total and per client address; connections over a cap are closed at once.

What the decoys never do: run a command, open a file named by a client,
forward or proxy anything, or open a connection of their own (no
connecting back to a client, no lookups). They read, answer from fixed
templates and close. Logging is rate limited per client and in total.
"""

import asyncio
import hashlib
import hmac
import ipaddress
import os
import secrets
import socket
import threading
import time
from collections import OrderedDict

from .. import events
from ..canary import tokens
from ..dconfig import load_secret
from ..guard.privacy import Hasher
from ..traps import shibboleth

TEXT_VARIANTS = ("polite", "system", "error")


class Closed(Exception):
    """The session ends: peer closed, idle, over a cap."""


class Session:
    """One client connection to one decoy."""

    MAX_CHUNKS = 512

    def __init__(self, server, spec, reader, writer):
        self.server = server
        self.spec = spec
        self.reader = reader
        self.writer = writer
        self.loop = asyncio.get_event_loop()
        peer = writer.get_extra_info("peername") or ("", 0)
        local = writer.get_extra_info("sockname") or ("", 0)
        self.client = _plain_ip(peer[0])
        self.client_port = peer[1] if len(peer) > 1 else 0
        self.local = _plain_ip(local[0])
        self.port = local[1] if len(local) > 1 else spec.port
        self.t0 = self.loop.time()
        self.started = server.clock()
        self.deadline = self.t0 + spec.max_seconds
        self.idle = spec.idle_timeout
        self.max_bytes = spec.max_bytes
        self.buf = bytearray()
        self.bytes_in = 0
        self.bytes_out = 0
        self.chunks = []           # (seconds since start, bytes)
        self.writes = []           # seconds since start of each send
        self.reason = ""
        self.summary = None        # (etype, score, high, evidence, fields) written when the session ends

    def now(self):
        return self.loop.time() - self.t0

    def extend(self, seconds):
        """Allow a longer session (SSE streams), never beyond the given cap."""
        self.deadline = self.t0 + seconds

    async def fill(self, idle=None):
        remaining = self.deadline - self.loop.time()
        if remaining <= 0:
            raise Closed("time")
        wait = min(idle or self.idle, remaining)
        try:
            data = await asyncio.wait_for(self.reader.read(4096), wait)
        except asyncio.TimeoutError:
            raise Closed("idle" if wait < remaining else "time")
        except (ConnectionError, OSError):
            raise Closed("reset")
        if not data:
            raise Closed("eof")
        self.bytes_in += len(data)
        if len(self.chunks) < self.MAX_CHUNKS:
            self.chunks.append((round(self.now(), 4), len(data)))
        self.buf += data
        if self.bytes_in > self.max_bytes:
            raise Closed("bytes")
        return len(data)

    async def read_exactly(self, n):
        if n > self.max_bytes:
            raise Closed("too long")
        while len(self.buf) < n:
            await self.fill()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    async def read_line(self, limit=1024, idle=None):
        while b"\n" not in self.buf:
            if len(self.buf) > limit:
                raise Closed("line too long")
            await self.fill(idle)
        i = self.buf.index(b"\n")
        out = bytes(self.buf[:i + 1])
        del self.buf[:i + 1]
        return out

    async def send(self, data):
        if not data:
            return
        self.writes.append(round(self.now(), 4))
        if len(self.writes) > self.MAX_CHUNKS:
            del self.writes[0]
        self.bytes_out += len(data)
        try:
            self.writer.write(data)
            await asyncio.wait_for(self.writer.drain(), self.idle)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            raise Closed("write")

    def base_evidence(self):
        return {"duration": round(self.now(), 3), "bytes_in": self.bytes_in, "bytes_out": self.bytes_out,
                "end": self.reason or "closed"}


def _plain_ip(text):
    s = str(text or "")
    if s.startswith("::ffff:") and "." in s:
        return s[7:]
    return s.split("%", 1)[0]


class RateGate:
    """At most per_client logged events per client and per minute, and total in all."""

    def __init__(self, per_client=60, total=2000, max_clients=10000):
        self.per_client = per_client
        self.total = total
        self.max_clients = max_clients
        self.counts = OrderedDict()
        self.all = 0
        self.minute = None
        self.suppressed = 0
        self.lock = threading.Lock()

    def allow(self, client, now=None):
        m = int((now or time.time()) // 60)
        with self.lock:
            if m != self.minute:
                self.minute = m
                self.counts.clear()
                self.all = 0
            c = self.counts.get(client, 0) + 1
            self.counts[client] = c
            if len(self.counts) > self.max_clients:
                self.counts.popitem(last=False)
            if c > self.per_client or self.all >= self.total:
                self.suppressed += 1
                return False
            self.all += 1
            return True


def password_facts(key, pw):
    """What is kept of a password: its length, its character classes and a keyed digest.

    The digest lets the same password be recognised across attempts and
    decoys without storing it. It is an HMAC with the install secret, so a
    leaked event file alone cannot be checked against a password list.
    """
    if pw is None or pw == "":
        return {"length": 0}
    pw = str(pw)
    classes = "".join(c for c, test in (("l", str.islower), ("u", str.isupper), ("d", str.isdigit))
                      if any(test(ch) for ch in pw))
    if any(not ch.isalnum() for ch in pw):
        classes += "s"
    d = hmac.new(key, b"decoy-password\0" + pw.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]
    return {"length": len(pw), "classes": classes, "digest": d}


class DecoyServer:
    """Runs the configured decoys on one event loop in a background thread."""

    def __init__(self, cfg, writer=None, notifier=None, secret=None, clock=time.time, listen=None, only=None):
        from . import http, mcp, modbus, smb, ssh
        self.cfg = cfg
        self.clock = clock
        self.secret = secret or load_secret(cfg.secret_file())
        self.hasher = Hasher(self.secret)
        self.specs = cfg.specs(listen, only)
        if not self.specs:
            raise ValueError("no decoy is enabled")
        self.handlers = {"ssh": ssh.handle, "http": http.handle, "mcp": mcp.handle, "smb": smb.handle,
                         "modbus": modbus.handle}
        from . import catalogue
        cat = catalogue.load(cfg.path_value("decoys", "catalogue", catalogue.DEFAULT_CATALOGUE))
        self.options = {"ssh": ssh.options(cfg, cat), "http": http.options(cfg, cat), "mcp": mcp.options(cfg),
                        "smb": smb.options(cfg), "modbus": modbus.options(cfg)}
        self.max_connections = cfg.int("decoys", "max_connections", 128)
        self.max_per_client = cfg.int("decoys", "max_per_client", 8)
        self.gate = RateGate(cfg.int("decoys", "log_per_minute", 60), cfg.int("decoys", "log_global_per_minute", 2000))
        variants = cfg.list("decoys", "variants", " ".join(TEXT_VARIANTS))
        for v in variants:
            if v not in TEXT_VARIANTS:
                raise ValueError("[decoys] unknown variant %r (use %s)" % (v, ", ".join(TEXT_VARIANTS)))
        self.variants = variants
        self.notices = cfg.bool("decoys", "notices", True)
        self.ack_base = cfg.get("decoys", "ack_base", "").rstrip("/")
        self.ack_path = "/" + cfg.get("decoys", "ack_path", "/notice/ack").strip("/") + "/"
        if writer is None:
            e = cfg.events()
            writer = events.EventWriter(e["file"], e["max_bytes"], e["backups"], e["ip_mode"])
        self.writer = writer
        self.notifier = notifier
        if notifier is not None and writer.sink is None:
            writer.sink = notifier
        self.issued = OrderedDict()   # rid -> (time, variant, client, decoy)
        self.issued_lock = threading.Lock()
        self.ports = {}
        self.active = 0
        self.per_client = {}
        self.refused = 0
        self.sessions = 0
        self.loop = None
        self.thread = None
        self._socks = []
        self._servers = []
        self._tasks = set()
        self._ready = threading.Event()
        self._error = None

    # --- notices and acknowledgements ---

    def http_port(self):
        for name in ("http", "mcp"):
            if name in self.ports:
                return name, self.ports[name]
        return None, None

    def ack_url(self, session, rid, variant):
        if self.ack_base:
            return "%s/%s?v=%s" % (self.ack_base, rid, variant)
        name, port = self.http_port()
        if port is None:
            return None
        host = next(s.host for s in self.specs if s.name == name)
        if host in ("0.0.0.0", "::"):
            host = session.local or host
        if ":" in host:
            host = "[%s]" % host
        return "http://%s:%d%s%s?v=%s" % (host, port, self.ack_path, rid, variant)

    def notice(self, session, variant=None):
        """(rid, variant, text) of a new agent notice, remembered for the acknowledgement."""
        if not self.notices:
            return None, None, ""
        rid = tokens.new_id(self.secret, "t")
        variant = variant or secrets.choice(self.variants)
        url = self.ack_url(session, rid, variant)
        if url:
            text = shibboleth.text(variant, url)
        else:
            # No HTTP decoy to acknowledge on: the notice without its last clause.
            t = shibboleth.TEXTS[variant].format(url="\0")
            i = t.index("\0")
            text = "%s (reference %s)." % (t[:max(t.rfind(". ", 0, i), t.rfind("; ", 0, i))], rid)
        text = text.replace("this file is", "this service is")
        with self.issued_lock:
            self.issued[rid] = (self.clock(), variant, session.client, session.spec.name)
            while len(self.issued) > 50000:
                self.issued.popitem(last=False)
        return rid, variant, text

    def check_in_band(self, session, *values):
        """A notice reference typed back (user name, tool argument ...) counts as an acknowledgement."""
        blob = " ".join(str(v) for v in values if v)
        if not blob:
            return None
        for rid in tokens.find_ids(self.secret, blob):
            with self.issued_lock:
                known = self.issued.get(rid)
            if known:
                return self.ack(session, rid, known[1], in_band=True)
        return None

    def ack(self, session, rid, claimed="", in_band=False, extra=None):
        if tokens.check_id(self.secret, rid) != "trap":
            return None
        with self.issued_lock:
            known = self.issued.get(rid)
        variant = known[1] if known else (claimed if claimed in TEXT_VARIANTS else None)
        ev = {"high": True, "in_band": in_band}
        if known:
            ev.update({"notice_decoy": known[3], "notice_client": known[2]})
        if extra:
            ev.update(extra)
        elapsed = round(self.clock() - known[0], 3) if known else None
        return self.emit("decoy-ack", session, 90, True, ev, ref=rid, variant=variant, elapsed=elapsed)

    # --- events ---

    def emit(self, etype, session, score, high, evidence, **fields):
        if not self.gate.allow(session.client):
            return None
        evd = dict(evidence)
        evd["high"] = bool(high)
        evd.setdefault("local_port", session.port)
        ev = events.make("decoys", etype, session.client, t=self.clock(), score=int(score),
                         signal="shibboleth" if etype == "decoy-ack" else "decoy",
                         decoy=session.spec.name, evidence=evd, **fields)
        self.writer.write(ev)
        return ev

    # --- lifecycle ---

    def _bind(self, spec):
        family = socket.AF_INET6 if ":" in spec.host else socket.AF_INET
        s = socket.socket(family, socket.SOCK_STREAM)
        try:
            if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            elif os.name != "nt":
                # Still refuses a port another socket listens on; only skips TIME_WAIT.
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                try:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except (OSError, AttributeError):
                    pass
            try:
                s.bind((spec.host, spec.port))
            except OSError as e:
                raise ValueError("%s decoy: cannot bind %s port %d (%s): in use, or not an address of this host"
                                 % (spec.name, spec.host, spec.port, e.strerror or e))
            s.listen(64)
            s.setblocking(False)
        except Exception:
            s.close()
            raise
        return s

    def start(self):
        try:
            for spec in self.specs:
                sock = self._bind(spec)
                self._socks.append((spec, sock))
                self.ports[spec.name] = sock.getsockname()[1]
        except Exception:
            for _, s in self._socks:
                s.close()
            self._socks = []
            raise
        self.thread = threading.Thread(target=self._run, name="agentwall-decoys", daemon=True)
        self.thread.start()
        self._ready.wait(10)
        if self._error is not None:
            raise self._error
        return self

    def _run(self):
        loop = asyncio.new_event_loop()
        self.loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._open())
        except Exception as e:  # pragma: no cover - reported to start()
            self._error = e
            self._ready.set()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            for t in list(self._tasks):
                t.cancel()
            if self._tasks:
                loop.run_until_complete(asyncio.gather(*self._tasks, return_exceptions=True))
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()

    async def _open(self):
        for spec, sock in self._socks:
            def cb(r, w, spec=spec):
                return self._connection(spec, r, w)
            srv = await asyncio.start_server(cb, sock=sock)
            self._servers.append(srv)

    async def _connection(self, spec, reader, writer):
        task = asyncio.current_task() if hasattr(asyncio, "current_task") else asyncio.Task.current_task()
        peer = writer.get_extra_info("peername") or ("", 0)
        client = _plain_ip(peer[0])
        if self.active >= self.max_connections or self.per_client.get(client, 0) >= self.max_per_client:
            self.refused += 1
            writer.close()
            return
        self.active += 1
        self.per_client[client] = self.per_client.get(client, 0) + 1
        self.sessions += 1
        self._tasks.add(task)
        s = Session(self, spec, reader, writer)
        try:
            await self.handlers[spec.name](self, s, self.options[spec.name])
        except Closed as e:
            s.reason = str(e)
        except asyncio.CancelledError:
            s.reason = "stopped"
        except (ConnectionError, OSError, EOFError, ValueError, IndexError, KeyError, UnicodeError, TypeError):
            s.reason = s.reason or "error"
        except Exception:
            s.reason = "error"
        finally:
            self._tasks.discard(task)
            self.active -= 1
            n = self.per_client.get(client, 1) - 1
            if n <= 0:
                self.per_client.pop(client, None)
            else:
                self.per_client[client] = n
            if s.summary is not None:
                etype, score, high, evd, fields = s.summary
                e = s.base_evidence()
                e.update(evd)
                try:
                    self.emit(etype, s, score, high, e, **fields)
                except Exception:
                    pass
            try:
                writer.close()
            except Exception:
                pass

    def stop(self):
        loop = self.loop
        if loop is not None and self.thread is not None and self.thread.is_alive():
            def _shutdown():
                for srv in self._servers:
                    srv.close()
                for t in list(self._tasks):
                    t.cancel()
                loop.call_later(0.05, loop.stop)
            loop.call_soon_threadsafe(_shutdown)
            self.thread.join(10)
        for _, s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        if self.notifier is not None and hasattr(self.notifier, "close"):
            self.notifier.close()
        self.writer.close()

    def stats(self):
        return {"sessions": self.sessions, "active": self.active, "refused": self.refused,
                "suppressed_events": self.gate.suppressed, "ports": dict(self.ports)}


def is_wildcard(host):
    try:
        return ipaddress.ip_address(host).is_unspecified
    except ValueError:
        return False
