# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""egress: policy decisions, the proxy on loopback, rules, reports, CLI."""

import io
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

from helpers import ROOT

from agentwall import cli, events
from agentwall.egress import policy as pol
from agentwall.egress import report, rules
from agentwall.egress.proxy import EgressProxy, parse_client_hello

EXAMPLE = os.path.join(ROOT, "examples", "egress.ini")
CASES = os.path.join(ROOT, "examples", "egress", "cases.txt")


def client_hello(sni):
    """A minimal TLS 1.2 ClientHello with one server_name."""
    name = sni.encode("ascii")
    sn = struct.pack("!BH", 0, len(name)) + name
    ext_sni = struct.pack("!HH", 0, len(sn) + 2) + struct.pack("!H", len(sn)) + sn
    exts = ext_sni + struct.pack("!HH", 0x000b, 2) + b"\x01\x00"
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + \
        struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class Upstream(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def _reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        Upstream.seen.append({"path": self.path, "headers": dict(self.headers)})
        if self.path.startswith("/big"):
            return self._reply(b"x" * 50000)
        self._reply(b"hello from upstream")

    def do_POST(self):
        try:
            data = self._body()
        except ValueError:          # the proxy cut an oversized body short
            return
        Upstream.seen.append({"path": self.path, "body": data, "headers": dict(self.headers)})
        self._reply(b"got %d" % len(data))

    def _body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(self.rfile.readline().strip(), 16)
                if size == 0:
                    self.rfile.readline()
                    break
                data += self.rfile.read(size)
                self.rfile.readline()
            return data
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))


class Echo(threading.Thread):
    def __init__(self):
        threading.Thread.__init__(self, daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        c.settimeout(5)
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.stop = True
        self.sock.close()


class Sink:
    def __init__(self):
        self.events = []
        self.path = None

    def write(self, ev):
        self.events.append(ev)

    def close(self):
        pass


POLICY = """
[egress]
listen = 127.0.0.1:0
default_profile = agent
connect_timeout = 3
idle_timeout = 3
allow_events = yes

[profile:agent]
hosts = app.example.com rebind.example.com internal.example.com tunnel.example.com tls.example.com
    limited.example.com
ports = %(http)d %(echo)d
schemes = http https
cidrs = 127.0.0.1/32
max_request_bytes = 1000
max_response_bytes = 20000
require_tls = no
check_sni = no

[profile:strict]
listen = 127.0.0.1:0
hosts = tls.example.com
ports = %(echo)d
cidrs = 127.0.0.1/32
rate = 2/minute
"""

DNS = {"app.example.com": ["127.0.0.1"], "tunnel.example.com": ["127.0.0.1"], "tls.example.com": ["127.0.0.1"],
       "limited.example.com": ["127.0.0.1"],
       "rebind.example.com": ["127.0.0.1", "169.254.169.254"], "internal.example.com": ["10.0.0.9"]}


def resolver(host, port):
    if host not in DNS:
        raise OSError("no such host")
    return DNS[host]


def recv_all(s, limit=262144):
    out = b""
    s.settimeout(5)
    while len(out) < limit:
        try:
            d = s.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        out += d
    return out


class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = HTTPServer(("127.0.0.1", 0), Upstream)
        cls.http_thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.http_thread.start()
        cls.echo = Echo()
        cls.echo.start()
        cls.hport, cls.eport = cls.http.server_address[1], cls.echo.port
        cls.policy = pol.load(text=POLICY % {"http": cls.hport, "echo": cls.eport})
        cls.log, cls.writer, cls.alerts = Sink(), Sink(), []
        cls.proxy = EgressProxy(cls.policy, writer=cls.writer, log=cls.log, resolver=resolver,
                                notifier=lambda *a: cls.alerts.append(a))
        ports = cls.proxy.start()
        cls.port, cls.strict_port = ports["agent"], ports["strict"]

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        cls.http.shutdown()
        cls.http.server_close()
        cls.echo.close()

    def ask(self, raw, port=None):
        s = socket.create_connection(("127.0.0.1", port or self.port), timeout=5)
        try:
            s.sendall(raw)
            return recv_all(s)
        finally:
            s.close()

    def last(self, pred, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end:
            for ev in reversed(self.log.events):
                if pred(ev):
                    return ev
            time.sleep(0.02)
        self.fail("no matching log record")

    def test_plain_http_allowed_and_rewritten(self):
        r = self.ask(("GET http://app.example.com:%d/hi?x=1 HTTP/1.1\r\nHost: other.example.net\r\n"
                      "Proxy-Authorization: Basic Zm9vOmJhcg==\r\nConnection: keep-alive\r\nX-Keep: 1\r\n\r\n"
                      % self.hport).encode())
        self.assertIn(b"200", r.split(b"\r\n")[0])
        self.assertTrue(r.endswith(b"hello from upstream"))
        seen = [s for s in Upstream.seen if s["path"] == "/hi?x=1"][-1]["headers"]
        self.assertEqual(seen["Host"], "app.example.com:%d" % self.hport)
        self.assertNotIn("Proxy-Authorization", seen)
        self.assertEqual(seen["X-Keep"], "1")
        ev = self.last(lambda e: e["type"] == "egress-allow" and e.get("path") == "/hi?x=1")
        self.assertEqual(ev["source"], "egress")
        self.assertEqual(ev["evidence"]["status"], 200)
        self.assertGreater(ev["evidence"]["bytes_down"], 19)
        self.assertEqual(ev["evidence"]["address"], "127.0.0.1")

    def test_post_bodies_and_cap(self):
        r = self.ask(("POST http://app.example.com:%d/up HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde" % self.hport)
                     .encode())
        self.assertTrue(r.endswith(b"got 5"))
        chunked = b"4\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n"
        r = self.ask(("POST http://app.example.com:%d/c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" % self.hport)
                     .encode() + chunked)
        self.assertTrue(r.endswith(b"got 9"), r)
        r = self.ask(("POST http://app.example.com:%d/up HTTP/1.1\r\nContent-Length: 5000\r\n\r\n" % self.hport)
                     .encode() + b"z" * 100)
        self.assertIn(b"413", r.split(b"\r\n")[0])
        big = b"%x\r\n" % 1500 + b"y" * 1500 + b"\r\n0\r\n\r\n"
        r = self.ask(("POST http://app.example.com:%d/c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" % self.hport)
                     .encode() + big)
        self.assertIn(b"413", r.split(b"\r\n")[0])

    def test_response_cap(self):
        r = self.ask(("GET http://app.example.com:%d/big HTTP/1.1\r\n\r\n" % self.hport).encode())
        self.assertLessEqual(len(r), 20000)
        ev = self.last(lambda e: e.get("path") == "/big")
        self.assertEqual(ev["evidence"]["note"], "down cap reached")

    def test_denied_host_and_alert(self):
        r = self.ask(b"GET http://evil.example.net/ HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", r.split(b"\r\n")[0])
        self.assertIn(b"X-Agentwall-Egress: agentwall egress: host not in the allowlist", r)
        ev = self.last(lambda e: e.get("host") == "evil.example.net")
        self.assertEqual(ev["type"], "egress-deny")
        self.assertTrue(any(w["host"] == "evil.example.net" for w in self.writer.events))
        self.assertTrue(any(a[0] == "egress-deny" and "evil.example.net" in a[1] for a in self.alerts))

    def test_rebinding_and_private_answers(self):
        for host in ("rebind.example.com", "internal.example.com"):
            r = self.ask(("GET http://%s:%d/ HTTP/1.1\r\n\r\n" % (host, self.hport)).encode())
            self.assertIn(b"403", r.split(b"\r\n")[0])
            ev = self.last(lambda e, h=host: e.get("host") == h)
            self.assertEqual(ev["type"], "egress-ssrf")
        r = self.ask(b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", r.split(b"\r\n")[0])
        self.assertEqual(self.last(lambda e: e.get("host") == "169.254.169.254")["type"], "egress-ssrf")

    def test_not_a_proxy_request(self):
        r = self.ask(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertIn(b"400", r.split(b"\r\n")[0])
        r = self.ask(b"garbage\r\n\r\n")
        self.assertIn(b"400", r.split(b"\r\n")[0])

    def test_connect_tunnel(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            s.sendall(("CONNECT tunnel.example.com:%d HTTP/1.1\r\nHost: tunnel.example.com\r\n\r\n" % self.eport)
                      .encode())
            head = b""
            while b"\r\n\r\n" not in head:
                head += s.recv(1024)
            self.assertIn(b"200", head)
            s.sendall(b"ping through the tunnel")
            got = b""
            while len(got) < 23:
                got += s.recv(1024)
            self.assertEqual(got, b"ping through the tunnel")
        finally:
            s.close()
        ev = self.last(lambda e: e.get("host") == "tunnel.example.com" and e["type"] == "egress-allow")
        self.assertEqual(ev["method"], "CONNECT")
        self.assertEqual(ev["evidence"]["bytes_up"], 23)

    def test_connect_port_and_host_refused(self):
        r = self.ask(b"CONNECT tunnel.example.com:25 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", r)
        r = self.ask(b"CONNECT metadata.google.internal:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", r)

    def _strict(self, payload):
        s = socket.create_connection(("127.0.0.1", self.strict_port), timeout=5)
        try:
            s.sendall(("CONNECT tls.example.com:%d HTTP/1.1\r\n\r\n" % self.eport).encode())
            head = b""
            while b"\r\n\r\n" not in head:
                d = s.recv(1024)
                if not d:
                    break
                head += d
            if b" 200 " not in head:
                return head, b""
            s.sendall(payload)
            return head, recv_all(s, len(payload))
        finally:
            s.close()

    def test_tls_and_sni_checks_and_rate(self):
        head, back = self._strict(client_hello("tls.example.com"))
        self.assertIn(b"200", head)
        self.assertEqual(back, client_hello("tls.example.com"))
        head, back = self._strict(client_hello("other.example.net"))
        self.assertEqual(back, b"")
        ev = self.last(lambda e: e.get("host") == "tls.example.com" and e["type"] != "egress-allow")
        self.assertIn("server name", ev["evidence"]["reason"])
        head, back = self._strict(b"not tls at all")      # third request: over 2/minute
        self.assertIn(b"429", head)

    def test_plain_bytes_refused_when_tls_required(self):
        pol2 = pol.load(text="[profile:default]\nhosts = tls.example.com\nports = %d\ncidrs = 127.0.0.1/32\n" % self.eport)
        log = Sink()
        p = EgressProxy(pol2, log=log, resolver=resolver, listen="127.0.0.1:0")
        port = p.start()["default"]
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(("CONNECT tls.example.com:%d HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n" % self.eport).encode())
            r = recv_all(s)
            s.close()
            self.assertIn(b"200", r)
            self.assertNotIn(b"GET /", r)
            end = time.time() + 3
            while not log.events and time.time() < end:
                time.sleep(0.02)
            self.assertEqual(log.events[-1]["type"], "egress-deny")
            self.assertIn("not TLS", log.events[-1]["evidence"]["reason"])
        finally:
            p.stop()


class PolicyTest(unittest.TestCase):
    def test_example_cases(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["egress", "test", "--policy", EXAMPLE, CASES])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("0 failed", out.getvalue())

    def test_host_patterns(self):
        self.assertTrue(pol.host_matches("*.example.com", "a.b.example.com"))
        self.assertFalse(pol.host_matches("*.example.com", "example.com"))
        self.assertTrue(pol.host_matches(".example.com", "example.com"))
        self.assertFalse(pol.host_matches(".example.com", "badexample.com"))
        self.assertFalse(pol.host_matches("api.example.com", "api.example.com.example.net"))

    def test_literal_and_embedded_addresses(self):
        self.assertEqual(str(pol.literal_ip("2852039166")), "169.254.169.254")
        self.assertEqual(str(pol.literal_ip("0xa9fea9fe")), "169.254.169.254")
        self.assertIsNone(pol.literal_ip("cafe.example.com"))
        import ipaddress
        sigs = pol.Signatures()
        for a in ("::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "fd00:ec2::254", "100.100.100.200"):
            self.assertEqual(sigs.deny_reason(ipaddress.ip_address(a))[0], "ssrf", a)
        self.assertEqual(sigs.deny_reason(ipaddress.ip_address("2002:0a00:0001::1")), ("deny", "private"))
        self.assertIsNone(sigs.deny_reason(ipaddress.ip_address("203.0.113.5")))

    def test_metadata_never_allowed_by_cidr(self):
        p = pol.load(text="[profile:default]\nhosts = x.example.com\ncidrs = 0.0.0.0/0\nschemes = http\nports = 80\n")
        self.assertEqual(p.decide("http://169.254.169.254/").kind, "ssrf")
        self.assertEqual(p.decide("http://x.example.com/", addresses=["169.254.170.2"]).kind, "ssrf")
        self.assertTrue(p.decide("http://x.example.com/", addresses=["10.1.2.3"]).allowed)

    def test_empty_policy_allows_nothing(self):
        p = pol.load()
        self.assertFalse(p.decide("https://api.example.com/").allowed)
        self.assertEqual(p.listeners(), [("default", "127.0.0.1", 3128)])

    def test_bad_config(self):
        for text, msg in (("[egress]\nbogus = 1\n", "unknown key"), ("[profile:a]\nrate = fast\n", "rate"),
                          ("[profile:a]\nschemes = ftp\n", "schemes"), ("[profile:a]\nports = 70000\n", "port"),
                          ("[egress]\ndefault_profile = x\n[profile:a]\n", "default_profile"),
                          ("[profile:a]\nlisten = 127.0.0.1:3000\n[profile:default]\n"
                           "listen = 127.0.0.1:3000\n", "two profiles")):
            with self.assertRaises(ValueError) as cm:
                pol.load(text=text).listeners()
            self.assertIn(msg, str(cm.exception))

    def test_rate_limiter(self):
        now = [0.0]
        rl = pol.RateLimiter(clock=lambda: now[0])
        self.assertTrue(rl.allow("k", (2, 60.0)))
        self.assertTrue(rl.allow("k", (2, 60.0)))
        self.assertFalse(rl.allow("k", (2, 60.0)))
        now[0] = 30.0
        self.assertTrue(rl.allow("k", (2, 60.0)))

    def test_client_hello(self):
        self.assertEqual(parse_client_hello(client_hello("Api.Example.com")), "api.example.com")
        with self.assertRaises(ValueError):
            parse_client_hello(b"GET / HTTP/1.1\r\n")

    def test_check_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["egress", "check", "--policy", EXAMPLE, "https://api.example.com/v1"])
        self.assertEqual(rc, 0)
        with redirect_stdout(io.StringIO()):
            rc = cli.main(["egress", "check", "--policy", EXAMPLE, "http://169.254.169.254/"])
        self.assertEqual(rc, 1)


class RulesTest(unittest.TestCase):
    def test_nftables(self):
        t = rules.nftables(3128, uid=1500, ssh={22, 2222}, dns=["10.0.0.53"])
        self.assertIn("meta skuid 1500 jump agent", t)
        self.assertIn("tcp sport { 22, 2222 } return", t)
        self.assertIn("tcp dport { 3128 } accept", t)
        self.assertIn("ip daddr 10.0.0.53 udp dport 53 accept", t)
        self.assertNotIn("hook input", t)
        self.assertLess(t.index("sport { 22, 2222 }"), t.index("reject"))
        c = rules.nftables(3128, cgroup="system.slice/agent.service")
        self.assertIn('socket cgroupv2 level 2 "system.slice/agent.service"', c)

    def test_refusals(self):
        for kw in ({"uid": 0}, {}, {"uid": 5, "cgroup": "a"}, {"cgroup": "../etc"}, {"cgroup": 'a"b'}):
            with self.assertRaises(ValueError):
                rules.nftables(3128, **kw)

    def test_iptables_and_docker(self):
        t = rules.iptables(3128, uid=1500, ssh={22})
        self.assertIn("iptables -A OUTPUT -m owner --uid-owner 1500 -j AGENTWALL_EGRESS", t)
        self.assertIn("--sports 22 -j RETURN", t)
        self.assertIn("ip6tables -A AGENTWALL_EGRESS -o lo -d ::1", t)
        d = rules.docker(3128)
        self.assertIn("internal: true", d)
        self.assertIn("HTTPS_PROXY: http://egress:3128", d)

    def test_apply_is_checked_first(self):
        calls = []

        def runner(argv):
            calls.append(argv[:3])
            return (1, "syntax error") if argv[1] == "-c" else (0, "")

        text = rules.nftables(3128, uid=1500)
        with self.assertRaises(ValueError):
            rules.apply_nft(text, runner=runner)
        if os.name == "posix":
            self.assertEqual(calls, [["nft", "-c", "-f"]])
        with self.assertRaises(ValueError):
            rules.apply_nft("table inet other { }", runner=lambda a: (0, ""))

    def test_rules_cli_prints_only(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["egress", "rules", "--uid", "1500", "--ssh-port", "2200"])
        self.assertEqual(rc, 0)
        self.assertIn("2200", out.getvalue())
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["egress", "rules", "--uid", "0"]), 2)
            self.assertEqual(cli.main(["egress", "rules", "--uid", "5", "--format", "iptables", "--apply"]), 2)


class ReportTest(unittest.TestCase):
    def test_summary_labels_and_exit(self):
        recs = [
            events.make("egress", "egress-allow", "127.0.0.1", host="api.openai.com", method="CONNECT",
                        evidence={"profile": "coder", "port": 443, "bytes_up": 2000, "bytes_down": 90000}),
            events.make("egress", "egress-allow", "127.0.0.1", host="files.example.net", method="CONNECT",
                        evidence={"profile": "coder", "port": 443, "bytes_up": 6 * 1024 * 1024, "bytes_down": 500}),
            events.make("egress", "egress-ssrf", "127.0.0.1", host="169.254.169.254", method="GET",
                        evidence={"profile": "coder", "port": 80, "reason": "metadata address"}),
            events.make("egress", "egress-deny", "127.0.0.1", host="evil.example.net", method="CONNECT",
                        evidence={"profile": "coder", "port": 443, "reason": "host not in the allowlist"}),
            events.make("traps", "trap", "198.51.100.1"),
        ]
        d = tempfile.mkdtemp()
        path = os.path.join(d, "egress.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
        rep = report.summarise([path])
        by = {h["host"]: h for h in rep["hosts"]}
        self.assertEqual(rep["totals"]["requests"], 4)
        self.assertEqual(by["api.openai.com"]["operator"], "OpenAI")
        self.assertIn("ai-api", by["api.openai.com"]["labels"])
        self.assertIn("exfil", by["files.example.net"]["labels"])
        self.assertIn("ssrf", by["169.254.169.254"]["labels"])
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["egress", "report", path]), 1)
        self.assertIn("AI API (OpenAI)", out.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["egress", "report", path, "--fail-on", "none"]), 0)
            self.assertEqual(cli.main(["egress", "report", path, "--json"]), 1)
        os.remove(path)
        os.rmdir(d)


if __name__ == "__main__":
    unittest.main()
