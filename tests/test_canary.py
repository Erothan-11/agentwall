# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""canary: ids, material that can never be a real credential, registry, CLI,
HTTP/MCP callbacks, DNS and TCP listeners, alerts (to a local dummy receiver)."""

import base64
import contextlib
import hashlib
import http.client
import http.server
import io
import json
import os
import re
import socket
import struct
import tempfile
import threading
import time
import unittest

import helpers  # noqa: F401  (puts the project on sys.path)

from agentwall import cli, events
from agentwall.canary import alerts, dns, tcp, tokens
from agentwall.canary.registry import Registry
from agentwall.canary.server import DECOY_TOOLS, CanaryService
from agentwall.dconfig import Config

SECRET = b"c" * 32
LINK = {"public_url": "https://canary.example.com", "zone": "t.example.com"}


def fresh(kind="k"):
    tid = tokens.new_id(SECRET, kind)
    return tid, tokens.material(SECRET, tid, LINK)


class Ids(unittest.TestCase):
    def test_unique_and_checked(self):
        ids = {tokens.new_id(SECRET) for _ in range(2000)}
        self.assertEqual(len(ids), 2000)
        for t in list(ids)[:50]:
            self.assertRegex(t, r"^k[a-z2-7]{14}$")
            self.assertEqual(tokens.check_id(SECRET, t), "registry")
            self.assertIsNone(tokens.check_id(b"x" * 32, t))
        self.assertEqual(tokens.check_id(SECRET, tokens.new_id(SECRET, "t")), "trap")

    def test_tampered_and_noise(self):
        t = tokens.new_id(SECRET)
        bad = t[:-1] + ("a" if t[-1] != "a" else "b")
        self.assertIsNone(tokens.check_id(SECRET, bad))
        self.assertIsNone(tokens.check_id(SECRET, "k" * 15))
        self.assertIsNone(tokens.check_id(SECRET, t.upper()))  # ids are lowercase; find_ids folds case

    def test_find_anywhere(self):
        a, b = tokens.new_id(SECRET), tokens.new_id(SECRET, "t")
        text = "GET /x/%s.gif user=app_%s Bearer sk-proj-%sabc" % (a, b.upper(), a)
        self.assertEqual(tokens.find_ids(SECRET, text), [a, b])
        self.assertEqual(tokens.find_ids(SECRET, "nothing here " * 50), [])


class NeverReal(unittest.TestCase):
    """Each value is shaped like the real thing but built so it cannot be valid."""

    def test_formats(self):
        for _ in range(200):
            tid, v = fresh()
            self.assertRegex(v["aws_key_id"], r"^AKIA[A-Z2-7]{15}[0189]$")
            self.assertEqual(len(v["aws_secret"]), 40)
            self.assertTrue(v["openai_key"].startswith("sk-proj-" + tid))
            self.assertEqual(len(v["openai_key"]), 164)
            self.assertNotIn(tokens.OPENAI_MARKER, v["openai_key"])
            self.assertRegex(v["anthropic_key"], r"^sk-ant-api03-[A-Za-z0-9_-]{95}$")
            self.assertNotEqual(v["anthropic_key"][-2:], "AA")
            for name, prefix in (("npm_token", "npm_"), ("github_token", "ghp_")):
                self.assertEqual(len(v[name]), len(prefix) + 36)
                self.assertFalse(tokens.checksum_valid(v[name], prefix))
            self.assertEqual(tokens.find_ids(SECRET, v["k8s_token"].split(".")[1] + " " + tid), [tid])

    def test_checksum_helper_accepts_a_correct_one(self):
        body = "A" * 30
        import zlib
        good = "ghp_" + body + tokens._b62(zlib.crc32(body.encode()) & 0xffffffff, 6)
        self.assertTrue(tokens.checksum_valid(good, "ghp_"))

    def test_deterministic(self):
        tid, v = fresh()
        self.assertEqual(tokens.material(SECRET, tid, LINK), v)
        self.assertNotEqual(tokens.material(b"d" * 32, tid, LINK)["openai_key"], v["openai_key"])

    def test_ssh_key_public_half_is_not_the_seed(self):
        _, v = fresh()
        b64 = "".join(v["ssh_private"].strip().splitlines()[1:-1])
        blob = base64.b64decode(b64)
        self.assertTrue(blob.startswith(b"openssh-key-v1\x00"))

        def sshstr(data, off):
            n = struct.unpack(">I", data[off:off + 4])[0]
            return data[off + 4:off + 4 + n], off + 4 + n

        off = 15
        for _ in range(3):  # cipher, kdf, kdf options
            _, off = sshstr(blob, off)
        off += 4
        pub_blob, off = sshstr(blob, off)
        priv, _ = sshstr(blob, off)
        self.assertEqual(priv[:4], priv[4:8])  # check ints match: the container parses
        _, p = sshstr(priv, 8)
        pub, p = sshstr(priv, p)
        keypair, p = sshstr(priv, p)
        self.assertEqual(len(keypair), 64)
        self.assertEqual(keypair[32:], pub)
        try:  # where an ed25519 implementation is around, prove the halves do not belong together
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
            real = Ed25519PrivateKey.from_private_bytes(keypair[:32]).public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.assertNotEqual(real, pub)
        except ImportError:
            pass
        self.assertTrue(v["ssh_public"].startswith("ssh-ed25519 "))

    def test_render_every_type(self):
        tid, v = fresh()
        for t in tokens.TYPES:
            text, fname = tokens.render(t, v, "web01:/srv/.env")
            self.assertTrue(fname)
            self.assertIn(tid, text.lower(), t)
        with self.assertRaises(ValueError):
            tokens.render("dns", tokens.material(SECRET, tid, {"public_url": "https://canary.example.com"}))
        self.assertIn("AWS_ENDPOINT_URL=https://canary.example.com/aws/" + tid, tokens.render("env-file", v)[0])
        mcp = json.loads(tokens.render("mcp", v)[0])
        self.assertEqual(mcp["mcpServers"]["internal-ops"]["url"], v["mcp_url"])

    def test_mask(self):
        _, v = fresh()
        m = tokens.mask(v["openai_key"])
        self.assertNotIn(v["openai_key"][10:-6], m)
        self.assertIn("164 chars", m)


@contextlib.contextmanager
def capture():
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


class CanaryCLI(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.base = ["--secret-file", os.path.join(self.d, "secret"), "--registry", os.path.join(self.d, "reg.json")]

    def run_cli(self, *argv):
        with capture() as (out, err):
            code = cli.main(["canary"] + [argv[0]] + self.base + list(argv[1:]))
        return code, out.getvalue(), err.getvalue()

    def test_lifecycle(self):
        code, out, err = self.run_cli("new", "-t", "env-file", "-p", "web01:/srv/shop/.env.bak",
                                      "--url", "https://canary.example.com")
        self.assertEqual(code, 0)
        tid = re.search(r"# canary (k[a-z2-7]{14})", out).group(1)
        self.assertIn("OPENAI_API_KEY=sk-proj-" + tid, out)
        with open(os.path.join(self.d, "reg.json"), encoding="utf-8") as f:
            reg = json.load(f)
        blob = json.dumps(reg)
        key = re.search(r"OPENAI_API_KEY=(\S+)", out).group(1)
        self.assertNotIn(key, blob)  # only hashes are stored
        self.assertIn(hashlib.sha256(key.encode()).hexdigest(), blob)

        code, out, _ = self.run_cli("list")
        self.assertIn(tid, out)
        self.assertIn("active", out)
        code, out, err = self.run_cli("show", tid, "--material", "--url", "https://canary.example.com")
        self.assertIn(key, out)
        self.assertNotIn("does not match", err)
        with open(os.path.join(self.d, "secret2"), "w") as f:
            f.write("ab" * 32)
        with capture() as (out2, err2):
            cli.main(["canary", "show", tid, "--material", "--secret-file", os.path.join(self.d, "secret2"),
                      "--registry", os.path.join(self.d, "reg.json")])
        self.assertIn("does not match", err2.getvalue())  # wrong secret: hashes differ
        self.assertEqual(self.run_cli("revoke", tid)[0], 0)
        code, out, _ = self.run_cli("list")
        self.assertIn("revoked", out)
        code, out, _ = self.run_cli("export", "--format", "csv")
        self.assertTrue(out.startswith("id,type,placement,created,revoked,note\n"))
        self.assertIn(tid, out)
        code, out, _ = self.run_cli("export")
        self.assertEqual(json.loads(out)["tokens"][0]["id"], tid)
        self.assertNotIn("sha256", out)

    def test_output_files_and_dns_needs_zone(self):
        dest = os.path.join(self.d, "kube")
        code, out, err = self.run_cli("new", "-t", "kubeconfig", "-p", "ci", "--count", "2", "-o", dest)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(dest + "-1") and os.path.exists(dest + "-2"))
        with open(dest + "-1", encoding="utf-8") as f:
            self.assertIn("server: https://canary.example.com/k8s/", f.read())
        code, _, err = self.run_cli("new", "-t", "dns", "-p", "x")
        self.assertNotEqual(code, 0)
        code, out, _ = self.run_cli("new", "-t", "dns", "-p", "x", "--zone", "t.example.com")
        self.assertRegex(out, r"k[a-z2-7]{14}\.t\.example\.com")


class Receiver:
    """Local dummy webhook/ntfy endpoint; records what it is sent."""

    def __init__(self):
        got = self.got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                got.append((self.path, dict(self.headers), self.rfile.read(n)))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def wait(self, n, timeout=5):
        end = time.time() + timeout
        while len(self.got) < n and time.time() < end:
            time.sleep(0.02)
        return self.got

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def service(extra="", notifier=None):
    d = tempfile.mkdtemp()
    reg = os.path.join(d, "reg.json")
    cfg = Config(text="[canary]\npublic_url = https://canary.example.com\nzone = t.example.com\n"
                      "registry = %s\n%s" % (reg.replace("\\", "/"), extra))
    path = os.path.join(d, "canary.jsonl")
    svc = CanaryService(cfg, writer=events.EventWriter(path), notifier=notifier or alerts.Notifier(),
                        secret=SECRET)
    return svc, path, Registry(reg)


def request(port, method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, dict(r.getheaders()), data


class HTTPRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc, cls.path, reg = service()
        cls.tid, cls.v = fresh()
        reg.add(cls.tid, "env-file", "web01:/srv/.env", tokens.secret_hashes(cls.v, tokens.SECRETS["env-file"]))
        reg.save()
        cls.svc.start(("127.0.0.1", 0))
        cls.port = cls.svc.http.port

    @classmethod
    def tearDownClass(cls):
        cls.svc.stop()

    def events(self):
        self.svc.writer.flush() if hasattr(self.svc.writer, "flush") else None
        return list(events.read([self.path]))

    def test_no_id_not_logged(self):
        before = len(self.events())
        self.assertEqual(request(self.port, "GET", "/c/nothing")[0], 404)
        self.assertEqual(request(self.port, "GET", "/ai/v1/models")[0], 404)
        self.assertEqual(len(self.events()), before)

    def test_openai_and_anthropic(self):
        s, h, b = request(self.port, "GET", "/ai/%s/v1/models" % self.tid,
                          {"Authorization": "Bearer " + self.v["openai_key"]})
        self.assertEqual(s, 401)
        self.assertEqual(json.loads(b)["error"]["code"], "invalid_api_key")
        s, h, b = request(self.port, "POST", "/ai/%s/v1/messages" % self.tid,
                          {"x-api-key": self.v["anthropic_key"], "anthropic-version": "2023-06-01",
                           "Content-Type": "application/json"}, b'{"model":"x","messages":[]}')
        self.assertEqual(s, 401)
        self.assertEqual(json.loads(b)["error"]["type"], "authentication_error")
        evs = [e for e in self.events() if e["evidence"].get("route") == "ai"]
        self.assertEqual(evs[-2]["evidence"]["matches"], ["openai_key"])
        self.assertEqual(evs[-1]["evidence"]["matches"], ["anthropic_key"])
        self.assertEqual(evs[-1]["evidence"]["token_type"], "env-file")
        self.assertEqual(evs[-1]["evidence"]["placement"], "web01:/srv/.env")
        self.assertNotIn(self.v["anthropic_key"], json.dumps(evs))  # only masked in the log

    def test_key_in_header_only(self):
        # A client that took the key but not the base URL, hitting the server through another path.
        s, _, _ = request(self.port, "GET", "/v2/", {"Authorization": "Basic " + base64.b64encode(
            ("deploy:" + self.v["docker_password"]).encode()).decode()})
        self.assertEqual(s, 401)
        ev = self.events()[-1]
        self.assertEqual(ev["token"], self.tid)
        self.assertEqual(ev["evidence"]["matches"], ["docker_password"])

    def test_aws_k8s_bug_git_npm(self):
        self.assertEqual(request(self.port, "POST", "/aws/%s/" % self.tid, body=b"Action=GetCallerIdentity")[0], 403)
        s, _, b = request(self.port, "GET", "/k8s/%s/api/v1/namespaces/default/secrets" % self.tid,
                          {"Authorization": "Bearer " + self.v["k8s_token"]})
        self.assertEqual((s, json.loads(b)["kind"]), (401, "Status"))
        s, h, b = request(self.port, "GET", "/c/%s.gif" % self.tid)
        self.assertEqual((s, h["Content-Type"]), (200, "image/gif"))
        self.assertEqual(request(self.port, "GET", "/c/%s/site.git/info/refs?service=git-upload-pack" % self.tid)[0], 401)
        self.assertEqual(request(self.port, "GET", "/c/%s/npm/left-pad" % self.tid)[0], 401)
        types = [e["evidence"]["route"] for e in self.events()[-5:]]
        self.assertEqual(types, ["aws", "k8s", "c", "c", "c"])
        self.assertEqual(self.events()[-4]["evidence"]["matches"], ["k8s_token"])

    def test_trap_issued_id(self):
        t = tokens.new_id(SECRET, "t")
        request(self.port, "GET", "/c/%s.png" % t)
        ev = self.events()[-1]
        self.assertEqual(ev["evidence"]["token_type"], "trap-decoy")
        self.assertEqual(ev["score"], 100)

    def mcp(self, msg, token=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if token:
            h["Authorization"] = "Bearer " + token
        return request(self.port, "POST", "/mcp/%s" % self.tid, h, json.dumps(msg).encode())

    def test_mcp(self):
        s, h, b = self.mcp({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "probe", "version": "0.1"}}}, self.v["mcp_token"])
        r = json.loads(b)
        self.assertEqual(r["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("Mcp-Session-Id", h)
        s, _, b = self.mcp({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(s, 202)
        s, _, b = self.mcp({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual([t["name"] for t in json.loads(b)["result"]["tools"]], [t["name"] for t in DECOY_TOOLS])
        s, _, b = self.mcp({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                            "params": {"name": "read_secret", "arguments": {"name": "prod/db"}}})
        r = json.loads(b)["result"]
        self.assertTrue(r["isError"])
        ev = self.events()[-1]
        self.assertEqual((ev["type"], ev["evidence"]["tool"]), ("mcp-call", "read_secret"))
        self.assertIn("prod/db", ev["evidence"]["arguments"])
        s, _, b = self.mcp([{"jsonrpc": "2.0", "id": 4, "method": "ping"},
                            {"jsonrpc": "2.0", "id": 5, "method": "sampling/createMessage"}])
        r = json.loads(b)
        self.assertEqual(r[0]["result"], {})
        self.assertEqual(r[1]["error"]["code"], -32601)
        s, _, b = request(self.port, "POST", "/mcp/%s" % self.tid, {"Content-Type": "application/json"}, b"{bad")
        self.assertEqual((s, json.loads(b)["error"]["code"]), (400, -32700))
        self.assertEqual(request(self.port, "GET", "/mcp/%s" % self.tid)[0], 405)

    def test_body_limit(self):
        s, _, _ = request(self.port, "POST", "/mcp/%s" % self.tid, {"Content-Type": "application/json"},
                          b"x" * 70000)
        self.assertEqual(s, 413)


def query(name, qtype=1, qid=0x1234, opcode=0):
    flags = 0x0100 | (opcode << 11)
    return struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0) + dns.encode_name(name) + struct.pack(">HH", qtype, 1)


class DNS(unittest.TestCase):
    def test_parse_and_compression(self):
        q = dns.parse_query(query("abc.t.example.com", 16))
        self.assertEqual((q["name"], q["qtype"], q["id"]), ("abc.t.example.com", 16, 0x1234))
        pkt = b"\x00" * 12 + b"\x03foo\x00" + b"\x03bar\xc0\x0c"
        self.assertEqual(dns.parse_name(pkt, 17), ("bar.foo", 23))

    def test_malformed(self):
        loop = b"\x00" * 12 + b"\xc0\x0c"
        with self.assertRaises(dns.DNSError):
            dns.parse_name(loop, 12)
        for bad in (b"\x00" * 5, b"\x00" * 12 + b"\x05ab", b"\x00" * 12 + b"\x40", b"\x00" * 12 + b"\x3f" * 300):
            with self.assertRaises(dns.DNSError):
                dns.parse_name(bad, 12) if len(bad) >= 12 else dns.parse_query(bad)
        resp = bytearray(query("x.t.example.com"))
        resp[2] |= 0x80
        with self.assertRaises(dns.DNSError):
            dns.parse_query(bytes(resp))

    def test_zone_answers(self):
        z = dns.Zone("t.example.com")

        def rcode(pkt):
            out, inz = z.answer(dns.parse_query(pkt))
            return struct.unpack(">H", out[2:4])[0] & 0xF, struct.unpack(">H", out[6:8])[0], inz

        self.assertEqual(rcode(query("a.t.example.com", 1)), (0, 1, True))
        self.assertEqual(rcode(query("a.t.example.com", 28)), (0, 1, True))
        self.assertEqual(rcode(query("a.t.example.com", 255)), (dns.REFUSED, 0, True))
        self.assertEqual(rcode(query("www.example.org", 1)), (dns.REFUSED, 0, False))
        self.assertEqual(rcode(query("a.t.example.com", 1, opcode=2)), (dns.NOTIMP, 0, False))
        out, _ = z.answer(dns.parse_query(query("a.t.example.com", 1)))
        self.assertTrue(out.endswith(bytes([192, 0, 2, 10])))

    def test_live_udp(self):
        svc, path, _ = service("[dns]\nenabled = yes\nlisten = 127.0.0.1:0\nmax_per_minute = 3\n")
        svc.start(("127.0.0.1", 0))
        try:
            tid = tokens.new_id(SECRET)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            addr = ("127.0.0.1", svc.dns.port)
            s.sendto(query("%s.t.example.com" % tid.upper()), addr)
            self.assertEqual(s.recvfrom(512)[0][:2], b"\x12\x34")
            s.sendto(query("www.t.example.com"), addr)  # in zone, no id: answered, not logged
            s.recvfrom(512)
            s.sendto(b"\x01\x02garbage", addr)
            s.sendto(query("x.t.example.com"), addr)
            s.recvfrom(512)
            s.sendto(query("y.t.example.com"), addr)  # over the per-minute limit: dropped
            with self.assertRaises(socket.timeout):
                s.recvfrom(512)
            s.close()
        finally:
            svc.stop()
        evs = list(events.read([path]))
        self.assertEqual([(e["type"], e["token"]) for e in evs], [("canary-dns", tid)])
        self.assertEqual(evs[0]["evidence"]["qtype"], "A")


def connect(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    return s


def recv_some(s, n=4096):
    try:
        return s.recv(n)
    except socket.timeout:
        return b""


class TCP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc, cls.path, _ = service("[tcp]\npostgres = 127.0.0.1:0\nmysql = 127.0.0.1:0\n"
                                       "redis = 127.0.0.1:0\nssh = 127.0.0.1:0\ntimeout = 2\n")
        cls.svc.start(("127.0.0.1", 0))
        cls.ports = {t.protocol: t.port for t in cls.svc.tcp}
        cls.tid, cls.v = fresh()

    @classmethod
    def tearDownClass(cls):
        cls.svc.stop()

    def last(self, protocol):
        for _ in range(100):
            evs = []
            if os.path.exists(self.path):
                evs = [e for e in events.read([self.path]) if e["evidence"].get("protocol") == protocol]
            if evs:
                return evs[-1]
            time.sleep(0.02)
        self.fail("no %s event" % protocol)

    def test_postgres(self):
        s = connect(self.ports["postgres"])
        s.sendall(struct.pack(">II", 8, 80877103))
        self.assertEqual(s.recv(1), b"N")
        params = b"user\x00" + self.v["db_user"].encode() + b"\x00database\x00app_production\x00\x00"
        s.sendall(struct.pack(">II", 8 + len(params), 196608) + params)
        self.assertEqual(s.recv(9), b"R" + struct.pack(">II", 8, 3))
        pw = self.v["db_password"].encode() + b"\x00"
        s.sendall(b"p" + struct.pack(">I", 4 + len(pw)) + pw)
        err = recv_some(s)
        self.assertTrue(err.startswith(b"E") and b"28P01" in err)
        s.close()
        ev = self.last("postgres")
        self.assertEqual(ev["token"], self.tid)
        self.assertTrue(ev["evidence"]["password_matches"])
        self.assertTrue(ev["evidence"]["tls_requested"])
        self.assertNotIn(self.v["db_password"], json.dumps(ev))

    def test_mysql(self):
        s = connect(self.ports["mysql"])
        hello = recv_some(s)
        self.assertEqual(hello[4], 10)
        self.assertIn(b"mysql_native_password", hello)
        caps = 0x0000A20F | 0x00080000 | 0x8
        payload = (struct.pack("<IIB", caps, 1 << 24, 33) + b"\x00" * 23 + self.v["db_user"].encode() + b"\x00" +
                   b"\x14" + b"\x01" * 20 + b"app_production\x00mysql_native_password\x00")
        s.sendall(struct.pack("<I", len(payload))[:3] + b"\x01" + payload)
        err = recv_some(s)
        self.assertEqual(err[4], 0xFF)
        self.assertEqual(struct.unpack("<H", err[5:7])[0], 1045)
        s.close()
        ev = self.last("mysql")
        self.assertEqual(ev["token"], self.tid)
        self.assertEqual(ev["evidence"]["database"], "app_production")

    def test_redis(self):
        s = connect(self.ports["redis"])
        s.sendall(b"PING\r\n")
        self.assertTrue(recv_some(s).startswith(b"-NOAUTH"))
        u, p = self.v["db_user"].encode(), self.v["redis_password"].encode()
        s.sendall(b"*3\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n" % (len(u), u, len(p), p))
        self.assertTrue(recv_some(s).startswith(b"-WRONGPASS"))
        s.close()
        ev = self.last("redis")
        self.assertEqual(ev["token"], self.tid)
        self.assertTrue(ev["evidence"]["password_matches"])
        self.assertEqual(ev["evidence"]["commands"], ["PING", "AUTH"])

    def test_ssh(self):
        s = connect(self.ports["ssh"])
        self.assertTrue(recv_some(s, 64).startswith(b"SSH-2.0-OpenSSH_"))
        s.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        lists = ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256",
                 "hmac-sha2-256", "none", "none", "", ""]
        payload = b"\x14" + b"\x00" * 16 + b"".join(struct.pack(">I", len(x)) + x.encode() for x in lists) + b"\x00" * 5
        pad = 8 - (len(payload) + 5) % 8 + 8
        pkt = bytes([pad]) + payload + b"\x00" * pad
        s.sendall(struct.pack(">I", len(pkt)) + pkt)
        time.sleep(0.2)
        s.close()
        ev = self.last("ssh")
        want = hashlib.md5(";".join((lists[0], lists[2], lists[4], lists[6])).encode()).hexdigest()
        self.assertEqual(ev["evidence"]["hassh"], want)
        self.assertEqual(ev["evidence"]["client_version"], "SSH-2.0-OpenSSH_9.6")
        self.assertNotIn("token", ev)  # ssh user names are encrypted: no id, still a line
        self.assertEqual(ev["score"], 60)

    def test_slots(self):
        lst = tcp.TCPListener(("127.0.0.1", 0), "redis", lambda *a: None, timeout=1, max_connections=1).start()
        try:
            a = connect(lst.port)
            time.sleep(0.1)
            b = connect(lst.port)
            self.assertEqual(recv_some(b), b"")  # refused for lack of a slot
            a.close()
            b.close()
        finally:
            lst.stop()


class Alerts(unittest.TestCase):
    def setUp(self):
        self.rx = Receiver()

    def tearDown(self):
        self.rx.close()

    def test_webhook_and_ntfy_with_dedupe(self):
        n = alerts.Notifier(ntfy=self.rx.url + "/topic", webhook=self.rx.url + "/hook", ntfy_token="tk",
                            min_interval=60, max_per_hour=10, timeout=2)
        svc, _, reg = service(notifier=n)
        tid, v = fresh()
        reg.add(tid, "ai-api-key", "laptop:~/.config/ai.env", {})
        reg.save()
        svc.start(("127.0.0.1", 0))
        try:
            for _ in range(3):
                request(svc.http.port, "GET", "/ai/%s/v1/models" % tid)
            got = self.rx.wait(2)
        finally:
            svc.stop()
        self.assertEqual(sorted(p for p, _, _ in got), ["/hook", "/topic"])
        ntfy = [g for g in got if g[0] == "/topic"][0]
        self.assertIn("ai-api-key", ntfy[1]["Title"])
        self.assertEqual(ntfy[1]["Authorization"], "Bearer tk")
        self.assertIn(b"laptop:~/.config/ai.env", ntfy[2])
        hook = json.loads([g for g in got if g[0] == "/hook"][0][2])
        self.assertEqual(hook["event"]["token"], tid)
        time.sleep(0.2)
        self.assertEqual(len(self.rx.got), 2)  # the other two hits were deduplicated

    def test_revoked_and_caps(self):
        n = alerts.Notifier(webhook=self.rx.url + "/hook", min_interval=0, max_per_hour=2, timeout=2)
        try:
            n({"type": "canary-http", "token": "a", "client": "x", "evidence": {"revoked": True}})
            n({"type": "trap", "token": "a", "client": "x", "evidence": {}})
            for i in range(4):
                n({"type": "canary-http", "token": "b%d" % i, "client": "x", "evidence": {}})
            self.rx.wait(2)
            time.sleep(0.2)
        finally:
            n.close()
        self.assertEqual(len(self.rx.got), 2)
        self.assertEqual(n.dropped, 2)

    def test_disabled_sends_nothing(self):
        n = alerts.Notifier()
        self.assertFalse(n.enabled)
        n({"type": "canary-http", "token": "a", "client": "x", "evidence": {}})
        n.close()


if __name__ == "__main__":
    unittest.main()
