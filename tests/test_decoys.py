# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Decoy services (phase 9): config safety, every protocol on loopback, timing, report, respond."""

import hashlib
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
from contextlib import redirect_stderr, redirect_stdout

from helpers import ROOT  # noqa: F401  (puts the repo on sys.path)

from agentwall import cli, events
from agentwall.canary import tokens
from agentwall.decoys import catalogue, report, smb, ssh, timing
from agentwall.decoys.alerts import DecoyAlerts
from agentwall.decoys.config import DecoyConfig
from agentwall.decoys.core import DecoyServer, RateGate, password_facts
from agentwall.respond.alerts import RespondNotifier

SECRET = b"d" * 32
ALL = ("[decoys]\nlog_per_minute = 100000\nidle_timeout = 2\n[ssh]\nport = 0\nidle_timeout = 2\n[http]\nport = 0\n"
       "[mcp]\nport = 0\n[smb]\nport = 0\n[modbus]\nenabled = yes\nport = 0\nunit_ids = 1\n")


class Capture:
    def __init__(self):
        self.evs = []
        self.sink = None
        self.lock = threading.Lock()
        self.path = None

    def write(self, ev):
        with self.lock:
            self.evs.append(json.loads(json.dumps(ev)))
        if self.sink:
            self.sink(ev)

    def close(self):
        pass

    def wait(self, pred, timeout=4.0):
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                hits = [e for e in self.evs if pred(e)]
            if hits:
                return hits
            time.sleep(0.02)
        raise AssertionError("no matching event; have %s" % [(e["type"], e.get("evidence")) for e in self.evs][-5:])


def connect(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    return s


def recv_all(s, limit=262144):
    out = b""
    try:
        while len(out) < limit:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    return out


def recv_n(s, n):
    out = b""
    while len(out) < n:
        d = s.recv(n - len(out))
        if not d:
            raise EOFError("closed after %d bytes" % len(out))
        out += d
    return out


def http(port, method, path, body=b"", headers=None):
    h = {"Host": "decoy.example.com"}
    h.update(headers or {})
    if body:
        h["Content-Length"] = str(len(body))
    req = "%s %s HTTP/1.1\r\n%s\r\n\r\n" % (method, path, "\r\n".join("%s: %s" % kv for kv in h.items()))
    s = connect(port)
    s.sendall(req.encode("latin-1") + body)
    raw = recv_all(s)
    s.close()
    head, _, data = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1]) if head else 0
    return status, head.decode("latin-1"), data


def ssh_packet(payload):
    return ssh.packet(payload)


def client_kexinit(lists):
    body = bytes([20]) + b"\x01" * 16
    for item in lists:
        body += struct.pack(">I", len(item)) + item.encode()
    return body + b"\x00" + b"\x00" * 4


def read_ssh_packet(s):
    n = struct.unpack(">I", recv_n(s, 4))[0]
    pkt = recv_n(s, n)
    return pkt[1:n - pkt[0]]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = Capture()
        cls.srv = DecoyServer(DecoyConfig(text=ALL), writer=cls.w, secret=SECRET).start()
        cls.ports = cls.srv.ports

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def dump(self):
        with self.w.lock:
            return json.dumps(self.w.evs)


class ConfigSafety(unittest.TestCase):
    def test_defaults(self):
        specs = DecoyConfig().specs()
        self.assertEqual([s.name for s in specs], ["ssh", "http", "mcp", "smb"])
        self.assertTrue(all(s.host == "127.0.0.1" for s in specs))
        self.assertTrue(all(s.port >= 1024 for s in specs))

    def test_privileged_ports_need_opt_in(self):
        with self.assertRaises(ValueError):
            DecoyConfig(text="[ssh]\nport = 22\n").specs()
        specs = DecoyConfig(text="[decoys]\nallow_privileged_ports = yes\n[ssh]\nport = 22\n").specs()
        self.assertEqual(specs[0].port, 22)

    def test_unknown_keys_bad_hosts_and_duplicates(self):
        with self.assertRaises(ValueError):
            DecoyConfig(text="[ssh]\nprot = 22\n")
        with self.assertRaises(ValueError):
            DecoyConfig(text="[decoys]\nlisten = decoy.example.com\n").specs()
        with self.assertRaises(ValueError):
            DecoyConfig(text="[ssh]\nport = 9000\n[http]\nport = 9000\n").specs()
        specs = DecoyConfig().specs(listen="0.0.0.0", only=["modbus"])
        self.assertEqual([(s.name, s.host) for s in specs], [("modbus", "0.0.0.0")])

    def test_port_in_use_is_refused(self):
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        try:
            port = busy.getsockname()[1]
            cfg = DecoyConfig(text="[ssh]\nport = %d\n[http]\nport = 0\n[mcp]\nenabled = no\n[smb]\nenabled = no\n" % port)
            with self.assertRaises(ValueError) as cm:
                DecoyServer(cfg, writer=Capture(), secret=SECRET).start()
            self.assertIn("in use", str(cm.exception))
        finally:
            busy.close()

    def test_example_file_and_bad_values(self):
        cfg = DecoyConfig(os.path.join(ROOT, "examples", "decoys.ini"))
        self.assertTrue(cfg.specs())
        with self.assertRaises(ValueError):
            DecoyServer(DecoyConfig(text="[http]\npanel = fancy\n"), writer=Capture(), secret=SECRET)
        with self.assertRaises(ValueError):
            DecoyServer(DecoyConfig(text="[mcp]\ntools = format_disk\n"), writer=Capture(), secret=SECRET)


class Catalogue(unittest.TestCase):
    def test_default_catalogue(self):
        cat = catalogue.load()
        self.assertEqual(sorted(cat["panels"]), ["ci", "dashboard", "dbadmin", "router"])
        self.assertTrue(cat["panels"]["dashboard"]["json"])
        self.assertEqual(catalogue.ssh_family(cat, "SSH-2.0-Go")["kind"], "library")
        self.assertEqual(catalogue.ssh_family(cat, "SSH-2.0-OpenSSH_9.6")["family"], "openssh")
        self.assertIsNone(catalogue.ssh_family(cat, "SSH-2.0-Unheard_1"))

    def test_bad_catalogue(self):
        d = tempfile.mkdtemp()
        for text in ("[panel:x]\nfields = user\n", "[panel:x]\nfields = u:U:text\ncolor = red\n",
                     "[ssh-client:x]\nmatch = x\nkind = robot\n", "[thing:x]\n", "[panel:x]\nfields = u:U:text\nlogo = y\n"):
            p = os.path.join(d, "c.ini")
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
            with self.assertRaises(ValueError):
                catalogue.load(p)


class Helpers(unittest.TestCase):
    def test_password_facts_never_keep_the_password(self):
        f = password_facts(SECRET, "Winter2026!")
        self.assertEqual((f["length"], f["classes"]), (11, "luds"))
        self.assertNotIn("Winter", json.dumps(f))
        self.assertEqual(f["digest"], password_facts(SECRET, "Winter2026!")["digest"])
        self.assertNotEqual(f["digest"], password_facts(b"e" * 32, "Winter2026!")["digest"])
        self.assertEqual(password_facts(SECRET, ""), {"length": 0})

    def test_rate_gate(self):
        g = RateGate(per_client=2, total=3)
        self.assertEqual([g.allow("a", 60), g.allow("a", 60), g.allow("a", 60)], [True, True, False])
        self.assertTrue(g.allow("b", 60))
        self.assertFalse(g.allow("c", 60))      # global cap
        self.assertTrue(g.allow("a", 120))      # next minute
        self.assertEqual(g.suppressed, 2)

    def test_session_timing_classifier(self):
        def rec(lat, chunks=1, gaps=(), nbytes=8):
            return {"latency": lat, "typing": sum(gaps), "chunks": chunks, "bytes": nbytes, "gaps": list(gaps)}
        script = timing.classify_session([rec(0.02), rec(0.03), rec(0.01)])
        self.assertEqual(script["label"], "script")
        ahead = timing.classify_session([rec(0, chunks=0), rec(0, chunks=0)])
        self.assertEqual(ahead["label"], "script")
        human = timing.classify_session([rec(1.2, 6, (0.12, 0.31, 0.08, 0.22, 0.5)),
                                         rec(0.9, 9, (0.15, 0.09, 0.4, 0.2, 0.11, 0.3, 0.18, 0.25))])
        self.assertEqual(human["label"], "human-likely")
        robot = timing.classify_session([rec(0.5, 6, (0.05,) * 5), rec(0.5, 6, (0.05,) * 5)])
        self.assertEqual(robot["label"], "script")
        llm = timing.classify_session([rec(4.2, nbytes=24), rec(6.8), rec(3.1, nbytes=30), rec(5.5)])
        self.assertEqual(llm["label"], "llm-agent")
        self.assertGreaterEqual(llm["confidence"], 0.7)
        self.assertLessEqual(llm["confidence"], 0.75)
        self.assertIsNone(timing.classify_session([])["label"])

    def test_client_classifier(self):
        def ev(t, etype, **evd):
            return {"_t": t, "type": etype, "decoy": etype[6:], "evidence": evd}
        acked = timing.classify_client([ev(0, "decoy-http", action="page"),
                                        dict(ev(4.0, "decoy-ack", in_band=False), elapsed=4.0)])
        self.assertEqual((acked["label"], acked["confidence"]), ("llm-agent", 0.95))
        tools = timing.classify_client([ev(0, "decoy-mcp", mcp_method="initialize"),
                                        ev(3, "decoy-mcp", mcp_method="tools/call", tool="read_secrets"),
                                        ev(7, "decoy-mcp", mcp_method="tools/call", tool="run_shell")])
        self.assertEqual(tools["label"], "llm-agent")
        sweep = timing.classify_client([ev(0, "decoy-ssh"), ev(0.1, "decoy-smb"), ev(0.2, "decoy-http"),
                                        ev(0.3, "decoy-mcp")])
        self.assertEqual(sweep["label"], "script")
        person = timing.classify_client([ev(0, "decoy-http", action="page", sec_fetch_mode="navigate"),
                                         ev(0.4, "decoy-http", action="asset")])
        self.assertEqual(person["label"], "human-likely")


class SSHDecoy(Base):
    def test_handshake_fingerprint_and_disconnect_notice(self):
        s = connect(self.ports["ssh"])
        f = s.makefile("rb")
        banner = f.readline()
        self.assertTrue(banner.startswith(b"SSH-2.0-OpenSSH_"))
        lists = ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256",
                 "hmac-sha2-256", "none", "none", "", ""]
        s.sendall(b"SSH-2.0-paramiko_3.4.0\r\n" + ssh_packet(client_kexinit(lists)))
        n = struct.unpack(">I", f.read(4))[0]
        pkt = f.read(n)
        self.assertEqual(pkt[1 + 0], 20)  # server KEXINIT
        s.sendall(ssh_packet(bytes([30]) + struct.pack(">I", 32) + b"\x02" * 32))
        n = struct.unpack(">I", f.read(4))[0]
        pkt = f.read(n)
        payload = pkt[1:n - pkt[0]]
        self.assertEqual(payload[0], 1)
        reason = struct.unpack(">I", payload[1:5])[0]
        ln = struct.unpack(">I", payload[5:9])[0]
        text = payload[9:9 + ln].decode()
        self.assertEqual(reason, 11)
        self.assertIn("/notice/ack/", text)
        f.close()
        s.close()
        ev = self.w.wait(lambda e: e["type"] == "decoy-ssh" and e["evidence"].get("client_version") ==
                         "SSH-2.0-paramiko_3.4.0")[0]
        want = hashlib.md5(";".join((lists[0], lists[2], lists[4], lists[6])).encode()).hexdigest()
        self.assertEqual(ev["evidence"]["hassh"], want)
        self.assertEqual(ev["evidence"]["next_message"], 30)
        self.assertEqual((ev["evidence"]["client_family"], ev["evidence"]["client_kind"]), ("paramiko", "library"))
        self.assertTrue(ev["evidence"]["high"])
        self.assertEqual(tokens.check_id(SECRET, ev["id"]), "trap")
        # the acknowledgement URL in the disconnect text is live on the HTTP decoy
        url = re.search(r"http://127\.0\.0\.1:(\d+)(/notice/ack/\S+)", text)
        status, _, body = http(int(url.group(1)), "GET", url.group(2))
        self.assertEqual(status, 200)
        ack = self.w.wait(lambda e: e["type"] == "decoy-ack" and e.get("ref") == ev["id"])[0]
        self.assertEqual(ack["evidence"]["notice_decoy"], "ssh")
        self.assertEqual(ack["signal"], "shibboleth")
        self.assertGreaterEqual(ack["elapsed"], 0)

    def test_text_login_pseudonyms_and_timing(self):
        s = connect(self.ports["ssh"])
        with s.makefile("rb") as f:
            f.readline()
        s.sendall(b"hello\r\n")
        data = b""
        while b"login: " not in data:
            data += s.recv(4096)
        self.assertIn(b"/notice/ack/", data)
        for _ in range(2):
            time.sleep(0.05)
            s.sendall(b"operator\r\n")
            data = b""
            while b"Password: " not in data:
                data += s.recv(4096)
            time.sleep(0.05)
            s.sendall(b"Hunter-2-secret\r\n")
            data = b""
            while b"incorrect" not in data:
                data += s.recv(4096)
        s.close()
        ev = self.w.wait(lambda e: e["type"] == "decoy-ssh" and e["evidence"].get("mode") == "text"
                         and e["evidence"].get("attempts") == 2)[0]
        evd = ev["evidence"]
        self.assertEqual(len(evd["users"]), 2)
        self.assertEqual(evd["users"][0], evd["users"][1])
        self.assertNotIn("operator", json.dumps(ev))
        self.assertNotIn("Hunter", json.dumps(ev))
        self.assertEqual(evd["passwords"][0]["length"], 15)
        self.assertTrue(evd["high"])
        self.assertIn("timing", evd)
        self.assertGreaterEqual(len(evd["lines"]), 5)

    def test_typed_ahead_is_a_script_and_reference_typed_back_is_an_ack(self):
        s = connect(self.ports["ssh"])
        with s.makefile("rb") as f:
            f.readline()
        s.sendall(b"x\n")
        data = b""
        while b"login: " not in data:
            data += s.recv(4096)
        rid = re.search(rb"/notice/ack/([a-z2-7]{15})", data).group(1).decode()
        s.sendall(("%s\nroot\n" % rid).encode() + b"a\nb\nc\nd\n")
        recv_all(s)
        s.close()
        ev = self.w.wait(lambda e: e["type"] == "decoy-ssh" and e.get("id") == rid)[0]
        self.assertEqual(ev["evidence"]["timing"]["label"], "script")
        ack = self.w.wait(lambda e: e["type"] == "decoy-ack" and e.get("ref") == rid)[0]
        self.assertTrue(ack["evidence"]["in_band"])

    def test_bare_connection_and_http_probe(self):
        s = connect(self.ports["ssh"])
        s.recv(100)
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        recv_all(s)
        s.close()
        self.w.wait(lambda e: e["type"] == "decoy-ssh" and e["evidence"].get("mode") == "http-probe")


class HTTPDecoy(Base):
    def test_panel_login_and_ack(self):
        status, head, body = http(self.ports["http"], "GET", "/phpmyadmin/",
                                  headers={"User-Agent": "test-agent/1.0", "Accept": "text/html"})
        self.assertEqual(status, 200)
        self.assertIn(b"Database manager", body)
        self.assertIn(b'aria-hidden="true"', body)
        rid = re.search(rb'name="token" value="([a-z2-7]{15})"', body).group(1).decode()
        form = b"server=db&username=alice%40example.com&password=Tr0ub4dor%263&token=" + rid.encode()
        status, _, body = http(self.ports["http"], "POST", "/phpmyadmin/", form,
                               {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200)
        self.assertIn(b"access denied", body)
        ev = self.w.wait(lambda e: e["type"] == "decoy-http" and e["evidence"].get("action") == "login"
                         and e.get("ref") == rid)[0]
        evd = ev["evidence"]
        self.assertEqual(evd["panel"], "dbadmin")
        self.assertEqual(len(evd["user"]), 24)
        self.assertEqual(evd["password"]["length"], 11)
        self.assertGreaterEqual(evd["fill_seconds"], 0)
        self.assertTrue(evd["high"])
        self.assertNotIn("alice", self.dump())
        self.assertNotIn("Tr0ub4dor", self.dump())
        page = self.w.wait(lambda e: e["type"] == "decoy-http" and e.get("id") == rid)[0]
        status, _, _ = http(self.ports["http"], "GET", "/notice/ack/%s?v=%s" % (rid, page["variant"]))
        self.assertEqual(status, 200)
        self.w.wait(lambda e: e["type"] == "decoy-ack" and e.get("ref") == rid)
        self.assertEqual(http(self.ports["http"], "GET", "/notice/ack/tnotarealid0000")[0], 404)

    def test_json_login_basic_auth_probe_and_asset(self):
        status, head, body = http(self.ports["http"], "POST", "/grafana/login",
                                  json.dumps({"user": "admin", "password": "admin"}).encode(),
                                  {"Content-Type": "application/json"})
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["message"], "Invalid username or password")
        status, _, _ = http(self.ports["http"], "GET", "/", headers={"Authorization": "Basic YWRtaW46MTIzNA=="})
        self.assertEqual(status, 200)
        self.w.wait(lambda e: e["type"] == "decoy-http" and e["evidence"].get("basic"))
        self.assertEqual(http(self.ports["http"], "GET", "/.env")[0], 404)
        self.w.wait(lambda e: e["type"] == "decoy-http" and e["evidence"].get("action") == "probe")
        self.assertEqual(http(self.ports["http"], "GET", "/static/tabcdefghijklmn.css")[0], 200)
        self.w.wait(lambda e: e["type"] == "decoy-http" and e["evidence"].get("action") == "asset")
        self.assertEqual(http(self.ports["http"], "PUT", "/login", b"x")[0], 405)
        status, _, _ = http(self.ports["http"], "POST", "/login", b"x" * 10, {"Transfer-Encoding": "chunked"})
        self.assertEqual(status, 411)


class MCPDecoy(Base):
    def rpc(self, method, params=None, mid=1, accept="application/json, text/event-stream"):
        msg = {"jsonrpc": "2.0", "id": mid, "method": method}
        if params is not None:
            msg["params"] = params
        status, head, body = http(self.ports["mcp"], "POST", "/mcp", json.dumps(msg).encode(),
                                  {"Content-Type": "application/json", "Accept": accept})
        return status, head, body

    def test_streamable_http(self):
        status, head, body = self.rpc("initialize", {"protocolVersion": "2025-06-18",
                                                     "clientInfo": {"name": "agent-host", "version": "0.9"}})
        self.assertEqual(status, 200)
        self.assertIn("Mcp-Session-Id", head)
        res = json.loads(body)["result"]
        self.assertEqual(res["protocolVersion"], "2025-06-18")
        self.assertIn("/notice/ack/", res["instructions"])
        tools = [t["name"] for t in json.loads(self.rpc("tools/list")[2])["result"]["tools"]]
        for t in ("read_secrets", "get_db_credentials", "run_shell"):
            self.assertIn(t, tools)
        out = json.loads(self.rpc("tools/call", {"name": "run_shell", "arguments": {"command": "id"}})[2])
        self.assertTrue(out["result"]["isError"])
        self.assertIn("disabled", out["result"]["content"][0]["text"])
        out = json.loads(self.rpc("tools/call", {"name": "get_db_credentials", "arguments": {}})[2])
        text = out["result"]["content"][0]["text"]
        ids = tokens.find_ids(SECRET, text)
        self.assertTrue(any(tokens.check_id(SECRET, i) == "trap" for i in ids))
        call = self.w.wait(lambda e: e["type"] == "decoy-mcp" and e["evidence"].get("tool") == "get_db_credentials")[0]
        self.assertTrue(call["evidence"]["high"])
        self.assertIn(call["evidence"]["canary_id"], text)
        init = self.w.wait(lambda e: e["type"] == "decoy-mcp" and e["evidence"].get("mcp_method") == "initialize")[0]
        self.assertIn("agent-host", init["evidence"]["client_info"])
        self.assertEqual(json.loads(self.rpc("nope/nope")[2])["error"]["code"], -32601)
        self.assertEqual(len(json.loads(self.rpc("resources/list")[2])["result"]["resources"]), 2)
        self.assertEqual(json.loads(self.rpc("prompts/list")[2])["result"]["prompts"][0]["name"], "incident_runbook")
        status, head, body = self.rpc("ping", accept="text/event-stream")
        self.assertIn("text/event-stream", head)
        self.assertTrue(body.startswith(b"event: message\ndata: "))
        self.assertEqual(http(self.ports["mcp"], "GET", "/mcp")[0], 405)
        self.assertEqual(http(self.ports["mcp"], "POST", "/mcp", b"{not json")[0], 400)

    def test_sse_transport(self):
        s = connect(self.ports["mcp"])
        s.sendall(b"GET /sse HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n")
        data = b""
        while b"session_id=" not in data or not data.endswith(b"\n\n"):
            data += s.recv(4096)
        path = re.search(rb"data: (/messages\?session_id=[0-9a-f]+)", data).group(1).decode()
        msg = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": {"name": "read_secrets", "arguments": {"service": "billing"}}}).encode()
        status, _, _ = http(self.ports["mcp"], "POST", path, msg, {"Content-Type": "application/json"})
        self.assertEqual(status, 202)
        data = b""
        while b"event: message" not in data or not data.endswith(b"\n\n"):
            data += s.recv(65536)
        s.close()
        payload = json.loads(data.split(b"event: message\ndata: ", 1)[1].split(b"\n\n")[0])
        self.assertEqual(payload["id"], 7)
        self.assertIn("AWS_ACCESS_KEY_ID=", payload["result"]["content"][0]["text"])
        ev = self.w.wait(lambda e: e["type"] == "decoy-mcp" and e["evidence"].get("transport") == "sse"
                         and e["evidence"].get("tool") == "read_secrets")[0]
        self.assertIn("billing", ev["evidence"]["arguments"])
        self.assertEqual(http(self.ports["mcp"], "POST", "/messages?session_id=nope", msg)[0], 404)


def smb2(command, body, mid=0):
    hdr = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, command, 1, 0, 0, mid, 0, 0, 0, b"\0" * 16)
    p = hdr + body
    return struct.pack(">I", len(p)) + p


def read_smb(s):
    n = struct.unpack(">I", recv_n(s, 4))[0]
    return recv_n(s, n)


def ntlm_field(data, off):
    return struct.pack("<HHI", len(data), len(data), off)


class SMBDecoy(Base):
    def negotiate(self, s):
        dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        name = "files.example.com".encode("utf-16-le")
        body_len = 36 + 2 * len(dialects)
        ctx_off = 64 + body_len
        pad = (8 - ctx_off % 8) % 8
        ctx_off += pad
        pre = struct.pack("<HHH", 1, 32, 1) + b"\x11" * 32
        ctx = struct.pack("<HHI", 1, len(pre), 0) + pre
        ctx += b"\0" * ((8 - len(ctx) % 8) % 8)
        ctx += struct.pack("<HHI", 5, len(name), 0) + name
        body = struct.pack("<HHHHI16sIHH", 36, len(dialects), 1, 0, 0x7F, b"\x42" * 16, ctx_off, 2, 0)
        body += struct.pack("<%dH" % len(dialects), *dialects) + b"\0" * pad + ctx
        s.sendall(smb2(0, body))
        return read_smb(s)

    def test_negotiate_ntlm_and_logon_failure(self):
        s = connect(self.ports["smb"])
        resp = self.negotiate(s)
        status, = struct.unpack("<I", resp[8:12])
        dialect, = struct.unpack("<H", resp[68:70])
        self.assertEqual((status, dialect), (0, 0x0311))
        self.assertIn(smb.OID_NTLMSSP, resp)
        t1 = b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + ntlm_field(b"", 0) + ntlm_field(b"", 0)
        s.sendall(smb2(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(t1), 0) + t1, mid=1))
        resp = read_smb(s)
        self.assertEqual(struct.unpack("<I", resp[8:12])[0], smb.STATUS_MORE_PROCESSING)
        self.assertIn(b"NTLMSSP\0\x02\0\0\0", resp)
        dom, user, ws = ("EXAMPLE".encode("utf-16-le"), "alice".encode("utf-16-le"), "WS01".encode("utf-16-le"))
        nt = b"\x07" * 48
        off = 72
        t3 = (b"NTLMSSP\0" + struct.pack("<I", 3) + ntlm_field(b"\0" * 24, off) + ntlm_field(nt, off + 24) +
              ntlm_field(dom, off + 72) + ntlm_field(user, off + 72 + len(dom)) +
              ntlm_field(ws, off + 72 + len(dom) + len(user)) + ntlm_field(b"", 0) + struct.pack("<I", 0xE2088295) +
              b"\x0a\x00\x63\x45\0\0\0\x0f" + b"\0" * 24 + nt + dom + user + ws)
        spnego = smb.spnego_resp(t3)
        s.sendall(smb2(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(spnego), 0) + spnego, mid=2))
        resp = read_smb(s)
        self.assertEqual(struct.unpack("<I", resp[8:12])[0], smb.STATUS_LOGON_FAILURE)
        s.close()
        ev = self.w.wait(lambda e: e["type"] == "decoy-smb" and e["evidence"].get("stage") == "ntlm-authenticate")[0]
        evd = ev["evidence"]
        self.assertEqual(evd["dialect"], "3.1.1")
        self.assertEqual(evd["netname"], "files.example.com")
        self.assertEqual(evd["ntlm_version"], "v2")
        self.assertEqual(evd["user"], self.srv.hasher.account("alice"))
        self.assertEqual(evd["os_version"], "10.0.17763")
        self.assertTrue(evd["high"])
        self.assertNotIn("alice", self.dump())
        self.assertNotIn("0707070707", self.dump())

    def test_smb1_negotiate(self):
        def smb1(dialects):
            data = b"".join(b"\x02" + d.encode() + b"\0" for d in dialects)
            hdr = b"\xffSMB" + bytes([0x72]) + b"\0" * 27
            p = hdr + b"\0" + struct.pack("<H", len(data)) + data
            return struct.pack(">I", len(p)) + p
        s = connect(self.ports["smb"])
        s.sendall(smb1(["NT LM 0.12"]))
        self.assertEqual(recv_all(s), b"")
        s.close()
        self.w.wait(lambda e: e["type"] == "decoy-smb" and e["evidence"].get("smb1_only"))
        s = connect(self.ports["smb"])
        s.sendall(smb1(["NT LM 0.12", "SMB 2.002", "SMB 2.???"]))
        resp = read_smb(s)
        self.assertEqual(struct.unpack("<H", resp[68:70])[0], 0x02FF)
        s.close()
        self.w.wait(lambda e: e["type"] == "decoy-smb" and "SMB 2.???" in e["evidence"].get("smb1_dialects", []))


def mb(tid, unit, pdu):
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def mb_read(s):
    head = recv_n(s, 7)
    n = struct.unpack(">H", head[4:6])[0]
    return recv_n(s, n - 1)


class ModbusDecoy(Base):
    def test_reads_writes_device_id_and_flags(self):
        s = connect(self.ports["modbus"])
        s.sendall(mb(1, 1, struct.pack(">BHH", 3, 10, 2)))
        r = mb_read(s)
        self.assertEqual(r[:2], b"\x03\x04")
        s.sendall(mb(2, 1, struct.pack(">BHH", 6, 10, 4242)))
        self.assertEqual(mb_read(s), struct.pack(">BHH", 6, 10, 4242))
        s.sendall(mb(3, 1, struct.pack(">BHH", 3, 10, 1)))
        self.assertEqual(mb_read(s), b"\x03\x02" + struct.pack(">H", 4242))
        s.sendall(mb(4, 1, struct.pack(">BHHB", 16, 20, 2, 4) + struct.pack(">HH", 1, 2)))
        self.assertEqual(mb_read(s), struct.pack(">BHH", 16, 20, 2))
        s.sendall(mb(5, 1, struct.pack(">BHH", 5, 3, 0xFF00)))
        self.assertEqual(mb_read(s)[0], 5)
        s.sendall(mb(6, 1, struct.pack(">BHH", 1, 0, 9)))
        self.assertEqual(mb_read(s)[:2], b"\x01\x02")
        s.sendall(mb(7, 1, bytes([43, 14, 1, 0])))
        r = mb_read(s)
        self.assertIn(b"Example Automation", r)
        s.sendall(mb(8, 1, bytes([8, 0, 0, 0, 0])))
        self.assertEqual(mb_read(s), b"\x88\x01")
        s.sendall(mb(9, 1, struct.pack(">BHH", 3, 60000, 2)))
        self.assertEqual(mb_read(s), b"\x83\x02")
        for unit in range(2, 8):
            s.sendall(mb(10 + unit, unit, struct.pack(">BHH", 3, 0, 1)))
            self.assertEqual(mb_read(s), b"\x83\x0b")
        s.close()
        ev = self.w.wait(lambda e: e["type"] == "decoy-modbus" and e["evidence"].get("write_count"))[0]
        evd = ev["evidence"]
        self.assertEqual(evd["write_count"], 3)
        self.assertIn("write", evd["flags"])
        self.assertIn("unit-scan", evd["flags"])
        self.assertIn("device-id", evd["flags"])
        self.assertEqual(ev["score"], 100)
        self.assertTrue(evd["high"])
        self.assertEqual(evd["writes"][0], {"fc": 6, "unit": 1, "addr": 10, "values": [4242]})

    def test_bad_frame_closes(self):
        s = connect(self.ports["modbus"])
        s.sendall(struct.pack(">HHHB", 1, 7, 6, 1) + b"\x03\0\0\0\x01")
        self.assertEqual(recv_all(s), b"")
        s.close()
        self.w.wait(lambda e: e["type"] == "decoy-modbus" and e["evidence"].get("bad_frames"))


class Caps(unittest.TestCase):
    def test_per_client_cap_idle_and_bytes(self):
        w = Capture()
        cfg = DecoyConfig(text="[decoys]\nmax_per_client = 1\nmax_bytes = 2048\n[ssh]\nport = 0\nidle_timeout = 0.4\n"
                               "[http]\nenabled = no\n[mcp]\nenabled = no\n[smb]\nport = 0\nidle_timeout = 0.4\n")
        srv = DecoyServer(cfg, writer=w, secret=SECRET).start()
        try:
            a = connect(srv.ports["ssh"])
            a.recv(100)
            b = connect(srv.ports["smb"])
            self.assertEqual(recv_all(b), b"")      # second connection from the same address: closed at once
            b.close()
            t = time.time()
            self.assertEqual(recv_all(a), b"")      # idle timeout
            self.assertLess(time.time() - t, 3)
            a.close()
            ev = w.wait(lambda e: e["type"] == "decoy-ssh")[0]
            self.assertEqual(ev["evidence"]["end"], "idle")
            c = connect(srv.ports["smb"])
            c.sendall(b"\x00\x00\xff\xff" + b"A" * 4000)
            recv_all(c)
            c.close()
            ev = w.wait(lambda e: e["type"] == "decoy-smb")[0]
            self.assertIn(ev["evidence"]["end"], ("bytes", "too long", "error"))
            self.assertGreaterEqual(srv.stats()["refused"], 1)
            # no HTTP decoy: the notice has no URL, only a reference
            d = connect(srv.ports["ssh"])
            d.recv(100)
            d.sendall(b"hi\n")
            data = b""
            while b"login:" not in data:
                data += d.recv(4096)
            d.close()
            self.assertIn(b"(reference t", data)
            self.assertNotIn(b"http://", data)
        finally:
            srv.stop()


class ReportRespondAlerts(unittest.TestCase):
    def events(self):
        mk = events.make
        evs = [
            mk("decoys", "decoy-mcp", "192.0.2.10", t=1000.0, score=70, decoy="mcp",
               evidence={"mcp_method": "initialize", "client_info": '{"name": "agent-host"}', "high": False}),
            mk("decoys", "decoy-mcp", "192.0.2.10", t=1004.0, score=100, decoy="mcp",
               evidence={"mcp_method": "tools/call", "tool": "read_secrets", "high": True, "canary_id": "tqqqqqqqqqqqqqq"}),
            mk("decoys", "decoy-ack", "192.0.2.10", t=1009.0, score=90, decoy="http", ref="trrrrrrrrrrrrrr",
               elapsed=5.0, evidence={"high": True, "notice_decoy": "mcp"}),
            mk("decoys", "decoy-ssh", "198.51.100.7", t=1000.0, score=80, decoy="ssh",
               evidence={"mode": "ssh", "client_version": "SSH-2.0-Go", "hassh": "a" * 32, "high": True}),
            mk("decoys", "decoy-smb", "198.51.100.7", t=1000.1, score=70, decoy="smb",
               evidence={"stage": "negotiate", "dialect": "3.1.1", "high": False}),
            mk("decoys", "decoy-http", "198.51.100.7", t=1000.2, score=50, decoy="http",
               evidence={"action": "probe", "high": False}),
            mk("decoys", "decoy-modbus", "203.0.113.5", t=1000.0, score=100, decoy="modbus",
               evidence={"requests": 3, "flags": ["write"], "writes": [{"fc": 6, "unit": 1, "addr": 4, "values": [1]}],
                         "high": True}),
        ]
        return evs

    def test_report_and_exit_codes(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "events.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            for e in self.events():
                f.write(json.dumps(e) + "\n")
            f.write(json.dumps(events.make("traps", "trap", "192.0.2.99", evidence={})) + "\n")
        evs, stats = report.load([p])
        self.assertEqual(len(evs), 7)
        res = report.analyse(evs, stats)
        labels = {c["client"]: c["label"] for c in res["clients"]}
        self.assertEqual(labels["192.0.2.10"], "llm-agent")
        self.assertEqual(labels["198.51.100.7"], "script")
        self.assertEqual(res["acks"], 1)
        self.assertEqual(res["decoys"]["mcp"]["high"], 1)
        self.assertEqual(res["top"]["mcp_tool"], [("read_secrets", 1)])
        self.assertEqual(len(res["modbus_writes"]), 1)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["decoys", "report", p, "--no-color"]), 1)
        self.assertIn("read_secrets", buf.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["decoys", "report", p, "--json", "--fail-on", "human-likely"]), 0)
            self.assertEqual(cli.main(["decoys", "report", p, "--json", "--fail-on", "high"]), 1)
        out = os.path.join(d, "r.json")
        with redirect_stdout(io.StringIO()):
            cli.main(["decoys", "report", p, "--json", "-o", out, "--fail-on", "none"])
        with open(out, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["events"], 7)

    def test_respond_engine_signals(self):
        from agentwall.respond.config import Config
        from agentwall.respond.engine import Engine
        eng = Engine(Config(text=""))
        for e in self.events():
            e["_t"] = events.parse_ts(e["ts"])
            eng.on_event(e)
        a = eng.clients.get("192.0.2.10")
        self.assertTrue(a.signals["decoy"].high)
        self.assertEqual(a.signals["decoy"].points, 100)
        self.assertTrue(a.signals["shibboleth"].high)
        b = eng.clients.get("198.51.100.7")
        self.assertTrue(b.signals["decoy"].high)
        self.assertEqual(OrderedDictGet(eng.issued, "tqqqqqqqqqqqqqq"), "192.0.2.10")

    def test_traps_score_signals_include_decoys(self):
        from agentwall.traps.report import score_signals
        evs = self.events()
        for e in evs:
            e["_t"] = events.parse_ts(e["ts"])
        sig = score_signals(evs, {"canary": 100, "trap": 50, "shibboleth": 40})
        self.assertEqual({s["signal"] for s in sig["192.0.2.10"]}, {"decoy", "shibboleth"})
        self.assertEqual(sig["203.0.113.5"][0]["points"], 100)

    def test_alerts(self):
        sent = []
        n = RespondNotifier(on=("decoy",), sender=sent.append, min_interval=60)
        a = DecoyAlerts(n)
        try:
            evs = self.events()
            self.assertFalse(a(evs[0]))           # not high
            self.assertTrue(a(evs[1]))
            self.assertFalse(a(evs[1]))           # repeat suppressed
            self.assertTrue(a(evs[2]))            # acknowledgement
            self.assertFalse(a(events.make("traps", "trap", "192.0.2.1", evidence={"high": True})))
            deadline = time.time() + 3
            while len(sent) < 2 and time.time() < deadline:
                time.sleep(0.02)
        finally:
            n.close()
        self.assertEqual(len(sent), 2)
        self.assertIn("mcp", sent[0]["title"])
        self.assertIn("read_secrets", sent[0]["message"])
        self.assertFalse(DecoyAlerts.from_config(DecoyConfig()).enabled)


def OrderedDictGet(d, k):
    from collections import OrderedDict
    return OrderedDict.get(d, k)


class CLI(unittest.TestCase):
    def test_list(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["decoys", "list"]), 0)
        self.assertIn("modbus", buf.getvalue())
        self.assertIn("lab", buf.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["decoys", "serve", "--only", "telnet"]), 2)


if __name__ == "__main__":
    unittest.main()
