# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""exposure: exit codes when targets are refused, the allowlist hint for
respond, DNS proofs over several resolvers with TCP fallback, resolvers read
from 'ipconfig /all', and application fingerprints (Jenkins, Confluence, an
appliance login page) on a local stub. Nothing leaves the machine."""

import http.server
import json
import os
import socket
import struct
import threading
import unittest
from unittest import mock

import helpers  # noqa: F401
from test_exposure import TOKEN, Base, DNSStub, Site, StubSite, run_cli

from agentwall.canary import dns as cdns
from agentwall.exposure import ownership
from agentwall.vpatch import inventory


class ExitCodes(Base):
    def test_every_target_refused_exits_2_also_with_json(self):
        site = StubSite(proof="")
        try:
            out_json = os.path.join(self.dir, "r.json")
            code, out, err = self.scan(site, "--json", "-o", out_json)
            self.assertEqual(code, 2)
            self.assertIn("1 of 1 target(s) refused", err)
            with open(out_json, encoding="utf-8") as f:
                doc = json.load(f)
            self.assertEqual(doc["targets"], [])
            self.assertEqual(len(doc["refused"]), 1)
            code, _o, _e = self.scan(site, "--fail-on", "none")
            self.assertEqual(code, 2)                      # --fail-on never hides a refusal
        finally:
            site.close()

    def test_one_refused_among_clean_targets_still_exits_2(self):
        good, bad = StubSite(planted=False), StubSite(proof="")
        tf = os.path.join(self.dir, "t.txt")
        try:
            with open(tf, "w") as f:
                f.write("%s verified-by lab\n%s\n" % (good.url, bad.url))
            code, out, err = run_cli("exposure", "scan", "--target-file", tf, "--token-file", self.tokens,
                                     "--checks", "env", "--rate", "100", "--no-color", "--fail-on", "none")
            self.assertEqual(code, 2, out)
            self.assertIn("1 of 2 target(s) refused", err)
        finally:
            good.close()
            bad.close()


class AllowlistHint(Base):
    def test_hint_names_the_source_address(self):
        site = StubSite(planted=False)
        try:
            code, out, _err = self.scan(site, "--checks", "env")
            self.assertEqual(code, 0, out)
            self.assertIn("scanning from 127.0.0.1", out)
            self.assertIn("the site's own address", out)          # scanning a host from itself
        finally:
            site.close()

    def test_private_source_towards_public_target(self):
        lines = ownership.allowlist_hint("192.168.1.20", "203.0.113.10")
        self.assertIn("router's public address", lines[0])
        self.assertEqual(ownership.allowlist_hint(None, "203.0.113.10"), [])
        self.assertIn("allow_own_addresses", " ".join(ownership.allowlist_hint("203.0.113.10", "203.0.113.10")))
        self.assertIn("2001:db8::5/128", ownership.allowlist_hint("2001:db8::5", "2001:db8::1")[-1])


IPCONFIG_EN = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : laptop
   Primary Dns Suffix  . . . . . . . :

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : home.example
   IPv4 Address. . . . . . . . . . . : 192.168.1.20(Preferred)
   Default Gateway . . . . . . . . . : fe80::1%12
                                       192.168.1.1
   DNS Servers . . . . . . . . . . . : 192.0.2.53
                                       198.51.100.53
                                       fec0:0:0:ffff::1%1
   NetBIOS over Tcpip. . . . . . . . : Enabled
"""
IPCONFIG_ES = """
Adaptador de LAN inalambrica Wi-Fi:

   Sufijo DNS especifico para la conexion. . : home.example
   Puerta de enlace predeterminada . . . . . : 192.168.1.1
   Servidores DNS. . . . . . . . . . . . . . : 2001:db8::53
                                               192.0.2.54
   NetBIOS sobre TCP/IP. . . . . . . . . . . : habilitado
"""


class Resolvers(unittest.TestCase):
    def test_ipconfig_any_language(self):
        self.assertEqual(ownership.parse_ipconfig(IPCONFIG_EN), ["192.0.2.53", "198.51.100.53"])
        self.assertEqual(ownership.parse_ipconfig(IPCONFIG_ES), ["2001:db8::53", "192.0.2.54"])
        self.assertEqual(ownership.parse_ipconfig(""), [])

    def test_order_and_public_opt_in(self):
        with mock.patch.object(ownership, "system_resolvers", return_value=["192.0.2.53"]):
            self.assertEqual(ownership.resolvers([]), ["192.0.2.53"])
            self.assertEqual(ownership.resolvers(["198.51.100.1, 198.51.100.2"]), ["198.51.100.1", "198.51.100.2"])
            self.assertEqual(ownership.resolvers([], public=True), ["192.0.2.53", "1.1.1.1", "9.9.9.9", "8.8.8.8"])
        with mock.patch.object(ownership, "system_resolvers", return_value=[]):
            self.assertEqual(ownership.resolvers([]), [])          # never public without the opt-in

    def test_resolv_conf_all_servers(self):
        p = os.path.join(helpers.HERE, "_resolv_test.conf")
        with open(p, "w") as f:
            f.write("# x\nnameserver 192.0.2.53\nsearch example.com\nnameserver 2001:db8::53\nnameserver bad\n")
        try:
            self.assertEqual(ownership.resolv_conf_servers(p), ["192.0.2.53", "2001:db8::53"])
        finally:
            os.remove(p)


class TruncatingUDP(threading.Thread):
    """Answers every query with TC set and no records: the client must retry over TCP."""

    def __init__(self, port=0):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", port))
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            q = cdns.parse_query(data)
            r = bytearray(cdns.response(q, cdns.NOERROR, []))
            r[2] |= 0x02                                   # TC bit
            self.sock.sendto(bytes(r), addr)


class TCPDNS(threading.Thread):
    def __init__(self, port, records):
        super().__init__(daemon=True)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(4)
        self.records = records
        self.hits = 0

    def run(self):
        while True:
            try:
                c, _a = self.srv.accept()
            except OSError:
                return
            with c:
                n = struct.unpack(">H", c.recv(2))[0]
                data = b""
                while len(data) < n:
                    data += c.recv(n - len(data))
                q = cdns.parse_query(data)
                self.hits += 1
                txts = self.records.get(q["name"].lower(), [])
                resp = cdns.response(q, cdns.NOERROR if txts else cdns.NXDOMAIN, [(16, 60, cdns.txt(t)) for t in txts])
                c.sendall(struct.pack(">H", len(resp)) + resp)


class DNSProofMore(unittest.TestCase):
    def test_tcp_fallback_on_truncation(self):
        udp = TruncatingUDP()
        tcp = TCPDNS(udp.port, {"www.example.com": ["agentwall-verify=" + TOKEN]})
        udp.start()
        tcp.start()
        try:
            ok, name = ownership.dns_proof_ok("www.example.com", TOKEN, ["127.0.0.1"], udp.port, timeout=2)
            self.assertTrue(ok)
            self.assertEqual(name, "www.example.com")
            self.assertGreaterEqual(tcp.hits, 1)
        finally:
            udp.sock.close()
            tcp.srv.close()

    def test_second_resolver_when_the_first_fails(self):
        d = DNSStub({"www.example.com": ["agentwall-verify=" + TOKEN]})
        d.start()
        try:
            detail = []
            # 127.0.0.2 has nothing on that port: no answer (or ICMP refused), then the stub.
            ok, name = ownership.dns_proof_ok("www.example.com", TOKEN, ["127.0.0.2", "127.0.0.1"], d.port,
                                              timeout=0.5, detail=detail)
            self.assertTrue(ok)
            self.assertEqual(name, "www.example.com")
            self.assertTrue(detail and detail[0].startswith("127.0.0.2:"))
        finally:
            d.close()


# ------------------------------------------------------------- applications

APP_PAGES = {
    "/login": ("text/html", "<html><head><title>Sign in [Jenkins]</title></head><body>login</body></html>",
               {"X-Jenkins": "2.426.2", "X-Hudson": "1.395"}),
    "/login.action": ("text/html", '<html><head><meta name="ajs-version-number" content="8.5.1">'
                                   '<title>Log In - Confluence</title></head></html>', {}),
    "/remote/login": ("text/html", '<html><script src="/remote/fgt_lang?lang=en"></script></html>', {}),
}


class AppSite(Site):
    def do_GET(self):
        if self.path in APP_PAGES and self.server.apps:
            ctype, body, hdr = APP_PAGES[self.path]
            self.server.seen.append((self.command, self.path, self.headers.get("User-Agent")))
            return self._send(200, ctype, body, hdr)
        return Site.do_GET(self)


class AppStub(StubSite):
    def __init__(self, mode="hard", apps=True):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AppSite)
        self.srv.seen, self.srv.mode, self.srv.planted, self.srv.proof = [], mode, False, TOKEN
        self.srv.apps = apps
        self.port = self.srv.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()


class AppFingerprints(Base):
    def test_versions_and_appliance(self):
        site = AppStub()
        try:
            out_json = os.path.join(self.dir, "r.json")
            code, out, err = self.scan(site, "--checks", "apps", "--json", "-o", out_json)
            with open(out_json, encoding="utf-8") as f:
                doc = json.load(f)
            fs = {f["component"]["slug"]: f for f in doc["targets"][0]["findings"] if f.get("component")}
            self.assertEqual(fs["jenkins"]["component"]["version"], "2.426.2")
            self.assertEqual(fs["jenkins"]["component"]["confidence"], "high")
            self.assertEqual(fs["confluence"]["component"]["version"], "8.5.1")
            self.assertEqual(fs["fortigate-sslvpn"]["severity"], "medium")
            self.assertEqual(fs["fortigate-sslvpn"]["component"]["version"], "")
            self.assertEqual(code, 0)                       # medium < default fail_on high
            self.assertTrue(all(m == "GET" for m, _p, _u in site.srv.seen))
            comps = inventory.from_exposure(doc)
            j = [c for c in comps if c.slug == "jenkins"][0]
            self.assertEqual((j.type, j.ecosystem, j.version, j.confidence), ("app", "Maven", "2.426.2", "high"))
        finally:
            site.close()

    def test_soft_404_site_recognises_nothing(self):
        site = AppStub(mode="soft", apps=False)
        try:
            out_json = os.path.join(self.dir, "r.json")
            self.scan(site, "--checks", "apps", "--json", "-o", out_json)
            with open(out_json, encoding="utf-8") as f:
                doc = json.load(f)
            self.assertEqual([f for f in doc["targets"][0]["findings"] if f["check"] == "apps"], [])
        finally:
            site.close()


if __name__ == "__main__":
    unittest.main()
