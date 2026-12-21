# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""exposure against a local stub site on 127.0.0.1: planted secrets, a .git
directory, a dump, a listing, WordPress endpoints and soft-404 behaviour;
ownership proofs (file, DNS TXT through a local UDP stub, lab) and refusals;
pacing and caps; redaction. Nothing leaves the machine: public host names
are resolved through a patched getaddrinfo and refused before any connection."""

import contextlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import tempfile
import threading
import unittest
from unittest import mock

import helpers  # noqa: F401

from agentwall import cli
from agentwall.canary import dns as cdns
from agentwall.exposure import catalogue, ownership, report, scan
from agentwall.exposure.client import Client, Target

SECRETS = ["Sup3rS3cretValue42", "QUFBQUFBQUFBQUFB", "ghp_TOKENSECRET123", "HASHSECRET", "deploy-user-x",
           "s3cr3t-swap-pass", "AKIAEXAMPLESECRET1"]
TOKEN = "0123456789abcdef0123456789abcdef"

HOME = ("<!DOCTYPE html><html><head><title>Example shop</title>"
        '<meta name="generator" content="WordPress 6.4.2" />'
        '<meta name="generator" content="WooCommerce 8.5.1" />'
        "<link rel='stylesheet' href='/wp-content/themes/example-theme/style.css?ver=1.0' />"
        "<script src='/wp-content/plugins/example-forms/js/forms.js?ver=2.4.0'></script>"
        "<script src='/wp-content/plugins/example-gallery/js/g.js'></script>"
        "</head><body><p>Welcome to the example shop.</p></body></html>")

PLANTED = {
    "/.env": ("text/plain", "APP_NAME=shop\nDB_PASSWORD=Sup3rS3cretValue42\nAPP_KEY=base64:QUFBQUFBQUFBQUFB\n"
                            "AWS_ACCESS_KEY_ID=AKIAEXAMPLESECRET1\n"),
    "/.git/HEAD": ("text/plain", "ref: refs/heads/deploy-user-x\n"),
    "/.git/config": ("text/plain", "[core]\n\trepositoryformatversion = 0\n[remote \"deploy-user-x\"]\n"
                                   "\turl = https://deploy:ghp_TOKENSECRET123@git.example.com/shop.git\n"),
    "/backup.sql": ("application/octet-stream",
                    "-- MySQL dump 10.13  Distrib 8.0.36\nINSERT INTO wp_users VALUES (1,'admin','$P$HASHSECRET');\n"),
    "/wp-config.php.swp": ("application/octet-stream", "b0VIM 8.2\x00\x00define('DB_PASSWORD', 's3cr3t-swap-pass');"),
    "/wp-content/uploads/": ("text/html", "<html><head><title>Index of /wp-content/uploads/</title></head><body>"
                                          "<h1>Index of /wp-content/uploads/</h1><a href=\"../\">../</a>"
                                          "<a href=\"2026/\">2026/</a><a href=\"secret-invoice.pdf\">x</a></body></html>"),
    "/wp-content/plugins/example-forms/readme.txt": ("text/plain", "=== Example Forms ===\nStable tag: 2.4.0\n"),
    "/wp-content/themes/example-theme/style.css": ("text/css", "/*\nTheme Name: Example\nVersion: 1.0.3\n*/\n"),
    "/wp-json/wp/v2/users": ("application/json", json.dumps([{"id": 1, "slug": "deploy-user-x", "name": "A"}])),
    "/wp-cron.php": ("text/html", ""),
}


class Site(http.server.BaseHTTPRequestHandler):
    """mode 'soft': unknown paths get 200 with a page echoing the path; 'hard': 404."""
    server_version = "nginx/1.24.0"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, status, ctype, body, extra=None):
        b = body.encode("latin-1") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Powered-By", "PHP/8.1.2")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        srv = self.server
        srv.seen.append((self.command, self.path, self.headers.get("User-Agent")))
        path = self.path
        if path == "/":
            return self._send(200, "text/html", HOME)
        if path == "/.well-known/agentwall-%s.txt" % TOKEN and srv.proof:
            return self._send(200, "text/plain", srv.proof + "\n")
        if path == "/?author=1":
            return self._send(301, "text/html", "", {"Location": "http://127.0.0.1/author/deploy-user-x/"})
        if path == "/xmlrpc.php":
            return self._send(405, "text/plain", "XML-RPC server accepts POST requests only.")
        if path in PLANTED and srv.planted:
            ctype, body = PLANTED[path]
            return self._send(200, ctype, body)
        if srv.mode == "soft":
            return self._send(200, "text/html", "<!DOCTYPE html><html><body>Sorry, %s was not found. "
                                                "Try the shop.</body></html>" % path)
        return self._send(404, "text/html", "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.server.seen.append(("POST", self.path, ""))
        self._send(405, "text/plain", "no")

    do_HEAD = do_GET


class StubSite:
    def __init__(self, mode="hard", planted=True, proof=TOKEN):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        self.srv.seen = []
        self.srv.mode = mode
        self.srv.planted = planted
        self.srv.proof = proof
        self.port = self.srv.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.tokens = os.path.join(self.dir, "tokens.json")
        t = ownership.Tokens(self.tokens)
        t.data["127.0.0.1"] = {"token": TOKEN, "created": "2026-12-21T00:00:00Z"}
        t.save()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def scan(self, site, *extra):
        return run_cli("exposure", "scan", site.url, "--token-file", self.tokens, "--rate", "100",
                       "--concurrency", "4", "--no-color", *extra)

    def assert_no_secret(self, text):
        for s in SECRETS:
            self.assertNotIn(s, text, "secret value leaked: %s" % s)


class Catalogue(unittest.TestCase):
    def test_loads_and_reuses_trap_paths(self):
        cat = catalogue.load()
        env = cat.get("env")
        tp = catalogue.trap_paths()
        for p in tp["env"]:
            self.assertIn(p, env.paths)
        self.assertIn("/.env.local", env.paths)
        self.assertTrue(all(p.startswith("/") and "*" not in p for c in cat.checks for p in c.paths))

    def test_bait_agreement(self):
        """Every secret, vcs and backup path is bait for detect and respond too."""
        import configparser
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(os.path.join(helpers.ROOT, "signatures", "behaviour.ini"), encoding="utf-8")
        bait = [re.compile(l.strip()) for l in cp["bait"]["patterns"].splitlines() if l.strip()]
        from agentwall.traps import catalogue as tcat
        traps = tcat.load(families=["all"])
        cat = catalogue.load()
        for c in cat.checks:
            if c.group not in ("secrets", "vcs"):
                continue
            for p in c.paths:
                self.assertTrue(any(b.search(p) for b in bait) or traps.match(p) is not None,
                                "%s (%s) is neither bait nor a trap" % (p, c.name))

    def test_bad_catalogue(self):
        p = os.path.join(tempfile.mkdtemp(), "x.ini")
        with open(p, "w") as f:
            f.write("[check:a]\nseverity = huge\npaths = /x\n")
        with self.assertRaises(ValueError):
            catalogue.load(p)
        with open(p, "w") as f:
            f.write("[check:a]\npaths = @traps:nope\n")
        with self.assertRaises(ValueError):
            catalogue.load(p)


class Redaction(unittest.TestCase):
    def test_env_keys_only(self):
        body = PLANTED["/.env"][1].encode()
        fp = scan.redact("keys", body)
        self.assertIn("DB_PASSWORD", fp)
        self.assertIn("4 key(s)", fp)
        self.assertNotIn("Sup3r", fp)
        self.assertNotIn("=", fp.split(";")[0])

    def test_firstline_masks_values(self):
        fp = scan.redact("firstline", b"DB_PASSWORD=hunter2hunter2\nx")
        self.assertNotIn("hunter2", fp)
        fp = scan.redact("firstline", b"-- MySQL dump 10.13  Distrib 8.0.36, for Linux\n")
        self.assertIn("MySQL dump", fp)
        self.assertNotIn("8.0.36", fp)
        self.assertEqual(scan.redact("firstline", b"PK\x03\x04rest"), "zip archive")

    def test_sections_mask_names(self):
        fp = scan.redact("sections", PLANTED["/.git/config"][1].encode())
        self.assertIn("[core]", fp)
        self.assertIn('[remote "***"]', fp)
        self.assertNotIn("deploy", fp)


class Ownership(Base):
    def test_init_prints_both_methods(self):
        code, out, _ = run_cli("exposure", "init", "www.example.com", "--token-file", self.tokens)
        self.assertEqual(code, 0)
        tok = ownership.Tokens(self.tokens).get("www.example.com")
        self.assertRegex(tok, r"^[0-9a-f]{32}$")
        self.assertIn("/.well-known/agentwall-%s.txt" % tok, out)
        self.assertIn("agentwall-verify=%s" % tok, out)
        code, out2, _ = run_cli("exposure", "init", "https://www.example.com/", "--token-file", self.tokens)
        self.assertIn("Existing token", out2)
        self.assertEqual(ownership.Tokens(self.tokens).get("www.example.com"), tok)

    def test_file_proof_pass_and_fail(self):
        site = StubSite()
        try:
            code, out, _ = run_cli("exposure", "verify", site.url, "--token-file", self.tokens)
            self.assertEqual(code, 0, out)
            self.assertIn("[OK]", out)
            site.srv.proof = "ffffffffffffffffffffffffffffffff"
            code, out, _ = run_cli("exposure", "verify", site.url, "--token-file", self.tokens)
            self.assertEqual(code, 2)
            self.assertIn("REFUSED", out)
        finally:
            site.close()

    def test_unverified_lab_is_refused_and_nothing_scanned(self):
        site = StubSite(proof="")
        try:
            code, out, _ = self.scan(site)
            self.assertEqual(code, 2)
            self.assertIn("REFUSED", out)
            paths = [p for _m, p, _u in site.srv.seen]
            self.assertEqual(paths, ["/.well-known/agentwall-%s.txt" % TOKEN])
        finally:
            site.close()

    def test_i_own_this_only_for_private(self):
        site = StubSite(proof="")
        try:
            code, out, _ = self.scan(site, "--i-own-this", "--checks", "env")
            self.assertIn("lab", out)
            self.assertNotEqual(code, 2)
        finally:
            site.close()
        public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 443))]
        with mock.patch("socket.getaddrinfo", return_value=public), \
                mock.patch("socket.create_connection", side_effect=AssertionError("must not connect")):
            code, out, _ = run_cli("exposure", "scan", "https://www.example.com", "--i-own-this",
                                   "--token-file", self.tokens, "--no-color")
            self.assertEqual(code, 2)
            self.assertIn("only work for loopback and private", out)
            code, out, _ = run_cli("exposure", "scan", "https://www.example.com", "--token-file", self.tokens,
                                   "--no-color")
            self.assertEqual(code, 2)
            self.assertIn("no ownership token", out)

    def test_target_file(self):
        tf = os.path.join(self.dir, "targets.txt")
        site = StubSite(proof="")
        try:
            with open(tf, "w") as f:
                f.write("# lab\n%s verified-by lab\n" % site.url)
            code, out, _ = run_cli("exposure", "scan", "--target-file", tf, "--token-file", self.tokens,
                                   "--checks", "env", "--rate", "100", "--no-color")
            self.assertIn("lab", out)
            self.assertEqual(code, 1)
        finally:
            site.close()
        with self.assertRaises(ValueError):
            ownership.parse_target_file("https://www.example.com verified-by magic:abc\n")
        rows = ownership.parse_target_file("https://www.example.com verified-by dns:%s\nhttps://x.example.org\n" % TOKEN)
        self.assertEqual(rows, [("https://www.example.com", "dns", TOKEN), ("https://x.example.org", None, None)])


class DNSStub(threading.Thread):
    def __init__(self, records):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.records = records
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            q = cdns.parse_query(data)
            txts = self.records.get(q["name"].lower(), [])
            ans = [(16, 60, cdns.txt(t)) for t in txts]
            self.sock.sendto(cdns.response(q, cdns.NOERROR if txts else cdns.NXDOMAIN, ans), addr)

    def close(self):
        self.stop = True
        self.sock.close()


class DNSProof(unittest.TestCase):
    def test_txt_on_host_and_underscore(self):
        d = DNSStub({"_agentwall.www.example.com": ["v=spf1 -all", "agentwall-verify=" + TOKEN]})
        d.start()
        try:
            ok, name = ownership.dns_proof_ok("www.example.com", TOKEN, "127.0.0.1", d.port, timeout=2)
            self.assertTrue(ok)
            self.assertEqual(name, "_agentwall.www.example.com")
            ok, _ = ownership.dns_proof_ok("www.example.com", "f" * 32, "127.0.0.1", d.port, timeout=2)
            self.assertFalse(ok)
            ok, _ = ownership.dns_proof_ok("shop.example.org", TOKEN, "127.0.0.1", d.port, timeout=2)
            self.assertFalse(ok)
        finally:
            d.close()


class Scanning(Base):
    def test_planted_findings(self):
        site = StubSite()
        try:
            out_json = os.path.join(self.dir, "r.json")
            ev = os.path.join(self.dir, "ev.jsonl")
            code, out, err = self.scan(site, "-o", out_json, "--json", "--events", ev)
            self.assertEqual(code, 1, err)
            with open(out_json, encoding="utf-8") as f:
                raw = f.read()
            doc = json.loads(raw)
            fs = {(f["check"], f["path"]): f for f in doc["targets"][0]["findings"]}
            self.assertEqual(fs[("env", "/.env")]["severity"], "critical")
            self.assertIn(("git-head", "/.git/HEAD"), fs)
            self.assertIn(("git-config", "/.git/config"), fs)
            self.assertIn(("sql-dump", "/backup.sql"), fs)
            self.assertIn(("wp-config-backup", "/wp-config.php.swp"), fs)
            self.assertIn(("listing", "/wp-content/uploads/"), fs)
            self.assertIn(("xmlrpc", "/xmlrpc.php"), fs)
            self.assertIn(("rest-users", "/wp-json/wp/v2/users"), fs)
            self.assertIn(("author-enum", "/?author=1"), fs)
            self.assertIn(("wp-cron", "/wp-cron.php"), fs)
            self.assertIn(("server-header", "/"), fs)
            gens = [f for f in doc["targets"][0]["findings"] if f["check"] == "generator"]
            self.assertEqual(len(gens), 2)
            gen = [g for g in gens if g["component"]["slug"] == "wordpress"][0]
            self.assertEqual(gen["component"], {"type": "core", "slug": "wordpress", "version": "6.4.2",
                                                "source": "generator"})
            comp = fs[("components", "/wp-content/plugins/example-forms/readme.txt")]["component"]
            self.assertEqual((comp["slug"], comp["version"]), ("example-forms", "2.4.0"))
            self.assertIn(("components", "/wp-content/themes/example-theme/style.css"), fs)
            # Only planted things: no false positives from the 404s.
            self.assertNotIn("phpinfo", {c for c, _p in fs})
            self.assertTrue(fs[("env", "/.env")]["evidence"].startswith("sha256:"))
            self.assert_no_secret(raw)
            self.assert_no_secret(out + err)
            with open(ev, encoding="utf-8") as f:
                evs = [json.loads(l) for l in f]
            self.assertTrue(all(e["type"] == "exposure-finding" and e["client"] is None for e in evs))
            self.assertTrue(any(e["path"] == "/.env" for e in evs))
            self.assert_no_secret(json.dumps(evs))
            ua = {u for _m, _p, u in site.srv.seen}
            self.assertEqual(len(ua), 1)
            self.assertTrue(ua.pop().startswith("agentwall-exposure/"))
            self.assertEqual({m for m, _p, _u in site.srv.seen}, {"GET"})
            self.assertFalse(any("?" in p and not p.startswith(("/?author=1", "/?rest_route=")) for _m, p, _u in site.srv.seen))
        finally:
            site.close()

    def test_terminal_report_has_fixes_and_no_secrets(self):
        site = StubSite()
        try:
            code, out, err = self.scan(site)
            self.assertEqual(code, 1)
            self.assertIn("critical", out)
            self.assertIn("fix (nginx):", out)
            self.assertIn("DB_PASSWORD", out)        # the key name, not the value
            self.assert_no_secret(out + err)
        finally:
            site.close()

    def test_soft_404_site_gives_no_path_findings(self):
        site = StubSite(mode="soft", planted=False)
        try:
            code, out, _ = self.scan(site, "--json")
            doc = json.loads(out)
            checks = {f["check"] for f in doc["targets"][0]["findings"]}
            for c in ("env", "git-head", "sql-dump", "listing", "wp-cron", "archive", "phpinfo", "rest-users"):
                self.assertNotIn(c, checks)
            self.assertEqual(code, 0)
        finally:
            site.close()

    def test_soft_404_still_finds_real_files(self):
        site = StubSite(mode="soft", planted=True)
        try:
            _code, out, _ = self.scan(site, "--json")
            checks = {f["check"] for f in json.loads(out)["targets"][0]["findings"]}
            self.assertIn("env", checks)
            self.assertIn("sql-dump", checks)
            self.assertNotIn("phpinfo", checks)
        finally:
            site.close()

    def test_request_cap(self):
        site = StubSite()
        try:
            code, out, _ = self.scan(site, "--max-requests", "12", "--json")
            doc = json.loads(out)
            t = doc["targets"][0]
            self.assertTrue(t["cap_reached"])
            self.assertLessEqual(t["requests"], 12)
            self.assertLessEqual(len(site.srv.seen), 12)
        finally:
            site.close()

    def test_emit_rules(self):
        site = StubSite()
        try:
            d = os.path.join(self.dir, "rules")
            self.scan(site, "--emit-rules", d)
            names = sorted(os.listdir(d))
            self.assertEqual(names, ["exposure-apache.conf", "exposure-http.conf", "exposure-server.conf",
                                     "exposure-traefik-v2.yml", "exposure-traefik-v3.yml"])
            with open(os.path.join(d, "exposure-http.conf")) as f:
                text = f.read()
            self.assertIn("exposure-env", text)
            self.assertIn("\\.env", text)
            self.assertIn("exposure-listing", text)
        finally:
            site.close()

    def test_traps_flag_marks_decoys(self):
        site = StubSite()
        try:
            _c, out, _ = self.scan(site, "--json", "--traps", "--checks", "env")
            f = [x for x in json.loads(out)["targets"][0]["findings"] if x["path"] == "/.env"][0]
            self.assertEqual(f["severity"], "info")
            self.assertIn("decoy", f["note"])
        finally:
            site.close()


class Pacing(unittest.TestCase):
    def test_rate_spacing(self):
        site = StubSite()
        try:
            t = Target(site.url)
            t.resolve()
            clock = [0.0]
            slept = []

            def sleep(s):
                slept.append(s)
                clock[0] += s
            c = Client(t, rate=2.0, max_requests=5, clock=lambda: clock[0], sleep=sleep)
            for _ in range(4):
                c.get("/")
            self.assertEqual(c.started, [0.0, 0.5, 1.0, 1.5])
            c.get("/")
            from agentwall.exposure.client import CapReached
            with self.assertRaises(CapReached):
                c.get("/")
        finally:
            site.close()

    def test_body_cap(self):
        site = StubSite()
        try:
            t = Target(site.url)
            t.resolve()
            r = Client(t, rate=100, max_body=16).get("/")
            self.assertEqual(len(r.body), 16)
            self.assertTrue(r.truncated)
            self.assertEqual(r.length, len(HOME))
        finally:
            site.close()

    def test_targets(self):
        self.assertEqual(Target("www.example.com").url, "https://www.example.com")
        self.assertEqual(Target("http://127.0.0.1:8080/x").host_header, "127.0.0.1:8080")
        with self.assertRaises(ValueError):
            Target("ftp://www.example.com")
        with self.assertRaises(ValueError):
            Target("https://user:pw@www.example.com")
        self.assertTrue(ownership.is_lab_address("127.0.0.1"))
        self.assertTrue(ownership.is_lab_address("::ffff:10.0.0.1"))
        self.assertFalse(ownership.is_lab_address("203.0.113.10"))
        self.assertFalse(ownership.is_lab_address("2001:db8::1"))


class Shapes(unittest.TestCase):
    def test_shapes(self):
        self.assertEqual(scan.shape("/.env"), "dot")
        self.assertEqual(scan.shape("/.git/HEAD"), "dot")
        self.assertEqual(scan.shape("/info.php"), "php")
        self.assertEqual(scan.shape("/uploads/"), "dir")
        self.assertEqual(scan.shape("/backup.sql"), "plain")

    def test_failing_levels(self):
        res = [{"findings": [{"severity": "medium"}]}]
        self.assertFalse(report.failing(res, "high"))
        self.assertTrue(report.failing(res, "medium"))
        self.assertFalse(report.failing(res, "none"))


if __name__ == "__main__":
    unittest.main()
