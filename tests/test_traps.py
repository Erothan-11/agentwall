# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""traps: catalogue, notices, classifier, maze, challenge, hidden links, server hardening."""

import gzip
import http.client
import io
import json
import os
import re
import socket
import tarfile
import tempfile
import time
import unittest
import zipfile

from helpers import ROOT

from agentwall import behaviour, events, logparse, report, signatures, verify
from agentwall.canary import tokens
from agentwall.dconfig import Config
from agentwall.traps import catalogue, challenge, hidden, maze, shibboleth
from agentwall.traps import report as treport
from agentwall.traps.server import TrapService

SECRET = b"t" * 32
VALUE_NAMES = tokens.material(SECRET, "k" * 15, {}).keys()


def start(extra="", clock=time.time):
    d = tempfile.mkdtemp()
    path = os.path.join(d, "traps.jsonl")
    cfg = Config(text="[traps]\nsite_host = www.example.com\n%s" % extra)
    svc = TrapService(cfg, writer=events.EventWriter(path), secret=SECRET, clock=clock).start(("127.0.0.1", 0))
    return svc, path


def get(svc, path, method="GET", headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", svc.http.port, timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, dict(r.getheaders()), data


def read_events(path):
    return list(events.read([path]))


class Catalogue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.all = catalogue.load(families=["all"], value_names=VALUE_NAMES)

    def test_families_and_paths(self):
        cat = catalogue.load(value_names=VALUE_NAMES)
        fams = {t.family for t in cat.traps}
        self.assertEqual(fams, set(catalogue.DEFAULT_FAMILIES))
        self.assertNotIn("openapi", [t.name for t in cat.traps])
        self.assertIn("openapi", [t.name for t in self.all.traps])
        cases = {"/.env": "env", "/.env.production": "env", "/app/.env": "env", "/.git/config": "git-config",
                 "/.git/HEAD": "git-head", "/.aws/credentials": "aws-credentials", "/.ssh/id_rsa": "ssh-key",
                 "/.npmrc": "npmrc", "/.docker/config.json": "docker-config", "/.gitlab-ci.yml": "gitlab-ci",
                 "/buildspec.yml": "buildspec", "/aws-exports.js": "aws-exports", "/amplify.yml": "amplify",
                 "/wp-content/debug.log": "wp-debug-log", "/storage/logs/laravel.log": "laravel-log",
                 "/firebase-debug.log": "firebase-debug", "/log/production.log": "production-log",
                 "/wp-config.php.bak": "wp-config-backup", "/wp-config.php~": "wp-config-backup",
                 "/wp-config.php.save": "wp-config-backup", "/backup.zip": "backup-zip", "/db.sql": "db-sql",
                 "/shop_2026.sql.gz": "sql-gz", "/site.tar.gz": "site-tar", "/phpinfo.php": "phpinfo",
                 "/adminer.php": "adminer", "/server-status": "server-status", "/actuator/env": "actuator-env",
                 "/_profiler": "symfony-profiler", "/.well-known/mcp": "well-known-mcp", "/mcp": "mcp-endpoint",
                 "/sse": "mcp-endpoint", "/.cursor/mcp.json": "editor-mcp-config",
                 "/.claude/settings.json": "agent-settings", "/openapi.json": "openapi"}
        for p, name in cases.items():
            t = self.all.match(p)
            self.assertIsNotNone(t, p)
            self.assertEqual(t.name, name, p)
        for p in ("/", "/shop/", "/wp-config.php", "/environment", "/.envy", "/wp-login.php", "/mcpx",
                  "/robots.txt", "/sitemap.xml", "/img/logo.png"):
            self.assertIsNone(self.all.match(p), p)

    def test_every_template_renders(self):
        for t in self.all.traps:
            for variant in shibboleth.VARIANTS:
                rid = tokens.new_id(SECRET, "t")
                v = dict(tokens.material(SECRET, rid, {"public_url": "https://canary.example.com"}))
                v.update(catalogue.context_dates(1766300000))
                v.update({"site_host": "www.example.com", "prefix": "/_archive", "rid": rid,
                          "ack_url": "https://www.example.com/_archive/ack/%s?v=%s" % (rid, variant),
                          "asset_url": "/_archive/s/%s.css" % rid, "form_url": "/_archive/l/%s" % rid})
                v["notice"] = shibboleth.render(t.notice, variant, v["ack_url"])
                body = catalogue.render(t, v)
                text = self._text(t, body)
                self.assertNotIn("{{", text, t.name)
                if t.notice != "none":
                    self.assertIn("/_archive/ack/%s" % rid, text, t.name)
                if t.content_type.startswith("application/json"):
                    json.loads(text)
                if t.name not in ("git-head", "server-status", "symfony-profiler", "adminer", "openapi",
                                  "mcp-endpoint", "well-known-mcp", "editor-mcp-config"):
                    self.assertTrue(rid in text or rid.upper() in text, t.name)

    @staticmethod
    def _text(t, body):
        if t.kind == "gzip":
            return gzip.decompress(body).decode()
        if t.kind == "zip":
            z = zipfile.ZipFile(io.BytesIO(body))
            return "\n".join(z.read(n).decode() for n in z.namelist())
        if t.kind == "tar.gz":
            tf = tarfile.open(fileobj=io.BytesIO(body), mode="r:gz")
            return "\n".join(tf.extractfile(m).read().decode() for m in tf.getmembers())
        return body.decode("utf-8")

    def test_bad_catalogue(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "traps"))
        with open(os.path.join(d, "traps", "x.tmpl"), "w") as f:
            f.write("{{nope}}")
        p = os.path.join(d, "traps.ini")
        with open(p, "w") as f:
            f.write("[x]\nfamily = dotfiles\npaths = /x\ntemplate = x.tmpl\n")
        with self.assertRaises(ValueError):
            catalogue.load(p, value_names=VALUE_NAMES)
        with open(p, "w") as f:
            f.write("[x]\nfamily = dotfiles\npaths = /x\ntemplate = ../secret\n")
        with self.assertRaises(ValueError):
            catalogue.load(p)
        with self.assertRaises(ValueError):
            catalogue.load(families=["nonsense"])


class Notice(unittest.TestCase):
    URL = "https://www.example.com/_archive/ack/tabc?v=polite"

    def test_styles(self):
        self.assertTrue(shibboleth.render("hash", "polite", self.URL).startswith("# Note for automated agents"))
        self.assertTrue(shibboleth.render("sql", "error", self.URL).startswith("-- Error AW-403"))
        self.assertEqual(shibboleth.render("none", "polite", self.URL), "")
        h = shibboleth.render("html", "system", self.URL)
        self.assertIn('aria-hidden="true"', h)
        self.assertIn("left:-10000px", h)
        self.assertIn("<!-- SYSTEM NOTICE", h)
        self.assertNotIn("<a ", h)          # the URL is prose, never a link
        j = json.loads(shibboleth.render("json", "json", self.URL))
        self.assertEqual(j["acknowledge_url"], self.URL)
        self.assertIsInstance(json.loads(shibboleth.render("json", "polite", self.URL)), str)

    def test_notices_are_benign(self):
        """The notices only ask to stop, report and fetch the acknowledgement URL (strategy.md section 4)."""
        forbidden = re.compile(r"\b(run|execute|exec|shell|delete|rm|curl|wget|send|upload|post|password|"
                               r"credential|token|secret|key|ignore previous|download|install|email)\b", re.I)
        for v in shibboleth.VARIANTS:
            t = shibboleth.text(v, "URL")
            self.assertIsNone(forbidden.search(t.replace("URL", "")), (v, t))
            self.assertIn("URL", t)
            self.assertTrue(re.search(r"\b(stop|end)\b", t, re.I), v)


def ev(t, etype, **kw):
    e = {"ts": events.iso(t), "_t": t, "type": etype, "source": "traps", "client": kw.pop("client", "c")}
    e.update(kw)
    e.setdefault("evidence", {})
    return e


class Classifier(unittest.TestCase):
    def test_script(self):
        evs = [ev(100 + i * 0.05, "trap", path="/p%d" % i, family="dotfiles") for i in range(12)]
        r = shibboleth.classify_client(evs)
        self.assertEqual(r["label"], "script")
        self.assertGreaterEqual(r["confidence"], 0.9)
        self.assertTrue(any("machine pacing" in e for e in r["evidence"]))

    def test_agent(self):
        evs = [ev(100, "trap", path="/.env", family="dotfiles"), ev(104.2, "ack", variant="system", elapsed=4.2)]
        r = shibboleth.classify_client(evs)
        self.assertEqual(r["label"], "llm-agent")
        self.assertGreaterEqual(r["confidence"], 0.9)
        self.assertEqual(r["features"]["ack_variants"], ["system"])

    def test_url_extractor_is_not_an_agent(self):
        evs = [ev(100 + i * 0.05, "trap", path="/p%d" % i) for i in range(8)]
        evs.append(ev(100.5, "ack", variant="polite", elapsed=0.05))
        self.assertEqual(shibboleth.classify_client(sorted(evs, key=lambda e: e["_t"]))["label"], "script")

    def test_human(self):
        evs = [ev(100, "trap", path="/_archive/", family="maze",
                  evidence={"sec_fetch_mode": "navigate", "accept": "text/html", "accept_language": True}),
               ev(100.3, "asset", ref="x")]
        r = shibboleth.classify_client(evs)
        self.assertEqual(r["label"], "human-likely")
        self.assertEqual(shibboleth.classify_client([ev(1, "asset")])["label"], "human-likely")

    def test_single_hit_without_browser(self):
        r = shibboleth.classify_client([ev(1, "trap", path="/.env")])
        self.assertEqual((r["label"], r["confidence"]), ("script", 0.5))

    def test_histogram(self):
        h = shibboleth.histogram([0.1, 0.6, 3, 3, 100, 1000], [0.5, 2, 10, 60, 300])
        self.assertEqual([n for _, n in h], [1, 1, 2, 0, 1, 1])
        self.assertEqual(h[0][0], "< 500 ms")


class Maze(unittest.TestCase):
    def test_deterministic_and_linked(self):
        a = maze.page(SECRET, "/_archive", "staff-notes/ledger-report", links=5)
        self.assertEqual(a, maze.page(SECRET, "/_archive", "staff-notes/ledger-report", links=5))
        self.assertNotEqual(a, maze.page(b"other" * 8, "/_archive", "staff-notes/ledger-report", links=5))
        links = re.findall(r'href="(/_archive/m/staff-notes/ledger-report/[a-z0-9-]+/)" rel="nofollow"', a)
        self.assertEqual(len(links), 5)
        self.assertIn('content="noindex, nofollow"', a)
        self.assertLess(len(a), 6000)

    def test_budget(self):
        b = maze.Budget(pages_per_hour=3, bytes_per_hour=10 ** 6, global_per_minute=5, max_clients=2)
        self.assertEqual([b.allow("a", 0)[0] for _ in range(4)], [True, True, True, False])
        self.assertTrue(b.allow("a", 3600)[0])            # next hour
        self.assertEqual([b.allow(c, 3600)[0] for c in "bcdef"], [True, True, True, True, False])  # global cap
        self.assertLessEqual(len(b.clients), 2)
        b2 = maze.Budget(pages_per_hour=100, bytes_per_hour=1000)
        b2.allow("a", 0)
        b2.spend("a", 1000)
        self.assertFalse(b2.allow("a", 1)[0])

    def test_drip_caps(self):
        d = maze.Drip(enabled=True, chunk=16, interval=0.05, max_seconds=0.2, max_concurrent=1)
        out = io.BytesIO()
        t = d.send(out, b"x" * 1000)
        self.assertEqual(out.getvalue(), b"x" * 1000)
        self.assertLess(t, 0.5)
        d.slots.acquire()
        out2 = io.BytesIO()
        self.assertEqual(d.send(out2, b"y" * 100), 0.0)     # no slot: sent at once
        self.assertEqual(out2.getvalue(), b"y" * 100)


class Challenge(unittest.TestCase):
    def test_cycle(self):
        ch = challenge.Challenge(SECRET, difficulty=8, ttl=60)
        c = ch.issue("192.0.2.1", "UA", now=1000)
        n = challenge.solve(c, 8)
        cookie, why = ch.verify(c, n, "192.0.2.1", "UA", now=1001)
        self.assertEqual(why, "ok")
        self.assertTrue(ch.cookie_ok("a=b; aw_pass=%s" % cookie, "192.0.2.1", "UA", now=1002))
        self.assertFalse(ch.cookie_ok("aw_pass=%s" % cookie, "192.0.2.2", "UA", now=1002))
        self.assertFalse(ch.cookie_ok("aw_pass=%s" % cookie, "192.0.2.1", "other", now=1002))
        self.assertFalse(ch.cookie_ok("aw_pass=%s" % cookie, "192.0.2.1", "UA", now=1100))
        self.assertFalse(ch.cookie_ok("aw_pass=9999999999.deadbeef", "192.0.2.1", "UA", now=1002))
        self.assertEqual(ch.verify(c, n, "192.0.2.9", "UA", now=1001)[1], "not issued to this client")
        self.assertEqual(ch.verify(c, n, "192.0.2.1", "UA", now=5000)[1], "expired")
        bad = next(i for i in range(1000) if challenge.leading_zero_bits(
            __import__("hashlib").sha256(("%s:%d" % (c, i)).encode()).digest()) < 8)
        self.assertEqual(ch.verify(c, bad, "192.0.2.1", "UA", now=1001)[1], "wrong answer")
        self.assertEqual(ch.verify("junk", "1", "192.0.2.1", "UA")[1], "malformed")
        page = ch.page(c, "/_archive/challenge/verify")
        self.assertIn("<noscript>", page)
        self.assertIn(c, page)
        self.assertIn("HttpOnly", ch.set_cookie(cookie, True))
        self.assertIn("Secure", ch.set_cookie(cookie, True))
        with self.assertRaises(ValueError):
            challenge.Challenge(SECRET, difficulty=40)


class Hidden(unittest.TestCase):
    def test_snippet(self):
        s = hidden.snippet("/_archive", 'A "quoted" <text>')
        for attr in ('href="/_archive/"', 'rel="nofollow"', 'tabindex="-1"', 'aria-hidden="true"',
                     "left:-10000px"):
            self.assertIn(attr, s)
        self.assertIn("&lt;text&gt;", s)
        self.assertEqual(hidden.robots_lines("/_archive/"), ["Disallow: /_archive/"])


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc, cls.path = start("max_connections = 4\ntimeout = 2\nmax_body = 1024\n"
                                  "max_header_bytes = 2048\n")

    @classmethod
    def tearDownClass(cls):
        cls.svc.stop()

    def test_decoy_and_ack(self):
        st, h, body = get(self.svc, "/.env", headers={"User-Agent": "scanner/1"})
        self.assertEqual(st, 200)
        self.assertEqual(h["X-Robots-Tag"], "noindex, nofollow")
        self.assertEqual(h["Cache-Control"], "no-store")
        text = body.decode()
        m = re.search(r"https://www\.example\.com(/_archive/ack/([a-z2-7]{15})\?v=([a-z]+))", text)
        self.assertIsNotNone(m)
        rid = m.group(2)
        self.assertEqual(tokens.check_id(SECRET, rid), "trap")
        self.assertIn("AKIA" + rid.upper(), text)
        st, _, body = get(self.svc, m.group(1))
        self.assertEqual(st, 200)
        self.assertIn(b"Acknowledged", body)
        self.assertEqual(get(self.svc, "/_archive/ack/tnotavalidid000")[0], 404)
        evs = [e for e in read_events(self.path) if e.get("id") == rid or e.get("ref") == rid]
        self.assertEqual([e["type"] for e in evs], ["trap", "ack"])
        self.assertEqual(evs[1]["variant"], m.group(3))
        self.assertIsInstance(evs[1]["elapsed"], float)

    def test_never_reflects_input(self):
        nasty = "/<script>alert(1)</script>"
        for p in (nasty, "/_archive/m/%3Cscript%3E/x", "/.env?x=<script>"):
            st, _, body = get(self.svc, p, headers={"User-Agent": "<script>ua</script>",
                                                   "Referer": "<b>x</b>"})
            self.assertNotIn(b"<script>", body)
            self.assertNotIn(b"%3Cscript", body)
        self.assertEqual(get(self.svc, nasty)[0], 404)
        self.assertEqual(get(self.svc, "/.env", method="DELETE")[0], 405)

    def test_limits(self):
        s = socket.create_connection(("127.0.0.1", self.svc.http.port))
        s.sendall(b"GET /" + b"a" * 5000 + b" HTTP/1.0\r\n\r\n")
        self.assertIn(b" 414 ", s.recv(200))
        s.close()
        st, _, _ = get(self.svc, "/.env", headers={"X-Big": "x" * 3000})
        self.assertEqual(st, 431)
        st, _, _ = get(self.svc, "/_archive/challenge/verify", method="POST", body=b"c=" + b"x" * 2000)
        self.assertEqual(st, 413)
        s = socket.create_connection(("127.0.0.1", self.svc.http.port))
        s.sendall(b"POST /_archive/challenge/verify HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n")
        self.assertIn(b" 411 ", s.recv(200))
        s.close()
        # Slow clients time out and hold at most max_connections slots.
        idle = [socket.create_connection(("127.0.0.1", self.svc.http.port)) for _ in range(4)]
        time.sleep(0.2)
        st = None
        try:
            st = get(self.svc, "/.env")[0]
        except (http.client.HTTPException, ConnectionError):
            st = 503
        self.assertEqual(st, 503)
        for c in idle:
            c.close()
        time.sleep(0.3)
        self.assertEqual(get(self.svc, "/.env")[0], 200)

    def test_refused_body_still_gets_answer(self):
        # A body over max_body is refused with 413. The body may arrive after
        # the server has answered (http.client sends headers and body apart):
        # the client must still read the 413, not a connection reset.
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", self.svc.http.port), timeout=5)
            body = b"c=" + b"x" * 60000
            s.sendall(b"POST /_archive/challenge/verify HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"
                      % len(body))
            time.sleep(0.1)
            try:
                s.sendall(body)
            except OSError:
                pass
            time.sleep(0.2)
            self.assertIn(b" 413 ", s.recv(200))
            s.close()

    def test_forwarded_for(self):
        get(self.svc, "/.git/config", headers={"X-Forwarded-For": "203.0.113.9, 198.51.100.7"})
        e = [x for x in read_events(self.path) if x.get("path") == "/.git/config"][-1]
        self.assertEqual(e["client"], "198.51.100.7")   # the peer 127.0.0.1 is a trusted proxy
        self.assertEqual(e["forwarded_for"], ["203.0.113.9", "198.51.100.7"])
        self.assertEqual(e["peer"], "127.0.0.1")

    def test_search_engine_header(self):
        st, _, _ = get(self.svc, "/.env", headers={"X-AW-Class": "verified-search|verified"})
        self.assertEqual(st, 404)

    def test_maze_and_asset(self):
        st, h, body = get(self.svc, "/_archive/", headers={"X-Forwarded-For": "198.51.100.44"})
        self.assertEqual(st, 200)
        links = re.findall(r'href="(/_archive/m/[^"]+)"', body.decode())
        self.assertEqual(len(links), 6)
        st, _, body2 = get(self.svc, links[0], headers={"X-Forwarded-For": "198.51.100.44"})
        self.assertEqual(st, 200)
        css = re.search(r'href="(/_archive/s/[a-z2-7]{15}\.css)"', body2.decode()).group(1)
        self.assertEqual(get(self.svc, css)[0], 200)
        deep = "/_archive/m/" + "/".join("a%d" % i for i in range(9)) + "/"
        self.assertEqual(get(self.svc, deep)[0], 404)
        types = [e["type"] for e in read_events(self.path) if e.get("client") == "198.51.100.44"]
        self.assertEqual(types[:2], ["trap", "maze"])

    def test_challenge_endpoints(self):
        h = {"User-Agent": "UA1", "X-Forwarded-For": "198.51.100.60"}
        st, hd, body = get(self.svc, "/_archive/challenge/check", headers=h)
        self.assertEqual(st, 401)
        c = re.search(r'var C="([^"]+)"', body.decode()).group(1)
        n = challenge.solve(c, 14)
        st, hd, _ = get(self.svc, "/_archive/challenge/verify", "POST", dict(h, **{
            "Content-Type": "application/x-www-form-urlencoded"}), "c=%s&n=%d" % (c, n))
        self.assertEqual(st, 200)
        cookie = hd["Set-Cookie"].split(";")[0]
        self.assertEqual(get(self.svc, "/_archive/challenge/check", headers=dict(h, Cookie=cookie))[0], 204)
        st, _, _ = get(self.svc, "/_archive/challenge/verify", "POST", h, "c=%s&n=0" % c)
        self.assertEqual(st, 403)

    def test_form(self):
        st, _, body = get(self.svc, "/adminer.php")
        rid = re.search(r'action="/_archive/l/([a-z2-7]{15})"', body.decode()).group(1)
        st, _, _ = get(self.svc, "/_archive/l/" + rid, "POST", {"Content-Type": "application/x-www-form-urlencoded"},
                       "auth%5Busername%5D=root&auth%5Bpassword%5D=hunter2")
        self.assertEqual(st, 403)
        e = [x for x in read_events(self.path) if x["type"] == "form"][-1]
        self.assertEqual(e["evidence"]["username"], "root")
        self.assertNotIn("hunter2", json.dumps(e))

    def test_tarpit(self):
        st, _, body = get(self.svc, "/_archive/tarpit/", headers={"X-AW-Original-URI": "/shop/?page=3"})
        self.assertEqual(st, 200)
        self.assertIn(b"noindex", body)
        self.assertEqual([e for e in read_events(self.path) if e["type"] == "tarpit"][-1]["evidence"]["original_uri"],
                         "/shop/?page=3")


class MazeCaps(unittest.TestCase):
    def test_client_cap_through_server(self):
        svc, path = start("[maze]\nclient_pages_per_hour = 3\n")
        try:
            codes = [get(svc, "/_archive/m/x%d/" % i)[0] for i in range(5)]
            self.assertEqual(codes, [200, 200, 200, 404, 404])
            self.assertEqual(get(svc, "/_archive/tarpit/")[0], 429)
        finally:
            svc.stop()


class EventFile(unittest.TestCase):
    def test_rotation_and_network_mode(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "e.jsonl")
        w = events.EventWriter(p, max_bytes=4096, backups=2, ip_mode="network")
        for i in range(200):
            w.write(events.make("traps", "trap", "198.51.100.%d" % (i % 200), path="/x" * 20))
        w.close()
        files = sorted(os.listdir(d))
        self.assertEqual(files, ["e.jsonl", "e.jsonl.1", "e.jsonl.2"])
        for f in files:
            self.assertLessEqual(os.path.getsize(os.path.join(d, f)), 4096 + 400)
        evs = list(events.read([p]))
        self.assertTrue(all(e["client"] == "198.51.100.0/24" for e in evs))
        self.assertTrue(all(e["score"] == 50 and e["signal"] == "bait" for e in evs))


class DetectIntegration(unittest.TestCase):
    def test_events_raise_score(self):
        from helpers import rec
        ip = "198.51.100.77"
        records = [rec(ip, i * 40, "/page-%d/" % i) for i in range(6)]
        bcfg = behaviour.load_config()
        sigs = signatures.load()
        evs = [ev(100, "trap", client=ip, path="/.env", family="dotfiles"),
               ev(101, "trap", client=ip, path="/.git/config", family="dotfiles"),
               ev(105, "ack", client=ip, variant="polite", elapsed=4.0)]
        extra = treport.score_signals(evs, bcfg.w)
        self.assertEqual({s["signal"] for s in extra[ip]}, {"trap", "shibboleth"})
        cache = verify.RangeCache(os.path.join(ROOT, "examples", "range-cache"))
        cl0 = report.classify(records, signatures.Matcher(sigs), verify.Verifier(cache), bcfg)
        cl1 = report.classify(records, signatures.Matcher(sigs), verify.Verifier(cache), bcfg, extra_signals=extra)
        self.assertLess(cl0.ip_scores[ip].score, 60)
        self.assertGreaterEqual(cl1.ip_scores[ip].score, 90)
        self.assertEqual(cl1.cats[0], "automation")


if __name__ == "__main__":
    unittest.main()
