# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Hidden clients, forged crawler names, mass scrapers and the bait sinkhole.

These close the gaps a week of real shop traffic showed: most requests
coming from a proxy address, AI crawlers missing from the signatures,
forged crawler names asking for secrets, scrapers that only ever reach the
'score' signal, and secret hunters whose 404s each boot the application.
"""

import contextlib
import io
import os
import re
import tempfile
import unittest

import helpers
from helpers import CHROME, ROOT, rec

from agentwall import behaviour, cli, report, signatures, verify
from agentwall.dconfig import Config
from agentwall.traps.routing import TrapRouting
from agentwall.traps.sinkhole import DEFAULT_PATTERNS, Sinkhole
from test_respond import service
from test_traps import get, read_events, start

CACHE = os.path.join(ROOT, "examples", "range-cache")
EXA = "Mozilla/5.0 (compatible; ExaSearchBot/1.0; +https://crawler.exa.ai/)"
GPTBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"
FORGED_GOOGLE = "Mozilla/5.0 (compatible; Google-Extended/1.0)"


def humans(n=10):
    out = []
    for i in range(n):
        out += helpers.human_records("198.51.100.%d" % (10 + i))
    return out


def classify(records):
    v = verify.Verifier(verify.RangeCache(CACHE), rdns=False, max_age_days=100000)
    return report.classify(records, signatures.Matcher(signatures.load()), v, behaviour.load_config())


class Internal(unittest.TestCase):
    def test_self_calls_do_not_count_as_hidden(self):
        recs = [rec("127.0.0.1", i, "/wp-cron.php?doing_wp_cron=1") for i in range(50)]
        recs += [rec("::1", i, "*", ua="Apache/2.4.62 (Debian) (internal dummy connection)") for i in range(50)]
        recs += humans()
        info = report.internal_summary(recs)
        self.assertEqual(info["self_requests"], 100)
        self.assertEqual(info["hidden_share"], 0.0)
        self.assertFalse(report.internal_warning(recs).startswith("BLIND"))

    def test_gateway_hiding_visitors_is_blind(self):
        recs = [rec("172.18.0.1", i, "/product/%d/" % i) for i in range(300)] + humans()
        info = report.internal_summary(recs)
        self.assertGreater(info["hidden_share"], 0.3)
        self.assertTrue(report.internal_warning(recs).startswith("BLIND: "))

    def test_max_internal_exit_code(self):
        log = "\n".join('172.18.0.1 - - [21/Dec/2026:10:00:%02d +0000] "GET /p/%d HTTP/1.1" 200 100 "-" "%s"'
                        % (i % 60, i, CHROME) for i in range(40))
        log += "\n" + '198.51.100.9 - - [21/Dec/2026:10:01:00 +0000] "GET / HTTP/1.1" 200 100 "-" "%s"\n' % CHROME
        d = tempfile.mkdtemp()
        path = os.path.join(d, "access.log")
        with open(path, "w", encoding="utf-8") as f:
            f.write(log)
        out = os.path.join(d, "r.json")
        base = ["detect", path, "--cache-dir", CACHE, "--max-age", "100000", "--json", "-o", out]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(base), cli.EXIT_OK)
            self.assertEqual(cli.main(base + ["--max-internal", "10"]), cli.EXIT_ALERT)
        self.assertIn("--max-internal", err.getvalue())


class Forged(unittest.TestCase):
    def test_unverifiable_crawler_asking_for_bait_is_spoofed(self):
        ip = "203.0.113.50"
        recs = [rec(ip, 0, "/", ua=EXA), rec(ip, 2, "/.env", status=404, ua=EXA)]
        cl = classify(recs)
        st, detail = cl.ver[(ip, "ExaSearchBot")]
        self.assertEqual(st, verify.SPOOFED)
        self.assertIn("bait path /.env", detail)
        self.assertIn("never asked for robots.txt", detail)
        self.assertEqual(cl.cats, ["spoofed", "spoofed"])

    def test_honest_crawler_without_bait_stays_unverifiable(self):
        ip = "203.0.113.51"
        cl = classify([rec(ip, 0, "/robots.txt", ua=EXA), rec(ip, 5, "/shop/", ua=EXA)])
        self.assertEqual(cl.ver[(ip, "ExaSearchBot")][0], verify.UNVERIFIABLE)
        self.assertEqual(cl.cats[1], "unverified-ai")

    def test_verified_crawler_is_never_forged(self):
        ip = "192.0.2.5"     # inside the example GPTBot range
        cl = classify([rec(ip, 0, "/.env", status=404, ua=GPTBOT)])
        self.assertEqual(cl.ver[(ip, "GPTBot")][0], verify.VERIFIED)

    def test_robots_token_as_user_agent(self):
        ip = "203.0.113.52"
        cl = classify([rec(ip, 0, "/", ua=FORGED_GOOGLE)])
        st, detail = cl.ver[(ip, "Google-Extended")]
        self.assertEqual(st, verify.SPOOFED)
        self.assertIn("robots.txt token only", detail)

    def test_respond_bans_on_one_forged_signal(self):
        svc = service()
        ip = "203.0.113.53"
        out = []
        for i, p in enumerate(("/", "/.git/config")):
            out += svc.process("log", rec(ip, i, p, status=404 if i else 200, ua=EXA))
        bans = [d for d in out if d.rule == "forged"]
        self.assertEqual(len(bans), 1)
        self.assertEqual(bans[0].outcome, "report-only")
        sig = [s for s in bans[0].signals if s["signal"] == "forged"][0]
        self.assertTrue(sig["high"])

    def test_robots_first_makes_forged_weak(self):
        svc = service()
        ip = "203.0.113.54"
        out = []
        for i, p in enumerate(("/robots.txt", "/", "/.git/config")):
            out += svc.process("log", rec(ip, i, p, ua=EXA))
        self.assertFalse(any(d.rule == "forged" and d.outcome == "report-only" for d in out))
        self.assertTrue(any(d.outcome == "insufficient-evidence" for d in out))


def scraper(ip, n, start=0.0, step=1.5, assets=0):
    out = [rec(ip, start + i * step, "/product/item-%d/" % i) for i in range(n)]
    out += [rec(ip, start + i * step + 0.5, "/wp-content/themes/x/style-%d.css" % i) for i in range(assets)]
    return sorted(out, key=lambda r: r.ts)


class Volume(unittest.TestCase):
    def run_records(self, recs):
        svc = service()
        out = []
        for r in recs:
            out += svc.process("log", r)
        return svc, out

    def test_mass_scraper_is_banned_on_volume_alone(self):
        svc, out = self.run_records(scraper("203.0.113.60", 400))
        vol = [d for d in out if d.rule in ("volume", "automation") and d.outcome == "report-only"]
        self.assertTrue(vol, [(d.rule, d.outcome, d.detail) for d in out][-5:])
        c = svc.engine.clients.get("203.0.113.60")
        self.assertIn("volume", c.signals)
        self.assertTrue(c.signals["volume"].high)

    def test_browser_with_assets_gets_no_volume(self):
        svc, out = self.run_records(scraper("203.0.113.61", 400, assets=200))
        c = svc.engine.clients.get("203.0.113.61")
        self.assertNotIn("volume", c.signals)

    def test_poller_of_few_urls_gets_no_volume(self):
        ip = "203.0.113.62"
        recs = [rec(ip, i * 2.0, "/wp-json/wc/store/v1/cart?i=%d" % (i % 20)) for i in range(400)]
        svc, out = self.run_records(recs)
        self.assertNotIn("volume", svc.engine.clients.get(ip).signals)

    def test_small_crawl_gets_no_volume(self):
        svc, out = self.run_records(scraper("203.0.113.63", 150))
        self.assertNotIn("volume", svc.engine.clients.get("203.0.113.63").signals)


class SinkholePatterns(unittest.TestCase):
    def setUp(self):
        self.s = Sinkhole()

    def test_bait_that_never_exists_is_sunk(self):
        for p in ("/.env.local", "/.env_backup", "/.git/index", "/.aws/credentials.bak", "/.DS_Store",
                  "/wp-config.php.bak", "/wp-config.php~", "/backup.sql", "/shop/db.sql.gz", "/site.tar.gz",
                  "/phpinfo.php", "/vendor/phpunit/src/Util/PHP/eval-stdin.php", "/actuator/env",
                  "/server-status", "/secrets.yml", "/.htpasswd"):
            self.assertTrue(self.s.match(p), p)

    def test_real_endpoints_are_never_sunk(self):
        for p in ("/", "/xmlrpc.php", "/wp-json/wp/v2/users", "/wp-config.php", "/wp-login.php",
                  "/.well-known/acme-challenge/abc", "/.well-known/security.txt", "/environment/",
                  "/shop/", "/wp-content/uploads/2026/12/photo.jpg", "/product/old-stock/", "/info/",
                  "/robots.txt", "/sitemap.xml"):
            self.assertFalse(self.s.match(p), p)

    def test_patterns_every_proxy_understands(self):
        for p in DEFAULT_PATTERNS:
            self.assertTrue(p.startswith("^") and p.endswith("$"), p)
            self.assertIsNone(re.search(r"\(\?[=!<]|\\[1-9]|`", p), p)
        with self.assertRaises(ValueError):
            Sinkhole([r"^/\.(?!well-known)$"])
        with self.assertRaises(ValueError):
            Sinkhole([r"/x"])

    def test_config(self):
        cfg = Config(text="[sinkhole]\nextra =\n    ^/old-admin/.*$\n")
        s = Sinkhole.from_config(cfg)
        self.assertTrue(s.match("/old-admin/x"))
        self.assertTrue(s.match("/.env.prod"))
        off = Sinkhole.from_config(Config(text="[sinkhole]\nenabled = no\n"))
        self.assertFalse(off.match("/.env.prod"))
        self.assertEqual(off.regex(), "")

    def test_routing_regex_covers_sinkhole(self):
        path = os.path.join(ROOT, "examples", "traps.ini")
        r = TrapRouting.from_config(path)
        rx = re.compile(r.regex())
        for p in ("/.env", "/backup.sql", "/wp-config.php.save"):
            self.assertTrue(rx.match(p), p)
        self.assertFalse(rx.match("/xmlrpc.php"))
        self.assertFalse(rx.match("/shop/"))


class SinkholeServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc, cls.path = start()

    @classmethod
    def tearDownClass(cls):
        cls.svc.stop()

    def test_cheap_404_and_trap_event(self):
        st, h, body = get(self.svc, "/.svn/wc.db", headers={"User-Agent": "scanner/1"})
        self.assertEqual(st, 404)
        self.assertEqual(h["Cache-Control"], "no-store")
        evs = [e for e in read_events(self.path) if e.get("path") == "/.svn/wc.db"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["type"], "trap")
        self.assertEqual(evs[0]["trap"], "sinkhole")

    def test_unknown_path_logs_nothing(self):
        st, _, _ = get(self.svc, "/nothing-here")
        self.assertEqual(st, 404)
        self.assertFalse([e for e in read_events(self.path) if e.get("path") == "/nothing-here"])


if __name__ == "__main__":
    unittest.main()
