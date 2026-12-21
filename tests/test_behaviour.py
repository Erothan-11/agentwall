# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
import unittest

from helpers import human_records, rec, scraper_records

from agentwall import behaviour


class Scoring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = behaviour.load_config()

    def signals(self, score):
        return {r["signal"] for r in score.reasons}

    def test_human_session_scores_low(self):
        sc = behaviour.score_client(human_records(), self.cfg)
        self.assertTrue(sc.scored)
        self.assertLess(sc.score, 20, sc.reasons)

    def test_scraper_scores_high(self):
        sc = behaviour.score_client(scraper_records(), self.cfg)
        self.assertGreaterEqual(sc.score, self.cfg.high_score, sc.reasons)
        self.assertTrue({"no_assets", "sequential", "no_referer", "rate"} <= self.signals(sc))
        self.assertIn("/shop/?page=N from 1 to 80", sc.reason_text())

    def test_too_few_requests(self):
        sc = behaviour.score_client(scraper_records()[:3], self.cfg)
        self.assertFalse(sc.scored)
        self.assertEqual(sc.score, 0)

    def test_bait_and_night_pacing(self):
        old = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"
        paths = ["/", "/.env", "/about/", "/.git/config", "/contact/", "/wp-json/wp/v2/users"] * 4
        recs = [rec("203.0.113.99", -8 * 3600 + i * 60 + (i % 3), p, status=404 if "." in p or "wp-json" in p else 200, ua=old)
                for i, p in enumerate(paths)]
        sc = behaviour.score_client(recs, self.cfg)
        self.assertTrue({"bait", "pacing", "night", "ua_anomaly"} <= self.signals(sc), sc.reasons)
        self.assertGreaterEqual(sc.score, self.cfg.high_score)

    def test_ua_rotation_and_empty_ua(self):
        uas = ["Mozilla/5.0 Chrome/%d.0.0.0 Safari/537.36" % v for v in range(124, 134)]
        recs = [rec("203.0.113.5", i * 7.3, "/p/%d" % (i * 13), ua=uas[i % len(uas)]) for i in range(20)]
        self.assertIn("ua_rotation", self.signals(behaviour.score_client(recs, self.cfg)))
        recs = [rec("203.0.113.6", i * 7.3, "/p/%d" % (i * 13), ua="") for i in range(20)]
        self.assertIn("ua_anomaly", self.signals(behaviour.score_client(recs, self.cfg)))

    def test_weights_are_tunable(self):
        cfg = behaviour.load_config()
        cfg.w = dict(cfg.w, no_assets=0, sequential=0, no_referer=0, rate=0, burst=0, distinct_paths=0)
        self.assertLess(behaviour.score_client(scraper_records(), cfg).score, 10)

    def test_group_mode_skips_per_address_signals(self):
        recs = []
        for i in range(10):
            ua = "Mozilla/5.0 Chrome/%d.0.0.0" % (120 + i)
            recs += [rec("2001:db8:bad:1::%d" % i, i * 30 + k * 5.0, "/?p=%d" % (100 + i * 4 + k), ua=ua) for k in range(4)]
        sc = behaviour.score_client(recs, self.cfg, group=True)
        self.assertNotIn("ua_rotation", self.signals(sc))
        self.assertIn("sequential", self.signals(sc))


class Helpers(unittest.TestCase):
    def test_network_key(self):
        self.assertEqual(behaviour.network_key("203.0.113.77"), "203.0.113.0/24")
        self.assertEqual(behaviour.network_key("2001:db8:bad:1::10"), "2001:db8:bad::/48")
        self.assertIsNone(behaviour.network_key("example.com"))

    def test_assets(self):
        cfg = behaviour.load_config()
        self.assertTrue(behaviour.is_asset("/wp-content/themes/x/style.css?ver=6.7", cfg))
        self.assertTrue(behaviour.is_asset("/img/a.JPG", cfg))
        self.assertFalse(behaviour.is_asset("/product/a.b/", cfg))
        self.assertFalse(behaviour.is_asset("/index.php?x=a.css", cfg))

    def test_sequential(self):
        run, where = behaviour._sequential(["/shop/page/%d/" % n for n in (2, 3, 4, 5, 9)] + ["/about/"])
        self.assertEqual(run, 4)
        self.assertEqual(where, ("/shop/page/N/", 2, 9))


if __name__ == "__main__":
    unittest.main()
