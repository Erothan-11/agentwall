# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Authenticated clients and internal addresses.

A client that gets a success on a login-only path (wp-admin, the WooCommerce
REST API, users/me) is staff, a POS or the shop app: it is not scored and
never banned, whatever its address. Internal addresses (a proxy or Docker
gateway standing in for many visitors) are neither verified nor scored.
"""

import os
import unittest

import helpers
from helpers import ROOT, T0, rec

from agentwall import behaviour, report, signatures, verify
from test_respond import Quiet, canary_event, service, trap_event

CACHE = os.path.join(ROOT, "examples", "range-cache")
APP_UA = "WooCommerce/20.4 (Android 15)"
HOUR = 3600


def pos_records(ip="198.51.100.60", start=0, n=200, step=2):
    """A POS walking orders through the REST API, logged in."""
    out = [rec(ip, start, "/wp-json/wp/v2/users/me?context=edit", ua=APP_UA)]
    for i in range(n):
        out.append(rec(ip, start + 1 + i * step, "/wp-json/wc/v3/orders?page=%d&per_page=50" % (i + 1), ua=APP_UA))
    return out


def classify(records):
    cache = verify.RangeCache(CACHE)
    v = verify.Verifier(cache, rdns=False, max_age_days=100000)
    return report.classify(records, signatures.Matcher(signatures.load()), v, behaviour.load_config())


class Proof(unittest.TestCase):
    def setUp(self):
        self.cfg = behaviour.load_config()

    def test_paths_that_prove_credentials(self):
        ok = ["/wp-json/wc/v3/orders?page=2", "/wp-json/wc/v3/orders/123/", "/wp-json/wc/v3/orders/12/notes",
              "/wp-json/wc/v3/system_status/", "/wp-json/wc/v3/reports/orders/totals/",
              "/wp-admin/edit.php?post_type=shop_order",
              "/wp-json/wp/v2/users/me?context=edit", "/wp-admin/", "/wp-json/wc-analytics/reports"]
        for p in ok:
            self.assertTrue(behaviour.auth_proof(rec("198.51.100.1", 0, p), self.cfg), p)
            self.assertTrue(behaviour.auth_proof(rec("198.51.100.1", 0, p, status=304), self.cfg), p)

    def test_failures_and_public_paths_prove_nothing(self):
        cfg = self.cfg
        self.assertFalse(behaviour.auth_proof(rec("x", 0, "/wp-json/wc/v3/orders", status=401), cfg))
        self.assertFalse(behaviour.auth_proof(rec("x", 0, "/wp-admin/edit.php", status=302), cfg))
        for p in ("/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php", "/wp-admin/install.php",
                  "/wp-admin/maint/repair.php", "/wp-admin/css/login.min.css",
                  "/wp-json/wc/store/v1/cart", "/wp-json/wp/v2/users", "/shop/",
                  # public WooCommerce routes scanners were seen getting a 200 from
                  "/wp-json/wc/v3", "/wp-json/wc/v3/", "/wp-json/wc/v2", "/wp-json/wc/v3/orders/statuses",
                  "/wp-json/wc/v3/products", "/wp-json/wc/v3/products/12", "/wp-json/wcpos/v1"):
            self.assertFalse(behaviour.auth_proof(rec("x", 0, p), cfg), p)

    def test_users_me_is_bait_only_when_refused(self):
        cfg = self.cfg
        self.assertFalse(behaviour.is_bait(rec("x", 0, "/wp-json/wp/v2/users/me"), cfg))
        self.assertTrue(behaviour.is_bait(rec("x", 0, "/wp-json/wp/v2/users/me", status=401), cfg))
        self.assertTrue(behaviour.is_bait(rec("x", 0, "/wp-json/wp/v2/users"), cfg))
        self.assertTrue(behaviour.is_bait(rec("x", 0, "/.env", status=404), cfg))

    def test_coverage_window(self):
        cfg = self.cfg
        recs = [rec("x", -30 * HOUR, "/shop/"), rec("x", -2 * HOUR, "/shop/"),
                rec("x", 0, "/wp-json/wc/v3/orders"),
                rec("x", 23 * HOUR, "/shop/"), rec("x", 25 * HOUR, "/shop/")]
        self.assertEqual(behaviour.auth_coverage(recs, cfg), [False, True, True, True, False])


class Detect(unittest.TestCase):
    def test_pos_is_not_flagged_but_listed(self):
        recs = pos_records()
        cl = classify(recs)
        self.assertNotIn("198.51.100.60", cl.ip_scores)
        self.assertEqual(set(cl.cats), {"human"})
        self.assertIn("198.51.100.60", cl.auth)

    def test_scanner_with_failed_logins_still_flagged(self):
        ip = "203.0.113.70"
        recs = [rec(ip, i, p, status=401) for i, p in enumerate(
            ["/wp-json/wp/v2/users/me", "/wp-json/wc/v3/orders", "/.env", "/.git/config"] * 5)]
        cl = classify(recs)
        self.assertGreaterEqual(cl.ip_scores[ip].score, 60)
        self.assertIn("automation", cl.cats)

    def test_address_reused_later_is_not_exempt(self):
        # The shop's old address goes to someone else two days later.
        ip = "198.51.100.61"
        recs = pos_records(ip, n=20) + helpers.scraper_records(ip)
        recs = recs[:21] + [rec(r.ip, 48 * HOUR + i, r.path, ua=r.ua) for i, r in enumerate(recs[21:])]
        cl = classify(recs)
        self.assertGreaterEqual(cl.ip_scores[ip].score, 60)

    def test_report_section(self):
        import io
        from agentwall.logparse import ParseStats as Stats
        cache = verify.RangeCache(CACHE)
        v = verify.Verifier(cache, rdns=False, max_age_days=100000)
        res = report.analyse(pos_records(), Stats(), signatures.Matcher(signatures.load()), v,
                             behaviour.load_config())
        self.assertEqual(res["high_score_clients"], [])
        self.assertEqual(res["authenticated_clients"][0]["ip"], "198.51.100.60")
        out = io.StringIO()
        report.C.disable()
        report.render_terminal(res, out)
        self.assertIn("Authenticated clients", out.getvalue())


class Internal(unittest.TestCase):
    def test_gateway_claiming_a_bot_is_unverifiable(self):
        cache = verify.RangeCache(CACHE)
        v = verify.Verifier(cache, rdns=False, max_age_days=100000)
        sig = [s for s in signatures.load() if s.name == "Googlebot"][0]
        for ip in ("172.18.0.1", "10.1.2.3", "fd00::1"):
            st, detail = v.verify([(ip, sig)])[(ip, "Googlebot")]
            self.assertEqual(st, verify.UNVERIFIABLE, ip)
            self.assertIn("internal", detail)

    def test_gateway_not_scored_and_warned(self):
        gw = "172.18.0.1"
        recs = [rec(gw, i * 0.2, "/?p=%d" % i) for i in range(300)] + helpers.human_records()
        cl = classify(recs)
        self.assertFalse(cl.ip_scores[gw].scored)
        self.assertNotIn("automation", cl.cats)
        self.assertIn("internal addresses", report.internal_warning(recs))


class Respond(unittest.TestCase):
    def test_logged_in_client_is_never_banned_and_alerts(self):
        svc = service()
        svc.cfg.mode = "enforce"
        ip = "198.51.100.62"
        t = T0.timestamp()
        for r in pos_records(ip, n=60, step=0.5):
            svc.process("log", r)
        c = svc.engine.clients[ip]
        self.assertGreater(c.auth_until, t)
        self.assertNotIn("score", c.signals)
        out = svc.process("event", canary_event(ip, t + 200), now=t + 200)
        d = [d for d in out if d.target == ip][-1]
        self.assertEqual(d.outcome, "protected")
        self.assertIn("authenticated", d.detail)
        self.assertEqual(svc.pending, [])
        self.assertTrue(any(k == "authenticated" for k, _t, _b in svc.notifier.sent))

    def test_exemption_expires(self):
        svc = service()
        ip = "198.51.100.63"
        t = T0.timestamp()
        svc.process("log", rec(ip, 0, "/wp-json/wc/v3/orders", ua=APP_UA))
        later = t + 25 * HOUR
        out = []
        for i in range(6):
            out += svc.process("event", trap_event(ip, later + i * 0.002, "/.p%d" % i), now=later + i * 0.002)
        d = [d for d in out if d.target == ip][-1]
        self.assertNotEqual(d.outcome, "protected")


if __name__ == "__main__":
    unittest.main()
