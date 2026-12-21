# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""guard: stuffing, spraying and a forgetful user; card testing, coupons,
signups, resets and xmlrpc; staff and POS never flagged; no raw identifier
anywhere in the output; respond acts only within its rails."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from datetime import timedelta

import helpers
from helpers import CHROME, ROOT, T0, rec

from agentwall import cli, events, logparse
from agentwall.guard import observe, output
from agentwall.guard.cli import Watcher
from agentwall.guard.config import Config
from agentwall.guard.score import Scorer
from agentwall.guard.privacy import Hasher, canonical_mailbox, network_of
from agentwall.guard.state import State
from agentwall.respond.config import Config as RConfig
from agentwall.respond.service import Service
from agentwall.respond.state import State as RState

KEY = bytes(range(32))
H = Hasher(KEY)
SAMPLE_SECRET = os.path.join(ROOT, "examples", "guard-sample.secret")
SAMPLE_LOG = os.path.join(ROOT, "examples", "guard-access.log")
SAMPLE_EVENTS = os.path.join(ROOT, "examples", "guard-events.jsonl")
CACHE = os.path.join(ROOT, "examples", "range-cache")
PLUGIN = os.path.join(ROOT, "integrations", "wordpress", "agentwall-guard")


def bev(etype, client, sec, base=None, **kw):
    """A bridge event as the plugin writes it."""
    t = (base if base is not None else T0.timestamp()) + sec
    ev = events.make("wp-guard", etype, client, t=t, signal="input", score=0, evidence={}, **kw)
    ev["_t"] = events.parse_ts(ev["ts"])
    return ev


def post(ip, sec, path, status, ua=CHROME):
    r = rec(ip, sec, path, status, ua=ua)
    r.method = "POST"
    return r


def run(evs=(), records=(), cfg=None, state=None):
    cfg = cfg or Config()
    obs = output.observations(cfg, H, list(records), list(evs), {})
    sc, flagged, auth = output.analyse(cfg, H, obs, state)
    return sc, flagged, auth


def find(findings, etype, key=None):
    return [f for f in findings if f.etype == etype and (key is None or f.key == key)]


def stuffing(ip="203.0.113.21", n=40, gap=4.0, start=0, unknown=0.9):
    out = []
    for k in range(n):
        acct = H.account("leak%03d@example.net" % k)
        out.append(bev("login-failed", ip, start + k * gap, account=acct,
                       reason="unknown-user" if (k % 10) < unknown * 10 else "bad-password", via="form"))
    return out


class Privacy(unittest.TestCase):
    def test_vectors_match_the_php_bridge(self):
        # The same values come out of includes/class-awg-events.php (see test_php_bridge_agrees).
        self.assertEqual(H.account("  Alice@Example.COM "), "c1390539abb85ddc1cea018d")
        self.assertEqual(H.h("mailbox", "a.l.i.c.e+promo@googlemail.com"), "814f02c2062ca1c59895c306")
        self.assertEqual(H.h("mailbox", "alice@gmail.com"), "814f02c2062ca1c59895c306")
        self.assertEqual(H.fingerprint(), "5e2dd6a56d89")
        self.assertEqual(canonical_mailbox("Bob+shop@Example.org"), "bob@example.org")
        self.assertEqual(observe.code_shape("Summer-2026!"), "AAAAAA-9999x")
        self.assertEqual(network_of("2001:DB8:77:0:0:0:0:1"), "2001:db8:77::/48")
        self.assertNotEqual(H.account("x"), Hasher(b"y" * 32).account("x"))
        self.assertEqual(H.account(""), "")
        with self.assertRaises(ValueError):
            Hasher(b"short")

    def test_php_bridge_agrees(self):
        php = os.environ.get("AGENTWALL_PHP") or shutil.which("php")
        if not php:
            self.skipTest("no PHP binary (set AGENTWALL_PHP to run this check)")
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "s.hex"), "w") as f:
                f.write(KEY.hex() + "\n")
            script = os.path.join(d, "t.php")
            with open(script, "w") as f:
                f.write("""<?php
define( 'ABSPATH', __DIR__ );
define( 'AGENTWALL_GUARD_SECRET_FILE', __DIR__ . '/s.hex' );
function apply_filters( $h, $v ) { return $v; }
function get_option( $k, $d = false ) { return $d; }
function wp_unslash( $v ) { return $v; }
function wp_normalize_path( $p ) { return $p; }
require $argv[1] . '/includes/class-awg-settings.php';
require $argv[1] . '/includes/class-awg-ip.php';
require $argv[1] . '/includes/class-awg-events.php';
echo AWG_Events::h( 'account', '  Alice@Example.COM ' ), ' ', AWG_Events::h( 'mailbox', 'a.l.i.c.e+promo@googlemail.com' ),
  ' ', AWG_Events::code_shape( 'Summer-2026!' ), ' ', AWG_Ip::network( AWG_Ip::normalize( '2001:DB8:77:0:0:0:0:1' ) ),
  ' ', AWG_Events::secret_id();
""")
            out = subprocess.run([php, script, PLUGIN], capture_output=True, text=True, timeout=30).stdout.split()
        finally:
            shutil.rmtree(d, ignore_errors=True)
        self.assertEqual(out, [H.account("  Alice@Example.COM "), H.h("mailbox", "a.l.i.c.e+promo@googlemail.com"),
                               "AAAAAA-9999x", "2001:db8:77::/48", H.fingerprint()])

    def test_clear_identifiers_are_hashed_and_never_come_out(self):
        evs = []
        for k in range(30):
            evs.append(bev("login-failed", "203.0.113.30", k * 3, email="victim%02d@example.org" % k,
                           reason="unknown-user"))
        evs.append(bev("signup", "203.0.113.31", 200, user_email="new.person+1@example.org"))
        evs.append(bev("coupon", "203.0.113.31", 210, code="SECRET2026", valid=False))
        recs = [post("203.0.113.30", k, "/wp-login.php?action=lostpassword&user_login=victim%02d@example.org" % k, 302)
                for k in range(8)]
        cfg = Config()
        sc, flagged, auth = run(evs, recs, cfg, State(None))
        self.assertTrue(find(flagged, "ip", "203.0.113.30"))
        blobs = [json.dumps(output.result_dict(cfg, sc, flagged, auth, {}), default=str)]
        blobs += [json.dumps(output.to_event(f)) for f in flagged]
        blobs.append(json.dumps(output.decisions(flagged, cfg, H, now=T0.timestamp())))
        d = tempfile.mkdtemp()
        try:
            st = State(os.path.join(d, "state.json"))
            sc2 = Scorer(cfg, H, state=st)
            for o in output.observations(cfg, H, [], evs + [bev("login-ok", "203.0.113.30", 300,
                                                                 email="victim01@example.org", device="Firefox/1")], {}):
                sc2.feed(o)
            st.save()
            with open(os.path.join(d, "state.json"), encoding="utf-8") as f:
                blobs.append(f.read())
        finally:
            shutil.rmtree(d, ignore_errors=True)
        for b in blobs:
            for raw in ("victim", "example.org", "SECRET2026", "new.person", "Firefox", "@", "user_login"):
                self.assertNotIn(raw, b)

    def test_sample_events_hold_no_identifier(self):
        with open(SAMPLE_EVENTS, encoding="utf-8") as f:
            text = f.read()
        for raw in ("@", "example.net", "example.org", "leak", "customer", "admin", "SAVE1"):
            self.assertNotIn(raw, text)


class Logins(unittest.TestCase):
    def test_stuffing_from_one_address(self):
        sc, flagged, _ = run(stuffing())
        f = find(flagged, "ip", "203.0.113.21")[0]
        self.assertEqual(f.kind, "stuffing")
        self.assertTrue(f.actionable)
        self.assertGreaterEqual(f.score, 80)
        self.assertGreaterEqual(f.counts["accounts_failed"], 35)

    def test_spread_over_a_network(self):
        evs = []
        for n in range(4):
            evs += stuffing("203.0.113.%d" % (40 + n), n=6, gap=60, start=n * 7, unknown=0.9)
        evs = [dict(e, account=H.account("n%d-%s" % (i, e["account"]))) for i, e in enumerate(evs)]
        sc, flagged, _ = run(evs)
        self.assertFalse([f for f in find(flagged, "ip") if f.score >= 80])
        net = find(flagged, "network", "203.0.113.0/24")
        self.assertTrue(net and net[0].kind == "stuffing" and net[0].actionable)

    def test_spraying_is_told_apart(self):
        evs = []
        for n in range(3):
            for k in range(10):
                evs.append(bev("login-failed", "2001:db8:77::%d" % (n + 1), 3600 + n * 30 + k * 90,
                               account=H.account("customer%02d" % (n * 10 + k)), reason="bad-password"))
        _, flagged, _ = run(evs)
        net = find(flagged, "network", "2001:db8:77::/48")[0]
        self.assertEqual(net.kind, "spraying")

    def test_one_person_forgetting_a_password_is_not_flagged(self):
        acct = H.account("customer17@example.org")
        evs = [bev("login-failed", "198.51.100.27", k * 25, account=acct, reason="bad-password") for k in range(5)]
        evs.append(bev("reset-request", "198.51.100.27", 150, account=acct, known=True))
        evs.append(bev("login-ok", "198.51.100.27", 600, account=acct, device="d1"))
        recs = [rec("198.51.100.27", -60, "/"), rec("198.51.100.27", -59, "/style.css")]
        recs += [post("198.51.100.27", k * 25, "/wp-login.php", 200) for k in range(5)]
        sc, flagged, _ = run(evs, recs)
        self.assertEqual(flagged, [])
        # and from the access log alone
        sc, flagged, _ = run([], recs)
        self.assertEqual(flagged, [])

    def test_one_account_from_many_networks_is_never_actionable(self):
        acct = H.account("admin")
        evs = []
        for n, ip in enumerate(("192.0.2.31", "198.51.100.231", "203.0.113.131", "2001:db8:1::5", "2001:db8:2::5",
                                "2001:db8:3::5")):
            evs += [bev("login-failed", ip, n * 300 + k * 40, account=acct, reason="bad-password") for k in range(3)]
        _, flagged, _ = run(evs)
        f = find(flagged, "account", acct)[0]
        self.assertEqual(f.kind, "account-attack")
        self.assertFalse(f.actionable)
        self.assertEqual(output.action_for(f, Config())[0], "second-factor")
        ev = output.to_event(f)
        self.assertIsNone(ev["client"])
        self.assertEqual(ev["account"], acct)
        self.assertFalse([x for x in flagged if x.etype in ("ip", "network") and x.actionable])

    def test_brute_force_on_one_account_gets_a_delay_not_a_ban(self):
        acct = H.account("sub")
        evs = [bev("login-failed", "203.0.113.60", k * 5, account=acct, reason="bad-password") for k in range(30)]
        _, flagged, _ = run(evs)
        f = find(flagged, "ip", "203.0.113.60")[0]
        self.assertEqual(f.kind, "brute-force")
        self.assertFalse(f.actionable)
        self.assertEqual(output.action_for(f, Config())[0], "delay")

    def test_xmlrpc_from_bridge_and_from_log(self):
        evs = [bev("xmlrpc", "2001:db8:c3::200", k * 30, failures=250,
                   accounts=[H.account("user%02d" % j) for j in range(k * 5, k * 5 + 25)]) for k in range(4)]
        _, flagged, _ = run(evs)
        f = find(flagged, "ip", "2001:db8:c3::200")[0]
        self.assertEqual(f.kind, "xmlrpc-stuffing")
        self.assertTrue(f.high)
        recs = [post("203.0.113.201", k * 6, "/xmlrpc.php", 200, ua="python-requests/2.32.3") for k in range(20)]
        _, flagged, _ = run([], recs)
        f = find(flagged, "ip", "203.0.113.201")[0]
        self.assertEqual(f.kind, "xmlrpc-stuffing")

    def test_login_failures_from_the_log_alone(self):
        recs = [post("203.0.113.70", k * 4.0, "/wp-login.php", 200) for k in range(40)]
        _, flagged, _ = run([], recs)
        f = find(flagged, "ip", "203.0.113.70")[0]
        self.assertEqual(f.kind, "login-failures")
        self.assertTrue(f.actionable)
        self.assertFalse(f.high)         # accounts unknown: never high on its own
        names = {r["signal"] for r in f.reasons}
        self.assertTrue({"signin_only", "pacing", "failures"} <= names)

    def test_pacing_under_the_rate_limit(self):
        cfg = Config(text="[guard]\nrate_limit = 5/1m\n")
        evs = []
        for m in range(8):
            for k in range(5):
                evs.append(bev("login-failed", "203.0.113.80", m * 60 + k * 11 + 1,
                               account=H.account("u%d-%d" % (m, k)), reason="unknown-user"))
        _, flagged, _ = run(evs, cfg=cfg)
        f = find(flagged, "ip", "203.0.113.80")[0]
        self.assertIn("under_limit", {r["signal"] for r in f.reasons})

    def test_takeover_risk_needs_history(self):
        acct = H.account("customer30@example.org")
        evs = [bev("login-ok", "198.51.100.30", 0, account=acct, device="chrome"),
               bev("login-ok", "2001:db8:c5::77", 3600 * 20, account=acct, device="firefox"),
               bev("account-change", "2001:db8:c5::77", 3600 * 20 + 90, account=acct, what="email")]
        _, flagged, _ = run(evs, state=State(None))
        f = find(flagged, "account", acct)[0]
        self.assertEqual(f.kind, "takeover-risk")
        self.assertEqual(output.action_for(f, Config())[0], "second-factor")
        # the same device again is not new
        evs[1] = bev("login-ok", "2001:db8:c5::77", 3600 * 20, account=acct, device="chrome")
        _, flagged, _ = run(evs, state=State(None))
        self.assertFalse(find(flagged, "account", acct))


class Payments(unittest.TestCase):
    def card_testing(self, ip="2001:db8:c0::77", staff=False):
        sess = H.h("session", "s-%s" % ip)
        return [bev("checkout", ip, 3600 + k * 35, session=sess, result="ok" if k % 5 == 0 else "declined",
                    amount=1.0 + (k % 3), currency="EUR", pm=H.h("pm", "card-%d" % (k // 3)),
                    staff=True if staff else None) for k in range(24)]

    def test_card_testing(self):
        _, flagged, _ = run(self.card_testing())
        f = find(flagged, "ip", "2001:db8:c0::77")[0]
        self.assertEqual(f.kind, "card-testing")
        self.assertTrue(f.actionable)
        s = find(flagged, "session")[0]
        self.assertEqual(s.kind, "card-testing")
        self.assertEqual(s.ip, "2001:db8:c0::77")
        self.assertEqual(output.action_for(f, Config())[1], ["checkout", "payment-method"])

    def test_a_real_customer_with_one_declined_card(self):
        sess = H.h("session", "real")
        evs = [bev("checkout", "198.51.100.40", 0, session=sess, result="declined", amount=64.5),
               bev("checkout", "198.51.100.40", 90, session=sess, result="ok", amount=64.5)]
        _, flagged, _ = run(evs)
        self.assertEqual(flagged, [])

    def test_coupon_guessing(self):
        sess = H.h("session", "c")
        evs = []
        for k in range(30):
            code = "SAVE%04d" % (1000 + k * 7)
            evs.append(bev("coupon", "2001:db8:c1::88", k * 6, session=sess, code=H.h("coupon", code),
                           shape=observe.code_shape(code), valid=False))
        _, flagged, _ = run(evs)
        f = find(flagged, "ip", "2001:db8:c1::88")[0]
        self.assertEqual(f.kind, "coupon-guessing")
        self.assertIn("coupon_shape", {r["signal"] for r in f.reasons})

    def test_payment_methods_added_in_a_row(self):
        evs = [bev("payment-method", "203.0.113.90", k * 20, ok=False) for k in range(8)]
        evs += [bev("checkout", "203.0.113.90", 300 + k * 20, result="declined", amount=0.5) for k in range(6)]
        _, flagged, _ = run(evs)
        self.assertEqual(find(flagged, "ip", "203.0.113.90")[0].kind, "card-testing")


class Accounts(unittest.TestCase):
    def test_signup_burst_with_disposable_domains_and_one_mailbox(self):
        evs = []
        for k in range(12):
            email = ("promo.hunter+%d@gmail.com" % k) if k % 2 else "buyer%d@yopmail.com" % k
            dom = email.rsplit("@", 1)[1]
            evs.append(bev("signup", "2001:db8:c4::150", k * 240, account=H.account("h%d" % k),
                           domain=H.domain(dom), mailbox=H.h("mailbox", email)))
        _, flagged, _ = run(evs)
        f = find(flagged, "ip", "2001:db8:c4::150")[0]
        self.assertEqual(f.kind, "signup-abuse")
        names = {r["signal"] for r in f.reasons}
        # the domain hash is matched against the hashed disposable list: no domain in clear needed
        self.assertTrue({"disposable", "mailbox", "signups"} <= names)

    def test_site_wide_signup_burst_is_alert_only(self):
        evs = [bev("signup", "198.51.%d.%d" % (100 if k % 2 else 0, 10 + k), k * 60,
                   account=H.account("s%d" % k), domain=H.domain("example.org")) for k in range(40)]
        _, flagged, _ = run(evs)
        site = find(flagged, "site")
        self.assertTrue(site and site[0].kind == "signup-burst")
        self.assertEqual(output.action_for(site[0], Config()), (None, None))

    def test_reset_flood(self):
        evs = [bev("reset-request", "2001:db8:c2::99", k * 20, account=H.account("c%02d" % k), known=True)
               for k in range(15)]
        recs = [post("2001:db8:c2::99", k * 20, "/wp-login.php?action=lostpassword", 302) for k in range(15)]
        recs.append(rec("198.51.100.10", 0, "/"))       # other traffic in the same log
        _, flagged, _ = run(evs, recs)
        f = find(flagged, "ip", "2001:db8:c2::99")[0]
        self.assertEqual(f.kind, "reset-flood")
        self.assertTrue(f.actionable)

    def test_resets_for_one_account_are_not_actionable(self):
        acct = H.account("victim")
        evs = [bev("reset-request", "203.0.113.%d" % (100 + k % 3), k * 30, account=acct, known=True)
               for k in range(12)]
        _, flagged, _ = run(evs)
        self.assertFalse([f for f in flagged if f.actionable])


class StaffAndPos(unittest.TestCase):
    def test_till_with_staff_login_and_rest_orders_is_never_flagged(self):
        ip = "198.51.100.20"
        evs = [bev("login-ok", ip, 0, account=H.account("till"), staff=True, device="pos")]
        sess = H.h("session", "till")
        evs += [bev("checkout", ip, 60 + k * 30, session=sess, result="declined" if k % 3 else "ok",
                    amount=1.0, pm=H.h("pm", "t%d" % k), staff=True) for k in range(30)]
        evs += [bev("login-failed", ip, 2000 + k, account=H.account("x%d" % k), reason="unknown-user")
                for k in range(12)]
        _, flagged, auth = run(evs)
        self.assertFalse([f for f in flagged if f.key == ip or f.ip == ip])
        self.assertTrue(find(auth, "ip", ip))
        self.assertFalse([f for f in auth if f.actionable])

    def test_proof_from_the_access_log_later_in_the_day(self):
        # A POS that authenticates against the WooCommerce API an hour later is exempt now too.
        ip = "198.51.100.21"
        recs = [post(ip, k * 4.0, "/wp-login.php", 200) for k in range(40)]
        recs.append(rec(ip, 3600, "/wp-json/wc/v3/orders?per_page=50", 200))
        _, flagged, auth = run([], recs)
        self.assertFalse(find(flagged, "ip", ip))
        self.assertTrue(find(auth, "ip", ip))

    def test_internal_address_is_never_actionable(self):
        _, flagged, _ = run(stuffing("172.18.0.1"))
        f = find(flagged, "ip", "172.18.0.1")[0]
        self.assertFalse(f.actionable)


class LogMapping(unittest.TestCase):
    def obs(self, r):
        return observe.from_record(r, Config(), H)

    def test_paths(self):
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/wp-login.php", 200)).ok, False)
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/wp-login.php", 302)).ok, True)
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/wp-login.php?action=lostpassword", 302)).kind, "reset")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/wp-login.php?action=register", 302)).kind, "signup")
        self.assertIsNone(self.obs(post("192.0.2.1", 0, "/wp-login.php?action=register", 200)))
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/?wc-ajax=checkout", 200)).kind, "checkout")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/wp-json/wc/store/v1/checkout", 400)).result, "declined")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/?rest_route=/wc/store/v1/checkout", 200)).result, "ok")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/?wc-ajax=apply_coupon", 200)).kind, "coupon")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/my-account/add-payment-method/", 200)).kind, "pm-add")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/my-account/", 200)).via, "wc")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/my-account/lost-password/", 302)).kind, "reset")
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/wp-json/jwt-auth/v1/token", 403)).ok, False)
        self.assertIsNone(self.obs(post("192.0.2.1", 0, "/wp-json/wc/store/v1/cart/add-item", 403)))
        self.assertEqual(self.obs(post("192.0.2.1", 0, "/xmlrpc.php", 200)).kind, "xmlrpc")
        self.assertEqual(self.obs(rec("192.0.2.1", 0, "/shop/")).kind, "browse")
        self.assertEqual(self.obs(rec("192.0.2.1", 0, "/wp-admin/edit.php")).kind, "auth-proof")
        cfg = Config(text="[guard]\naccount_paths = /mi-cuenta/\n")
        self.assertEqual(observe.from_record(post("192.0.2.1", 0, "/mi-cuenta/", 302), cfg, H).kind, "auth")
        # the bridge is the source of actions when its events are there
        self.assertIsNone(observe.from_record(post("192.0.2.1", 0, "/wp-login.php", 200), Config(), H, actions=False))

    def test_config_errors(self):
        with self.assertRaises(ValueError):
            Config(text="[guard]\nmdoe = enforce\n")
        with self.assertRaises(ValueError):
            Config(text="[actions]\ndelay_at = 90\nblock_at = 50\n")
        with self.assertRaises(ValueError):
            Config(text="[guard]\nrate_limit = lots\n")
        Config(os.path.join(ROOT, "examples", "guard.ini"))


class Decisions(unittest.TestCase):
    def test_accounts_are_never_blocked_and_staff_gets_nothing(self):
        cfg = Config()
        now = T0.timestamp()
        evs = stuffing(start=0) + [bev("login-failed", ip, 10 + n, account=H.account("admin"), reason="bad-password")
                                   for n, ip in enumerate(["192.0.2.%d" % i for i in range(1, 13)])]
        _, flagged, auth = run(evs, cfg=cfg)
        d = output.decisions(flagged + auth, cfg, H, now=now)
        self.assertEqual(d["schema"], "agentwall-guard-decisions/1")
        self.assertEqual(d["secret_id"], H.fingerprint())
        self.assertEqual(d["ips"]["203.0.113.21"]["action"], "block")
        self.assertEqual(d["ips"]["203.0.113.21"]["areas"], ["login"])
        for v in d["accounts"].values():
            self.assertIn(v["action"], ("second-factor", "delay"))
        later = output.decisions(flagged, cfg, H, now=now + 2 * 3600)
        self.assertEqual(later["ips"], {})

    def test_watcher_writes_events_decisions_and_state_and_purges(self):
        d = tempfile.mkdtemp()
        try:
            base = time.time() - 600
            path = os.path.join(d, "wp-guard.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                for k in range(40):
                    e = bev("login-failed", "203.0.113.21", k * 4, base=base,
                            account=H.account("leak%d" % k), reason="unknown-user")
                    e.pop("_t")
                    f.write(json.dumps(e) + "\n")
                e = bev("login-ok", "198.51.100.30", 1, base=base, account=H.account("c30"), device="d")
                e.pop("_t")
                f.write(json.dumps(e) + "\n")
            secret = os.path.join(d, "guard.secret")
            with open(secret, "w") as f:
                f.write(KEY.hex())
            ini = os.path.join(d, "guard.ini")
            with open(ini, "w") as f:
                f.write("[guard]\nsecret_file = %s\nstate = %s\ndecisions = %s\nevents_out = %s\n"
                        "[sources]\nevents = %s\n" % tuple(os.path.join(d, x).replace("\\", "/") for x in
                                                            ("guard.secret", "state.json", "decisions.json",
                                                             "guard.jsonl", "wp-guard.jsonl")))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["guard", "watch", "-c", ini, "--once", "--from-start", "-q"]), 0)
            with open(os.path.join(d, "decisions.json"), encoding="utf-8") as f:
                dec = json.load(f)
            self.assertEqual(dec["ips"]["203.0.113.21"]["kind"], "stuffing")
            evs = list(events.read([os.path.join(d, "guard.jsonl")]))
            self.assertTrue(evs and evs[0]["source"] == "guard" and evs[0]["type"] == "guard-stuffing")
            st = State(os.path.join(d, "state.json"))
            self.assertEqual(len(st.accounts), 1)
            if os.name != "nt":
                self.assertEqual(os.stat(os.path.join(d, "state.json")).st_mode & 0o777, 0o600)
            # retention: an old entry goes, 'purge --all' empties
            st.accounts[H.account("old")] = {"d": {"x": 1.0}, "n": {}, "s": False, "l": 1.0}
            st.save()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["guard", "purge", "-c", ini]), 0)
            self.assertEqual(len(State(os.path.join(d, "state.json")).accounts), 1)
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["guard", "purge", "-c", ini, "--all"]), 0)
            self.assertEqual(State(os.path.join(d, "state.json")).accounts, {})
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["guard", "status", "-c", ini, "--json"]), 0)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Respond(unittest.TestCase):
    """Guard events through respond: every rail still applies."""

    def service(self, extra="", mode="enforce"):
        text = "[respond]\nstate = :memory:\nmode = %s\n[engine]\ncache_dir = %s\n%s" % (
            mode, CACHE.replace("\\", "/"), extra)
        cfg = RConfig(text=text)
        from test_respond import Quiet
        return Service(cfg, state=RState(":memory:"), backends=[], notifier=Quiet(), clock=lambda: T0.timestamp())

    def guard_events(self):
        evs = stuffing("203.0.113.21") + stuffing("203.0.113.22", start=3)
        acct = H.account("admin")
        evs += [bev("login-failed", ip, 500 + n * 40, account=acct, reason="bad-password")
                for n, ip in enumerate(["192.0.2.%d" % (i + 1) for i in range(12)])]
        _, flagged, _ = run(evs)
        out = []
        for f in flagged:
            e = output.to_event(f)
            e["_t"] = events.parse_ts(e["ts"])
            out.append(e)
        return out

    def feed(self, svc, evs):
        ds = []
        for e in evs:
            ds += svc.process("event", e, now=e["_t"])
        return ds

    def test_default_rails_need_a_second_signal(self):
        svc = self.service()
        ds = self.feed(svc, self.guard_events())
        self.assertTrue(ds)
        self.assertFalse([d for d in ds if d.outcome == "applied"])
        self.assertTrue([d for d in ds if d.outcome == "insufficient-evidence"])

    def test_opt_in_bans_stuffing_but_never_an_account(self):
        svc = self.service("[safety]\nhigh_confidence = canary shibboleth trap guard\n")
        ds = self.feed(svc, self.guard_events())
        applied = [d for d in ds if d.outcome == "applied"]
        self.assertIn("203.0.113.21", [d.target for d in applied])
        for d in applied:
            self.assertIn(d.rule, ("guard", "guard-network"))
        # the account finding (admin from twelve addresses) bans nobody
        self.assertFalse([d for d in applied if d.target.startswith("192.0.2.")])

    def test_network_finding_goes_through_the_network_rule(self):
        svc = self.service("[safety]\nhigh_confidence = guard-net\n")
        ev = events.make("guard", "guard-stuffing", "203.0.113.0/24", t=T0.timestamp(), score=95,
                         signal="guard-net", evidence={"kind": "stuffing", "actionable": True, "high": True,
                                                       "reasons": ["160 accounts failed to log in"]})
        ev["_t"] = events.parse_ts(ev["ts"])
        ds = self.feed(svc, [ev])
        self.assertEqual([(d.target, d.rule, d.outcome) for d in ds], [("203.0.113.0/24", "guard-network", "applied")])
        wide = dict(ev, client="203.0.0.0/16")
        ds = self.feed(self.service("[safety]\nhigh_confidence = guard-net\n"), [wide])
        self.assertEqual([d.outcome for d in ds], ["protected"])

    def test_rails_still_win(self):
        hc = "[safety]\nhigh_confidence = guard\n"
        ev = events.make("guard", "guard-card-testing", "203.0.113.90", t=T0.timestamp(), score=95,
                         evidence={"kind": "card-testing", "actionable": True, "high": True, "reasons": ["x"]})
        ev["_t"] = events.parse_ts(ev["ts"])
        # report-only
        ds = self.feed(self.service(hc, mode="report-only"), [ev])
        self.assertEqual([d.outcome for d in ds], ["report-only"])
        # allowlist
        ds = self.feed(self.service(hc + "allowlist = 203.0.113.90\n"), [dict(ev)])
        self.assertEqual([d.outcome for d in ds], ["protected"])
        # private address
        ds = self.feed(self.service(hc), [dict(ev, client="10.0.0.5")])
        self.assertEqual([d.outcome for d in ds], ["protected"])
        # an authenticated client (logged-in staff seen in the access log) is not banned
        svc = self.service(hc)
        svc.process("log", rec("203.0.113.90", -10, "/wp-admin/", 200), now=T0.timestamp() - 10)
        ds = self.feed(svc, [dict(ev)])
        self.assertEqual([d.outcome for d in ds], ["protected"])
        # not actionable, authenticated or account-only findings are ignored
        svc = self.service(hc)
        for extra in ({"actionable": False}, {"authenticated": True}):
            e = dict(ev, evidence=dict(ev["evidence"], **extra))
            self.assertEqual(self.feed(svc, [e]), [])
        acct = dict(ev, client=None, account=H.account("a"))
        self.assertEqual(self.feed(svc, [acct]), [])
        # not high: one signal is not enough
        low = dict(ev, evidence=dict(ev["evidence"], high=False))
        ds = self.feed(self.service(hc), [low])
        self.assertEqual([d.outcome for d in ds], ["insufficient-evidence"])


class Cli(unittest.TestCase):
    def test_analyse_on_the_samples(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["guard", "analyse", "--secret-file", SAMPLE_SECRET, SAMPLE_LOG, "--events", SAMPLE_EVENTS,
                           "--json"])
        self.assertEqual(rc, 1)
        res = json.loads(out.getvalue())
        kinds = {(f["entity"], f["kind"]) for f in res["findings"]}
        for want in (("ip", "stuffing"), ("network", "stuffing"), ("network", "spraying"), ("ip", "xmlrpc-stuffing"),
                     ("ip", "card-testing"), ("ip", "coupon-guessing"), ("ip", "signup-abuse"), ("ip", "reset-flood"),
                     ("account", "account-attack"), ("account", "takeover-risk")):
            self.assertIn(want, kinds)
        keys = {f["key"] for f in res["findings"]}
        self.assertNotIn("198.51.100.20", keys)       # the till
        self.assertNotIn("198.51.100.27", keys)       # the forgetful customer
        self.assertIn("198.51.100.20", {f["key"] for f in res["authenticated"]})

    def test_terminal_explain_and_hash(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["guard", "analyse", "--no-color", "--secret-file", SAMPLE_SECRET, SAMPLE_LOG])
            self.assertEqual(cli.main(["guard", "explain", "--secret-file", SAMPLE_SECRET, "account:admin",
                                       "--events", SAMPLE_EVENTS]), 0)
            self.assertEqual(cli.main(["guard", "hash", "--secret-file", SAMPLE_SECRET, "admin"]), 0)
        text = out.getvalue()
        self.assertIn("login-failures", text)
        self.assertIn("account-attack", text)
        with open(SAMPLE_SECRET) as f:
            h = Hasher(bytes.fromhex(f.read().strip())).account("admin")
        self.assertIn(h, text)
        self.assertNotIn("admin@", text)


if __name__ == "__main__":
    unittest.main()
