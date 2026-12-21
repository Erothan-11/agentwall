# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""respond: incremental windows, signals, decisions and every safety rail,
state persistence, replay on the samples and a throughput benchmark."""

import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import timedelta

import helpers
from helpers import ROOT, T0, human_records, rec, scraper_records

from agentwall import behaviour, cli, events, logparse
from agentwall.respond import decide as dmod
from agentwall.respond.config import Config, default_rules, fmt_duration, parse_duration
from agentwall.respond.engine import Engine, Signal, Subject, Window
from agentwall.respond.service import Service
from agentwall.respond.state import State

CACHE = os.path.join(ROOT, "examples", "range-cache")
POLICY = os.path.join(ROOT, "policies", "example.ini")
SAMPLE = os.path.join(ROOT, "examples", "sample-access.log")
SAMPLE_EVENTS = os.path.join(ROOT, "examples", "sample-events.jsonl")
GPTBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot"


class Quiet:
    """Notifier stand-in that records what would be sent."""

    def __init__(self):
        self.sent = []

    def __call__(self, kind, title, body, data=None, force=False):
        self.sent.append((kind, title, body))
        return True

    def tick(self, now=None):
        return False

    def close(self):
        pass


def config(extra="", policy=False):
    text = "[respond]\nstate = :memory:\n[engine]\ncache_dir = %s\n%s" % (CACHE.replace("\\", "/"),
                                                                       ("policy = %s\n" % POLICY.replace("\\", "/"))
                                                                       if policy else "")
    return Config(text=text + extra)


def service(extra="", policy=False, backends=None, state=None):
    cfg = config(extra, policy)
    return Service(cfg, state=state or State(":memory:"), backends=backends or [], notifier=Quiet(),
                   clock=lambda: T0.timestamp())


def trap_event(client, t, path="/.env", etype="trap", **kw):
    ev = events.make("traps", etype, client, t=t, path=path, ua="Mozilla/5.0 zgrab/0.x", **kw)
    ev["_t"] = events.parse_ts(ev["ts"])
    return ev


def canary_event(client, t, token="tkk7xg3v2qmzr4a", etype="canary-http", **ev):
    e = events.make("canary", etype, client, t=t, token=token, evidence=ev or {"token_type": "env-file"})
    e["_t"] = events.parse_ts(e["ts"])
    return e


def scan(svc, client, t, n=6):
    out = []
    for i in range(n):
        out += svc.process("event", trap_event(client, t + i * 0.002, "/.p%d" % i), now=t + i * 0.002)
    return out


class Durations(unittest.TestCase):
    def test_parse_and_format(self):
        self.assertEqual(parse_duration("90s"), 90)
        self.assertEqual(parse_duration("10m"), 600)
        self.assertEqual(parse_duration("1h"), 3600)
        self.assertEqual(parse_duration("7d"), 604800)
        self.assertEqual(parse_duration("120"), 120)
        self.assertEqual(fmt_duration(21600), "6h")
        self.assertEqual(fmt_duration(90), "1m30s")
        with self.assertRaises(ValueError):
            parse_duration("soon")


class ConfigChecks(unittest.TestCase):
    def test_defaults_are_safe(self):
        c = Config(text="")
        self.assertEqual(c.mode, "report-only")
        self.assertFalse(c.allow_private)
        self.assertEqual((c.max_prefix_v4, c.max_prefix_v6), (24, 48))
        self.assertEqual(c.min_signals, 2)
        self.assertEqual(c.backends, {})
        self.assertEqual([r.name for r in c.rules], [r.name for r in default_rules()])

    def test_unknown_keys_and_wide_networks_are_errors(self):
        with self.assertRaises(ValueError):
            Config(text="[safety]\nallowlsit = 192.0.2.1\n")
        with self.assertRaises(ValueError):
            Config(text="[backend:iptables]\n")
        with self.assertRaises(ValueError):
            Config(text="[safety]\nmax_prefix_v4 = 16\n")
        Config(text="[safety]\nmax_prefix_v4 = 16\nallow_wide = yes\n")
        with self.assertRaises(ValueError):
            Config(text="[rule:x]\nsignals = vibes\n")
        with self.assertRaises(ValueError):
            Config(text="[respond]\nmode = yolo\n")

    def test_example_file_matches_defaults(self):
        c = Config(os.path.join(ROOT, "examples", "respond.ini"))
        for a, b in zip(c.rules, default_rules()):
            self.assertEqual((a.name, a.signals, a.require, a.min_score, a.scope, a.action, a.ttl),
                             (b.name, b.signals, b.require, b.min_score, b.scope, b.action, b.ttl))
        self.assertEqual(c.mode, "report-only")


class Windows(unittest.TestCase):
    def setUp(self):
        self.engine = Engine(config())

    def feed(self, recs, w=None):
        w = w or Window()
        for r in recs:
            w.add(r.ts.timestamp(), *self.engine._row(r))
        return w

    def test_incremental_equals_batch(self):
        bcfg = self.engine.bcfg
        for recs in (scraper_records(), human_records(), human_records() + scraper_records("198.51.100.10")):
            batch = behaviour.score_client(recs, bcfg)
            w = self.feed(sorted(recs, key=lambda r: r.ts))
            live = behaviour.score_stats(w.stats(), bcfg)
            self.assertEqual(live.score, batch.score)
            self.assertEqual([r["signal"] for r in live.reasons], [r["signal"] for r in batch.reasons])
            self.assertEqual(live.features, batch.features)

    def test_bait_pacing_and_eviction(self):
        recs = [rec("203.0.113.99", i * 60, p) for i, p in enumerate(
            ["/.env", "/.git/config", "/wp-config.php.bak", "/db.sql"] + ["/p/%d/" % i for i in range(20)])]
        w = self.feed(recs)
        st = w.stats()
        self.assertEqual(st["bait"], ["/.env", "/.git/config", "/wp-config.php.bak", "/db.sql"])
        batch = behaviour.score_client(recs, self.engine.bcfg)
        self.assertEqual(behaviour.score_stats(st, self.engine.bcfg).score, batch.score)
        # Everything leaves the window: every counter is back to zero.
        w.evict(recs[-1].ts.timestamp() + 1, 1000)
        self.assertEqual(w.n, 0)
        for c in (w.per_minute, w.distinct, w.uas, w.bait, w.seq, w.outdated):
            self.assertEqual(len(c), 0)
        self.assertEqual((w.pages, w.assets, w.deep, w.errors, w.gaps, w.night), (0, 0, 0, 0, 0, 0))

    def test_window_is_bounded(self):
        w = self.feed(scraper_records())
        w.evict(0, 25)
        self.assertEqual(w.n, 25)
        self.assertEqual(sum(w.per_minute.values()), 25)


class Signals(unittest.TestCase):
    def test_score_and_bait_from_records(self):
        svc = service()
        recs = [rec("203.0.113.99", i * 30, p, status=404) for i, p in enumerate(
            ["/.env", "/.git/config", "/.aws/credentials", "/backup.zip"] * 5)]
        for r in recs:
            svc.process("log", r)
        c = svc.engine.clients["203.0.113.99"]
        self.assertIn("score", c.signals)
        self.assertIn("bait", c.signals)
        self.assertGreaterEqual(c.signals["score"].points, 85)

    def test_trap_labels(self):
        svc = service()
        t = T0.timestamp()
        scan(svc, "203.0.113.50", t, 6)
        s = svc.engine.clients["203.0.113.50"].signals["trap"]
        self.assertTrue(s.high)
        # One hit with browser headers and an asset: weak, not high.
        ev = trap_event("198.51.100.23", t, "/_archive/", evidence={"sec_fetch_mode": "navigate"})
        svc.process("event", ev)
        svc.process("event", trap_event("198.51.100.23", t + 0.3, "/_archive/s.css", etype="asset"))
        h = svc.engine.clients["198.51.100.23"].signals["trap"]
        self.assertFalse(h.high)
        self.assertLess(h.points, 30)

    def test_ack_is_llm_agent(self):
        svc = service()
        t = T0.timestamp()
        svc.process("event", trap_event("203.0.113.140", t, id="tqv4hm2xk7adb5f"))
        svc.process("event", trap_event("203.0.113.140", t + 1.2, "/_archive/ack/x", etype="ack", elapsed=1.2,
                                        variant="json"))
        s = svc.engine.clients["203.0.113.140"].signals["shibboleth"]
        self.assertTrue(s.high)

    def test_canary_issued_and_used(self):
        svc = service()
        t = T0.timestamp()
        svc.process("event", trap_event("203.0.113.140", t, id="tqv4hm2xk7adb5f"))
        svc.process("event", canary_event("203.0.113.141", t + 60, token="tqv4hm2xk7adb5f"))
        self.assertTrue(svc.engine.clients["203.0.113.141"].signals["canary"].high)
        self.assertTrue(svc.engine.clients["203.0.113.140"].signals["canary"].high)

    def test_dns_and_revoked_canaries_are_ignored(self):
        svc = service()
        t = T0.timestamp()
        self.assertEqual(svc.process("event", canary_event("198.51.100.53", t, etype="canary-dns")), [])
        self.assertEqual(svc.process("event", canary_event("203.0.113.8", t, revoked=True)), [])
        self.assertNotIn("198.51.100.53", svc.engine.clients)

    def test_policy_signal_counts_explicit_rules_only(self):
        svc = service(policy=True)
        # Bytespider (unverified AI UA) hitting /cart: denied by match:private-areas.
        ua = "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 " \
             "(compatible; Bytespider; spider-feedback@bytedance.com)"
        for i in range(12):
            svc.process("log", rec("203.0.113.30", i * 20, "/cart/?i=%d" % i, ua=ua))
        self.assertIn("policy", svc.engine.clients["203.0.113.30"].signals)
        # A spoofed GPTBot denied by match:spoofed is not extra evidence.
        for i in range(30):
            svc.process("log", rec("203.0.113.66", i * 20, "/p/%d/" % i, ua=GPTBOT))
        c = svc.engine.clients["203.0.113.66"]
        self.assertIn("spoofed", c.signals)
        self.assertNotIn("policy", c.signals)


class Rails(unittest.TestCase):
    def decide_canary(self, svc, ip, t):
        out = svc.process("event", canary_event(ip, t), now=t)
        return [d for d in out if d.target == ip][-1]

    def test_report_only_is_the_default(self):
        svc = service()
        d = self.decide_canary(svc, "203.0.113.8", T0.timestamp())
        self.assertEqual(d.outcome, "report-only")
        self.assertEqual(svc.pending, [])
        self.assertEqual(svc.state.active()[0].mode, "report")

    def test_enforce_applies(self):
        svc = service()
        svc.cfg.mode = "enforce"
        d = self.decide_canary(svc, "203.0.113.8", T0.timestamp())
        self.assertEqual(d.outcome, "applied")
        self.assertEqual([i.target for i in svc.pending], ["203.0.113.8"])
        self.assertEqual(d.ttl, 86400)

    def test_minimum_evidence(self):
        svc = service()
        svc.cfg.mode = "enforce"
        s = Subject("203.0.113.20")
        t = T0.timestamp()
        s.signals["score"] = Signal("score", 92, "score 92", ts=t)
        d = svc.decider.evaluate(s, t)
        self.assertEqual(d.outcome, "insufficient-evidence")
        s.signals["bait"] = Signal("bait", 45, "bait paths", ts=t)
        d = svc.decider.evaluate(s, t)
        self.assertEqual(d.outcome, "applied")
        self.assertEqual(d.rule, "automation")

    def test_allowlist_private_and_own(self):
        svc = service("[safety]\nallowlist = 198.51.100.0/24 2001:db8:1::/48\n")
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        self.assertEqual(self.decide_canary(svc, "198.51.100.7", t).outcome, "protected")
        self.assertEqual(self.decide_canary(svc, "2001:db8:1::5", t).outcome, "protected")
        d = self.decide_canary(svc, "10.1.2.3", t)
        self.assertEqual(d.outcome, "protected")
        self.assertIn("private", d.detail)
        self.assertEqual(self.decide_canary(svc, "127.0.0.1", t).outcome, "protected")
        svc2 = service("[safety]\nallow_private = yes\nallow_own_addresses = no\nallowlist =\n")
        svc2.cfg.mode = "enforce"
        self.assertEqual(self.decide_canary(svc2, "10.1.2.3", t).outcome, "applied")

    def test_verified_crawlers_are_never_banned(self):
        svc = service()
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        svc.process("log", rec("192.0.2.5", 0, "/", ua=GPTBOT))
        self.assertEqual(svc.engine.clients["192.0.2.5"].vstatus, "verified")
        d = self.decide_canary(svc, "192.0.2.5", t)
        self.assertEqual(d.outcome, "protected")
        # Inside a published range even without a bot User-Agent.
        d = self.decide_canary(svc, "192.0.2.9", t)
        self.assertEqual(d.outcome, "protected")
        self.assertIn("published crawler range", d.detail)
        with self.assertRaises(ValueError):
            svc.decider.manual("192.0.2.9", 3600, "test", t)
        # A network containing them is refused too.
        self.assertTrue(svc.decider.protection("192.0.2.0/24"))

    def test_verified_can_only_be_limited_when_the_policy_limits(self):
        svc = service()
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        s = Subject("2001:db8:4860::1")
        s.vstatus, s.bot = "verified", "Googlebot"
        s.signals["score"] = Signal("score", 70, "x", ts=t)
        s.signals["bait"] = Signal("bait", 45, "y", ts=t)
        svc.engine.published = []
        s.policy_action = "allow"
        d = svc.decider.evaluate(s, t)
        self.assertEqual(d.outcome, "protected")
        s.fingerprint = None
        s.policy_action = "limit"
        svc.cfg.rules = [r for r in svc.cfg.rules if r.action == "limit"]
        d = svc.decider.evaluate(s, t)
        self.assertEqual((d.outcome, d.action), ("applied", "limit"))

    def test_network_width_cap(self):
        svc = service()
        t = T0.timestamp()
        with self.assertRaises(ValueError):
            svc.decider.manual("203.0.0.0/16", 3600, "too wide", t)
        with self.assertRaises(ValueError):
            svc.decider.manual("2001:db8:bad::/40", 3600, "too wide", t)
        self.assertEqual(svc.decider.manual("203.0.113.0/24", 3600, "ok", t).target, "203.0.113.0/24")
        self.assertEqual(svc.decider.manual("203.0.112.0/16", 3600, "forced", t, force=True).target, "203.0.0.0/16")
        wide = service("[safety]\nallow_wide = yes\nmax_prefix_v4 = 16\n")
        self.assertEqual(wide.decider.manual("198.18.0.0/16", 3600, "ok", t).target, "198.18.0.0/16")
        # Network subjects become /24 or /48.
        s = Subject("2001:db8:bad::/48", is_net=True)
        s.signals["net-score"] = Signal("net-score", 80, "x", ts=t)
        s.signals["bait"] = Signal("bait", 45, "y", ts=t)
        d = svc.decider.evaluate(s, t)
        self.assertEqual((d.target, d.rule), ("2001:db8:bad::/48", "network"))

    def test_escalation_ladder(self):
        svc = service()
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        ttls = []
        for _ in range(5):
            d = self.decide_canary(svc, "203.0.113.8", t)
            self.assertEqual(d.outcome, "applied")
            ttls.append(d.ttl)
            t += d.ttl + 1
            svc.expire(t)
        self.assertEqual(ttls, [86400, 86400, 86400, 604800, 604800])
        svc = service()
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        ttls = []
        for i in range(5):
            d = scan(svc, "203.0.113.%d" % 50, t)[-1]
            ttls.append(d.ttl)
            t += d.ttl + 1
            svc.expire(t)
        self.assertEqual([fmt_duration(x) for x in ttls], ["1h", "6h", "1d", "1w", "1w"])

    def test_unban_by_hand_does_not_escalate_and_pardons(self):
        svc = service()
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        scan(svc, "203.0.113.50", t)
        svc.decider.unban("203.0.113.50", t + 10, pardon=3600)
        svc.engine.forget_decision("203.0.113.50")
        d = scan(svc, "203.0.113.50", t + 20)[-1]
        self.assertEqual(d.outcome, "pardoned")
        svc.engine.forget_decision("203.0.113.50")
        d = scan(svc, "203.0.113.50", t + 4000)[-1]
        self.assertEqual((d.outcome, fmt_duration(d.ttl)), ("applied", "1h"))

    def test_breaker(self):
        svc = service("[safety]\nmax_bans_per_minute = 3\n")
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        outs = [self.decide_canary(svc, "203.0.113.%d" % (10 + i), t + i).outcome for i in range(5)]
        self.assertEqual(outs, ["applied", "applied", "applied", "breaker-tripped", "breaker-open"])
        self.assertEqual(svc.state.breaker()["state"], "open")
        self.assertTrue(any(k == "breaker" for k, _t, _b in svc.notifier.sent))
        self.assertEqual(len(svc.pending), 3)
        # Expiry and unban still work while the breaker is open; resume closes it.
        svc.state.resume(t + 100)
        self.assertEqual(self.decide_canary(svc, "203.0.113.30", t + 100).outcome, "applied")

    def test_active_ban_cap_trips_breaker(self):
        svc = service("[safety]\nmax_active_bans = 2\n")
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        outs = [self.decide_canary(svc, "203.0.113.%d" % (10 + i), t + 100 * i).outcome for i in range(3)]
        self.assertEqual(outs, ["applied", "applied", "breaker-tripped"])

    def test_ttl_expiry_and_backend_removal(self):
        svc = service()
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        d = self.decide_canary(svc, "203.0.113.8", t)
        self.assertEqual(svc.expire(t + 100), [])
        due = svc.expire(t + d.ttl + 1)
        self.assertEqual([b.target for b in due], ["203.0.113.8"])
        self.assertEqual(svc.state.get_ban(d.ban_id).status, "expired")
        self.assertEqual(svc.state.active(), [])

    def test_already_active_and_extend(self):
        svc = service()
        svc.cfg.mode = "enforce"
        t = T0.timestamp()
        d1 = scan(svc, "203.0.113.50", t)[-1]
        self.assertEqual(d1.ttl, 3600)
        d2 = self.decide_canary(svc, "203.0.113.50", t + 30)
        self.assertEqual(d2.outcome, "extended")
        self.assertEqual(d2.ban_id, d1.ban_id)
        self.assertEqual(svc.state.get_ban(d1.ban_id).ttl, 86400)
        self.assertEqual(len(svc.state.active()), 1)
        # Addresses inside an active network ban are not banned again.
        svc.decider.manual("198.51.100.0/24", 3600, "net", t)
        d3 = self.decide_canary(svc, "198.51.100.77", t + 40)
        self.assertEqual(d3.outcome, "already-active")


class Persistence(unittest.TestCase):
    def test_restart_keeps_bans_and_breaker(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "respond.db")
            svc = service(state=State(db))
            svc.cfg.mode = "enforce"
            t = T0.timestamp()
            scan(svc, "203.0.113.50", t)
            svc.state.trip(t, "test")
            svc.state.close()
            st = State(db)
            self.assertEqual([b.target for b in st.active()], ["203.0.113.50"])
            self.assertEqual(st.breaker()["state"], "open")
            svc2 = service(state=st)
            svc2.cfg.mode = "enforce"
            self.assertIsNotNone(svc2.decider.covering("203.0.113.50", t + 10, "enforce"))
            st.resume(t)
            d2 = scan(svc2, "203.0.113.50", t + 20)[-1]
            self.assertEqual(d2.outcome, "already-active")
            st.close()

    def test_retention(self):
        st = State(":memory:")
        t = T0.timestamp()
        bid = st.add_ban("203.0.113.1", "ban", "enforce", "x", "r", [], [], [], 0, 60, t)
        st.end_ban(bid, t + 60)
        st.log_decision(t, "203.0.113.1", "203.0.113.1", "ban", "applied", "x", "", [])
        st.add_evidence(t, "203.0.113.1", "trap", 50, "d")
        active = st.add_ban("203.0.113.2", "ban", "enforce", "x", "r", [], [], [], 0, 10 ** 8, t)
        st.purge(t + 40 * 86400, 30 * 86400, 7 * 86400)
        self.assertEqual([b.id for b in st.bans()], [active])
        self.assertEqual(st.decisions(), [])
        self.assertEqual(st.evidence(["203.0.113.1"]), [])


class ReplayAndCli(unittest.TestCase):
    def run_cli(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(argv)
        return code, out.getvalue()

    def test_replay_on_samples(self):
        code, text = self.run_cli(["respond", "replay", "--cache-dir", CACHE, "--policy", POLICY, SAMPLE,
                                   "--events", SAMPLE_EVENTS, "--json"])
        self.assertEqual(code, 0)
        res = json.loads(text)
        applied = {(b["target"], b["rule"], fmt_duration(b["ttl"])) for b in res["bans"] if b["mode"] == "enforce"}
        self.assertIn(("203.0.113.99", "automation", "1h"), applied)
        self.assertIn(("203.0.113.99", "automation", "6h"), applied)
        self.assertIn(("203.0.113.50", "trap", "1h"), applied)
        self.assertIn(("203.0.113.140", "canary", "1d"), applied)
        self.assertIn(("203.0.113.141", "canary", "1d"), applied)
        targets = {b["target"] for b in res["bans"]}
        for never in ("198.51.100.23", "198.51.100.53", "192.0.2.5", "2001:db8:4860::1"):
            self.assertNotIn(never, targets)
        self.assertEqual(res["humans"]["affected_clients"], [])
        self.assertEqual(res["humans"]["clients"], 70)

    def test_replay_text_and_explain(self):
        code, text = self.run_cli(["respond", "replay", "--cache-dir", CACHE, SAMPLE, "--events", SAMPLE_EVENTS,
                                   "--explain", "203.0.113.140", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("Would have been applied", text)
        self.assertIn("0 of 70 human-likely clients banned", text)
        self.assertIn("followed the hidden instruction", text)
        self.assertIn("extended ban (rule canary)", text)

    def test_cli_ban_unban_bans_explain_resume(self):
        with tempfile.TemporaryDirectory() as d:
            ini = os.path.join(d, "respond.ini")
            with open(ini, "w", encoding="utf-8") as f:
                f.write("[respond]\nstate = %s\nmode = enforce\n[engine]\ncache_dir = %s\n"
                        % (os.path.join(d, "r.db").replace("\\", "/"), CACHE.replace("\\", "/")))
            code, text = self.run_cli(["respond", "ban", "203.0.113.7", "--ttl", "2h", "--reason", "seen in logs",
                                       "-c", ini])
            self.assertEqual(code, 0)
            self.assertIn("banned 203.0.113.7 for 2h", text)
            self.assertIn("no backend enabled", text)
            code, text = self.run_cli(["respond", "bans", "--active", "--json", "-c", ini])
            rows = json.loads(text)
            self.assertEqual([(r["target"], r["ttl"], r["reason"]) for r in rows], [("203.0.113.7", 7200, "seen in logs")])
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code, _t = self.run_cli(["respond", "ban", "10.0.0.1", "-c", ini])
            self.assertEqual(code, 2)
            self.assertIn("refusing to ban 10.0.0.1: private", err.getvalue())
            code, text = self.run_cli(["respond", "unban", "203.0.113.7", "-c", ini])
            self.assertIn("unbanned 203.0.113.7 (1 active ban(s) ended)", text)
            code, text = self.run_cli(["respond", "explain", "203.0.113.7", "-c", ini])
            self.assertIn("unbanned", text)
            self.assertIn("ban 1 ban enforce for 2h", text)
            code, text = self.run_cli(["respond", "status", "-c", ini])
            self.assertIn("breaker:  closed", text)
            self.assertIn("never ran", text)
            code, text = self.run_cli(["respond", "resume", "-c", ini])
            self.assertIn("circuit breaker closed", text)

    def test_report_only_manual_ban_is_not_applied(self):
        with tempfile.TemporaryDirectory() as d:
            ini = os.path.join(d, "respond.ini")
            with open(ini, "w", encoding="utf-8") as f:
                f.write("[respond]\nstate = %s\n" % os.path.join(d, "r.db").replace("\\", "/"))
            code, text = self.run_cli(["respond", "ban", "203.0.113.7", "-c", ini])
            self.assertIn("report-only: recorded ban", text)


class Throughput(unittest.TestCase):
    def test_lines_per_second(self):
        """Parse + engine + decisions over synthetic lines; prints the measured rate."""
        lines = []
        base = T0
        for i in range(30000):
            t = base + timedelta(seconds=i * 0.05)
            ts = t.strftime("%d/%b/%Y:%H:%M:%S +0000")
            if i % 3 == 0:
                ip, path, ua = "203.0.113.%d" % (i % 40), "/shop/?page=%d" % i, "python-requests/2.32.3"
            elif i % 3 == 1:
                ip, path, ua = "198.51.100.%d" % (i % 200), "/product/item-%d/" % (i % 500), helpers.CHROME
            else:
                ip, path, ua = "2001:db8:%x::%x" % (i % 300, i % 7), "/img/%d.jpg" % (i % 900), helpers.CHROME
            lines.append('%s - - [%s] "GET %s HTTP/1.1" 200 1234 "-" "%s"' % (ip, ts, path, ua))
        svc = service(policy=True)
        t0 = time.perf_counter()
        for line in lines:
            _f, r = logparse.parse_line(line)
            svc.process("log", r, now=r.ts.timestamp())
        dt = time.perf_counter() - t0
        rate = len(lines) / dt
        sys.stderr.write("\n  respond throughput: %d lines in %.2f s = %.0f lines/s (parse + engine + policy + decide)\n"
                         % (len(lines), dt, rate))
        self.assertGreater(rate, 2000)
        self.assertLessEqual(len(svc.engine.clients), svc.cfg.max_clients)


if __name__ == "__main__":
    unittest.main()
