# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Policy parser, evaluation order and lint."""

import os
import unittest

from helpers import ROOT

from agentwall import policy, signatures
from agentwall.policy import make_key, request_class
from agentwall.verify import VERIFIED, SPOOFED, UNVERIFIABLE, NOT_A_BOT

SIGS = signatures.load()
BY_NAME = {s.name: s for s in SIGS}
POLICIES = os.path.join(ROOT, "policies")


def parse(text):
    return policy.parse(text, "test.ini", SIGS)


def key(sig_name=None, status=NOT_A_BOT, flag="", method="GET", target="/"):
    sig = BY_NAME.get(sig_name) if sig_name else None
    cat, vstate = request_class(sig, status, flag)
    return make_key(flag, cat, vstate, sig_name or "", method, target)


def decide(pol, **kw):
    return pol.evaluate(key(**kw)).name


class Patterns(unittest.TestCase):
    def test_glob(self):
        rx = policy.glob_regex
        self.assertEqual(rx("/cart*"), "/cart")
        self.assertEqual(rx("/?s=*"), r"/\?s=")
        self.assertEqual(rx("/*/feed$"), r"/.*/feed$")
        self.assertEqual(rx("/wp-login.php"), r"/wp-login\.php")

    def test_covers(self):
        c = policy.pattern_covers
        self.assertTrue(c("/cart", "/cart/items*"))
        self.assertTrue(c("/cart*", "/cart/x$"))
        self.assertFalse(c("/cart/x", "/cart"))
        self.assertFalse(c("/*/feed", "/blog/feed"))
        self.assertTrue(c("/*/feed", "/*/feed"))

    def test_rate(self):
        self.assertEqual(policy.parse_rate("30/min"), (30.0, "m"))
        self.assertEqual(policy.parse_rate("2 r/s"), (2.0, "s"))
        self.assertIsNone(policy.parse_rate("10/h"))
        self.assertIsNone(policy.parse_rate("0/min"))


class Parser(unittest.TestCase):
    def test_shipped_policies_parse(self):
        files = [os.path.join(POLICIES, "example.ini")] + [
            os.path.join(POLICIES, "presets", f) for f in sorted(os.listdir(os.path.join(POLICIES, "presets")))]
        self.assertEqual(len(files), 4)
        for f in files:
            pol = policy.load(f, SIGS)
            self.assertTrue(pol.rules, f)
            self.assertEqual([x for x in policy.lint(pol) if x.level != "note"], [], f)

    def test_errors_have_lines(self):
        pol = parse("[defaults]\nhuman = allow\nfoo = 1\n\n[match:x]\naction = block\npaths = cart\n"
                    "bot = NoSuchBot\n\n[other]\n")
        errs = {(e.line, e.message.split(" (")[0]) for e in pol.errors}
        self.assertIn((3, "unknown key 'foo'"), errs)
        self.assertIn((6, "unknown action 'block'"), errs)
        self.assertIn((7, "path pattern 'cart' must start with '/'"), errs)
        self.assertIn((8, "unknown bot 'NoSuchBot'"), errs)
        self.assertIn((10, "unknown section"), errs)

    def test_duplicates_and_thresholds(self):
        pol = parse("[match:a]\naction = deny\n[match:a]\naction = allow\n")
        self.assertEqual(pol.errors[0].line, 3)
        pol = parse("[defaults]\nlimit_above = 90\ndeny_above = 80\n")
        self.assertIn("must be lower", pol.errors[0].message)
        pol = parse("[defaults]\nlimit_above = off\nrate = 5/s\n")
        self.assertFalse(pol.errors)
        self.assertIsNone(pol.limit_above)
        self.assertEqual(pol.defaults["rate"], (5.0, "s"))

    def test_load_raises(self):
        path = os.path.join(POLICIES, "example.ini")
        with self.assertRaises(policy.PolicyError):
            policy.load(os.path.join(ROOT, "tests", "fixtures", "detect-small.json"), SIGS)
        self.assertTrue(os.path.isfile(path))

    def test_bot_selectors_intersect(self):
        pol = parse("[match:x]\noperator = OpenAI\npurpose = training\naction = deny\n")
        self.assertEqual(pol.rules[0].bots, {"GPTBot"})
        pol = parse("[match:x]\nbot = gptbot claudebot\naction = deny\n")
        self.assertEqual(pol.rules[0].bots, {"GPTBot", "ClaudeBot"})


class Evaluation(unittest.TestCase):
    def test_first_match_wins(self):
        a = parse("[match:deny-cart]\npaths = /cart*\naction = deny\n\n[match:allow-all]\naction = allow\n")
        b = parse("[match:allow-all]\naction = allow\n\n[match:deny-cart]\npaths = /cart*\naction = deny\n")
        self.assertEqual(decide(a, target="/cart/"), "deny-cart")
        self.assertEqual(decide(a, target="/shop/"), "allow-all")
        self.assertEqual(decide(b, target="/cart/"), "allow-all")

    def test_selectors(self):
        pol = parse("[match:gpt-post]\nbot = GPTBot\nmethods = POST\naction = deny\n\n"
                    "[match:verified]\nverified = yes\naction = allow\n\n"
                    "[match:unverified]\nverified = no\ncategory = unverified-ai-ua\naction = limit\n")
        self.assertEqual(decide(pol, sig_name="GPTBot", status=VERIFIED, method="POST"), "gpt-post")
        self.assertEqual(decide(pol, sig_name="GPTBot", status=VERIFIED), "verified")
        self.assertEqual(decide(pol, sig_name="Bytespider", status=UNVERIFIABLE), "unverified")
        self.assertEqual(decide(pol, sig_name="GPTBot", status=SPOOFED), "defaults.spoofed")

    def test_fallback_order(self):
        pol = parse("[defaults]\nlimit_above = 60\ndeny_above = 85\nunknown = limit\n")
        self.assertEqual(decide(pol, sig_name="GPTBot", status=SPOOFED, flag="score-deny"), "defaults.spoofed")
        self.assertEqual(decide(pol, flag="score-deny"), "defaults.deny_above")
        self.assertEqual(decide(pol, flag="score-limit"), "defaults.limit_above")
        self.assertEqual(decide(pol, sig_name="Googlebot", status=VERIFIED), "defaults.verified")
        self.assertEqual(decide(pol), "defaults.human")
        self.assertEqual(decide(pol, sig_name="curl"), "defaults.unknown")
        self.assertEqual(decide(pol, sig_name="Bytespider", status=UNVERIFIABLE), "defaults.unknown")

    def test_public_files_always_served(self):
        pol = parse("[match:all]\naction = deny\n")
        self.assertEqual(decide(pol, sig_name="GPTBot", status=SPOOFED, target="/robots.txt"),
                         "builtin.public-files")
        self.assertEqual(decide(pol, target="/robots.txt.bak"), "all")
        self.assertEqual(decide(pol, method="POST", target="/robots.txt"), "all")

    def test_request_class(self):
        lib, gpt, user = BY_NAME["python-requests"], BY_NAME["GPTBot"], BY_NAME["ChatGPT-User"]
        self.assertEqual(request_class(None, NOT_A_BOT, ""), ("human", "none"))
        self.assertEqual(request_class(lib, NOT_A_BOT, ""), ("scraper-library", "none"))
        self.assertEqual(request_class(lib, NOT_A_BOT, "score-limit"), ("high-score", "none"))
        self.assertEqual(request_class(gpt, UNVERIFIABLE, "score-limit"), ("unverified-ai-ua", "unverifiable"))
        self.assertEqual(request_class(user, VERIFIED, ""), ("ai-user-fetch", "verified"))
        self.assertEqual(request_class(None, NOT_A_BOT, "spoofed"), ("spoofed", "spoofed"))
        self.assertEqual(request_class(BY_NAME["Googlebot"], VERIFIED, ""), ("verified-search", "verified"))


class Lint(unittest.TestCase):
    def findings(self, text):
        return [(f.level, f.line, f.message) for f in policy.lint(parse(text))]

    def test_shadowed_rule(self):
        out = self.findings("[match:bots]\ncategory = unverified-ai-ua scraper-library\naction = deny\n\n"
                            "[match:libs-cart]\ncategory = scraper-library\npaths = /cart*\naction = limit\n")
        self.assertIn(("warning", 5, "unreachable: [match:bots] (line 1) already matches everything this rule "
                       "matches"), out)
        out = self.findings("[match:cart]\npaths = /cart\naction = deny\n\n[match:cart-items]\n"
                            "paths = /cart/items*\nmethods = POST\naction = allow\n")
        self.assertTrue(any("unreachable" in m for _, _, m in out))
        out = self.findings("[match:a]\nbot = GPTBot\naction = deny\n\n[match:b]\noperator = OpenAI\n"
                            "action = allow\n")
        self.assertFalse(any("unreachable" in m for _, _, m in out))

    def test_dangerous(self):
        out = self.findings("[defaults]\nspoofed = log-only\n\n[match:no-bots]\n"
                            "category = verified-search verified-ai-crawler\naction = deny\n\n"
                            "[match:everyone]\naction = challenge\n")
        msgs = " | ".join(m for _, _, m in out)
        self.assertIn("deny applies to verified search engines", msgs)
        self.assertIn("challenge also applies to human visitors on every page", msgs)
        self.assertNotIn("spoofed bots are not blocked", msgs)  # the challenge-all rule covers them
        out = self.findings("[defaults]\nspoofed = log-only\n")
        self.assertIn(("warning", 2, "spoofed bots are not blocked (defaults.spoofed = log-only and no rule "
                       "denies them)"), out)
        out = self.findings("[match:spoof]\ncategory = spoofed\naction = deny\n\n"
                            "[match:checkout]\npaths = /checkout*\naction = deny\n")
        self.assertIn(("warning", 5, "deny also applies to human visitors on /checkout*"), out)
        self.assertFalse(any("spoofed bots" in m for _, _, m in out))

    def test_never_matches(self):
        out = self.findings("[match:x]\ncategory = human\nverified = yes\naction = deny\n\n"
                            "[match:y]\noperator = Anthropic\npurpose = scraper-library\naction = deny\n")
        self.assertEqual(sum(1 for _, _, m in out if m.startswith("never matches")), 2)

    def test_robots_token_note(self):
        out = self.findings("[match:x]\nbot = Google-Extended\naction = deny\n")
        self.assertTrue(any(l == "note" and "robots.txt tokens" in m for l, _, m in out))


if __name__ == "__main__":
    unittest.main()
