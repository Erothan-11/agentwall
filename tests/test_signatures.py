# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
import os
import tempfile
import unittest

import helpers  # noqa: F401  (sets sys.path)

from agentwall import signatures

UAS = {
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot": "GPTBot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot": "OAI-SearchBot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot": "ChatGPT-User",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)": "ClaudeBot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)": "Claude-User",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.6778.204 Safari/537.36": "Googlebot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/131.0.0.0 Safari/537.36": "bingbot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)": "PerplexityBot",
    "CCBot/2.0 (https://commoncrawl.org/faq/)": "CCBot",
    "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)": "Bytespider",
    "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)": "meta-externalagent",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)": "Applebot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36": "Amazonbot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)": "MistralAI-User",
    "DuckAssistBot/1.2; (+http://duckduckgo.com/duckassistbot.html)": "DuckAssistBot",
    "python-requests/2.32.3": "python-requests",
    "curl/8.5.0": "curl",
    "Go-http-client/2.0": "Go-http-client",
    "Scrapy/2.11.2 (+https://scrapy.org)": "Scrapy",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36": "HeadlessChrome",
}


class DefaultFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sigs = signatures.load()
        cls.matcher = signatures.Matcher(cls.sigs)

    def test_loads_and_is_consistent(self):
        names = [s.name for s in self.sigs]
        self.assertEqual(len(names), len(set(names)))
        for s in self.sigs:
            self.assertIn(s.purpose, signatures.PURPOSES)
            self.assertTrue(s.robots_token or s.regex is not None, s.name)
            for url in s.ranges:
                self.assertTrue(url.startswith("https://"), url)

    def test_known_user_agents(self):
        for ua, name in UAS.items():
            sig = self.matcher.match(ua)
            self.assertIsNotNone(sig, ua)
            self.assertEqual(sig.name, name, ua)

    def test_browsers_and_tokens_do_not_match(self):
        for ua in ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                   "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
                   "", "Google-Extended", "Applebot-Extended"):
            self.assertIsNone(self.matcher.match(ua), ua)

    def test_tokens_documented(self):
        tokens = {s.name for s in self.sigs if s.robots_token}
        self.assertTrue({"Google-Extended", "Applebot-Extended"} <= tokens)


class BadFiles(unittest.TestCase):
    def load_text(self, text):
        fd, path = tempfile.mkstemp(suffix=".ini")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        try:
            return signatures.load(path)
        finally:
            os.remove(path)

    def test_unknown_purpose(self):
        with self.assertRaises(signatures.SignatureError):
            self.load_text("[x]\npurpose = spying\nua_regex = x\n")

    def test_ranges_without_url(self):
        with self.assertRaises(signatures.SignatureError):
            self.load_text("[x]\npurpose = training\nua_regex = x\nverify = ranges\n")

    def test_bad_regex(self):
        with self.assertRaises(signatures.SignatureError):
            self.load_text("[x]\npurpose = training\nua_regex = (\n")

    def test_minimal(self):
        sigs = self.load_text("[Mine]\npurpose = scraper-library\nua_regex = ^mybot/\n")
        self.assertEqual(sigs[0].operator, "Mine")
        self.assertFalse(sigs[0].ai)
        self.assertEqual(sigs[0].verify, ())


if __name__ == "__main__":
    unittest.main()
