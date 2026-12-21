# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
import ipaddress
import json
import os
import shutil
import socket
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

from helpers import fixture

from agentwall import verify
from agentwall.signatures import Signature

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)
GPT_URL = "https://openai.com/gptbot.json"
G_URL = "https://developers.google.com/static/search/apis/ipranges/googlebot.json"


def sig(name, verify_=("ranges",), ranges=(GPT_URL,), rdns=()):
    return Signature(name, "Op", name, "training", True, name, tuple(verify_), list(ranges), list(rdns), "")


class Prefixes(unittest.TestCase):
    def test_google_style(self):
        nets = verify.extract_prefixes(fixture("googlebot.json"))
        self.assertEqual(sorted(map(str, nets)), ["192.0.2.64/27", "2001:db8:4860::/48"])

    def test_variants(self):
        self.assertEqual([str(n) for n in verify.extract_prefixes(fixture("amazon-bare.json"))],
                         ["198.51.100.7/32", "198.51.100.8/32"])
        self.assertEqual(len(verify.extract_prefixes(fixture("ccbot-notes.json"))), 2)
        self.assertEqual(sorted(map(str, verify.extract_prefixes(fixture("plain-list.txt")))),
                         ["2001:db8:ffff::/48", "203.0.113.0/26"])
        other = json.dumps({"ipv4": ["192.0.2.0/24"], "ipv6": ["2001:db8::/32"], "updated": "2026-12-01"})
        self.assertEqual(len(verify.extract_prefixes(other)), 2)
        self.assertEqual(len(verify.extract_prefixes(json.dumps(["192.0.2.1", "nope"]))), 1)

    def test_rejects_html_and_empty(self):
        self.assertEqual(verify.extract_prefixes("<!doctype html><p>192.0.2.1</p>"), [])
        self.assertEqual(verify.extract_prefixes(""), [])
        self.assertEqual(verify.extract_prefixes('{"creationTime": "2026-12-01T00:00:00"}'), [])


class CacheTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cache = verify.RangeCache(self.dir)
        self.cache.store(GPT_URL, fixture("gptbot.json"), fetched=NOW - timedelta(days=1))
        self.cache.store(G_URL, fixture("googlebot.json"), fetched=NOW - timedelta(days=30))
        self.cache.save()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_roundtrip(self):
        again = verify.RangeCache(self.dir)
        self.assertEqual(len(again.networks(GPT_URL)), 2)
        self.assertEqual(again.fetched(GPT_URL), NOW - timedelta(days=1))
        self.assertIsNone(again.networks("https://example.com/none.json"))

    def test_update_keeps_old_copy_on_failure(self):
        def getter(url, timeout):
            if url == GPT_URL:
                raise OSError("network unreachable")
            return fixture("chatgpt-user.json")
        res = self.cache.update([GPT_URL, "https://example.com/new.json"], getter=getter)
        self.assertFalse(res[0]["ok"])
        self.assertEqual(res[0]["prefixes"], 2)
        self.assertTrue(res[1]["ok"])
        self.assertEqual(len(verify.RangeCache(self.dir).networks(GPT_URL)), 2)

    def test_update_rejects_html(self):
        res = self.cache.update(["https://example.com/page"], getter=lambda u, t: "<html></html>")
        self.assertFalse(res[0]["ok"])

    def verifier(self, **kw):
        return verify.Verifier(self.cache, now=NOW, **kw)

    def test_membership_v4_v6_and_spoof(self):
        s = sig("GPTBot")
        out = self.verifier().verify([("192.0.2.5", s), ("192.0.2.16", s), ("2001:db8:100:5::1", s),
                                      ("2001:db8:101::1", s), ("203.0.113.66", s), ("not-an-ip", s)])
        self.assertEqual(out[("192.0.2.5", "GPTBot")][0], verify.VERIFIED)
        self.assertEqual(out[("192.0.2.16", "GPTBot")][0], verify.SPOOFED)
        self.assertEqual(out[("2001:db8:100:5::1", "GPTBot")][0], verify.VERIFIED)
        self.assertEqual(out[("2001:db8:101::1", "GPTBot")][0], verify.SPOOFED)
        self.assertEqual(out[("203.0.113.66", "GPTBot")][0], verify.SPOOFED)
        self.assertEqual(out[("not-an-ip", "GPTBot")][0], verify.UNVERIFIABLE)

    def test_no_method_and_missing_cache(self):
        v = self.verifier()
        out = v.verify([("192.0.2.5", sig("Nothing", verify_=())),
                        ("192.0.2.5", sig("Missing", ranges=("https://example.com/x.json",)))])
        self.assertEqual(out[("192.0.2.5", "Nothing")][0], verify.UNVERIFIABLE)
        self.assertEqual(out[("192.0.2.5", "Missing")][0], verify.UNVERIFIABLE)
        self.assertTrue(any("not in cache" in w for w in v.warnings))

    def test_stale_warning(self):
        v = self.verifier()
        v.verify([("192.0.2.70", sig("Googlebot", ranges=(G_URL,)))])
        self.assertTrue(any("older than 7 days" in w for w in v.warnings))
        v = self.verifier()
        v.verify([("192.0.2.5", sig("GPTBot"))])
        self.assertEqual(v.warnings, [])


class FakeResolver:
    def __init__(self, ptr, forward):
        self.ptr, self.forward = ptr, forward

    def gethostbyaddr(self, ip):
        if ip not in self.ptr:
            raise socket.herror(1, "not found")
        return (self.ptr[ip], [], [ip])

    def getaddrinfo(self, host, port):
        if host not in self.forward:
            raise socket.gaierror(-2, "unknown")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, 1, 6, "", (a, 0)) for a in self.forward[host]]


class ReverseDNSTest(unittest.TestCase):
    def setUp(self):
        fake = FakeResolver(
            {"192.0.2.1": "crawl-192-0-2-1.googlebot.com.", "192.0.2.2": "host.example.net",
             "192.0.2.3": "crawl-x.googlebot.com", "2001:db8::1": "geo.googlebot.com"},
            {"crawl-192-0-2-1.googlebot.com": ["192.0.2.1"], "host.example.net": ["192.0.2.2"],
             "crawl-x.googlebot.com": ["198.51.100.1"], "geo.googlebot.com": ["2001:db8:0::1"]})
        self.dns = verify.ReverseDNS(1.0, 4, fake.gethostbyaddr, fake.getaddrinfo)
        self.cache = verify.RangeCache(tempfile.mkdtemp())
        self.sig = sig("Googlebot", verify_=("rdns",), ranges=(), rdns=("googlebot.com", "google.com"))

    def tearDown(self):
        shutil.rmtree(self.cache.dir)

    def test_fcrdns(self):
        v = verify.Verifier(self.cache, rdns=True, now=NOW, resolver=self.dns)
        ips = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "2001:db8::1"]
        out = v.verify([(ip, self.sig) for ip in ips])
        st = {ip: out[(ip, "Googlebot")][0] for ip in ips}
        self.assertEqual(st, {"192.0.2.1": verify.VERIFIED, "192.0.2.2": verify.SPOOFED,
                              "192.0.2.3": verify.SPOOFED, "192.0.2.4": verify.SPOOFED,
                              "2001:db8::1": verify.VERIFIED})
        self.assertIn("example.net", out[("192.0.2.2", "Googlebot")][1])

    def test_rdns_disabled(self):
        v = verify.Verifier(self.cache, rdns=False, now=NOW, resolver=self.dns)
        out = v.verify([("192.0.2.1", self.sig)])
        self.assertEqual(out[("192.0.2.1", "Googlebot")], (verify.UNVERIFIABLE, "needs reverse DNS, use --rdns"))

    def test_rdns_rescues_address_outside_ranges(self):
        self.cache.store(G_URL, fixture("googlebot.json"), fetched=NOW)
        both = sig("Googlebot", verify_=("ranges", "rdns"), ranges=(G_URL,), rdns=("googlebot.com",))
        v = verify.Verifier(self.cache, rdns=True, now=NOW, resolver=self.dns)
        out = v.verify([("192.0.2.1", both), ("192.0.2.2", both), ("192.0.2.70", both)])
        self.assertEqual(out[("192.0.2.1", "Googlebot")][0], verify.VERIFIED)
        self.assertEqual(out[("192.0.2.2", "Googlebot")][0], verify.SPOOFED)
        self.assertEqual(out[("192.0.2.70", "Googlebot")][1], "in published range 192.0.2.64/27")

    def test_timeout_and_cache(self):
        calls = []

        def slow(ip):
            calls.append(ip)
            time.sleep(3)
            raise socket.herror(1, "late")
        dns = verify.ReverseDNS(0.2, 2, slow, socket.getaddrinfo)
        start = time.monotonic()
        res = dns.lookup_many(["192.0.2.9", "192.0.2.9"])
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertEqual(res["192.0.2.9"][2], "lookup timed out")
        dns.lookup_many(["192.0.2.9"])
        self.assertEqual(calls, ["192.0.2.9"])

    def test_host_matches(self):
        self.assertTrue(verify.host_matches("a.googlebot.com.", ["googlebot.com"]))
        self.assertTrue(verify.host_matches("googlebot.com", ["googlebot.com"]))
        self.assertFalse(verify.host_matches("evilgooglebot.com", ["googlebot.com"]))
        self.assertFalse(verify.host_matches("googlebot.com.example.net", ["googlebot.com"]))

    def test_ip_parsing(self):
        self.assertEqual(verify.parse_ip("[2001:db8::1]"), ipaddress.ip_address("2001:db8::1"))
        self.assertIsNone(verify.parse_ip("example.com"))


if __name__ == "__main__":
    unittest.main()
