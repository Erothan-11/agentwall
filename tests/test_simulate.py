# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall policy' check, build, simulate and diff from the command line."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from helpers import ROOT

from agentwall import cli
from agentwall.simulate import Bucket

CACHE = os.path.join(ROOT, "examples", "range-cache")
SAMPLE = os.path.join(ROOT, "examples", "sample-access.log")
EXAMPLE = os.path.join(ROOT, "policies", "example.ini")
PRESETS = os.path.join(ROOT, "policies", "presets")

HARMFUL = """
[defaults]
spoofed = deny

[match:no-products]
paths = /product/*
action = deny
"""


class PolicyCommands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.harmful = os.path.join(cls.dir, "harmful.ini")
        with open(cls.harmful, "w", encoding="utf-8") as f:
            f.write(HARMFUL)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def simulate(self, policy_file, *extra):
        code, out, err = self.run_cli("policy", "simulate", "--cache-dir", CACHE, "--json",
                                      policy_file, SAMPLE, *extra)
        return code, json.loads(out)

    def test_simulate_example(self):
        code, d = self.simulate(EXAMPLE)
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(d["requests"], 4661)
        self.assertEqual(d["humans"]["requests"], 2690)
        self.assertEqual(d["humans"]["blocked"], 0)
        self.assertEqual(d["categories"]["spoofed"], {"denied": 300})
        entries = {e["entry"]: e for e in d["entries"]}
        self.assertEqual(entries["match:spoofed"]["requests"], 300)
        self.assertEqual(entries["match:training"]["outcomes"], {"denied": 707})
        self.assertEqual(entries["defaults.deny_above"]["clients"], 1)       # the night-time prober
        self.assertIn("match:login-bruteforce", d["never_hit"])
        self.assertEqual(sum(o["requests"] for o in d["outcomes"].values()), d["requests"])
        self.assertGreater(d["bytes_saved"], 40 * 1024 * 1024)

    def test_simulate_human_threshold(self):
        code, d = self.simulate(self.harmful)
        self.assertEqual(code, cli.EXIT_ALERT)
        self.assertTrue(d["over_limit"])
        self.assertGreater(d["humans"]["blocked"], 100)
        self.assertTrue(d["human_blocked_paths"][0]["path"].startswith("/product/"))
        self.assertEqual(list(d["human_blocked_paths"][0]["entries"]), ["match:no-products"])
        code, _ = self.simulate(self.harmful, "--max-human-deny", "100")
        self.assertEqual(code, cli.EXIT_OK)

    def test_simulate_terminal(self):
        code, out, _ = self.run_cli("policy", "simulate", "--cache-dir", CACHE, "--no-color", EXAMPLE, SAMPLE)
        self.assertEqual(code, cli.EXIT_OK)
        for section in ("Outcome", "Estimated false positives", "Per category", "Entries (first match wins)",
                        "never hit:"):
            self.assertIn(section, out)
        self.assertNotIn("\033[", out)

    def test_presets_have_no_false_positives_on_sample(self):
        for f in sorted(os.listdir(PRESETS)):
            code, d = self.simulate(os.path.join(PRESETS, f))
            self.assertEqual(code, cli.EXIT_OK, f)
            self.assertEqual(d["humans"]["blocked"], 0, f)

    def test_check(self):
        code, out, _ = self.run_cli("policy", "check", "--no-color", EXAMPLE)
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("0 errors, 0 warnings", out)
        code, out, _ = self.run_cli("policy", "check", "--no-color", self.harmful)
        self.assertEqual(code, cli.EXIT_ALERT)
        self.assertIn("harmful.ini:5: warning: [match:no-products] deny also applies to human visitors", out)
        bad = os.path.join(self.dir, "bad.ini")
        with open(bad, "w") as f:
            f.write("[match:x]\naction = maybe\n")
        code, out, _ = self.run_cli("policy", "check", "--json", bad)
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertEqual(json.loads(out)["findings"][0]["line"], 2)
        code, _, err = self.run_cli("policy", "simulate", "--cache-dir", CACHE, bad, SAMPLE)
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("unknown action", err)

    def test_build_and_diff(self):
        out_dir = os.path.join(self.dir, "build")
        code, out, err = self.run_cli("policy", "build", "--cache-dir", CACHE, "-o", out_dir, "--target",
                                      "robots,nginx", EXAMPLE)
        self.assertEqual(code, cli.EXIT_OK)
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "nginx", "agentwall-http.conf")))
        self.assertFalse(os.path.exists(os.path.join(out_dir, "traefik")))
        self.assertIn("cannot be verified by address", err)
        code, out, _ = self.run_cli("policy", "build", "--cache-dir", CACHE, "-o", out_dir, "--target",
                                    "robots,nginx", "--diff", EXAMPLE)
        self.assertEqual((code, out.strip()), (cli.EXIT_OK, "no changes in %s" % out_dir))
        code, out, _ = self.run_cli("policy", "build", "--cache-dir", CACHE, "-o", out_dir, "--target",
                                    "robots,nginx", "--diff", os.path.join(PRESETS, "lockdown.ini"))
        self.assertEqual(code, cli.EXIT_ALERT)
        self.assertIn("+++ b/robots/robots.txt", out)
        code, _, err = self.run_cli("policy", "build", "--target", "iis", "-o", out_dir, EXAMPLE)
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_build_with_detect(self):
        out_dir = os.path.join(self.dir, "with-detect")
        det = os.path.join(ROOT, "tests", "fixtures", "detect-small.json")
        code, _, _ = self.run_cli("policy", "build", "--cache-dir", CACHE, "-o", out_dir, "--target",
                                  "nftables", "--detect", det, EXAMPLE)
        self.assertEqual(code, cli.EXIT_OK)
        with open(os.path.join(out_dir, "nftables", "agentwall.nft")) as f:
            self.assertIn("203.0.113.99/32", f.read())
        code, _, err = self.run_cli("policy", "build", "--cache-dir", CACHE, "-o", out_dir, "--detect",
                                    EXAMPLE, EXAMPLE)
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_policy_diff(self):
        code, out, _ = self.run_cli("policy", "diff", "--no-color", EXAMPLE, EXAMPLE)
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("no differences", out)
        code, out, _ = self.run_cli("policy", "diff", "--json", "--cache-dir", CACHE, EXAMPLE, self.harmful, SAMPLE)
        self.assertEqual(code, cli.EXIT_ALERT)
        d = json.loads(out)
        kinds = {(c["change"], c["entry"]) for c in d["changes"]}
        self.assertIn(("added", "match:no-products"), kinds)
        self.assertIn(("removed", "match:training"), kinds)
        self.assertIn(("changed", "defaults.unknown"), kinds)
        self.assertEqual(d["impact"]["humans_blocked"]["old"], 0)
        self.assertGreater(d["impact"]["humans_blocked"]["new"], 100)


class LeakyBucket(unittest.TestCase):
    def test_matches_nginx_nodelay(self):
        # 10/min, burst 5, requests 10 ms apart: nginx lets 6 through (measured on nginx 1.24).
        b = Bucket(10 / 60.0, 5)
        self.assertEqual([b.take("a", i * 0.01) for i in range(8)], [True] * 6 + [False] * 2)
        self.assertTrue(b.take("other", 0.1))
        self.assertTrue(b.take("a", 7.0))      # one slot drained after 6 s
        self.assertFalse(b.take("a", 7.01))


if __name__ == "__main__":
    unittest.main()
