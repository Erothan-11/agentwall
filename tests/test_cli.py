# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end runs of 'agentwall detect' on the generated sample log."""

import contextlib
import csv
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import FakeStdin

import make_sample_log
from agentwall import cli


class Detect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.log = os.path.join(cls.dir, "access.log")
        cls.cache = os.path.join(cls.dir, "cache")
        lines = make_sample_log.generate(7)
        with open(cls.log, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        make_sample_log.write_cache(cls.cache)
        cls.lines = lines

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_json_report(self):
        code, out, _ = self.run_cli("detect", "--cache-dir", self.cache, "--json", self.log)
        self.assertEqual(code, cli.EXIT_ALERT)
        d = json.loads(out)
        self.assertEqual(d["input"]["junk"], 4)
        clients = {c["ip"]: c for c in d["clients"]}
        self.assertEqual(clients["192.0.2.5"]["verification"]["GPTBot"]["status"], "verified")
        self.assertEqual(clients["192.0.2.5"]["category"], "verified-ai")
        self.assertEqual(clients["192.0.2.70"]["category"], "verified-search")
        self.assertEqual(clients["192.0.2.220"]["category"], "unverified-ai")
        spoofed = {(s["ip"], s["claims"]) for s in d["spoofers"]}
        self.assertEqual(spoofed, {("203.0.113.66", "GPTBot"), ("203.0.113.67", "Googlebot")})
        high = {c["ip"] for c in d["high_score_clients"]}
        self.assertEqual(high, {"203.0.113.77", "203.0.113.99"})
        self.assertEqual([n["network"] for n in d["high_score_networks"]], ["2001:db8:bad::/48"])
        humans = [c for c in d["clients"] if c["ip"].startswith("198.51.100.")]
        self.assertTrue(humans and all(c["category"] == "human" for c in humans))
        self.assertEqual(sum(d["timeline"]["series"]["all"]), d["summary"]["requests"])

    def test_terminal_and_csv(self):
        code, out, _ = self.run_cli("detect", "--cache-dir", self.cache, "--no-color", self.log)
        self.assertEqual(code, cli.EXIT_ALERT)
        for section in ("Summary", "Bot operators", "Spoofed bots", "High-score clients", "Timeline"):
            self.assertIn(section, out)
        self.assertNotIn("\033[", out)
        code, out, _ = self.run_cli("detect", "--cache-dir", self.cache, "--csv", self.log)
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(set(rows[0]), set(cli.report.CSV_FIELDS))
        self.assertIn("203.0.113.66", {r["ip"] for r in rows})

    def test_clean_log_exits_zero(self):
        clean = os.path.join(self.dir, "clean.log")
        with open(clean, "w", encoding="utf-8") as f:
            f.write("\n".join(l for l in self.lines if l.startswith("198.51.100.") or l.startswith("192.0.2.5 ")) + "\n")
        code, _, _ = self.run_cli("detect", "--cache-dir", self.cache, "--json", clean)
        self.assertEqual(code, cli.EXIT_OK)

    def test_fail_threshold(self):
        code, _, _ = self.run_cli("detect", "--cache-dir", self.cache, "--json", "--until", "2026-12-14T01:00:00+01:00",
                                  "--fail-threshold", "100", self.log)
        self.assertEqual(code, cli.EXIT_OK)

    def test_stdin(self):
        with open(self.log, "rb") as f:
            data = f.read()
        with mock.patch("sys.stdin", FakeStdin(data)):
            code, out, _ = self.run_cli("detect", "--cache-dir", self.cache, "--json")
        self.assertEqual(code, cli.EXIT_ALERT)
        self.assertEqual(json.loads(out)["input"]["files"][0]["name"], "<stdin>")

    def test_errors(self):
        code, _, err = self.run_cli("detect", "--cache-dir", self.cache, os.path.join(self.dir, "missing.log"))
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("no such file", err)
        junk = os.path.join(self.dir, "junk.log")
        with open(junk, "w") as f:
            f.write("not a log\n")
        code, _, _ = self.run_cli("detect", "--cache-dir", self.cache, junk)
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_missing_cache_warns(self):
        empty = os.path.join(self.dir, "empty-cache")
        code, out, _ = self.run_cli("detect", "--cache-dir", empty, "--json", self.log)
        d = json.loads(out)
        self.assertTrue(any("not in cache" in w for w in d["warnings"]))
        self.assertEqual(d["spoofers"], [])

    def test_signatures_command(self):
        code, out, _ = self.run_cli("signatures")
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("robots.txt token only", out)


if __name__ == "__main__":
    unittest.main()
