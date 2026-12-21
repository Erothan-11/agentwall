# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
import gzip
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from helpers import FakeStdin

from agentwall import logparse

COMBINED = ('198.51.100.10 - - [14/Dec/2026:10:00:01 +0100] "GET /shop/?page=2 HTTP/1.1" 200 5120 '
            '"https://shop.example.com/" "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"')
COMMON = '203.0.113.5 - frank [14/Dec/2026:10:00:02 -0500] "POST /wp-login.php HTTP/1.0" 302 -'
TRAEFIK_CLF = ('192.0.2.7 - - [14/Dec/2026:09:00:03 +0000] "GET /api/items HTTP/2.0" 404 19 "-" '
               '"curl/8.5.0" 1234 "shop@docker" "http://172.18.0.5:80" 37ms')
TRAEFIK_JSON = json.dumps({
    "ClientAddr": "[2001:db8::7]:51234", "ClientHost": "2001:db8::7",
    "StartUTC": "2026-12-14T09:00:04.123456789Z", "RequestMethod": "GET",
    "RequestPath": "/product/a/?x=1", "RequestHost": "shop.example.com",
    "DownstreamStatus": 200, "DownstreamContentSize": 4321, "Duration": 15000000,
    "request_User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
    "request_Referer": "-"})


class LineFormats(unittest.TestCase):
    def test_combined(self):
        fmt, r = logparse.parse_line(COMBINED)
        self.assertEqual(fmt, "combined")
        self.assertEqual((r.ip, r.method, r.path, r.status, r.size), ("198.51.100.10", "GET", "/shop/?page=2", 200, 5120))
        self.assertEqual(r.referer, "https://shop.example.com/")
        self.assertIn("Firefox", r.ua)
        self.assertEqual(r.ts, datetime(2026, 12, 14, 9, 0, 1, tzinfo=timezone.utc))
        self.assertEqual(r.ts.utcoffset(), timedelta(hours=1))

    def test_escaped_quotes(self):
        nginx = COMBINED.replace("Firefox/133.0", 'Firefox/133.0 \\x22quoted\\x22')
        apache = COMBINED.replace("Firefox/133.0", 'Firefox/133.0 \\"quoted\\"')
        for line in (nginx, apache):
            fmt, r = logparse.parse_line(line)
            self.assertEqual(fmt, "combined")
            self.assertTrue(r.ua.endswith('"quoted"'))

    def test_common(self):
        fmt, r = logparse.parse_line(COMMON)
        self.assertEqual(fmt, "common")
        self.assertEqual((r.method, r.path, r.status, r.size, r.ua), ("POST", "/wp-login.php", 302, 0, ""))
        self.assertEqual(r.ts, datetime(2026, 12, 14, 15, 0, 2, tzinfo=timezone.utc))

    def test_traefik_clf(self):
        fmt, r = logparse.parse_line(TRAEFIK_CLF)
        self.assertEqual(fmt, "traefik-clf")
        self.assertEqual((r.status, r.ua, r.referer), (404, "curl/8.5.0", ""))
        self.assertAlmostEqual(r.duration, 0.037)

    def test_traefik_json(self):
        fmt, r = logparse.parse_line(TRAEFIK_JSON)
        self.assertEqual(fmt, "traefik-json")
        self.assertEqual((r.ip, r.host, r.status, r.size), ("2001:db8::7", "shop.example.com", 200, 4321))
        self.assertEqual(r.ts.microsecond, 123456)
        self.assertAlmostEqual(r.duration, 0.015)
        self.assertEqual(r.referer, "")

    def test_traefik_json_client_addr_only(self):
        d = json.loads(TRAEFIK_JSON)
        del d["ClientHost"]
        _, r = logparse.parse_line(json.dumps(d))
        self.assertEqual(r.ip, "2001:db8::7")

    def test_junk(self):
        for line in ("", "garbage", "\x16\x03\x01", '{"not": "traefik"}', "{broken json",
                     '198.51.100.1 - - [99/Foo/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
                     '198.51.100.1 - - [14/Dec/2026:12:00:01 +0100] "GET /cart/ HTTP/1.1" 200'):
            self.assertEqual(logparse.parse_line(line), (None, None), line)

    def test_bad_request_line_kept(self):
        line = '198.51.100.1 - - [14/Dec/2026:10:00:00 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"'
        fmt, r = logparse.parse_line(line)
        self.assertEqual((fmt, r.method, r.path, r.status), ("combined", "-", "", 400))


class Inputs(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, name, lines, gz=False):
        path = os.path.join(self.dir, name)
        data = ("\n".join(lines) + "\n").encode("utf-8")
        if gz:
            with gzip.open(path, "wb") as f:
                f.write(data)
        else:
            with open(path, "wb") as f:
                f.write(data)
        return path

    def test_detect_per_file_and_count_junk(self):
        a = self.write("access.log", [COMBINED, COMBINED, "junk line", COMMON])
        b = self.write("traefik.json", [TRAEFIK_JSON, TRAEFIK_JSON, "{"])
        stats = logparse.ParseStats()
        recs = list(logparse.iter_records([a, b], stats=stats))
        self.assertEqual(len(recs), 5)
        self.assertEqual(stats.junk, 2)
        self.assertEqual([f["format"] for f in stats.files], ["combined", "traefik-json"])

    def test_forced_format(self):
        a = self.write("access.log", [COMBINED, COMMON, TRAEFIK_CLF])
        stats = logparse.ParseStats()
        recs = list(logparse.iter_records([a], fmt="common", stats=stats))
        self.assertEqual(len(recs), 1)
        self.assertEqual(stats.junk, 2)

    def test_gzip_and_glob(self):
        self.write("access.log.1", [COMBINED])
        self.write("access.log.2.gz", [COMBINED, TRAEFIK_CLF], gz=True)
        paths = logparse.expand_inputs([os.path.join(self.dir, "access.log.*")])
        self.assertEqual(len(paths), 2)
        self.assertEqual(len(list(logparse.iter_records(paths))), 3)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            logparse.expand_inputs([os.path.join(self.dir, "nope.log")])
        with self.assertRaises(FileNotFoundError):
            logparse.expand_inputs([os.path.join(self.dir, "*.nothing")])

    def test_stdin_plain_and_gzip(self):
        data = ("\n".join([COMBINED, TRAEFIK_CLF]) + "\n").encode()
        for payload in (data, gzip.compress(data)):
            with mock.patch("sys.stdin", FakeStdin(payload)):
                stats = logparse.ParseStats()
                recs = list(logparse.iter_records(["-"], stats=stats))
            self.assertEqual(len(recs), 2)
            self.assertEqual(stats.files[0]["name"], "<stdin>")

    def test_since_until(self):
        early = COMBINED.replace("10:00:01", "08:00:00")
        late = COMBINED.replace("10:00:01", "12:00:00")
        path = self.write("a.log", [early, COMBINED, late])
        since = logparse.parse_time_arg("2026-12-14T08:30:00Z")
        until = logparse.parse_time_arg("2026-12-14T10:00:00Z")
        stats = logparse.ParseStats()
        recs = list(logparse.iter_records([path], since=since, until=until, stats=stats))
        self.assertEqual(len(recs), 1)
        self.assertEqual(stats.filtered, 2)


class TimeArgs(unittest.TestCase):
    def test_relative(self):
        now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(logparse.parse_time_arg("24h", now), now - timedelta(hours=24))
        self.assertEqual(logparse.parse_time_arg("7d", now), now - timedelta(days=7))
        self.assertEqual(logparse.parse_time_arg("30m", now), now - timedelta(minutes=30))

    def test_absolute(self):
        self.assertEqual(logparse.parse_time_arg("2026-12-01"), datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.assertEqual(logparse.parse_time_arg("2026-12-01T10:00:00+01:00"),
                         datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc))
        with self.assertRaises(ValueError):
            logparse.parse_time_arg("yesterday")


if __name__ == "__main__":
    unittest.main()
