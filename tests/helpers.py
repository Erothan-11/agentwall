# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared helpers for the test suite."""

import io
import os
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")
RANGES = os.path.join(FIXTURES, "ranges")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agentwall.logparse import Record  # noqa: E402

T0 = datetime(2026, 12, 14, 10, 0, 0, tzinfo=timezone.utc)
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def fixture(name):
    with open(os.path.join(RANGES, name), encoding="utf-8") as f:
        return f.read()


def rec(ip, seconds, path, status=200, size=1000, referer="", ua=CHROME):
    return Record(ip, T0 + timedelta(seconds=seconds), "GET", path, status, size, referer, ua)


def human_records(ip="198.51.100.10", pages=12):
    out, t = [], 0.0
    ref = "https://www.example.com/"
    for i in range(pages):
        page = "/product/item-%s/" % "abcdefghijklmnop"[i]
        out.append(rec(ip, t, page, referer=ref))
        here = "https://shop.example.com" + page
        a = t
        if i == 0:
            for asset in ("/style.css", "/app.js", "/favicon.ico"):
                a += 0.2
                out.append(rec(ip, a, asset, referer=here))
        for k in range(3):
            a += 0.3
            out.append(rec(ip, a, "/img/%d-%d.jpg" % (i, k), referer=here))
        ref = here
        t = a + 15 + (i * 37) % 70
    return out


def scraper_records(ip="203.0.113.77", ua="python-requests/2.32.3"):
    return [rec(ip, i * 0.8, "/shop/?page=%d" % (i + 1), ua=ua) for i in range(80)]


class FakeStdin:
    def __init__(self, data):
        self.buffer = io.BufferedReader(io.BytesIO(data))

    def isatty(self):
        return False
