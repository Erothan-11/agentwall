#!/usr/bin/env python3
# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Generate a synthetic nginx combined access log for a small shop, plus a range
cache built from the test fixtures, so the README example can be reproduced.

Every address is a documentation address (RFC 5737 / RFC 3849).

Usage: python3 tests/make_sample_log.py [--out FILE] [--cache-dir DIR] [--seed N]
"""

import argparse
import os
import random
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agentwall.verify import RangeCache  # noqa: E402

TZ = timezone(timedelta(hours=1))
DAY = datetime(2026, 12, 14, tzinfo=TZ)

# Official URLs mapped to fixture files. The example cache only knows these.
FIXTURE_CACHE = {
    "https://openai.com/gptbot.json": "gptbot.json",
    "https://openai.com/chatgpt-user.json": "chatgpt-user.json",
    "https://developers.google.com/static/search/apis/ipranges/googlebot.json": "googlebot.json",
    "https://claude.com/crawling/bots.json": "claude-bots.json",
}

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
]
GPTBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot"
CHATGPT_USER = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot"
CLAUDEBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
GOOGLEBOT = ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; "
             "+http://www.google.com/bot.html) Chrome/131.0.6778.204 Safari/537.36")
OLD_GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
BYTESPIDER = ("Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 "
              "(compatible; Bytespider; spider-feedback@bytedance.com)")
META = "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
OLD_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"

WORDS = ["space", "marine", "dwarf", "goblin", "dragon", "knight", "tank", "orc", "elf", "paint",
         "brush", "dice", "terrain", "starter", "box", "army", "codex", "battle", "tower", "ruins"]


class Site:
    def __init__(self, rnd):
        self.products = sorted({"/product/%s-%s-%s/" % (rnd.choice(WORDS), rnd.choice(WORDS), rnd.choice(WORDS))
                                for _ in range(160)})[:120]
        self.posts = ["/blog/%s-%s-guide/" % (a, b) for a in WORDS[:6] for b in WORDS[6:10]]
        self.categories = ["/category/%s/" % w for w in ("miniatures", "paints", "board-games", "books", "terrain")]
        self.shop_pages = ["/shop/"] + ["/shop/page/%d/" % n for n in range(2, 13)]

    def random_page(self, rnd):
        r = rnd.random()
        if r < 0.45:
            return rnd.choice(self.products)
        if r < 0.6:
            return rnd.choice(self.shop_pages)
        if r < 0.75:
            return rnd.choice(self.categories)
        if r < 0.9:
            return rnd.choice(self.posts)
        return rnd.choice(["/", "/contact/", "/cart/", "/about/"])


class Log:
    def __init__(self):
        self.lines = []

    def add(self, ts, ip, method, path, status, size, referer, ua):
        stamp = ts.strftime("%d/%b/%Y:%H:%M:%S %z")
        line = '%s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s"' % (
            ip, stamp, method, path, status, size, referer or "-", ua or "-")
        self.lines.append((ts, line))


def human_session(log, rnd, site, ip, ua, start):
    t = start
    referer = rnd.choice(["https://www.google.com/", "", "https://duckduckgo.com/", "https://www.example.com/forum/"])
    first = True
    for _ in range(rnd.randint(3, 12)):
        page = site.random_page(rnd)
        log.add(t, ip, "GET", page, 200, rnd.randint(18000, 65000), referer, ua)
        here = "https://shop.example.com" + page
        a = t
        if first:
            for asset in ("/wp-content/themes/shop/style.css?ver=6.7", "/wp-includes/js/jquery/jquery.min.js",
                          "/wp-content/themes/shop/main.js?ver=6.7"):
                a += timedelta(seconds=rnd.uniform(0.05, 0.4))
                log.add(a, ip, "GET", asset, 200, rnd.randint(9000, 90000), here, ua)
            a += timedelta(seconds=rnd.uniform(0.05, 0.4))
            log.add(a, ip, "GET", "/favicon.ico", 200, 1150, here, ua)
        for _ in range(rnd.randint(2, 5)):
            a += timedelta(seconds=rnd.uniform(0.05, 0.6))
            img = "/wp-content/uploads/2026/11/%s-%d.jpg" % (rnd.choice(WORDS), rnd.randint(1, 40))
            log.add(a, ip, "GET", img, rnd.choice([200, 200, 200, 304]), rnd.randint(20000, 240000), here, ua)
        first = False
        referer = here
        t = a + timedelta(seconds=rnd.uniform(8, 120))


def crawler(log, rnd, site, ip, ua, start, end, count, robots=True, images=False):
    times = sorted(start + timedelta(seconds=rnd.uniform(0, (end - start).total_seconds())) for _ in range(count))
    if robots:
        log.add(times[0] - timedelta(seconds=3), ip, "GET", "/robots.txt", 200, 312, "", ua)
    for t in times:
        if images and rnd.random() < 0.15:
            path = "/wp-content/uploads/2026/11/%s-%d.jpg" % (rnd.choice(WORDS), rnd.randint(1, 40))
        else:
            path = site.random_page(rnd)
        log.add(t, ip, "GET", path, 200, rnd.randint(18000, 65000), "", ua)


def generate(seed=7):
    rnd = random.Random(seed)
    site = Site(rnd)
    log = Log()

    # People: 55 sessions from one IPv4 /24, 15 from separate IPv6 /48s.
    v4 = rnd.sample(range(10, 250), 55)
    for host in v4:
        start = DAY + timedelta(hours=rnd.choice([8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 22]),
                                minutes=rnd.randint(0, 59), seconds=rnd.randint(0, 59))
        human_session(log, rnd, site, "198.51.100.%d" % host, rnd.choice(BROWSERS), start)
    for i in range(15):
        ip = "2001:db8:%x::%x" % (0x2000 + i * 7, rnd.randint(1, 0xffff))
        start = DAY + timedelta(hours=rnd.randint(9, 22), minutes=rnd.randint(0, 59))
        human_session(log, rnd, site, ip, rnd.choice(BROWSERS), start)

    # Declared crawlers from inside the fixture ranges.
    crawler(log, rnd, site, "192.0.2.5", GPTBOT, DAY, DAY + timedelta(hours=24), 300)
    crawler(log, rnd, site, "192.0.2.150", CLAUDEBOT, DAY, DAY + timedelta(hours=24), 200)
    crawler(log, rnd, site, "192.0.2.70", GOOGLEBOT, DAY, DAY + timedelta(hours=24), 120, images=True)
    crawler(log, rnd, site, "2001:db8:4860::1", GOOGLEBOT, DAY, DAY + timedelta(hours=24), 60, images=True)
    t = DAY + timedelta(hours=18, minutes=12)
    for page in site.products[:6]:
        log.add(t, "192.0.2.40", "GET", page, 200, rnd.randint(18000, 65000), "", CHATGPT_USER)
        t += timedelta(seconds=rnd.uniform(0.3, 2))

    # AI crawlers without a way to verify them.
    crawler(log, rnd, site, "192.0.2.220", BYTESPIDER, DAY + timedelta(hours=1), DAY + timedelta(hours=9), 150)
    crawler(log, rnd, site, "192.0.2.230", META, DAY + timedelta(hours=6), DAY + timedelta(hours=8), 80, robots=False)

    # Fake GPTBot: right User-Agent, wrong network, 260 pages in 25 minutes.
    crawler(log, rnd, site, "203.0.113.66", GPTBOT, DAY + timedelta(hours=14, minutes=5),
            DAY + timedelta(hours=14, minutes=30), 260, robots=False)
    # Fake Googlebot with an old User-Agent string.
    crawler(log, rnd, site, "203.0.113.67", OLD_GOOGLEBOT, DAY + timedelta(hours=10),
            DAY + timedelta(hours=11), 40, robots=False)

    # python-requests scraper walking ?page= and then every product.
    t = DAY + timedelta(hours=15, minutes=40)
    ua = "python-requests/2.32.3"
    for n in range(1, 91):
        log.add(t, "203.0.113.77", "GET", "/shop/?page=%d" % n, 200 if n <= 60 else 404,
                rnd.randint(15000, 40000) if n <= 60 else 520, "", ua)
        t += timedelta(seconds=rnd.uniform(0.4, 1.6))
    for page in site.products:
        log.add(t, "203.0.113.77", "GET", page, 200, rnd.randint(18000, 65000), "", ua)
        t += timedelta(seconds=rnd.uniform(0.4, 1.6))

    # Slow agent at night: browser-like UA, one request a minute, probing for secrets.
    t = DAY + timedelta(hours=2, minutes=3)
    bait = ["/.env", "/.env.backup", "/.git/config", "/wp-config.php.bak", "/wp-config.php~", "/phpinfo.php",
            "/xmlrpc.php", "/wp-json/wp/v2/users", "/backup.zip", "/db.sql", "/.aws/credentials",
            "/server-status", "/config.json", "/phpmyadmin/"]
    for i in range(180):
        if i % 7 == 3:
            path, status, size = bait[(i // 7) % len(bait)], 404, 548
        else:
            path, status, size = site.random_page(rnd), 200, rnd.randint(18000, 65000)
        log.add(t, "203.0.113.99", "GET", path, status, size, "", OLD_CHROME)
        t += timedelta(seconds=rnd.gauss(60, 3))

    # Distributed scraper: 18 IPv6 addresses in one /48, 20 product IDs each.
    start = DAY + timedelta(hours=11, minutes=20)
    for i in range(18):
        ip = "2001:db8:bad:1::%x" % (0x10 + i)
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36" % (
            108 + i % 6)
        t = start + timedelta(seconds=rnd.uniform(0, 60))
        for k in range(20):
            pid = 4000 + i * 20 + k
            log.add(t, ip, "GET", "/?post_type=product&p=%d" % pid, 200, rnd.randint(18000, 65000), "", ua)
            t += timedelta(seconds=min(90.0, rnd.expovariate(1 / 20.0)))

    lines = [l for _, l in sorted(log.lines, key=lambda x: x[0])]
    # Lines a parser has to survive.
    junk = ["", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", "-- MARK --",
            '198.51.100.20 - - [14/Dec/2026:12:00:01 +0100] "GET /cart/ HTTP/1.1" 200',
            "nginx: [warn] conflicting server name \"shop.example.com\" on 0.0.0.0:80, ignored"]
    for j, text in enumerate(junk):
        lines.insert(len(lines) * (j + 1) // (len(junk) + 1), text)
    return lines


def write_cache(cache_dir):
    cache = RangeCache(cache_dir)
    fetched = datetime(2026, 12, 14, tzinfo=timezone.utc)
    for url, name in FIXTURE_CACHE.items():
        with open(os.path.join(HERE, "fixtures", "ranges", name), encoding="utf-8") as f:
            cache.store(url, f.read(), fetched=fetched,
                        note="test fixture with documentation addresses, not the real list")
    cache.save()


def main():
    ap = argparse.ArgumentParser(description="Generate the synthetic sample access log.")
    ap.add_argument("--out", default=os.path.join(ROOT, "examples", "sample-access.log"))
    ap.add_argument("--cache-dir", default=os.path.join(ROOT, "examples", "range-cache"))
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    lines = generate(args.seed)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    write_cache(args.cache_dir)
    print("wrote %d lines to %s and the fixture range cache to %s" % (len(lines), args.out, args.cache_dir))


if __name__ == "__main__":
    main()
