#!/usr/bin/env python3
# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Generate the guard samples: examples/guard-access.log (combined format) and
examples/guard-events.jsonl (what the WordPress bridge writes for the same
day). Identifiers in the events are HMACs made with examples/guard-sample.secret,
an example secret that must never be used for real.

  198.51.100.10-29   people browsing; a few log in, one forgets her password
                     (four failures, a reset, then a good login)
  198.51.100.20      the shop's own till: wp-admin and WooCommerce REST orders,
                     staff login, test payments of 1.00 at the counter
  203.0.113.21-24    credential stuffing from one /24: lists of emails, mostly
                     unknown here, posted straight to wp-login.php every 4 s
  2001:db8:77::1-3   password spraying: one try per existing account, every 90 s
  six networks       one account ("admin") failing from six networks
  2001:db8:c3::200   xmlrpc.php system.multicall, hundreds of logins per request
  2001:db8:c0::77    card testing: 24 checkouts of 1-3 EUR, 19 declined, 9 cards
  2001:db8:c1::88    coupon guessing: 30 invalid codes shaped AAAA9999
  2001:db8:c4::150   12 signups in an hour, disposable domains, one mailbox with +tags
  2001:db8:c2::99    password reset requested for 15 accounts
  2001:db8:c5::77    an existing customer logs in from a new device and network
                     and changes the account email

Usage: python3 tests/make_guard_sample.py [--log FILE] [--events FILE]
"""

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agentwall import events  # noqa: E402
from agentwall.dconfig import load_secret  # noqa: E402
from agentwall.guard.observe import code_shape  # noqa: E402
from agentwall.guard.privacy import Hasher, email_parts  # noqa: E402

SECRET = os.path.join(ROOT, "examples", "guard-sample.secret")
BASE = datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
BOT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
DISPOSABLE = ("mailinator.com", "yopmail.com", "sharklasers.com")


class Out:
    def __init__(self, h):
        self.h = h
        self.lines = []
        self.evs = []

    def req(self, ip, sec, method, path, status, size=1200, ua=CHROME, ref="-"):
        ts = BASE + timedelta(seconds=sec)
        self.lines.append((sec, '%s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s"' % (
            ip, ts.strftime("%d/%b/%Y:%H:%M:%S +0000"), method, path, status, size, ref, ua)))

    def ev(self, etype, ip, sec, **kw):
        t = (BASE + timedelta(seconds=sec)).timestamp()
        self.evs.append((sec, events.make("wp-guard", etype, ip, t=t, signal="input", score=0,
                                          evidence={}, **kw)))

    def acct(self, login):
        return self.h.account(login)

    def browse(self, ip, sec, n=3, ua=CHROME):
        self.req(ip, sec, "GET", "/", 200, 25000, ua)
        self.req(ip, sec + 0.4, "GET", "/wp-content/themes/shop/style.css", 200, 9000, ua, "https://www.example.com/")
        for i in range(n):
            self.req(ip, sec + 5 + i * 20, "GET", "/product/item-%d/" % i, 200, 30000, ua, "https://www.example.com/")
            self.req(ip, sec + 5.3 + i * 20, "GET", "/wp-content/uploads/item-%d.jpg" % i, 200, 50000, ua,
                     "https://www.example.com/product/item-%d/" % i)


def build(h):
    o = Out(h)
    dev = lambda ua: h.h("device", ua)  # noqa: E731

    # People.
    for i in range(20):
        ip = "198.51.100.%d" % (10 + i)
        if ip == "198.51.100.20":
            continue
        start = 3600 * 8 + i * 900
        o.browse(ip, start)
        if i % 4 == 0:
            acct = "customer%02d@example.org" % i
            o.req(ip, start + 80, "POST", "/my-account/", 302, 0, ref="https://www.example.com/my-account/")
            o.ev("login-ok", ip, start + 80, account=o.acct(acct), via="wc", device=dev(CHROME))
    # The one who forgot her password.
    ip, start, acct = "198.51.100.27", 3600 * 11, "customer17@example.org"
    o.browse(ip, start - 60)
    for k in range(4):
        o.req(ip, start + k * 25, "POST", "/wp-login.php", 200, 4500, ref="https://www.example.com/wp-login.php")
        o.ev("login-failed", ip, start + k * 25, account=o.acct(acct), reason="bad-password", via="form")
    o.req(ip, start + 140, "POST", "/wp-login.php?action=lostpassword", 302, 0)
    o.ev("reset-request", ip, start + 140, account=o.acct(acct), known=True)
    o.req(ip, start + 600, "POST", "/wp-login.php", 302, 0)
    o.ev("login-ok", ip, start + 600, account=o.acct(acct), via="form", device=dev(CHROME))

    # The till: staff login, wp-admin, REST orders, small test payments.
    ip = "198.51.100.20"
    for day_h in (9, 13, 17):
        s = 3600 * day_h
        o.req(ip, s, "POST", "/wp-login.php", 302, 0, ua=FIREFOX)
        o.ev("login-ok", ip, s, account=o.acct("till"), via="form", staff=True, device=dev(FIREFOX))
        o.req(ip, s + 2, "GET", "/wp-admin/", 200, 60000, ua=FIREFOX)
        for k in range(10):
            o.req(ip, s + 60 + k * 120, "POST", "/wp-json/wc/v3/orders", 201, 3000, ua="WooCommerce POS/1.6")
            res = "ok" if k % 3 == 0 else "declined"
            o.ev("checkout", ip, s + 60 + k * 120, session=h.h("session", "till-%d" % day_h), result=res,
                 amount=1.00, currency="EUR", gateway="pos-card", staff=True, pm=h.h("pm", "till-card-%d" % k))

    # Credential stuffing from 203.0.113.21-24.
    for n, ip in enumerate(("203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24")):
        s = 3600 * 2 + n * 7
        for k in range(40):
            t = s + k * 4.0 + (k % 3) * 0.1
            login = "leak%03d@example.net" % (n * 40 + k)
            known = (k % 9 == 0)
            o.req(ip, t, "POST", "/wp-login.php", 200, 4400, ua=BOT_UA)
            o.ev("login-failed", ip, t, account=o.acct(login), reason="bad-password" if known else "unknown-user",
                 via="form")

    # Password spraying from 2001:db8:77::/48: one try per existing account.
    for n in range(3):
        ip = "2001:db8:77::%d" % (n + 1)
        for k in range(10):
            t = 3600 * 4 + n * 30 + k * 90
            o.req(ip, t, "POST", "/wp-login.php", 200, 4400, ua=FIREFOX)
            o.ev("login-failed", ip, t, account=o.acct("customer%02d@example.org" % (n * 10 + k)),
                 reason="bad-password", via="form")

    # One account from six networks.
    for n, ip in enumerate(("192.0.2.31", "198.51.100.231", "203.0.113.131", "2001:db8:1::5", "2001:db8:2::5",
                            "2001:db8:3::5")):
        for k in range(3):
            t = 3600 * 5 + n * 300 + k * 40
            o.req(ip, t, "POST", "/wp-login.php", 200, 4400, ua=CHROME)
            o.ev("login-failed", ip, t, account=o.acct("admin"), reason="bad-password", via="form")

    # xmlrpc.php system.multicall.
    ip = "2001:db8:c3::200"
    for k in range(4):
        t = 3600 * 3 + k * 30
        o.req(ip, t, "POST", "/xmlrpc.php", 200, 180000, ua="python-requests/2.32.3")
        o.ev("xmlrpc", ip, t, method="system.multicall", logins=250, failures=250,
             accounts=[o.acct("user%02d" % j) for j in range(k * 5, k * 5 + 25)])

    # Card testing.
    ip, sess = "2001:db8:c0::77", h.h("session", "card-test-session")
    o.browse(ip, 3600 * 6 - 120, n=1)
    for k in range(24):
        t = 3600 * 6 + k * 35
        o.req(ip, t, "POST", "/?wc-ajax=checkout", 200, 300)
        o.ev("checkout", ip, t, session=sess, result="ok" if k % 5 == 0 else "declined",
             code="" if k % 5 == 0 else "card_declined", amount=1.0 + (k % 3), currency="EUR", gateway="card",
             pm=h.h("pm", "card-%d" % (k // 3)))

    # Coupon guessing.
    ip, sess = "2001:db8:c1::88", h.h("session", "coupon-session")
    o.browse(ip, 3600 * 7 - 60, n=1)
    for k in range(30):
        t = 3600 * 7 + k * 6
        code = "SAVE%04d" % (1000 + k * 7)
        o.req(ip, t, "POST", "/?wc-ajax=apply_coupon", 200, 250)
        o.ev("coupon", ip, t, session=sess, code=h.h("coupon", code), shape=code_shape(code), valid=False)

    # Signups.
    ip = "2001:db8:c4::150"
    for k in range(12):
        t = 3600 * 12 + k * 240
        email = ("promo.hunter+%d@gmail.com" % k) if k % 2 else "buyer%d@%s" % (k, DISPOSABLE[k % 3])
        _local, dom = email_parts(email)
        o.req(ip, t, "POST", "/wp-login.php?action=register", 302, 0)
        o.ev("signup", ip, t, account=o.acct("hunter%d" % k), domain=h.domain(dom), mailbox=h.h("mailbox", email),
             disposable=dom in DISPOSABLE)

    # Reset flood.
    ip = "2001:db8:c2::99"
    for k in range(15):
        t = 3600 * 14 + k * 20
        o.req(ip, t, "POST", "/wp-login.php?action=lostpassword", 302, 0, ua=BOT_UA)
        o.ev("reset-request", ip, t, account=o.acct("customer%02d@example.org" % k), known=True)

    # Takeover risk: a known customer, earlier from home; later from a new device and network.
    acct = "customer30@example.org"
    o.req("198.51.100.30", 3600 * 1, "POST", "/my-account/", 302, 0)
    o.ev("login-ok", "198.51.100.30", 3600 * 1, account=o.acct(acct), via="wc", device=dev(CHROME))
    ip = "2001:db8:c5::77"
    o.req(ip, 3600 * 20, "POST", "/my-account/", 302, 0, ua=FIREFOX)
    o.ev("login-ok", ip, 3600 * 20, account=o.acct(acct), via="wc", device=dev(FIREFOX))
    o.req(ip, 3600 * 20 + 90, "POST", "/my-account/edit-account/", 302, 0, ua=FIREFOX)
    o.ev("account-change", ip, 3600 * 20 + 90, account=o.acct(acct), what="email")

    o.lines.sort(key=lambda x: x[0])
    o.evs.sort(key=lambda x: x[0])
    return [l for _s, l in o.lines], [e for _s, e in o.evs]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=os.path.join(ROOT, "examples", "guard-access.log"))
    ap.add_argument("--events", default=os.path.join(ROOT, "examples", "guard-events.jsonl"))
    ap.add_argument("--secret", default=SECRET)
    a = ap.parse_args()
    h = Hasher(load_secret(a.secret, create=False))
    lines, evs = build(h)
    with open(a.log, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    with open(a.events, "w", encoding="utf-8", newline="\n") as f:
        for e in evs:
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    print("%d log lines -> %s\n%d events -> %s" % (len(lines), a.log, len(evs), a.events))


if __name__ == "__main__":
    main()
