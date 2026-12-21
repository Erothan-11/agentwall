# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""vpatch: version ranges, feed parsing from hand-written fixtures served by a
local HTTP server (KEV, EPSS API and CSV, Wordfence v3 with its bearer key),
KEV/EPSS joins and priorities, WP-CLI inventory through a stub, rule goldens,
apply with a stub validator (success, failure and rollback), expiry, alerts
to a local webhook. Nothing leaves the machine."""

import contextlib
import gzip
import http.server
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

import helpers
from helpers import FIXTURES, ROOT

from agentwall import cli
from agentwall.targets import deny
from agentwall.vpatch import apply as ap
from agentwall.vpatch import feeds, inventory, match, rules, versions

FX = os.path.join(FIXTURES, "vpatch")
SAMPLE = os.path.join(ROOT, "examples", "inventory-sample.json")
GOLDEN = os.path.join(helpers.HERE, "golden", "vpatch")
PY = sys.executable.replace("\\", "/")
KEY = "test-key-not-a-real-one"


def read(name):
    with open(os.path.join(FX, name), "rb") as f:
        return f.read()


class Feeds(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        srv = self.server
        srv.seen.append((self.path, self.headers.get("Authorization"), self.headers.get("User-Agent")))
        if self.path.startswith("/kev.json"):
            body = read("kev.json")
        elif self.path.startswith("/wf/production"):
            if self.headers.get("Authorization") != "Bearer " + KEY:
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = read("wordfence-production.json")
        elif self.path.startswith("/epss?"):
            doc = json.loads(read("epss-api.json"))
            from urllib.parse import parse_qs, urlsplit
            want = set(parse_qs(urlsplit(self.path).query)["cve"][0].split(","))
            doc["data"] = [d for d in doc["data"] if d["cve"] in want]
            body = json.dumps(doc).encode()
        elif self.path.startswith("/epss.csv.gz"):
            body = gzip.compress(read("epss.csv"))
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.server.posts.append((self.path, self.rfile.read(n)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


class FeedServer:
    def __init__(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Feeds)
        self.srv.seen, self.srv.posts = [], []
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def run_cli(*args, env=None):
    out, err = io.StringIO(), io.StringIO()
    old = {}
    for k, v in (env or {}).items():
        old[k] = os.environ.get(k)
        os.environ[k] = v
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args))
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------- versions

class Versions(unittest.TestCase):
    def test_compare(self):
        c = versions.compare
        self.assertEqual(c("1.2", "1.2.0"), 0)
        self.assertEqual(c("1.2.0.0", "1.2"), 0)
        self.assertEqual(c("v2.0", "2.0.0"), 0)
        self.assertEqual(c("1.2.0+build.7", "1.2.0"), 0)
        self.assertEqual(c("1.10", "1.9"), 1)
        self.assertEqual(c("1.2.0-beta2", "1.2.0"), -1)
        self.assertEqual(c("1.2.0-RC1", "1.2.0-beta2"), 1)
        self.assertEqual(c("1.2.0-alpha", "1.2.0-beta"), -1)
        self.assertEqual(c("1.2.0-dev", "1.2.0-alpha"), -1)
        self.assertEqual(c("1.2.0-p1", "1.2.0"), 1)
        self.assertEqual(c("1.2.0-p1", "1.2.1"), -1)
        self.assertEqual(c("1.9.6.1", "1.9.6"), 1)
        self.assertIsNone(c("", "1.0"))
        self.assertIsNone(c("trunk", "1.0"))
        self.assertIsNone(c("1.0", "*"))

    def test_ranges(self):
        r = versions.parse_range
        self.assertTrue(r("<= 2.4.0").contains("2.4"))
        self.assertFalse(r("<= 2.4.0").contains("2.4.1"))
        self.assertFalse(r("< 3.0.0").contains("3.0"))
        self.assertTrue(r("< 3.0.0").contains("3.0.0-beta2"))
        self.assertTrue(r(">= 6.0, < 6.9").contains("6.8.9"))
        self.assertFalse(r(">= 6.0, < 6.9").contains("5.9"))
        self.assertTrue(r("1.0 - 1.2.0").contains("1.2"))
        self.assertTrue(r("* - 1.2.0").contains("0.1"))
        self.assertTrue(r("*").contains("99"))
        self.assertTrue(r("= 1.3").contains("1.3.0"))
        self.assertTrue(r("1.3").contains("1.3.0"))
        self.assertIsNone(r("*").contains(""))
        self.assertIsNone(r("<= 2.0").contains("unknown"))
        self.assertEqual(str(r(">= 6.0, < 6.9")), ">= 6.0, < 6.9")
        self.assertEqual(str(r("1.0 - 1.2")), "1.0 - 1.2")
        with self.assertRaises(ValueError):
            r("<= banana")
        rs = versions.parse_ranges("< 1.5 | >= 2.0, < 2.3")
        self.assertTrue(versions.affected("2.1", rs))
        self.assertFalse(versions.affected("1.7", rs))
        self.assertIsNone(versions.affected(None, rs))

    def test_wordfence_style_range(self):
        rg = versions.Range("*", True, "3.0.0", False)
        self.assertTrue(rg.contains("2.9.9"))
        self.assertFalse(rg.contains("3.0.0"))
        self.assertEqual(versions.lowest_fix("2.4.0", ["2.5.0", "2.4.1", "1.9.9"]), "2.4.1")
        self.assertEqual(versions.lowest_fix("", ["2.5", "2.4.1"]), "2.4.1")
        self.assertIsNone(versions.lowest_fix("1.0", []))


# ------------------------------------------------------------------- feeds

class Streaming(unittest.TestCase):
    def test_iter_object_items_small_chunks(self):
        text = read("wordfence-production.json").decode()
        want = json.loads(text)
        for chunk in (1, 7, 64, 1 << 20):
            got = dict(feeds.iter_object_items(io.StringIO(text), chunk=chunk))
            self.assertEqual(got, want)
        self.assertEqual(list(feeds.iter_object_items(io.StringIO('[1, 22, {"a": 3}]'), chunk=2)),
                         [(0, 1), (1, 22), (2, {"a": 3})])
        self.assertEqual(list(feeds.iter_object_items(io.StringIO("{}"))), [])
        with self.assertRaises(ValueError):
            list(feeds.iter_object_items(io.StringIO('{"a": {"b": 1}'), chunk=3))


class FeedCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.srv = FeedServer()
        self.store = feeds.FeedStore(self.dir)

    def tearDown(self):
        self.srv.close()
        shutil.rmtree(self.dir, ignore_errors=True)


class FeedParsing(FeedCase):
    def test_kev(self):
        k = feeds.KEV(self.srv.base + "/kev.json")
        self.assertEqual(k.update(self.store), 3)
        data = k.load(self.store)
        self.assertTrue(data["CVE-2026-90001"]["ransomware"])
        self.assertFalse(data["CVE-2020-25213"]["ransomware"])
        self.assertLess(self.store.age_days("kev"), 0.01)
        ua = self.srv.srv.seen[0][2]
        self.assertTrue(ua.startswith("agentwall-vpatch/"))

    def test_wordfence_needs_key_and_normalises(self):
        wf = feeds.Wordfence(self.srv.base + "/wf/production", "")
        with self.assertRaises(ValueError):
            wf.update(self.store)
        wf = feeds.Wordfence(self.srv.base + "/wf/production", "wrong")
        with self.assertRaises(Exception):
            wf.update(self.store)
        wf = feeds.Wordfence(self.srv.base + "/wf/production", KEY)
        self.assertEqual(wf.update(self.store), 9)
        self.assertFalse(os.path.exists(self.store.path("wordfence-raw.json")))
        recs = {r["slug"]: r for r in wf.records(self.store)}
        ef = recs["example-forms"]
        self.assertEqual(ef["ranges"], [["*", True, "2.4.0", True]])
        self.assertEqual(ef["fixed"], ["2.4.1"])
        self.assertEqual(ef["cves"], ["CVE-2026-90001"])
        self.assertEqual(ef["cvss"], 9.8)
        self.assertIn("wordfence.com/threat-intel", ef["link"])
        self.assertTrue(recs["example-theme"]["informational"])
        self.assertEqual(recs["wordpress"]["type"], "core")
        entry = self.store.entry("wordfence")
        self.assertIn("Defiant", entry["copyright"]["defiant"]["notice"])
        self.assertEqual(self.srv.srv.seen[-1][1], "Bearer " + KEY)

    def test_epss_api_and_csv(self):
        e = feeds.EPSS("api", self.srv.base + "/epss", max_query_chars=20)
        got = e.update(self.store, ["CVE-2026-90001", "CVE-2026-90002", "cve-2020-25213", "CVE-2026-12345"])
        self.assertEqual(got, 3)
        self.assertGreaterEqual(len([s for s in self.srv.srv.seen if s[0].startswith("/epss?")]), 2)
        sc = e.scores(self.store)
        self.assertAlmostEqual(sc["CVE-2026-90001"]["epss"], 0.91234)
        self.assertAlmostEqual(sc["CVE-2020-25213"]["percentile"], 0.9998)
        c = feeds.EPSS("csv", csv_url=self.srv.base + "/epss.csv.gz")
        self.assertEqual(c.update(self.store, ["CVE-2026-90003"]), 1)
        self.assertEqual(c.scores(self.store)["CVE-2026-90003"]["date"], "2026-12-20")
        with self.assertRaises(ValueError):
            feeds.EPSS("magic")

    def test_local_feed(self):
        p = os.path.join(self.dir, "local.json")
        with open(p, "w") as f:
            json.dump([{"slug": "Example-Gallery", "cve": "CVE-2026-90002", "ranges": ["<= 1.2"], "fixed": ["1.3"],
                        "title": "own advisory"}], f)
        recs = list(feeds.LocalFeed(p).records(self.store))
        self.assertEqual(recs[0]["slug"], "example-gallery")
        self.assertEqual(recs[0]["cves"], ["CVE-2026-90002"])


# ----------------------------------------------------------------- matching

def fixture_records():
    items = feeds.iter_object_items(io.StringIO(read("wordfence-production.json").decode()))
    return list(feeds.Wordfence._normalise(items, {}))


def fixture_kev():
    store = feeds.FeedStore(tempfile.mkdtemp())
    os.makedirs(store.dir, exist_ok=True)
    with open(store.path("kev.json"), "wb") as f:
        f.write(read("kev.json"))
    return feeds.KEV().load(store)


def fixture_epss():
    doc = json.loads(read("epss-api.json"))
    return {d["cve"]: {"epss": float(d["epss"]), "percentile": float(d["percentile"])} for d in doc["data"]}


class Matching(unittest.TestCase):
    def setUp(self):
        self.comps = inventory.load_file(SAMPLE)
        self.curated = rules.load([rules.DEFAULT_RULES])
        self.ms, self.stats = match.find(self.comps, fixture_records(), fixture_kev(), fixture_epss(), 0.1,
                                         self.curated)

    def by(self, site, slug):
        return [m for m in self.ms if m.comp.site == site and m.comp.slug == slug]

    def test_joins_and_priority(self):
        ef = self.by("www.example.com", "example-forms")[0]
        self.assertTrue(ef.in_kev)
        self.assertEqual(ef.priority, "critical")
        self.assertEqual(ef.fixed_in, "2.4.1")
        self.assertIn("update to 2.4.1 (available)", ef.action())
        self.assertIn("ransomware", ef.exploited)
        self.assertFalse(self.by("shop.example.org", "example-forms"))       # 2.4.1 is fixed
        gal = self.by("www.example.com", "example-gallery")[0]               # '1.2' inside 1.0 - 1.2.0
        self.assertEqual(gal.priority, "high")                               # EPSS 0.42
        self.assertIsNone(gal.fixed_in)
        self.assertIn("no fixed version", gal.action())
        self.assertTrue(self.by("shop.example.org", "example-gallery"))      # '1.2.0'
        cache = self.by("www.example.com", "example-cache")[0]               # 3.0.0-beta2 < 3.0.0
        self.assertEqual(cache.priority, "low")
        fm = self.by("www.example.com", "wp-file-manager")[0]
        self.assertEqual((fm.priority, fm.rules), ("critical", ["wp-file-manager-connector"]))
        core = self.by("www.example.com", "wordpress")[0]
        self.assertEqual(core.priority, "medium")
        self.assertFalse(self.by("shop.example.org", "wordpress"))
        kas = self.by("www.example.com", "kaswara")[0]
        self.assertEqual(kas.priority, "high")                               # CVSS 10, reported exploited
        self.assertEqual(kas.exploited, "yes (reported)")
        theme = self.by("www.example.com", "example-theme")[0]
        self.assertEqual(theme.priority, "low")
        order = [m.priority for m in self.ms]
        self.assertEqual(order, sorted(order, key=lambda p: match.RANK[p]))
        self.assertEqual(self.ms[0].comp.slug, "wp-file-manager")           # KEV with the higher EPSS first

    def test_unknown_versions(self):
        comps = [inventory.Component("s", "plugin", "example-forms", ""),
                 inventory.Component("s", "plugin", "example-gallery", "")]
        ms, stats = match.find(comps, fixture_records(), fixture_kev(), {}, 0.1)
        self.assertEqual([m.comp.slug for m in ms], ["example-forms"])      # KEV listed, so kept
        self.assertIn("check the installed version", ms[0].action())
        self.assertEqual(stats["unknown_version_skipped"], 1)

    def test_at_least(self):
        self.assertTrue(all(m.priority == "critical" for m in match.at_least(self.ms, "critical")))
        self.assertEqual(len(match.at_least(self.ms, "kev")), 2)
        self.assertEqual(match.at_least(self.ms, "none"), [])


# ----------------------------------------------------------------- inventory

FAKE_WP = r'''
import json, sys
args = sys.argv[1:]
with open(sys.argv[0] + ".log", "a") as f:
    f.write(json.dumps(args) + "\n")
if args[-2:] == ["core", "version"]:
    print("6.4.2")
elif "plugin" in args and "list" in args:
    print("Warning: something noisy first")
    print(json.dumps([{"name": "example-forms", "status": "active", "version": "2.4.0", "update_version": "2.4.1"}]))
elif "theme" in args and "list" in args:
    print(json.dumps([{"name": "example-theme", "status": "active", "version": "1.0.3", "update_version": ""}]))
else:
    sys.exit(3)
'''


class Inventory(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.wp = os.path.join(self.dir, "wp.py")
        with open(self.wp, "w") as f:
            f.write(FAKE_WP)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_readonly_commands_only(self):
        pre = inventory.wpcli_prefixes('"%s" "%s"' % (PY, self.wp.replace("\\", "/")), path="/var/www/html",
                                       extra="--skip-plugins")
        sites, errors = inventory.collect_wpcli(pre, timeout=30)
        self.assertEqual(errors, [])
        comps = inventory.components({"sites": sites})
        self.assertEqual(sorted(c.label() for c in comps),
                         ["example-forms@2.4.0", "example-theme@1.0.3", "wordpress@6.4.2"])
        with open(self.wp + ".log") as f:
            calls = [json.loads(l) for l in f]
        self.assertEqual(len(calls), 3)
        for c in calls:
            self.assertEqual(c[:2], ["--path=/var/www/html", "--skip-plugins"])
            self.assertIn(c[2:4], (["core", "version"], ["plugin", "list"], ["theme", "list"]))

    def test_container_prefix(self):
        pre = inventory.wpcli_prefixes("wp --allow-root", containers=["shop1_wp"], docker="sudo -n docker")
        self.assertEqual(pre, [("shop1_wp", ["sudo", "-n", "docker", "exec", "shop1_wp", "wp", "--allow-root"])])
        with self.assertRaises(ValueError):
            inventory.wpcli_prefixes("wp", containers=["bad;name"])

    def test_failures_reported(self):
        sites, errors = inventory.collect_wpcli([("x", ["definitely-not-a-command-aw"])], timeout=5)
        self.assertEqual(sites, [])
        self.assertIn("not found", errors[0])

    def test_shapes_and_passive(self):
        comps = inventory.components({"core_version": "6.7", "plugin_list": [{"name": "a", "version": "1"}]})
        self.assertEqual(sorted(c.key for c in comps), ["core:wordpress", "plugin:a"])
        rep = {"targets": [{"host": "www.example.com", "findings": [
            {"check": "components", "component": {"type": "plugin", "slug": "example-forms", "version": "2.4.0"}},
            {"check": "env"}]}]}
        p = inventory.from_exposure(rep)
        self.assertEqual((p[0].confidence, p[0].source, p[0].version), ("low", "passive", "2.4.0"))


# --------------------------------------------------------------- rules

class Rules(unittest.TestCase):
    def test_curated_file_loads(self):
        cur = rules.load([rules.DEFAULT_RULES])
        self.assertIn("wp-file-manager-connector", cur)
        self.assertTrue(all(r.reference.startswith("https://") for r in cur.values()))
        p = os.path.join(tempfile.mkdtemp(), "bad.ini")
        with open(p, "w") as f:
            f.write("[x]\nslug = a\npaths = /a\nbogus = 1\n")
        with self.assertRaises(ValueError):
            rules.load([p])

    def test_goldens(self):
        comps = inventory.load_file(SAMPLE)
        cur = rules.load([rules.DEFAULT_RULES])
        state = ap.State(None)
        now = 1798243200          # 2026-12-26T00:00:00Z
        added, _r = ap.plan(state, cur, comps, [], 14 * 86400, now)
        self.assertEqual(added, ["bricks-render-element", "kaswara-upload-font-icon", "wp-file-manager-connector"])
        files = deny.build(ap.deny_rules(state, cur, now), deny.TARGETS)
        update = os.environ.get("AGENTWALL_UPDATE_GOLDEN")
        for name, text in sorted(files.items()):
            p = os.path.join(GOLDEN, name)
            if update:
                os.makedirs(GOLDEN, exist_ok=True)
                with open(p, "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
            with open(p, encoding="utf-8") as f:
                self.assertEqual(text, f.read(), name)
        http_conf = files["vpatch-http.conf"]
        self.assertIn(")=(?:/|%2F)(?:b|%62)(?:r|%72)(?:i|%69)", http_conf)     # rest_route=/bricks, encodings too
        wp = json.loads(files["vpatch-wordpress.json"])
        self.assertIn(["/bricks/v1/render_element"], [r["routes"] for r in wp["rules"]])
        self.assertIn("only the query string form is denied", http_conf)
        self.assertIn("ARGS:action", files["vpatch-modsecurity.conf"])
        self.assertIn("expires 2027-01-09T00:00:00Z", http_conf)
        self.assertIn("covers www.example.com: wp-file-manager@6.0", http_conf)
        json.loads(files["vpatch-cloudflare.json"])

    def test_nginx_regex_semantics(self):
        """The nginx key regexes, run with Python re over the same key nginx builds."""
        import re
        r = deny.DenyRule("t", paths=["/wp-admin/admin-post.php"], methods=["GET"], query=["swp_debug=load_options"],
                          routes=["/bricks/v1/render_element"])
        rxs, _n = deny._key_lines(r)
        def hit(key):
            return any(re.search(x, key, re.I) for x in rxs)
        self.assertTrue(hit("GET:/wp-admin/admin-post.php?swp_debug=load_options&swp_url=x"))
        self.assertTrue(hit("GET:/wp-admin/admin-post.php?a=1&swp_debug=load_options"))
        self.assertFalse(hit("GET:/wp-admin/admin-post.php?swp_debug=other"))
        self.assertFalse(hit("POST:/wp-admin/admin-post.php?swp_debug=load_options"))
        self.assertTrue(hit("GET:/wp-json/bricks/v1/render_element?swp_debug=load_options"))
        self.assertTrue(hit("GET:/index.php?rest_route=%2Fbricks%2Fv1%2Frender_element&swp_debug=load_options"))
        self.assertFalse(hit("GET:/wp-json/bricks/v1/other?swp_debug=load_options"))


# ----------------------------------------------------------- apply / expire

FAKE_TEST = r'''
import os, sys
open(sys.argv[1], "a").write("test\n")
sys.exit(1 if os.path.exists(sys.argv[2]) else 0)
'''
FAKE_RELOAD = r'''
import sys
open(sys.argv[1], "a").write("reload\n")
'''


class ApplyCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.out = os.path.join(self.dir, "out")
        self.log = os.path.join(self.dir, "calls.log")
        self.fail_flag = os.path.join(self.dir, "fail")
        for name, code in (("t.py", FAKE_TEST), ("r.py", FAKE_RELOAD)):
            with open(os.path.join(self.dir, name), "w") as f:
                f.write(code)
        self.srv = FeedServer()
        self.cache = os.path.join(self.dir, "cache")
        d = lambda p: p.replace("\\", "/")  # noqa: E731
        self.inv = os.path.join(self.dir, "inventory.json")
        shutil.copy(SAMPLE, self.inv)
        self.cfg = os.path.join(self.dir, "vpatch.ini")
        with open(self.cfg, "w") as f:
            f.write("""[vpatch]
state = %(state)s
cache_dir = %(cache)s
ttl = 7d
[inventory]
source = file
file = %(inv)s
[feed:kev]
url = %(base)s/kev.json
[feed:epss]
url = %(base)s/epss
[feed:wordfence]
url = %(base)s/wf/production
api_key_env = AW_TEST_WF_KEY
[apply]
directory = %(out)s
targets = nginx, modsecurity
test_commands =
    "%(py)s" "%(t)s" "%(log)s" "%(flag)s"
reload_command = "%(py)s" "%(r)s" "%(log)s"
[alerts]
webhook = %(base)s/hook
""" % {"state": d(os.path.join(self.dir, "state.json")), "cache": d(self.cache), "inv": d(self.inv),
                "base": self.srv.base, "out": d(self.out), "py": PY, "t": d(os.path.join(self.dir, "t.py")),
                "r": d(os.path.join(self.dir, "r.py")), "log": d(self.log), "flag": d(self.fail_flag)})
        self.env = {"AW_TEST_WF_KEY": KEY}

    def tearDown(self):
        self.srv.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return f.read().split()

    def cli(self, *a):
        return run_cli("vpatch", *a, "--config", self.cfg, "--no-color", env=self.env)


class EndToEnd(ApplyCase):
    def test_update_check_alerts(self):
        code, out, err = self.cli("update")
        self.assertEqual(code, 0, out + err)
        self.assertIn("[OK]   kev", out)
        self.assertIn("[OK]   wordfence  9", out)
        self.assertIn("[OK]   epss", out)
        code, out, err = self.cli("check")
        self.assertEqual(code, 1, err)
        self.assertIn("wp-file-manager", out)
        self.assertIn("CVE-2020-25213", out)
        self.assertIn("Wordfence Intelligence", out)
        self.assertIn("3 matched CVE(s) without an EPSS score", err)     # the fixture scores four CVEs
        posts = [p for p in self.srv.srv.posts if p[0] == "/hook"]
        self.assertEqual(len(posts), 1)
        msg = json.loads(posts[0][1])
        self.assertIn("critical", msg["title"])
        # Same matches again: no second alert.
        self.cli("check")
        self.assertEqual(len([p for p in self.srv.srv.posts if p[0] == "/hook"]), 1)
        code, out, _ = self.cli("check", "--json")
        doc = json.loads(out)
        first = doc["matches"][0]
        self.assertEqual((first["component"], first["kev"], first["priority"]), ("wp-file-manager", True, "critical"))
        self.assertAlmostEqual(first["epss"], 0.9743)

    def test_check_without_cache_warns(self):
        code, out, err = self.cli("check", "--fail-on", "none", "--no-alerts")
        self.assertEqual(code, 0)
        self.assertIn("not in the cache", err)
        self.assertIn("No known vulnerability", out)     # no feeds yet: KEV-only curated rules still apply on apply

    def test_apply_dry_run_then_write_then_expire(self):
        self.cli("update")
        code, out, _ = self.cli("apply")
        self.assertEqual(code, 0)
        self.assertIn("dry run", out)
        self.assertIn("add     wp-file-manager-connector", out)
        self.assertFalse(os.path.exists(self.out))
        code, out, err = self.cli("apply", "--write")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(sorted(os.listdir(self.out)), ["vpatch-http.conf", "vpatch-modsecurity.conf",
                                                        "vpatch-server.conf"])
        self.assertEqual(self.calls(), ["test", "reload"])
        code, out, _ = self.cli("status")
        self.assertIn("wp-file-manager-connector", out)
        self.assertIn("present", out)
        # Same again: nothing changes, nothing reloaded.
        self.cli("apply", "--write")
        self.assertEqual(self.calls(), ["test", "reload"])
        # The site updates File Manager and removes Kaswara.
        with open(self.inv) as f:
            doc = json.load(f)
        plugins = doc["sites"][0]["plugins"]
        doc["sites"][0]["plugins"] = [dict(p, version="8.0.1") if p["name"] == "wp-file-manager" else p
                                      for p in plugins if p["name"] != "kaswara"]
        with open(self.inv, "w") as f:
            json.dump(doc, f)
        code, out, _ = self.cli("expire", "--write")
        self.assertIn("remove  wp-file-manager-connector: fixed: www.example.com: wp-file-manager@8.0.1", out)
        self.assertIn("remove  kaswara-upload-font-icon: plugin kaswara is no longer installed", out)
        with open(os.path.join(self.out, "vpatch-http.conf")) as f:
            text = f.read()
        self.assertNotIn("wp-file-manager", text)
        self.assertIn("bricks-render-element", text)
        state = ap.State(os.path.join(self.dir, "state.json"))
        self.assertEqual(sorted(state.rules), ["bricks-render-element"])

    def test_failed_validation_restores(self):
        self.cli("update")
        self.cli("apply", "--write")
        with open(os.path.join(self.out, "vpatch-http.conf")) as f:
            before = f.read()
        open(self.fail_flag, "w").close()
        with open(self.inv) as f:
            doc = json.load(f)
        doc["sites"][0]["plugins"].append({"name": "backup-backup", "version": "1.3.7"})
        with open(self.inv, "w") as f:
            json.dump(doc, f)
        code, out, err = self.cli("apply", "--write")
        self.assertEqual(code, 2)
        self.assertIn("previous files restored", err)
        with open(os.path.join(self.out, "vpatch-http.conf")) as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(self.calls(), ["test", "reload", "test"])        # no reload after the failure
        state = ap.State(os.path.join(self.dir, "state.json"))
        self.assertNotIn("backup-migration-heart", state.rules)            # state not saved either

    def test_ttl_expiry(self):
        self.cli("update")
        self.cli("apply", "--write")
        st = ap.State(os.path.join(self.dir, "state.json"))
        for e in st.rules.values():
            e["expires"] = "2026-01-01T00:00:00Z"
        st.save()
        code, out, _ = self.cli("expire", "--ttl-only", "--write")
        self.assertIn("TTL ended", out)
        self.assertEqual(ap.State(os.path.join(self.dir, "state.json")).rules, {})

    def test_update_hook_print_only(self):
        with open(self.cfg, "a") as f:
            f.write("[update]\nupdate = print\n")
        self.cli("update")
        code, out, _ = self.cli("apply")
        self.assertIn("update (wp-file-manager@6.0 -> 6.9): wp-safe-update --path", out)
        self.assertIn("--plugins --exclude-file", out)


class WriterSafety(unittest.TestCase):
    def test_refuses_without_directory_and_symlinks(self):
        with self.assertRaises(ValueError):
            ap.Writer("", ["nginx"])
        d = tempfile.mkdtemp()
        try:
            target = os.path.join(d, "elsewhere.conf")
            open(target, "w").close()
            try:
                os.symlink(target, os.path.join(d, "vpatch-http.conf"))
            except (OSError, NotImplementedError):
                self.skipTest("no symlinks here")
            w = ap.Writer(d, ["nginx"], dry_run=False)
            with self.assertRaises(ValueError):
                w.write([])
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
