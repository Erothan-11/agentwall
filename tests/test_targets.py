# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compilers: golden files, structure checks and agreement with the evaluator.

Golden files live in tests/golden/. After an intended change, regenerate them:
    AGENTWALL_UPDATE_GOLDEN=1 python3 -m unittest discover -s tests -p test_targets.py
and review the diff before committing.
"""

import json
import os
import re
import unittest

from helpers import ROOT, HERE

from agentwall import behaviour, build, logparse, policy, report, signatures, targets, verify

SIGS = signatures.load()
GOLDEN = os.path.join(HERE, "golden")
CACHE = os.path.join(ROOT, "examples", "range-cache")
SAMPLE = os.path.join(ROOT, "examples", "sample-access.log")
DETECT = os.path.join(HERE, "fixtures", "detect-small.json")


def context(policy_file="example.ini", detect=True, **options):
    pol = policy.load(os.path.join(ROOT, "policies", policy_file), SIGS)
    flags, label = None, None
    if detect:
        flags = build.flags_from_detect(build.load_detect(DETECT), pol)
        label = "detect-small.json"
    opts = {"traefik_service": "shop@docker", "host": None}
    opts.update(options)
    return build.BuildContext(pol, SIGS, verify.RangeCache(CACHE), flags, label, opts)


def parse_yaml(text):
    """Just enough YAML for the generated Traefik files: maps, lists, quoted scalars."""
    lines = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        lines.append((len(raw) - len(raw.lstrip(" ")), raw.strip()))

    def scalar(v):
        if v == "{}":
            return {}
        if v.startswith("'"):
            if not (v.endswith("'") and len(v) >= 2):
                raise ValueError("unterminated string: %s" % v)
            return v[1:-1].replace("''", "'")
        return int(v) if re.match(r"^-?\d+$", v) else v

    pos = [0]

    def block(indent):
        if pos[0] >= len(lines):
            return None
        ind, s = lines[pos[0]]
        if s.startswith("- "):
            out = []
            while pos[0] < len(lines) and lines[pos[0]][0] == indent and lines[pos[0]][1].startswith("- "):
                out.append(scalar(lines[pos[0]][1][2:]))
                pos[0] += 1
            return out
        out = {}
        while pos[0] < len(lines) and lines[pos[0]][0] == indent:
            s = lines[pos[0]][1]
            m = re.match(r"^([A-Za-z0-9_.@-]+):(?: (.*))?$", s)
            if not m:
                raise ValueError("bad line: %s" % s)
            k, v = m.group(1), m.group(2)
            if k in out:
                raise ValueError("duplicate key %s" % k)
            pos[0] += 1
            if v is None:
                nxt = lines[pos[0]][0] if pos[0] < len(lines) else -1
                if nxt <= indent and not (nxt == indent and lines[pos[0]][1].startswith("- ")):
                    raise ValueError("empty value for %s" % k)
                out[k] = block(nxt)
            else:
                out[k] = scalar(v)
        if pos[0] < len(lines) and lines[pos[0]][0] > indent:
            raise ValueError("bad indentation at: %s" % lines[pos[0]][1])
        return out

    result = block(0)
    if pos[0] != len(lines):
        raise ValueError("unparsed content from: %s" % lines[pos[0]][1])
    return result


def balanced(rule):
    depth, inq = 0, False
    for ch in rule:
        if ch == "`":
            inq = not inq
        elif not inq and ch == "(":
            depth += 1
        elif not inq and ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not inq


class Golden(unittest.TestCase):
    CASES = [("example", "example.ini", True), ("shop-strict", "presets/shop-strict.ini", False),
             ("blog-open", "presets/blog-open.ini", False), ("lockdown", "presets/lockdown.ini", False)]

    def test_golden_files(self):
        update = os.environ.get("AGENTWALL_UPDATE_GOLDEN") == "1"
        for name, pfile, detect in self.CASES:
            ctx = context(pfile, detect=detect, llms_txt=(name == "example"))
            files = targets.build(ctx, list(targets.TARGETS))
            base = os.path.join(GOLDEN, name)
            if update:
                build.write_outputs(files, base)
                continue
            on_disk = set()
            for d, _, fs in os.walk(base):
                for f in fs:
                    on_disk.add(os.path.relpath(os.path.join(d, f), base).replace(os.sep, "/"))
            self.assertEqual(on_disk, set(files), name)
            for rel, text in files.items():
                with open(os.path.join(base, rel), encoding="utf-8", newline="") as f:
                    self.assertEqual(f.read().replace("\r\n", "\n"), text,
                                     "%s/%s differs from the golden file" % (name, rel))

    def test_deterministic(self):
        a = targets.build(context(), list(targets.TARGETS))
        b = targets.build(context(), list(targets.TARGETS))
        self.assertEqual(a, b)


class GoldenTraps(unittest.TestCase):
    """Compilers with 'policy build --traps': trap routing, challenge and tarpit."""
    CASES = [("example-traps", os.path.join(ROOT, "policies", "example.ini")),
             ("tarpit-traps", os.path.join(HERE, "fixtures", "policy-tarpit.ini"))]
    TARGETS = ["robots", "nginx", "apache", "traefik"]

    def build(self, pfile):
        from agentwall.traps.routing import TrapRouting
        pol = policy.load(pfile, SIGS)
        traps = TrapRouting.from_config(os.path.join(ROOT, "examples", "traps.ini"))
        ctx = build.BuildContext(pol, SIGS, verify.RangeCache(CACHE), None, None,
                                 {"traefik_service": "shop@docker", "traps": traps})
        return targets.build(ctx, self.TARGETS)

    def test_golden_files(self):
        update = os.environ.get("AGENTWALL_UPDATE_GOLDEN") == "1"
        for name, pfile in self.CASES:
            files = self.build(pfile)
            base = os.path.join(GOLDEN, name)
            if update:
                build.write_outputs(files, base)
                continue
            for rel, text in files.items():
                with open(os.path.join(base, rel), encoding="utf-8", newline="") as f:
                    self.assertEqual(f.read().replace("\r\n", "\n"), text, "%s/%s differs" % (name, rel))

    def test_routing_content(self):
        files = self.build(self.CASES[1][1])
        ng = files["nginx/agentwall-server.conf"]
        self.assertIn("location ^~ /_archive/ {", ng)
        self.assertIn("error_page 419 = @aw_tarpit;", ng)
        self.assertIn("auth_request /_aw_gate;", ng)
        self.assertEqual(ng.count("auth_request off;"), 5)
        self.assertIn("if ($aw_do = deny)", ng)
        self.assertIn("server 127.0.0.1:8085;", files["nginx/agentwall-http.conf"])
        ap = files["apache/agentwall.conf"]
        self.assertLess(ap.index("[P,L,QSA,E=AW_TO_TRAPS:1]"), ap.index("RewriteRule ^ - [F]"))
        self.assertIn("/_archive/tarpit/", ap)
        self.assertIn("!(?:^|;\\s*)aw_pass=", ap)
        for v in ("v3", "v2"):
            tr = files["traefik/agentwall-%s.yml" % v]
            data = parse_yaml(tr)
            routers = data["http"]["routers"]
            self.assertEqual(routers["aw-traps"]["service"], "agentwall-traps")
            self.assertGreater(routers["aw-traps-search"]["priority"], routers["aw-traps"]["priority"])
            self.assertGreater(routers["aw-traps"]["priority"], max(r["priority"] for k, r in routers.items()
                                                                     if not k.startswith("aw-traps")))
            self.assertEqual(data["http"]["middlewares"]["aw-challenge"]["forwardAuth"]["address"],
                             "http://127.0.0.1:8085/_archive/challenge/check")
            self.assertIn("agentwall-traps", data["http"]["services"])
            self.assertIn("- url: 'http://127.0.0.1:8085'", tr)
        robots = files["robots/robots.txt"]
        groups = robots.split("\n\n")
        for g in groups:
            if "User-agent:" in g and "Disallow: /\n" not in g + "\n":
                self.assertIn("Disallow: /_archive/", g)


class Structure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = context(llms_txt=True)
        cls.files = targets.build(cls.ctx, list(targets.TARGETS))

    def test_robots(self):
        txt = self.files["robots/robots.txt"]
        groups = re.split(r"\n\n+", txt.split("\n\n", 1)[1])
        self.assertIn("User-agent: *", groups[0])
        training = [g for g in groups if "User-agent: GPTBot" in g][0]
        for token in ("Google-Extended", "Applebot-Extended", "CCBot", "ClaudeBot"):
            self.assertIn("User-agent: %s\n" % token, training)
        self.assertTrue(training.rstrip().endswith("Disallow: /"))
        search = [g for g in groups if "User-agent: Googlebot" in g][0]
        self.assertIn("Disallow: /cart", search)
        self.assertNotIn("Disallow: /\n", search + "\n")
        self.assertIn("Content-Signal: search=yes, ai-input=yes, ai-train=no", txt)
        self.assertIn("Content-Usage: train-ai=n, ai-use=y, search=y", txt)
        for line in txt.splitlines():
            if line and not line.startswith("#"):
                self.assertRegex(line, r"^(User-agent|Allow|Disallow|Crawl-delay|Content-Signal|Content-Usage|"
                                       r"Sitemap): \S")
        self.assertIn("Disallow: /", self.files["robots/ai.txt"])
        self.assertTrue(self.files["robots/llms.txt"].startswith("# Example Shop\n"))

    def test_nginx_braces(self):
        for rel in ("nginx/agentwall-http.conf", "nginx/agentwall-server.conf"):
            body = re.sub(r'"(?:[^"\\]|\\.)*"', '""', self.files[rel])
            body = "\n".join(l.split("#", 1)[0] for l in body.splitlines())
            self.assertEqual(body.count("{"), body.count("}"), rel)
        http = self.files["nginx/agentwall-http.conf"]
        self.assertIn("geo $aw_r0 {", http)
        self.assertIn("203.0.113.66/32 spoofed;", http)
        self.assertIn("2001:db8:bad::/48 score-limit;", http)
        self.assertIn("limit_req_zone $aw_lim_r3_login_bruteforce zone=aw_r3_login_bruteforce:10m rate=10r/m;", http)
        server = self.files["nginx/agentwall-server.conf"]
        self.assertIn("return 403;", server)
        self.assertIn("limit_req zone=aw_r3_login_bruteforce burst=5 nodelay;", server)

    def test_traefik_yaml(self):
        for v in ("v3", "v2"):
            doc = parse_yaml(self.files["traefik/agentwall-%s.yml" % v])
            routers = doc["http"]["routers"]
            mws = doc["http"]["middlewares"]
            self.assertGreater(len(routers), 5)
            prios = [r["priority"] for r in routers.values()]
            self.assertEqual(prios, sorted(prios, reverse=True))
            for name, r in routers.items():
                self.assertTrue(balanced(r["rule"]), "%s %s" % (v, name))
                for m in r.get("middlewares", []):
                    self.assertIn(m, mws)
                self.assertEqual(r["tls"], {})
                self.assertIn(r["service"], ("shop@docker", "noop@internal"))
            allow_mw = "ipAllowList" if v == "v3" else "ipWhiteList"
            self.assertEqual(mws["aw-deny"][allow_mw]["sourceRange"], ["255.255.255.255/32"])
            text = self.files["traefik/agentwall-%s.yml" % v]
            self.assertIn("HeaderRegexp(" if v == "v3" else "HeadersRegexp(", text)
            self.assertEqual(mws["aw-limit-r3-login-bruteforce"]["rateLimit"],
                             {"average": 10, "period": "1m", "burst": 6})

    def test_cloudflare_and_wordpress_json(self):
        rules = json.loads(self.files["cloudflare/custom-rules.json"])["rules"]
        self.assertEqual(rules[0]["action"], "skip")          # public files
        self.assertEqual(rules[1]["action"], "block")         # spoofed
        self.assertIn("not cf.client.bot", rules[1]["expression"])
        for r in rules:
            self.assertEqual(r["expression"].count("("), r["expression"].count(")"))
        rl = json.loads(self.files["cloudflare/rate-limit-rules.json"])["rules"]
        self.assertTrue(any(r["ratelimit"]["requests_per_period"] == 15 for r in rl))
        wp = json.loads(self.files["wordpress/agentwall-policy.json"])
        self.assertEqual(wp["schema"], "agentwall-policy/1")
        self.assertEqual(wp["entries"][-1]["id"], "d_unknown")
        gpt = [b for b in wp["bots"] if b["name"] == "GPTBot"][0]
        self.assertEqual(gpt["ranges"], ["192.0.2.0/28", "2001:db8:100::/48"])
        for e in wp["entries"]:
            re.compile(e["key_regex"])

    def test_nftables(self):
        nft = self.files["nftables/agentwall.nft"]
        self.assertIn("203.0.113.66/32", nft)       # spoofer
        self.assertIn("203.0.113.99/32", nft)       # score 100 >= deny_above
        self.assertNotIn("203.0.113.77", nft)       # score 66: limit, not deny
        self.assertIn("flags interval, timeout", nft)
        self.assertEqual(nft.count("{"), nft.count("}"))


class AgreesWithEvaluator(unittest.TestCase):
    """The nginx map and the Apache chain decide like policy.evaluate on real keys."""

    @classmethod
    def setUpClass(cls):
        cls.ctx = context()
        cls.files = targets.build(cls.ctx, ["nginx", "apache"])
        stats = logparse.ParseStats()
        records = list(logparse.iter_records([SAMPLE], stats=stats))
        cl = report.classify(records, signatures.Matcher(SIGS), verify.Verifier(verify.RangeCache(CACHE)),
                             behaviour.load_config())
        keys = build.request_keys(cl, cls.ctx.flags)
        extra = ["|human|none||POST|/wp-login.php", "|scraper-library|none|curl|GET|/?s=paint",
                 "score-deny|human|none||GET|/", "|ai-user-fetch|verified|ChatGPT-User|GET|/checkout/"]
        cls.keys = sorted(set(keys + extra))

    def test_nginx_map(self):
        http = self.files["nginx/agentwall-http.conf"]
        block = http.split('$request_uri" $aw_rule {', 1)[1].split("\n}", 1)[0]
        default = re.search(r"default (\S+);", block).group(1)
        entries = [(re.compile(m.group(1).replace('\\"', '"')), m.group(2))
                   for m in re.finditer(r'^\s+"~((?:[^"\\]|\\.)*)" (\S+);$', block, re.M)]
        pol = self.ctx.policy
        for k in self.keys:
            got = next((rid for rx, rid in entries if rx.match(k)), default)
            self.assertEqual(got, pol.evaluate(k).id, k)

    def test_apache_chain(self):
        conf = self.files["apache/agentwall.conf"]
        part = conf.split("# 5. Decision", 1)[1].split("# 6. Actions", 1)[0]
        entries = []
        pending = None
        for line in part.splitlines():
            m = re.match(r'^RewriteCond "%\{ENV:AW_FLAG\}.*" "((?:[^"\\]|\\.)*)"$', line)
            if m:
                pending = re.compile(m.group(1))
            m = re.match(r"^RewriteRule \^ - \[E=AW_RULE:(\S+?),", line)
            if m:
                entries.append((pending, m.group(1)))
                pending = None
        pol = self.ctx.policy
        for k in self.keys:
            got = next(rid for rx, rid in entries if rx is None or rx.match(k))
            self.assertEqual(got, pol.evaluate(k).id, k)


if __name__ == "__main__":
    unittest.main()
