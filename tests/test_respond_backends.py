# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""respond backends against stub binaries (nft, ipset, iptables, fail2ban-client,
nginx, wp, docker) and local mock HTTP servers (CrowdSec LAPI, Cloudflare,
webhook). Nothing leaves the machine."""

import contextlib
import hashlib
import hmac
import http.server
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

import helpers
from helpers import HERE

from agentwall import cli
from agentwall.respond import backends as bk
from agentwall.respond.backends.cloudflare import cf_value
from agentwall.respond.backends.nftables import parse_elements
from agentwall.respond.config import Config, Section

STUB = os.path.join(HERE, "stubs", "stub.py").replace("\\", "/")
PY = sys.executable.replace("\\", "/")
NOW = time.time()


def stub(tool):
    return '"%s" "%s" %s' % (PY, STUB, tool)


def items(*targets, ttl=3600, action="ban"):
    return [bk.Item(i + 1, t, action, ttl, NOW + ttl, "test reason", "trap", ["trap"]) for i, t in enumerate(targets)]


class StubCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "stub.log")
        os.environ["AW_STUB_LOG"] = self.log
        os.environ["AW_STUB_STATE"] = os.path.join(self.dir, "state.json")
        for k in ("AW_STUB_FAIL", "AW_STUB_SLEEP"):
            os.environ.pop(k, None)

    def tearDown(self):
        for k in ("AW_STUB_LOG", "AW_STUB_STATE", "AW_STUB_FAIL", "AW_STUB_SLEEP"):
            os.environ.pop(k, None)
        shutil.rmtree(self.dir, ignore_errors=True)

    def calls(self, tool=None):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            out = [json.loads(x) for x in f]
        return [c for c in out if tool is None or c["tool"] == tool]

    def backend(self, name, text, dry_run=False):
        cfg = Config(text="[backend:%s]\n%s" % (name, text))
        out = io.StringIO()
        b = bk.load_all()[name](cfg.backend(name), bk.Runner(dry_run=dry_run, out=out))
        return b, out


class Nft(StubCase):
    def test_ensure_add_refresh_remove(self):
        b, _ = self.backend("nftables", "command = %s\nports = 80, 443\n" % stub("nft"))
        res = b.apply(items("203.0.113.7", "2001:db8::7", "198.51.100.0/24"))
        self.assertEqual({s for s, _d in res.values()}, {"applied"})
        script = "".join(c["stdin"] for c in self.calls("nft"))
        self.assertIn("add set inet agentwall_respond respond_v4 { type ipv4_addr; flags timeout; }", script)
        self.assertIn("add set inet agentwall_respond respond_net_v4 { type ipv4_addr; flags interval, timeout; }", script)
        self.assertIn("add chain inet agentwall_respond respond_input { type filter hook input priority -10; policy accept; }",
                      script)
        self.assertIn('ip saddr @respond_v4 tcp dport { 80, 443 } counter drop comment "agentwall respond"', script)
        self.assertIn("add element inet agentwall_respond respond_v4 { 203.0.113.7 timeout 3600s", script)
        self.assertIn("add element inet agentwall_respond respond_net_v4 { 198.51.100.0/24 timeout 3600s", script)
        self.assertIn("add element inet agentwall_respond respond_v6 { 2001:db8::7 timeout 3600s", script)
        self.assertEqual(b.current(), {"203.0.113.7", "2001:db8::7", "198.51.100.0/24"})
        # Again with a longer TTL: deleted and re-added (timeouts cannot change in place).
        n = len(self.calls("nft"))
        res = b.apply(items("203.0.113.7", ttl=86400))
        self.assertEqual(res[1][0], "applied")
        new = [c["stdin"] for c in self.calls("nft")[n:] if c["stdin"]]
        self.assertTrue(any(s.startswith("delete element inet agentwall_respond respond_v4 { 203.0.113.7 }") for s in new))
        self.assertTrue(any("203.0.113.7 timeout 86400s" in s for s in new))
        # Remove twice: idempotent.
        self.assertEqual(b.remove(items("203.0.113.7"))[1][0], "applied")
        self.assertEqual(b.remove(items("203.0.113.7"))[1], ("applied", "already gone"))
        self.assertNotIn("203.0.113.7", b.current())

    def test_docker_mode_and_all_ports(self):
        b, _ = self.backend("nftables", "command = %s\ndocker = yes\nports = all\nallow_all_ports = yes\n" % stub("nft"))
        rs = b.ruleset()
        self.assertIn("respond_forward { type filter hook forward priority -10; policy accept; }", rs)
        self.assertIn('add rule inet agentwall_respond respond_forward ip saddr @respond_v4 counter drop', rs)
        b2, _ = self.backend("nftables", "command = %s\ndocker = yes\n" % stub("nft"))
        self.assertIn("ct original proto-dst { 80, 443 }", b2.ruleset())

    def test_recreates_table_when_flushed(self):
        b, _ = self.backend("nftables", "command = %s\n" % stub("nft"))
        b.apply(items("203.0.113.7"))
        os.remove(os.environ["AW_STUB_STATE"])     # 'nft flush ruleset' or a policy reload
        res = b.apply(items("203.0.113.8"))
        self.assertEqual(res[1][0], "applied")
        self.assertIn("203.0.113.8", b.current())

    def test_failure_is_reported(self):
        os.environ["AW_STUB_FAIL"] = "nft"
        b, _ = self.backend("nftables", "command = %s\n" % stub("nft"))
        res = bk.Actuators([b]).run_now("apply", items("203.0.113.7"))
        self.assertEqual(res["nftables"][1][0], "failed")
        self.assertIn("simulated failure", res["nftables"][1][1])

    def test_dry_run_prints_and_runs_nothing(self):
        b, out = self.backend("nftables", "command = nft\n", dry_run=True)
        res = b.apply(items("203.0.113.7"))
        self.assertEqual(res[1][0], "applied")
        text = out.getvalue()
        self.assertIn("would run: nft -f - <<'EOF'", text)
        self.assertIn("add element inet agentwall_respond respond_v4 { 203.0.113.7 timeout 3600s", text)
        self.assertEqual(self.calls(), [])

    def test_parse_real_json(self):
        text = json.dumps({"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {
            "family": "inet", "name": "respond_net_v4", "table": "agentwall_respond", "type": "ipv4_addr",
            "flags": ["interval", "timeout"], "elem": [
                {"elem": {"val": {"prefix": {"addr": "198.51.100.0", "len": 24}}, "timeout": 3600, "expires": 3500}},
                {"elem": {"val": "203.0.113.7", "timeout": 60, "expires": 59, "comment": "trap 1"}}]}}]})
        self.assertEqual(parse_elements(text), {"198.51.100.0/24", "203.0.113.7"})


class Ipset(StubCase):
    def test_sets_rules_and_entries(self):
        b, _ = self.backend("ipset", "ipset = %s\niptables = %s\nip6tables = %s\ndocker = yes\n"
                            % (stub("ipset"), stub("iptables"), stub("ip6tables")))
        res = b.apply(items("203.0.113.7", "2001:db8::/48"))
        self.assertEqual({s for s, _d in res.values()}, {"applied"})
        ip = self.calls("ipset")
        self.assertEqual(ip[0]["argv"], ["create", "agentwall_v4", "hash:net", "family", "inet", "timeout", "0",
                                         "-exist"])
        restore = [c for c in ip if c["argv"] == ["-exist", "restore"]][0]["stdin"]
        self.assertEqual(restore, "add agentwall_v4 203.0.113.7 timeout 3600\nadd agentwall_v6 2001:db8::/48 timeout 3600\n")
        ipt = [c["argv"] for c in self.calls("iptables")]
        # -C succeeded in the stub, so nothing was inserted twice.
        self.assertIn(["-C", "INPUT", "-m", "set", "--match-set", "agentwall_v4", "src", "-p", "tcp", "-m",
                       "multiport", "--dports", "80,443", "-m", "comment", "--comment", "agentwall respond",
                       "-j", "DROP"], ipt)
        self.assertTrue(any(a[:2] == ["-C", "DOCKER-USER"] and "--ctorigdstport" in a for a in ipt))
        self.assertFalse(any(a[0] == "-I" for a in ipt))
        b.remove(items("203.0.113.7"))
        self.assertEqual(self.calls("ipset")[-1]["stdin"], "del agentwall_v4 203.0.113.7\n")

    def test_inserts_missing_rules(self):
        os.environ["AW_STUB_FAIL"] = "iptables"   # -C fails: rule missing
        b, _ = self.backend("ipset", "ipset = %s\niptables = %s\nip6tables = %s\n"
                            % (stub("ipset"), stub("iptables"), stub("ip6tables")))
        with self.assertRaises(bk.CommandError):
            b.ensure()                        # -I fails too in this stub: the error surfaces
        ipt = [c["argv"] for c in self.calls("iptables")]
        self.assertEqual(ipt[0][:2], ["-C", "INPUT"])
        self.assertEqual(ipt[1][:3], ["-I", "INPUT", "1"])


class Fail2ban(StubCase):
    def test_banip_unbanip_status(self):
        b, _ = self.backend("fail2ban", "command = %s\njail = agentwall\n" % stub("fail2ban-client"))
        b.apply(items("203.0.113.7", "203.0.113.8"))
        b.remove(items("203.0.113.7"))
        argv = [c["argv"] for c in self.calls()]
        self.assertEqual(argv[0], ["set", "agentwall", "banip", "203.0.113.7", "203.0.113.8"])
        self.assertEqual(argv[1], ["set", "agentwall", "unbanip", "203.0.113.7"])
        self.assertEqual(b.current(), {"203.0.113.9"})
        self.assertFalse(b.self_expiring)


class Nginx(StubCase):
    def test_file_test_reload_and_restore(self):
        deny = os.path.join(self.dir, "nginx", "respond-deny.conf")
        flags = os.path.join(self.dir, "nginx", "respond-flags.conf")
        b, _ = self.backend("nginx", "deny_file = %s\nflags_file = %s\ntest_command = %s -t\nreload_command = %s -s reload\n"
                            "min_reload_interval = 0\n" % (deny.replace("\\", "/"), flags.replace("\\", "/"),
                                                           stub("nginx"), stub("nginx")))
        b.ensure()
        res = b.apply(items("203.0.113.7", "2001:db8:bad::/48") + items("198.51.100.9", action="limit")[0:1])
        with open(deny, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("deny 203.0.113.7;  # trap until", text)
        self.assertIn("deny 2001:db8:bad::/48;", text)
        with open(flags, encoding="utf-8") as f:
            self.assertIn("198.51.100.9 limit;", f.read())
        self.assertEqual([c["argv"] for c in self.calls("nginx")][-2:], [["-t"], ["-s", "reload"]])
        self.assertEqual(b.current(), {"203.0.113.7", "2001:db8:bad::/48", "198.51.100.9"})
        # nginx -t fails: the previous file comes back and the ban is reported as failed.
        os.environ["AW_STUB_FAIL"] = "nginx"
        res = b.apply(items("203.0.113.66"))
        self.assertEqual(res[1][0], "failed")
        with open(deny, encoding="utf-8") as f:
            self.assertNotIn("203.0.113.66", f.read())
        del os.environ["AW_STUB_FAIL"]
        self.assertEqual(b.flush(None), {})
        with open(deny, encoding="utf-8") as f:
            self.assertIn("203.0.113.66", f.read())

    def test_reloads_are_coalesced(self):
        deny = os.path.join(self.dir, "deny.conf")
        b, _ = self.backend("nginx", "deny_file = %s\ntest_command = %s -t\nreload_command = %s -s reload\n"
                            "min_reload_interval = 3600\n" % (deny.replace("\\", "/"), stub("nginx"), stub("nginx")))
        b.ensure()
        b.apply(items("203.0.113.1"))
        for i in range(2, 6):
            self.assertEqual(b.apply(items("203.0.113.%d" % i))[1][1], "written at next reload")
        self.assertEqual(len([c for c in self.calls("nginx") if c["argv"] == ["-s", "reload"]]), 1)
        b.flush(None)          # forced (sync, shutdown)
        self.assertEqual(len([c for c in self.calls("nginx") if c["argv"] == ["-s", "reload"]]), 2)
        with open(deny, encoding="utf-8") as f:
            self.assertEqual(f.read().count("deny "), 5)

    def test_limit_needs_flags_file(self):
        b, _ = self.backend("nginx", "deny_file = %s\n" % os.path.join(self.dir, "d.conf").replace("\\", "/"))
        self.assertEqual(b.apply(items("203.0.113.1", action="limit"))[1][0], "skipped")


class Wordpress(StubCase):
    def test_local_and_containers(self):
        b, _ = self.backend("wordpress", "command = %s\npath = /var/www/html\n" % stub("wp"))
        res = b.apply(items("203.0.113.7", "203.0.113.0/24", ttl=90))
        self.assertEqual(res[1][0], "applied")
        self.assertEqual(res[2], ("skipped", "wp-probe-guard bans single addresses only"))
        self.assertEqual(self.calls("wp")[0]["argv"], ["--path=/var/www/html", "probe-guard", "ban", "203.0.113.7",
                                                       "--minutes=2"])
        b.remove(items("203.0.113.7"))
        self.assertEqual(self.calls("wp")[-1]["argv"][-3:], ["probe-guard", "unban", "203.0.113.7"])
        d, _ = self.backend("wordpress", "docker = %s\ncontainers = madrid_wp mallorca_wp\n" % stub("docker"))
        d.apply(items("203.0.113.8", ttl=3600))
        argv = [c["argv"] for c in self.calls("docker")]
        self.assertEqual(argv, [["exec", "-u", "www-data", "madrid_wp", "wp", "probe-guard", "ban", "203.0.113.8",
                                 "--minutes=60"],
                                ["exec", "-u", "www-data", "mallorca_wp", "wp", "probe-guard", "ban", "203.0.113.8",
                                 "--minutes=60"]])
        self.assertEqual(d.current(), {"203.0.113.9"})


# --- mock HTTP servers -------------------------------------------------------

class Mock(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _send(self, code, obj):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.server.app(self, "POST", self._body())

    def do_GET(self):
        self.server.app(self, "GET", b"")

    def do_DELETE(self):
        self.server.app(self, "DELETE", self._body())


@contextlib.contextmanager
def mock_server(app):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    srv.app = app
    srv.seen = []
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv, "http://127.0.0.1:%d" % srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


ALERT_REQUIRED = ("capacity", "events", "events_count", "leakspeed", "message", "scenario", "scenario_hash",
                  "scenario_version", "simulated", "source", "start_at", "stop_at")
DECISION_REQUIRED = ("duration", "origin", "scenario", "scope", "type", "value")


class Crowdsec(StubCase):
    def test_login_alerts_delete(self):
        state = {"decisions": [], "logins": 0}

        def app(h, method, body):
            h.server.seen.append((method, h.path, body, h.headers.get("Authorization")))
            if h.path == "/v1/watchers/login":
                d = json.loads(body)
                if d.get("machine_id") != "agentwall-respond" or d.get("password") != "s3cret":
                    return h._send(401, {"code": 401, "message": "incorrect Username or Password"})
                state["logins"] += 1
                return h._send(200, {"code": 200, "token": "jwt-1", "expire": "2099-01-01T00:00:00Z"})
            if h.headers.get("Authorization") != "Bearer jwt-1":
                return h._send(401, {"message": "cookie token is empty"})
            if method == "POST" and h.path == "/v1/alerts":
                alerts = json.loads(body)
                for a in alerts:
                    missing = [k for k in ALERT_REQUIRED if k not in a]
                    missing += [k for d in a["decisions"] for k in DECISION_REQUIRED if k not in d]
                    if missing:
                        return h._send(422, {"message": "missing %s" % missing})
                    state["decisions"] += a["decisions"]
                return h._send(201, [str(i) for i in range(len(alerts))])
            if method == "DELETE" and h.path.startswith("/v1/decisions?"):
                q = urllib.parse.parse_qs(h.path.split("?", 1)[1])
                key = (q.get("ip") or q.get("range"))[0]
                before = len(state["decisions"])
                state["decisions"] = [d for d in state["decisions"]
                                      if not (d["value"] == key and d["scenario"] == q["scenario"][0])]
                return h._send(200, {"nbDeleted": str(before - len(state["decisions"]))})
            return h._send(404, {})

        os.environ["AGENTWALL_CROWDSEC_PASSWORD"] = "s3cret"
        try:
            with mock_server(app) as (srv, url):
                b, _ = self.backend("crowdsec", "url = %s\n" % url)
                res = b.apply(items("203.0.113.7", "198.51.100.0/24") + items("203.0.113.9", action="challenge"))
                self.assertEqual({s for s, _d in res.values()}, {"applied"})
                self.assertEqual(state["logins"], 1)
                by = {d["value"]: d for d in state["decisions"]}
                self.assertEqual(by["203.0.113.7"], {"duration": "3600s", "origin": "cscli", "scenario": "agentwall/trap",
                                                     "scope": "Ip", "type": "ban", "value": "203.0.113.7"})
                self.assertEqual(by["198.51.100.0/24"]["scope"], "Range")
                self.assertEqual(by["203.0.113.9"]["type"], "captcha")
                res = b.remove(items("203.0.113.7"))
                self.assertEqual(res[1], ("applied", "deleted 1 decision(s)"))
                self.assertNotIn("203.0.113.7", [d["value"] for d in state["decisions"]])
                self.assertFalse(any("s3cret" in str(x) for x in srv.seen if x[1] != "/v1/watchers/login"))
            # Wrong password: every item fails, nothing raises.
            os.environ["AGENTWALL_CROWDSEC_PASSWORD"] = "wrong"
            with mock_server(app) as (srv, url):
                b, _ = self.backend("crowdsec", "url = %s\n" % url)
                res = b.apply(items("203.0.113.7"))
                self.assertEqual(res[1][0], "failed")
                self.assertIn("login failed", res[1][1])
        finally:
            os.environ.pop("AGENTWALL_CROWDSEC_PASSWORD", None)


class Cloudflare(StubCase):
    def test_list_items(self):
        lst = {}

        def app(h, method, body):
            h.server.seen.append((method, h.path, h.headers.get("Authorization")))
            if h.headers.get("Authorization") != "Bearer cf-token":
                return h._send(403, {"success": False, "errors": [{"message": "auth"}]})
            base = "/client/v4/accounts/abc123/rules/lists/def456/items"
            if not h.path.startswith(base):
                return h._send(404, {"success": False})
            if method == "POST":
                for it in json.loads(body):
                    lst["id%d" % (len(lst) + 1)] = it["ip"]
                return h._send(200, {"success": True, "result": {"operation_id": "op1"}})
            if method == "GET":
                q = urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query)
                s = q.get("search", [None])[0]
                rows = [{"id": k, "ip": v} for k, v in lst.items() if s is None or v == s]
                return h._send(200, {"success": True, "result": rows})
            if method == "DELETE":
                for it in json.loads(body)["items"]:
                    lst.pop(it["id"], None)
                return h._send(200, {"success": True, "result": {"operation_id": "op2"}})

        os.environ["CLOUDFLARE_API_TOKEN"] = "cf-token"
        try:
            with mock_server(app) as (srv, url):
                b, _ = self.backend("cloudflare", "account_id = abc123\nlist_id = def456\napi = %s/client/v4\n" % url)
                res = b.apply(items("203.0.113.7", "2001:db8:1:2::5"))
                self.assertEqual({s for s, _d in res.values()}, {"applied"})
                self.assertEqual(sorted(lst.values()), ["2001:db8:1:2::/64", "203.0.113.7"])
                self.assertEqual(b.current(), {"2001:db8:1:2::/64", "203.0.113.7"})
                self.assertEqual(b.remove(items("203.0.113.7"))[1], ("applied", "removed 1 item(s)"))
                self.assertEqual(list(lst.values()), ["2001:db8:1:2::/64"])
                self.assertEqual(b.apply(items("203.0.113.8", action="challenge"))[1][0], "skipped")
        finally:
            os.environ.pop("CLOUDFLARE_API_TOKEN", None)
        self.assertEqual(cf_value("198.51.100.0/24"), "198.51.100.0/24")

    def test_needs_ids(self):
        with self.assertRaises(ValueError):
            self.backend("cloudflare", "list_id = def456\n")


class Webhook(StubCase):
    def test_signed_post(self):
        got = []

        def app(h, method, body):
            sig = "sha256=" + hmac.new(b"hook-secret", body, hashlib.sha256).hexdigest()
            got.append((json.loads(body), h.headers.get("X-Agentwall-Signature") == sig, h.headers.get("Authorization")))
            return h._send(204 if len(got) == 1 else 500, {})

        os.environ["AW_HOOK_SECRET"] = "hook-secret"
        os.environ["AW_HOOK_TOKEN"] = "tok"
        try:
            with mock_server(app) as (srv, url):
                b, _ = self.backend("webhook", "url = %s/hook\nsecret_env = AW_HOOK_SECRET\ntoken_env = AW_HOOK_TOKEN\n"
                                    % url)
                res = b.apply(items("203.0.113.7", action="limit"))
                self.assertEqual(res[1], ("applied", "HTTP 204"))
                body, signed, auth = got[0]
                self.assertTrue(signed)
                self.assertEqual(auth, "Bearer tok")
                self.assertEqual(body["op"], "ban")
                self.assertEqual(body["items"][0]["target"], "203.0.113.7")
                self.assertEqual(body["items"][0]["action"], "limit")
                self.assertEqual(b.remove(items("203.0.113.7"))[1], ("failed", "HTTP 500"))
        finally:
            os.environ.pop("AW_HOOK_SECRET", None)
            os.environ.pop("AW_HOOK_TOKEN", None)


class Isolation(StubCase):
    def test_one_hanging_backend_does_not_block_others(self):
        os.environ["AW_STUB_SLEEP"] = "fail2ban-client:30"
        nft, _ = self.backend("nftables", "command = %s\n" % stub("nft"))
        f2b, _ = self.backend("fail2ban", "command = %s\ntimeout = 1\n" % stub("fail2ban-client"))
        t0 = time.time()
        res = bk.Actuators([nft, f2b]).run_now("apply", items("203.0.113.7"), timeout=20)
        self.assertLess(time.time() - t0, 15)
        self.assertEqual(res["nftables"][1][0], "applied")
        self.assertEqual(res["fail2ban"][1][0], "failed")
        self.assertIn("timed out", res["fail2ban"][1][1])

    def test_worker_threads_report_results(self):
        os.environ["AW_STUB_FAIL"] = "fail2ban-client"
        nft, _ = self.backend("nftables", "command = %s\n" % stub("nft"))
        f2b, _ = self.backend("fail2ban", "command = %s\n" % stub("fail2ban-client"))
        a = bk.Actuators([nft, f2b])
        a.start()
        a.submit("apply", items("203.0.113.7"))
        got = {}
        deadline = time.time() + 20
        while len(got) < 2 and time.time() < deadline:
            try:
                name, op, res = a.results.get(timeout=0.5)
                got[name] = res
            except Exception:
                pass
        a.stop()
        self.assertEqual(got["nftables"][1][0], "applied")
        self.assertEqual(got["fail2ban"][1][0], "failed")
        self.assertEqual(a.health["fail2ban"]["failed"], 1)


class CliWithBackends(StubCase):
    def test_ban_unban_sync_dry_run(self):
        ini = os.path.join(self.dir, "respond.ini")
        deny = os.path.join(self.dir, "deny.conf").replace("\\", "/")
        with open(ini, "w", encoding="utf-8") as f:
            f.write("[respond]\nstate = %s\nmode = enforce\n[engine]\ncache_dir = %s\n"
                    "[backend:nftables]\ncommand = %s\n[backend:nginx]\ndeny_file = %s\ntest_command = %s -t\n"
                    "reload_command = %s -s reload\n[backend:wordpress]\ncommand = %s\n"
                    % (os.path.join(self.dir, "r.db").replace("\\", "/"),
                       os.path.join(helpers.ROOT, "examples", "range-cache").replace("\\", "/"),
                       stub("nft"), deny, stub("nginx"), stub("nginx"), stub("wp")))

        def run(*argv):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["respond"] + list(argv) + ["-c", ini])
            return code, out.getvalue()

        code, text = run("ban", "203.0.113.7", "--ttl", "30m", "--reason", "manual test")
        self.assertEqual(code, 0, text)
        self.assertIn("nftables   applied", text)
        self.assertIn("nginx      applied", text)
        self.assertIn("wordpress  applied", text)
        with open(deny, encoding="utf-8") as f:
            self.assertIn("deny 203.0.113.7;", f.read())
        self.assertEqual(self.calls("wp")[0]["argv"], ["probe-guard", "ban", "203.0.113.7", "--minutes=30"])
        code, text = run("bans", "--active")
        self.assertIn("nftables applied, nginx applied", text)
        # Dry-run ban: commands printed, nothing executed, nothing stored.
        n = len(self.calls())
        code, text = run("ban", "203.0.113.8", "--dry-run")
        self.assertIn("would run: ", text)
        self.assertIn("probe-guard ban 203.0.113.8 --minutes=60", text)
        self.assertIn("would write %s" % deny, text)
        self.assertEqual(len(self.calls()), n)
        code, text = run("bans", "--active", "--json")
        self.assertEqual([b["target"] for b in json.loads(text)], ["203.0.113.7"])
        # Sync after a firewall flush: the diff shows what is missing, then sync puts it back.
        os.remove(os.environ["AW_STUB_STATE"])
        code, text = run("sync", "--dry-run")
        self.assertIn("nftables: 0 present, 1 missing, 0 stale", text)
        self.assertIn("  + 203.0.113.7 ban for", text)
        self.assertIn("wordpress: 0 present, 1 missing, 1 stale", text)
        self.assertIn("  - 203.0.113.9", text)
        code, text = run("sync")
        self.assertEqual(code, 0, text)
        self.assertIn("nftables: 0 present, 1 missing", text)
        code, text = run("sync", "--dry-run")
        self.assertIn("nftables: 1 present, 0 missing, 0 stale", text)
        code, text = run("unban", "203.0.113.7")
        self.assertIn("unbanned 203.0.113.7", text)
        with open(deny, encoding="utf-8") as f:
            self.assertNotIn("203.0.113.7", f.read())
        self.assertEqual(self.calls("wp")[-1]["argv"], ["probe-guard", "unban", "203.0.113.7"])
        # Each command is a new process: the nginx include must keep the other bans.
        run("ban", "203.0.113.20", "--ttl", "1h")
        run("ban", "203.0.113.21", "--ttl", "1h")
        run("unban", "203.0.113.20")
        with open(deny, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("deny 203.0.113.21;", text)
        self.assertNotIn("203.0.113.20", text)


    def test_run_puts_bans_back_at_start(self):
        ini = os.path.join(self.dir, "respond.ini")
        with open(ini, "w", encoding="utf-8") as f:
            f.write("[respond]\nstate = %s\nmode = enforce\n[engine]\ncache_dir = %s\n[backend:nftables]\ncommand = %s\n"
                    % (os.path.join(self.dir, "r.db").replace("\\", "/"),
                       os.path.join(helpers.ROOT, "examples", "range-cache").replace("\\", "/"), stub("nft")))

        def run(*argv, stdin=""):
            out, err = io.StringIO(), io.StringIO()
            old = sys.stdin
            sys.stdin = io.StringIO(stdin)
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(["respond"] + list(argv) + ["-c", ini])
            finally:
                sys.stdin = old
            return code, out.getvalue() + err.getvalue()

        run("ban", "203.0.113.7", "--ttl", "1h")
        os.remove(os.environ["AW_STUB_STATE"])          # reboot: the kernel set is empty
        code, text = run("sync", "--dry-run")
        self.assertIn("nftables: 0 present, 1 missing", text)
        code, text = run("run", "--stdin", "--quiet")
        self.assertEqual(code, 0, text)
        self.assertIn("sync nftables: 0 present, 1 missing", text)
        code, text = run("sync", "--dry-run")
        self.assertIn("nftables: 1 present, 0 missing, 0 stale", text)
        # --no-sync leaves the backend alone.
        os.remove(os.environ["AW_STUB_STATE"])
        run("run", "--stdin", "--quiet", "--no-sync")
        code, text = run("sync", "--dry-run")
        self.assertIn("nftables: 0 present, 1 missing", text)


    def test_daemon_nginx_follows_other_processes(self):
        from agentwall.respond.service import Service
        from agentwall.respond.state import State
        deny = os.path.join(self.dir, "deny.conf").replace("\\", "/")
        text = ("[respond]\nstate = %s\nmode = enforce\n[engine]\ncache_dir = %s\n[backend:nginx]\ndeny_file = %s\n"
                "test_command = %s -t\nreload_command = %s -s reload\nmin_reload_interval = 0\n"
                % (os.path.join(self.dir, "r.db").replace("\\", "/"),
                   os.path.join(helpers.ROOT, "examples", "range-cache").replace("\\", "/"),
                   deny, stub("nginx"), stub("nginx")))
        ini = os.path.join(self.dir, "respond.ini")
        with open(ini, "w", encoding="utf-8") as f:
            f.write(text)

        def cli_run(*argv):
            with contextlib.redirect_stdout(io.StringIO()):
                return cli.main(["respond"] + list(argv) + ["-c", ini])

        def wait_for(cond):
            deadline = time.time() + 10
            while time.time() < deadline:
                with open(deny, encoding="utf-8") as f:
                    if cond(f.read()):
                        return True
                time.sleep(0.1)
            return False

        cli_run("ban", "203.0.113.30", "--ttl", "1h")
        cfg = Config(text=text)
        daemon = Service(cfg, state=State(cfg.state), runner=bk.Runner(out=io.StringIO()))
        daemon.start()
        try:
            # Another process bans one address and unbans the other: the daemon's next
            # write must not bring the unbanned one back.
            cli_run("ban", "203.0.113.31", "--ttl", "1h")
            cli_run("unban", "203.0.113.30")
            daemon.tick(time.time() + 10)
            self.assertTrue(wait_for(lambda t: "203.0.113.31" in t and "203.0.113.30" not in t))
            # The daemon's own next ban rewrites the file from its list.
            daemon.act.submit("apply", [bk.Item(99, "203.0.113.32", "ban", 3600, time.time() + 3600)])
            self.assertTrue(wait_for(lambda t: "203.0.113.32" in t))
            with open(deny, encoding="utf-8") as f:
                t = f.read()
            self.assertIn("203.0.113.31", t)
            self.assertNotIn("203.0.113.30", t)
        finally:
            daemon.act.stop()


if __name__ == "__main__":
    unittest.main()
