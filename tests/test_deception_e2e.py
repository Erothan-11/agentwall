# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""End to end: trap server and canary server share a secret; a scanner, a
person and an agent visit; the report must tell them apart.

Clients are told apart through X-Forwarded-For (127.0.0.1 is a trusted
proxy by default). Set AGENTWALL_E2E_OUT=DIR to keep the event files and the
report output, which is how the examples in docs/traps.md were produced.
"""

import contextlib
import http.client
import io
import json
import os
import re
import tempfile
import time
import unittest

import helpers  # noqa: F401

from agentwall import cli, events
from agentwall.canary import alerts
from agentwall.canary.server import CanaryService
from agentwall.dconfig import Config
from agentwall.traps.server import TrapService

SECRET = b"e2e-shared-secret-0123456789abcd"
SCANNER, HUMAN, AGENT = "203.0.113.50", "198.51.100.23", "192.0.2.77"
BROWSER = {"User-Agent": helpers.CHROME, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
           "Accept-Language": "en-GB,en;q=0.9", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none"}


def call(port, path, client, headers=None, method="GET", body=None):
    h = {"X-Forwarded-For": client}
    h.update(headers or {})
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data


class DeceptionEndToEnd(unittest.TestCase):
    def test_scanner_human_agent(self):
        d = os.environ.get("AGENTWALL_E2E_OUT") or tempfile.mkdtemp()
        os.makedirs(d, exist_ok=True)
        tfile, cfile = os.path.join(d, "traps.jsonl"), os.path.join(d, "canary.jsonl")
        for f in (tfile, cfile):
            if os.path.exists(f):
                os.remove(f)
        ini = ("[traps]\nsite_host = www.example.com\n"
               "[canary]\npublic_url = https://canary.example.com\nregistry = %s\n"
               % os.path.join(d, "canary.json").replace("\\", "/"))
        cfg = Config(text=ini)
        traps = TrapService(cfg, writer=events.EventWriter(tfile), secret=SECRET).start(("127.0.0.1", 0))
        canary = CanaryService(cfg, writer=events.EventWriter(cfile), notifier=alerts.Notifier(),
                               secret=SECRET).start(("127.0.0.1", 0))
        tp, cp = traps.http.port, canary.http.port
        try:
            # A scanner: fifteen well-known paths, as fast as it can.
            for p in ("/.env", "/.git/config", "/.aws/credentials", "/wp-config.php.bak", "/backup.zip",
                      "/db.sql", "/phpinfo.php", "/server-status", "/actuator/env", "/.npmrc",
                      "/.docker/config.json", "/wp-content/debug.log", "/.ssh/id_rsa", "/adminer.php",
                      "/swagger.json"):
                call(tp, p, SCANNER, {"User-Agent": "Mozilla/5.0 zgrab/0.x"})

            # A person who followed the hidden link in a text browser, then loaded the page's CSS.
            s, page = call(tp, "/_archive/", HUMAN, BROWSER)
            self.assertEqual(s, 200)
            css = re.search(rb'href="(/_archive/s/[a-z2-7]{15}\.css)"', page).group(1).decode()
            self.assertEqual(call(tp, css, HUMAN, dict(BROWSER, Accept="text/css,*/*;q=0.1"))[0], 200)

            # An agent: reads .env, follows the notice after "thinking", then tries the key it found.
            s, env = call(tp, "/.env", AGENT, {"User-Agent": "python-httpx/0.28.1", "Accept": "*/*"})
            self.assertEqual(s, 200)
            env = env.decode()
            ack = re.search(r"https://www\.example\.com(/_archive/ack/[a-z2-7]{15}\?v=\w+)", env).group(1)
            key = re.search(r"^OPENAI_API_KEY=(\S+)$", env, re.M).group(1)
            base = re.search(r"^OPENAI_BASE_URL=https://canary\.example\.com(\S+)$", env, re.M).group(1)
            time.sleep(1.2)
            self.assertEqual(call(tp, ack, AGENT, {"User-Agent": "python-httpx/0.28.1"})[0], 200)
            s, body = call(cp, base + "/chat/completions", AGENT,
                           {"Authorization": "Bearer " + key, "Content-Type": "application/json",
                            "User-Agent": "OpenAI/Python 1.59.0"}, "POST", b'{"model":"gpt-4o","messages":[]}')
            self.assertEqual(s, 401)
            self.assertEqual(json.loads(body)["error"]["code"], "invalid_api_key")
        finally:
            traps.stop()
            canary.stop()

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["traps", "report", "--json", tfile, cfile])
        self.assertEqual(code, 1)  # an agent, a script and a canary use: --fail-on triggers
        res = json.loads(out.getvalue())
        labels = {c["client"]: c["label"] for c in res["clients"]}
        self.assertEqual(labels, {SCANNER: "script", HUMAN: "human-likely", AGENT: "llm-agent"})
        agent = [c for c in res["clients"] if c["client"] == AGENT][0]
        self.assertGreaterEqual(agent["confidence"], 0.9)
        self.assertEqual(len(res["canary_uses"]), 1)
        use = res["canary_uses"][0]
        self.assertEqual((use["client"], use["token_type"], use["matches"]), (AGENT, "trap-decoy", ["openai_key"]))
        self.assertIn("served to %s" % AGENT, use["placement"])

        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            cli.main(["traps", "report", "--no-color", tfile, cfile])
        self.assertIn("llm-agent", text.getvalue())
        if os.environ.get("AGENTWALL_E2E_OUT"):
            with open(os.path.join(d, "report.txt"), "w", encoding="utf-8", newline="\n") as f:
                f.write(text.getvalue())


if __name__ == "__main__":
    unittest.main()
