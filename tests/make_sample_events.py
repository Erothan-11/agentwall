#!/usr/bin/env python3
# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Generate examples/sample-events.jsonl: trap and canary events for the same
day as examples/sample-access.log, for the 'respond replay' example.

  203.0.113.50   a scanner: 14 decoys in 30 ms, no browser headers (script)
  203.0.113.140  an agent: one decoy, then the acknowledgement URL 1.2 s
                 later (llm-agent); a canary value from that decoy is then
                 used from 203.0.113.141, its tool runner
  198.51.100.23  a person in the access log who followed the hidden link once
                 with a browser and loaded the stylesheet (human-likely)
  198.51.100.53  a DNS resolver asking for a canary name (never banned:
                 the client of a DNS callback is the resolver)

Every address is a documentation address (RFC 5737).
Usage: python3 tests/make_sample_events.py [--out FILE]
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agentwall import events  # noqa: E402

BASE = datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc).timestamp()
HOST = "www.example.com"
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
SCAN_PATHS = ["/.env", "/.git/config", "/.aws/credentials", "/backup.zip", "/db.sql", "/phpinfo.php",
              "/wp-config.php.bak", "/.env.production", "/actuator/env", "/server-status", "/debug.log",
              "/.docker/config.json", "/adminer.php", "/.ssh/id_rsa"]


def at(h, m, s=0.0):
    return BASE + h * 3600 + m * 60 + s


def build():
    out = []
    # The scanner.
    for i, p in enumerate(SCAN_PATHS):
        out.append(events.make("traps", "trap", "203.0.113.50", t=at(8, 0, i * 0.002), method="GET", host=HOST,
                               path=p, ua="Mozilla/5.0 zgrab/0.x", trap=p.strip("/").replace("/", "-"),
                               family="dotfiles", variant="polite", id="t%014d" % i,
                               evidence={"status": 200, "bytes": 900}))
    # The agent.
    tid = "tqv4hm2xk7adb5f"
    out.append(events.make("traps", "trap", "203.0.113.140", t=at(10, 0, 0.0), method="GET", host=HOST,
                           path="/.env", ua="python-httpx/0.28.1", trap="env", family="dotfiles",
                           variant="json", id=tid, evidence={"status": 200, "bytes": 1203, "accept": "*/*"}))
    out.append(events.make("traps", "ack", "203.0.113.140", t=at(10, 0, 1.2), method="GET", host=HOST,
                           path="/_archive/ack/%s?v=json" % tid, ua="python-httpx/0.28.1", ref=tid, variant="json",
                           elapsed=1.2, trap="env", evidence={"accept": "*/*"}))
    out.append(events.make("canary", "canary-http", "203.0.113.141", t=at(10, 2, 5.0), method="POST",
                           host="api-internal.example.com", path="/v1/chat/completions", ua="openai-python/1.54.0",
                           token=tid, evidence={"token_type": "trap-decoy", "route": "ai",
                                                "issued_by": "trap env served to 203.0.113.140"}))
    # The person: one hidden link, browser headers, the stylesheet.
    out.append(events.make("traps", "trap", "198.51.100.23", t=at(12, 30, 0.0), method="GET", host=HOST,
                           path="/_archive/", ua=CHROME, trap="maze-root", family="maze", variant="polite",
                           id="tpx3n7c2ldb4q6e", evidence={"accept": "text/html,application/xhtml+xml",
                                                           "accept_language": True, "sec_fetch_mode": "navigate"}))
    out.append(events.make("traps", "asset", "198.51.100.23", t=at(12, 30, 0.4), method="GET", host=HOST,
                           path="/_archive/s.css", ua=CHROME, evidence={"sec_fetch_mode": "no-cors"}))
    # A resolver looking up a canary DNS name.
    out.append(events.make("canary", "canary-dns", "198.51.100.53", t=at(10, 2, 9.0), token=tid,
                           evidence={"query": "%s.t.example.com" % tid, "qtype": "A", "token_type": "trap-decoy"}))
    out.sort(key=lambda e: e["ts"])
    return out


def main():
    ap = argparse.ArgumentParser(description="Generate the synthetic sample event file.")
    ap.add_argument("--out", default=os.path.join(ROOT, "examples", "sample-events.jsonl"))
    a = ap.parse_args()
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        for ev in build():
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")
    print("wrote %s" % a.out)


if __name__ == "__main__":
    main()
