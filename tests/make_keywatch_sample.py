# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Builds the keywatch sample files in examples/.

None of them holds anything shaped like a real key: the leak samples use
AWFAKE- demo keys, which keywatch accepts only with --demo, and the usage
samples hold key ids (not keys) that are obviously made up.

    python tests/make_keywatch_sample.py     # rewrite examples/keywatch-*
"""

import json
import os
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
EX = os.path.join(os.path.dirname(HERE), "examples")
DAY0 = datetime(2026, 12, 5, tzinfo=timezone.utc)
DAYS = 17                       # 2026-12-05 .. 2026-12-21


def _ts(dt):
    return int(dt.timestamp())


def openai_usage():
    """Two saved API pages: completions usage by key/project/model, and costs."""
    usage, costs = [], []
    for i in range(DAYS):
        d = DAY0 + timedelta(days=i)
        last = i == DAYS - 1
        res = [{"object": "organization.usage.completions.result", "input_tokens": 120000 + 1000 * (i % 5),
                "output_tokens": 30000 + 500 * (i % 3), "num_model_requests": 400 + i, "project_id": "proj_example",
                "api_key_id": "key_example01", "model": "gpt-example-mini"}]
        if last:
            res.append({"object": "organization.usage.completions.result", "input_tokens": 2400000,
                        "output_tokens": 800000, "num_model_requests": 9000, "project_id": "proj_example",
                        "api_key_id": "key_example99", "model": "gpt-example-large"})
        usage.append({"object": "bucket", "start_time": _ts(d), "end_time": _ts(d + timedelta(days=1)),
                      "results": res})
        amount = 48.5 if last else 2.0 + 0.1 * (i % 4)
        costs.append({"object": "bucket", "start_time": _ts(d), "end_time": _ts(d + timedelta(days=1)),
                      "results": [{"object": "organization.costs.result",
                                   "amount": {"value": amount, "currency": "usd"}, "line_item": None,
                                   "project_id": "proj_example"}]})
    return [{"object": "page", "data": usage, "has_more": False, "next_page": None},
            {"object": "page", "data": costs, "has_more": False, "next_page": None}]


def anthropic_usage():
    """Saved usage_report (hourly, last day) and cost_report (daily, cents) pages."""
    hours = []
    last = DAY0 + timedelta(days=DAYS - 1)
    for h in range(24):
        t = last + timedelta(hours=h)
        res = []
        if 9 <= h <= 18:
            res.append({"api_key_id": "apikey_example02", "workspace_id": "wrkspc_example", "model": "claude-example",
                        "uncached_input_tokens": 40000, "cache_read_input_tokens": 5000,
                        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
                        "output_tokens": 9000})
        if h == 3:
            res.append({"api_key_id": "apikey_example02", "workspace_id": "wrkspc_example", "model": "claude-example",
                        "uncached_input_tokens": 300000, "cache_read_input_tokens": 0,
                        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
                        "output_tokens": 90000})
        hours.append({"starting_at": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "ending_at": (t + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), "results": res})
    cost = []
    for i in range(DAYS):
        d = DAY0 + timedelta(days=i)
        cost.append({"starting_at": d.strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "ending_at": (d + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "results": [{"amount": "%.2f" % (150.0 + 10 * (i % 3)), "currency": "USD",
                                  "workspace_id": "wrkspc_example", "description": "Example model usage",
                                  "model": None}]})
    return [{"data": hours, "has_more": False, "next_page": None},
            {"data": cost, "has_more": False, "next_page": None}]


def google_csv():
    rows = ["Usage start date,Project ID,Service description,SKU description,Cost ($)"]
    for i in range(DAYS):
        d = (DAY0 + timedelta(days=i)).strftime("%Y-%m-%d")
        rows.append("%s,example-project,Generative Language API,Gemini example input tokens,%.2f" % (d, 0.5))
        rows.append("%s,example-project,Cloud Storage,Standard storage,%.2f" % (d, 3.0))
    return "\n".join(rows) + "\n"


def leaks_env():
    return "\n".join([
        "# Sample for 'agentwall keywatch scan --demo examples/keywatch-leaks.env'.",
        "# AWFAKE- keys are demo values that keywatch accepts only with --demo.",
        "APP_ENV=production",
        "OPENAI_API_KEY=AWFAKE-openai-ZGVtb29wZW5haWtleTAx",
        "ANTHROPIC_API_KEY=AWFAKE-anthropic-RGVtb0tleUZvckFudGhyb3Bp",
        "GROQ_API_KEY=AWFAKE-groq-ZGVtb2dyb3FrZXkwMQ  # keywatch:allow (documented test value)",
        "# a placeholder, never reported:",
        "MISTRAL_API_KEY=your_mistral_key_here",
        "",
    ])


def access_log():
    return ('203.0.113.50 - - [21/Dec/2026:10:15:02 +0000] "GET /api/chat?key=AWFAKE-google-ai-ZGVtb2dlbWluaWtleQ '
            'HTTP/1.1" 200 512 "-" "python-requests/2.32.3"\n'
            '198.51.100.7 - - [21/Dec/2026:10:16:40 +0000] "GET / HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n')


FILES = {
    "keywatch-openai-usage.json": lambda: json.dumps(openai_usage(), indent=1) + "\n",
    "keywatch-anthropic-usage.json": lambda: json.dumps(anthropic_usage(), indent=1) + "\n",
    "keywatch-google-billing.csv": google_csv,
    "keywatch-leaks.env": leaks_env,
    "keywatch-access.log": access_log,
}


def main():
    for name, fn in FILES.items():
        with open(os.path.join(EX, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(fn())
        print("wrote examples/%s" % name)


if __name__ == "__main__":
    main()
