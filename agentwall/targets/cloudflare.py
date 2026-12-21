# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Cloudflare WAF custom rules and rate limiting rules (JSON, no API calls).

Custom rules run in order and stop at the first terminating action, so the
policy order carries over: allow becomes "skip the remaining custom rules",
deny "block", challenge and tarpit "managed_challenge". Limits become rate
limiting rules (a later phase) plus a skip in the custom rules so the next
custom rules do not override them.

Verification is Cloudflare's own: cf.client.bot is true for bots Cloudflare
has verified and cf.verified_bot_category says what kind of bot it is. A bot
User-Agent from a bot that publishes a way to verify it, without
cf.client.bot, counts as spoofed: check that Cloudflare lists that bot as
verified before relying on it.
"""

import json

from ..policy import bot_class, glob_regex, is_plain_prefix, literal_prefix
from ..verify import UNVERIFIABLE, VERIFIED

CF_CATEGORIES = {
    "verified-search": ["Search Engine Crawler"],
    "verified-ai-crawler": ["AI Crawler", "AI Search"],
    "ai-user-fetch": ["AI Assistant"],
}
MAX_EXPRESSION = 4096


def s(text):
    """Rules language string literal."""
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def ua(regexes):
    rx = "(?i)" + (regexes[0] if len(regexes) == 1 else "(?:" + "|".join(regexes) + ")")
    return "http.user_agent matches %s" % s(rx)


def ip_list(nets):
    return "ip.src in {%s}" % " ".join(str(n) for n in nets)


def class_items(ctx):
    """(category, verification, bot, scope, expression).

    scope "any": category-wide entries, used by rules without a bot selector;
    scope "bot": per-bot entries, used only by rules that name bots;
    scope "both": used either way.
    """
    items = []
    spoof_flags = ctx.flags.by_flag("spoofed")
    score_flags = ctx.flags.by_flag("score-deny") + ctx.flags.by_flag("score-limit")
    for cat, cf in CF_CATEGORIES.items():
        e = "cf.verified_bot_category in {%s}" % " ".join(s(c) for c in cf)
        items.append((cat, "verified", None, "any", "(cf.client.bot and %s)" % e))
    for b in ctx.bots:
        if b.verify:
            cat, _ = bot_class(b, VERIFIED)
            items.append((cat, "verified", b.name, "bot", (b.ua_regex, " and cf.client.bot")))
            items.append(("spoofed", "spoofed", b.name, "both", (b.ua_regex, " and not cf.client.bot")))
        else:
            cat, vstate = bot_class(b, UNVERIFIABLE)
            items.append((cat, vstate, b.name, "both", (b.ua_regex, " and not cf.client.bot")))
    if spoof_flags:
        items.append(("spoofed", "spoofed", None, "any", "(%s)" % ip_list(spoof_flags)))
    for b in ctx.libraries:
        items.append(("scraper-library", "none", b.name, "both", (b.ua_regex, "")))
    if score_flags:
        items.append(("high-score", "none", None, "any", "(%s and not cf.client.bot)" % ip_list(score_flags)))
    every = [x.ua_regex for x in ctx.traffic]
    human = "not cf.client.bot and not %s" % ua(every)
    if len(ctx.flags):
        human += " and not %s" % ip_list(score_flags + spoof_flags)
    items.append(("human", "none", None, "any", "(%s)" % human))
    return items


def path_expr(p):
    if is_plain_prefix(p):
        return "starts_with(http.request.uri, %s)" % s(literal_prefix(p))
    return "http.request.uri matches %s" % s("^" + glob_regex(p))


def _fold(entries):
    """Join User-Agent entries that share a suffix into one regex, keeping first positions."""
    out, groups = [], {}
    for e in entries:
        if isinstance(e, tuple):
            rx, suffix = e
            if suffix not in groups:
                groups[suffix] = []
                out.append(("group", suffix))
            groups[suffix].append(rx)
        else:
            out.append(("expr", e))
    return ["(%s%s)" % (ua(groups[v]), v) if kind == "group" else v for kind, v in out]


def rule_expr(ctx, r, items):
    parts = []
    if r.flags:
        nets = [n for f in sorted(r.flags) for n in ctx.flags.by_flag(f)]
        if not nets:
            return None
        parts.append("(%s)" % ip_list(nets))
    if r.categories or r.vstates or r.bots is not None:
        sel = []
        for c, v, b, scope, e in items:
            if r.categories and c not in r.categories:
                continue
            if r.vstates and v not in r.vstates:
                continue
            if r.bots is None:
                if scope == "bot":
                    continue
            elif scope == "any" or b not in r.bots:
                continue
            sel.append(e)
        sel = _fold(sel)
        if not sel:
            return None
        parts.append(sel[0] if len(sel) == 1 else "(%s)" % " or ".join(sel))
    if r.methods:
        parts.append("http.request.method in {%s}" % " ".join(s(m) for m in sorted(r.methods)))
    if r.paths:
        ps = [path_expr(p) for p in r.paths]
        parts.append(ps[0] if len(ps) == 1 else "(%s)" % " or ".join(ps))
    host = ctx.options.get("host")
    if host:
        parts.insert(0, "http.host eq %s" % s(host))
    return " and ".join(parts) if parts else "true"


ACTION = {"deny": "block", "challenge": "managed_challenge", "tarpit": "managed_challenge",
          "allow": "skip", "log-only": "skip", "limit": "skip"}


def build(ctx):
    pol = ctx.policy
    items = class_items(ctx)
    custom, ratelimit, text = [], [], []
    text.append(ctx.header("cloudflare").rstrip("\n"))
    text.append("#")
    text.append("# Cloudflare WAF custom rules, in order. Paste each expression in the dashboard")
    text.append("# (Security > WAF > Custom rules > Edit expression) or send custom-rules.json")
    text.append("# to the Rulesets API for the http_request_firewall_custom phase.")
    text.append("# 'matches' (regular expressions) needs a Business or Enterprise plan; 'log' needs")
    text.append("# Enterprise. Expressions longer than %d characters are flagged below." % MAX_EXPRESSION)
    last = max([i for i, r in enumerate(pol.table) if r.action not in ("allow", "log-only")] or [-1])
    for i, r in enumerate(pol.table):
        if i > last:
            break
        expr = rule_expr(ctx, r, items)
        if expr is None:
            text.append("\n# %s: never matches with the current flags, left out" % r.section)
            continue
        desc = "agentwall %s: %s" % (r.section, r.action_text())
        rule = {"description": desc, "expression": expr, "action": ACTION[r.action], "enabled": True}
        if rule["action"] == "skip":
            rule["action_parameters"] = {"ruleset": "current"}
            if r.action == "log-only":
                rule["logging"] = {"enabled": True}
        custom.append(rule)
        text.append("")
        text.append("# %d. %s -> %s%s" % (len(custom), r.section, rule["action"],
                                         " (Cloudflare's own challenge)" if r.action in ("challenge", "tarpit") else ""))
        if len(expr) > MAX_EXPRESSION:
            text.append("# WARNING: %d characters, over the %d limit; split it" % (len(expr), MAX_EXPRESSION))
            ctx.warnings.append("cloudflare: [%s] expression is %d characters (limit %d)"
                                % (r.section, len(expr), MAX_EXPRESSION))
        text.append(expr)
        if r.action == "limit" and r.rate:
            n, unit = r.rate
            per_min = n * 60 if unit == "s" else n
            period = 60
            ratelimit.append({
                "description": desc, "expression": expr, "action": "block", "enabled": True,
                "ratelimit": {
                    "characteristics": ["cf.colo.id", "ip.src"] if r.limit_by == "client"
                    else ["cf.colo.id", "http.request.headers[\"user-agent\"]"],
                    "period": period,
                    "requests_per_period": max(1, int(round(per_min))) + r.burst,
                    "mitigation_timeout": period,
                },
            })
    if ratelimit:
        text.append("")
        text.append("# Rate limiting rules (Security > WAF > Rate limiting rules): rate-limit-rules.json.")
        text.append("# Cloudflare counts per period, so requests_per_period is the rate plus the burst.")
    files = {
        "cloudflare/custom-rules.txt": "\n".join(text) + "\n",
        "cloudflare/custom-rules.json": json.dumps({"rules": custom}, indent=2) + "\n",
    }
    if ratelimit:
        files["cloudflare/rate-limit-rules.json"] = json.dumps({"rules": ratelimit}, indent=2) + "\n"
    return files
