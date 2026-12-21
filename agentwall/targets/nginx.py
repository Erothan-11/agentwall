# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""nginx: http-level maps, geo blocks and limit_req zones plus a server include.

The decision is one map over "$aw_flag|$aw_cv|$aw_bot|$request_method|$request_uri".
nginx checks regex entries of a map in the order they appear and stops at the
first match, which is exactly the policy's first-match order.
"""

from ..policy import FLAGS
from .robots import usage_values

CV_CATEGORIES = ("verified-search", "verified-ai-crawler", "ai-user-fetch", "unverified-ai-ua",
                 "unverified-bot-ua", "spoofed")


def q(text):
    """nginx double-quoted string."""
    return '"%s"' % text.replace("\\\\", "\\\\\\\\").replace('"', '\\"')


def zone_rate(rate):
    n, unit = rate
    if unit == "s" and n == int(n):
        return "%dr/s" % n
    per_min = n * 60 if unit == "s" else n
    return "%dr/m" % max(1, int(round(per_min)))


def limited(ctx):
    return [r for r in ctx.policy.table if r.action == "limit" and r.rate]


def http_conf(ctx):
    pol = ctx.policy
    o = [ctx.header("nginx").rstrip("\n"), "#",
         "# Include once inside http { }:   include /etc/nginx/agentwall/agentwall-http.conf;",
         "# Then include agentwall-server.conf inside every server { } that should be protected.",
         "# Optional, to see decisions in the access log:",
         "#   log_format agentwall '$remote_addr - [$time_local] \"$request\" $status '",
         "#                        '\"$http_user_agent\" rule=$aw_rule class=$aw_cv';",
         ""]

    o.append("# 1. Bot named by the User-Agent. First match wins, same order as signatures/bots.ini.")
    o.append("map $http_user_agent $aw_bot {")
    o.append("    default \"\";")
    for s in ctx.traffic:
        o.append("    %s %s;" % (q("~*" + s.ua_regex), q(s.name)))
    o.append("}")
    o.append("")

    o.append("# 2. Published address ranges, one variable per list (1 = inside).")
    for l in ctx.lists:
        o.append("# %s, fetched %s, %d prefixes" % (l["url"], l["fetched"], len(l["nets"])))
        o.append("geo $aw_r%d {" % l["index"])
        o.append("    default 0;")
        for n in l["nets"]:
            o.append("    %s 1;" % n)
        o.append("}")
    o.append("")

    bits = "".join("$aw_r%d" % l["index"] for l in ctx.lists)
    o.append("# 3. Bot class: category|verification. A bot whose operator publishes ranges is")
    o.append("#    verified only from inside them; the same User-Agent from anywhere else is spoofed.")
    o.append("map %s $aw_bclass {" % q("$aw_bot:" + bits))
    o.append("    default \"|none\";")
    for s in ctx.traffic:
        if s.is_library:
            o.append("    %s %s;" % (q("~^%s:" % _esc(s.name)), q("scraper-library|none")))
            continue
        good, other = ctx.classes(s)
        if good:
            idx = ctx.bot_lists[s.name]
            alts = "|".join(".{%d}1" % i for i in idx)
            o.append("    %s %s;" % (q("~^%s:(?:%s)" % (_esc(s.name), alts)), q("%s|%s" % good)))
        o.append("    %s %s;" % (q("~^%s:" % _esc(s.name)), q("%s|%s" % other)))
    o.append("}")
    o.append("")

    o.append("# 4. Addresses flagged by a detect run: %s." % ", ".join(FLAGS))
    o.append("geo $aw_flag {")
    o.append("    default \"\";")
    for net, flag, reason in ctx.flags.entries:
        o.append("    %s %s;  # %s" % (net, flag, reason))
    o.append("}")
    o.append("")

    o.append("# 5. Request class: category|verification.")
    o.append("map %s $aw_cv {" % q("$aw_flag|$aw_bclass"))
    o.append("    default \"human|none\";")
    o.append("    %s %s;" % (q(r"~^spoofed\|"), q("spoofed|spoofed")))
    o.append("    %s $aw_cv_bot;" % q(r"~^[^|]*\|(?<aw_cv_bot>(?:%s)\|[a-z]+)$" % "|".join(CV_CATEGORIES)))
    o.append("    %s %s;" % (q(r"~^score-[a-z]+\|"), q("high-score|none")))
    o.append("    %s %s;" % (q(r"~\|scraper-library\|"), q("scraper-library|none")))
    o.append("}")
    o.append("")

    o.append("# 6. Decision: the first entry whose expression matches. Entries come from the")
    o.append("#    [match:] sections in file order, then the [defaults] fallbacks.")
    o.append("map %s $aw_rule {" % q("$aw_flag|$aw_cv|$aw_bot|$request_method|$request_uri"))
    table = pol.table
    last = table[-1]
    o.append("    default %s;" % last.id)
    for r in table[:-1]:
        o.append("    # %s: %s -> %s" % (r.section, r.describe(), r.action_text()))
        o.append("    %s %s;" % (q("~" + r.regex), r.id))
    o.append("}")
    o.append("")

    o.append("map $aw_rule $aw_action {")
    o.append("    default \"\";")
    for r in table:
        if r.action in ("deny", "challenge", "tarpit"):
            o.append("    %s %s;" % (r.id, r.action))
    o.append("}")
    o.append("")

    lim = limited(ctx)
    if lim:
        o.append("# 7. Rate limits. A request is counted only in the zone of the entry that decided it;")
        o.append("#    every other request has an empty key, which limit_req ignores.")
        for r in lim:
            var = "$aw_lim_%s" % r.id
            key = "$aw_bot" if r.limit_by == "bot" else "$binary_remote_addr"
            o.append("# %s: %s" % (r.section, r.action_text()))
            o.append("map $aw_rule %s {" % var)
            o.append("    default \"\";")
            o.append("    %s %s;" % (r.id, key))
            o.append("}")
            o.append("limit_req_zone %s zone=aw_%s:10m rate=%s;" % (var, r.id, zone_rate(r.rate)))
        o.append("")
    traps = ctx.options.get("traps")
    if traps:
        o.append("# 8. agentwall traps (built with --traps %s). Requests for trap paths and the trap" % traps.label)
        o.append("#    prefix go to the trap server whatever the policy decides, except for verified")
        o.append("#    search engines, which get 404 there. $aw_do is $aw_action without them.")
        o.append("upstream agentwall_traps {")
        o.append("    server %s;" % traps.upstream)
        o.append("}")
        o.append("map $uri $aw_trap {")
        o.append("    default 0;")
        o.append("    %s 1;" % q("~" + traps.regex()))
        o.append("    %s 1;" % q("~" + traps.prefix_regex()))
        o.append("}")
        o.append("map $aw_trap $aw_do {")
        o.append("    default $aw_action;")
        o.append("    1 \"\";")
        o.append("}")
        o.append("")
    return "\n".join(o).rstrip("\n") + "\n"


def _esc(name):
    from ..policy import escape
    return escape(name)


def server_conf(ctx):
    pol = ctx.policy
    o = [ctx.header("nginx").rstrip("\n"), "#",
         "# Include inside each server { } block, after agentwall-http.conf is loaded at http level.",
         "# 'if' with 'return' is safe at server level. limit_req set here is inherited by every",
         "# location that does not set its own limit_req; add these lines there too if it does.",
         ""]
    traps = ctx.options.get("traps")
    act = "$aw_do" if traps else "$aw_action"
    if traps:
        o += _trap_locations(ctx, traps)
    if any(r.action == "deny" for r in pol.table):
        o += ["if (%s = deny) {" % act, "    return 403;", "}"]
    if any(r.action == "tarpit" for r in pol.table):
        if traps:
            o += ["# tarpit: the trap server's link maze, capped in cost by its [maze] settings.",
                  "error_page 419 = @aw_tarpit;",
                  "if (%s = tarpit) {" % act, "    return 419;", "}"]
        else:
            o += ["# tarpit needs the trap server (policy build --traps); until then it answers 429.",
                  "if (%s = tarpit) {" % act, "    return 429;", "}"]
    if any(r.action == "challenge" for r in pol.table):
        if traps:
            o += ["# challenge: auth_request asks the trap server for a valid cookie; without one the",
                  "# client gets the proof-of-work page (401). Requests that are not challenged are",
                  "# answered by nginx inside /_aw_gate without reaching the trap server. A location",
                  "# with its own auth_request, or 'auth_request off', is not covered. error_page 401",
                  "# also catches 'return 401' in this server, not 401s from a proxied application.",
                  "auth_request /_aw_gate;",
                  "error_page 401 = @aw_challenge;"]
        else:
            o += ["# challenge needs the trap server (policy build --traps); until then it answers 429.",
                  "if (%s = challenge) {" % act, "    return 429;", "}"]
    lim = limited(ctx)
    for r in lim:
        o.append("limit_req zone=aw_%s burst=%d nodelay;  # %s" % (r.id, r.burst, r.section))
    if lim:
        o.append("limit_req_status 429;")
    if pol.content.get("http_header"):
        vals = usage_values(pol.content)
        if vals:
            o.append("# IETF aipref Content-Usage header (draft, not binding). add_header in a location")
            o.append("# replaces this one: repeat it there if that location sets its own headers.")
            o.append("add_header Content-Usage %s always;" % q(vals))
    return "\n".join(o).rstrip("\n") + "\n"


def _proxy(traps, uri=""):
    return ["    proxy_pass http://agentwall_traps%s;" % uri,
            "    proxy_set_header Host $host;",
            "    proxy_set_header X-Real-IP $remote_addr;",
            "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "    proxy_set_header X-Forwarded-Proto $scheme;",
            "    proxy_set_header X-AW-Class $aw_cv;",
            "    proxy_set_header X-AW-Rule $aw_rule;",
            "    proxy_set_header X-AW-Original-URI $request_uri;",
            "    proxy_buffering off;",
            "    proxy_read_timeout 60s;"]


def _trap_locations(ctx, traps):
    pol = ctx.policy
    o = ["# agentwall traps: include this file before your own locations, so that the regex",
         "# location below is tried before yours (exact and ^~ locations always win).",
         "location ~ %s {" % q(traps.regex()),
         "    auth_request off;",
         "    if ($aw_cv ~ \"^verified-search\") {",
         "        return 404;",
         "    }"]
    o += _proxy(traps) + ["}"]
    o += ["location ^~ %s/ {" % traps.prefix,
          "    auth_request off;",
          "    if ($aw_cv ~ \"^verified-search\") {",
          "        return 404;",
          "    }"]
    o += _proxy(traps) + ["}"]
    if any(r.action == "challenge" for r in pol.table):
        o += ["location = /_aw_gate {",
              "    internal;",
              "    auth_request off;",
              "    if ($aw_do != challenge) {",
              "        return 204;",
              "    }",
              "    proxy_pass_request_body off;",
              "    proxy_set_header Content-Length \"\";"]
        o += _proxy(traps, traps.prefix + "/challenge/check") + ["}"]
        o += ["location @aw_challenge {",
              "    auth_request off;",
              "    rewrite ^ %s/challenge break;" % traps.prefix,
              "    proxy_method GET;",
              "    proxy_pass_request_body off;",
              "    proxy_set_header Content-Length \"\";"]
        o += _proxy(traps) + ["}"]
    if any(r.action == "tarpit" for r in pol.table):
        o += ["location @aw_tarpit {",
              "    auth_request off;",
              "    rewrite ^ %s/tarpit/ break;" % traps.prefix,
              "    proxy_method GET;",
              "    proxy_pass_request_body off;",
              "    proxy_set_header Content-Length \"\";"]
        o += _proxy(traps) + ["}"]
    return o


def build(ctx):
    return {"nginx/agentwall-http.conf": http_conf(ctx),
            "nginx/agentwall-server.conf": server_conf(ctx)}
