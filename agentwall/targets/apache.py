# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Apache 2.4: one include with mod_rewrite and ap_expr.

The chain sets AW_BOT (User-Agent), AW_CV (category|verification, verified
with -R against the published ranges), AW_FLAG (detect run) and AW_TARGET
(raw request target from THE_REQUEST), then tests the same key expressions
as nginx in policy order. Only the first matching entry sets AW_RULE.
"""

from ..policy import escape
from .robots import usage_values


def q(text):
    return '"%s"' % text.replace('"', '\\"')


def _ipexpr(nets):
    return " || ".join("-R '%s'" % n for n in nets)


def conf(ctx):
    pol = ctx.policy
    o = [ctx.header("apache").rstrip("\n"), "#",
         "# Include inside every <VirtualHost> to protect (rewrite rules are not inherited",
         "# from the main server unless 'RewriteOptions Inherit' is set):",
         "#   Include /etc/apache2/agentwall/agentwall.conf",
         "# Needs mod_rewrite; mod_headers for the Content-Usage header.",
         "# To log decisions add %{AW_RULE}e and %{AW_CV}e to your LogFormat.",
         "",
         "<IfModule !rewrite_module>",
         "    Error \"agentwall.conf needs mod_rewrite (a2enmod rewrite)\"",
         "</IfModule>",
         "",
         "RewriteEngine On",
         "",
         "# 1. Bot named by the User-Agent. First match wins, same order as signatures/bots.ini.",
         ]
    for s in ctx.traffic:
        o.append("RewriteCond %{ENV:AW_BOT} ^$")
        o.append("RewriteCond %%{HTTP_USER_AGENT} %s [NC]" % q(s.ua_regex))
        o.append("RewriteRule ^ - [E=AW_BOT:%s]" % s.name)
    o.append("")

    o.append("# 2. Bot class: verified only from inside the published ranges, spoofed elsewhere.")
    unverifiable = {}
    for s in ctx.bots:
        good, other = ctx.classes(s)
        if good:
            o.append("RewriteCond %%{ENV:AW_BOT} =%s" % s.name)
            o.append("RewriteCond expr %s" % q(_ipexpr(ctx.bot_nets(s))))
            o.append("RewriteRule ^ - [E=AW_CV:%s|%s]" % good)
            o.append("RewriteCond %%{ENV:AW_BOT} =%s" % s.name)
            o.append("RewriteCond %{ENV:AW_CV} ^$")
            o.append("RewriteRule ^ - [E=AW_CV:spoofed|spoofed]")
        else:
            unverifiable.setdefault(other, []).append(s.name)
    for cls in sorted(unverifiable):
        names = unverifiable[cls]
        o.append("RewriteCond %%{ENV:AW_BOT} %s" % q("^(?:%s)$" % "|".join(escape(n) for n in names)))
        o.append("RewriteRule ^ - [E=AW_CV:%s|%s]" % cls)
    o.append("")

    o.append("# 3. Addresses flagged by a detect run.")
    for flag in ("spoofed", "score-deny", "score-limit"):
        nets = ctx.flags.by_flag(flag)
        if nets:
            o.append("RewriteCond %{ENV:AW_FLAG} ^$")
            o.append("RewriteCond expr %s" % q(_ipexpr(nets)))
            o.append("RewriteRule ^ - [E=AW_FLAG:%s]" % flag)
    if not len(ctx.flags):
        o.append("# none")
    o.append("")

    o.append("# 4. Request class, with the same precedence as the nginx maps.")
    o.append("RewriteCond %{ENV:AW_FLAG} =spoofed")
    o.append("RewriteRule ^ - [E=AW_CV:spoofed|spoofed]")
    o.append("RewriteCond %{ENV:AW_CV} ^$")
    o.append("RewriteCond %{ENV:AW_FLAG} ^score-")
    o.append("RewriteRule ^ - [E=AW_CV:high-score|none]")
    if ctx.libraries:
        o.append("RewriteCond %{ENV:AW_CV} ^$")
        o.append("RewriteCond %%{ENV:AW_BOT} %s" % q("^(?:%s)$" % "|".join(escape(s.name) for s in ctx.libraries)))
        o.append("RewriteRule ^ - [E=AW_CV:scraper-library|none]")
    o.append("RewriteCond %{ENV:AW_CV} ^$")
    o.append("RewriteRule ^ - [E=AW_CV:human|none]")
    o.append("RewriteCond %{THE_REQUEST} ^\\S+\\s+(\\S+)")
    o.append("RewriteRule ^ - [E=AW_TARGET:%1]")
    o.append("")

    o.append("# 5. Decision: first matching entry, [match:] sections in file order, then [defaults].")
    key = q("%{ENV:AW_FLAG}|%{ENV:AW_CV}|%{ENV:AW_BOT}|%{REQUEST_METHOD}|%{ENV:AW_TARGET}")
    for r in pol.table:
        o.append("# %s: %s -> %s" % (r.section, r.describe(), r.action_text()))
        o.append("RewriteCond %{ENV:AW_RULE} ^$")
        if r.regex != "^":
            o.append("RewriteCond %s %s" % (key, q(r.regex)))
        o.append("RewriteRule ^ - [E=AW_RULE:%s,E=AW_ACTION:%s]" % (r.id, r.action))
    o.append("")

    traps = ctx.options.get("traps")
    if traps:
        up = traps.url
        o.append("# 5b. agentwall traps (built with --traps %s). Trap paths and the trap prefix go to" % traps.label)
        o.append("#     the trap server whatever the policy decides, except for verified search engines.")
        o.append("#     Needs mod_proxy and mod_proxy_http; mod_headers to pass the request class.")
        o.append("<IfModule !proxy_http_module>")
        o.append("    Error \"agentwall.conf built with --traps needs mod_proxy_http (a2enmod proxy_http)\"")
        o.append("</IfModule>")
        o.append("<IfModule headers_module>")
        o.append("    RequestHeader set X-AW-Class \"%{AW_CV}e\" env=AW_TO_TRAPS")
        o.append("    RequestHeader set X-AW-Rule \"%{AW_RULE}e\" env=AW_TO_TRAPS")
        o.append("    RequestHeader set X-AW-Original-URI \"%{AW_TARGET}e\" env=AW_TO_TRAPS")
        o.append("</IfModule>")
        o.append("RewriteCond %{ENV:AW_CV} !^verified-search")
        o.append("RewriteRule %s \"%s$0\" [P,L,QSA,E=AW_TO_TRAPS:1]" % (q(traps.regex()), up))
        o.append("RewriteCond %{ENV:AW_CV} !^verified-search")
        o.append("RewriteRule %s \"%s$0\" [P,L,QSA,E=AW_TO_TRAPS:1]" % (q(traps.prefix_regex() + ".*"), up))
        o.append("")

    o.append("# 6. Actions.")
    if any(r.action == "deny" for r in pol.table):
        o.append("RewriteCond %{ENV:AW_ACTION} =deny")
        o.append("RewriteRule ^ - [F]")
    if any(r.action == "tarpit" for r in pol.table):
        if traps:
            o.append("# tarpit: the trap server's link maze.")
            o.append("RewriteCond %{ENV:AW_ACTION} =tarpit")
            o.append("RewriteRule ^ \"%s%s/tarpit/\" [P,L,E=AW_TO_TRAPS:1]" % (traps.url, traps.prefix))
        else:
            o.append("# tarpit needs the trap server (policy build --traps); until then it answers 429.")
            o.append("RewriteCond %{ENV:AW_ACTION} =tarpit")
            o.append("RewriteRule ^ - [R=429,L]")
    if any(r.action == "challenge" for r in pol.table):
        if traps:
            o.append("# challenge: Apache cannot check the cookie signature, only that the cookie is there.")
            o.append("# A client that sets any %s cookie passes; nginx and Traefik check it properly." % traps.cookie_name)
            o.append("RewriteCond %{ENV:AW_ACTION} =challenge")
            o.append("RewriteCond %%{HTTP_COOKIE} !(?:^|;\\s*)%s=" % traps.cookie_name)
            o.append("RewriteRule ^ \"%s%s/challenge\" [P,L,E=AW_TO_TRAPS:1]" % (traps.url, traps.prefix))
        else:
            o.append("# challenge needs the trap server (policy build --traps); until then it answers 429.")
            o.append("RewriteCond %{ENV:AW_ACTION} =challenge")
            o.append("RewriteRule ^ - [R=429,L]")
    lim = [r for r in pol.table if r.action == "limit" and r.rate]
    if lim:
        o.append("")
        o.append("# Apache has no built-in request rate limit. The entries below mark requests with")
        o.append("# AW_LIMIT; enforce them with mod_qos, or leave them to fail2ban / agentwall phase 4.")
        o.append("# Untested mod_qos sketch, one line per entry (requests per period, per client):")
        for r in lim:
            n, unit = r.rate
            per = 1 if unit == "s" else 60
            o.append("RewriteCond %%{ENV:AW_RULE} =%s" % r.id)
            o.append("RewriteRule ^ - [E=AW_LIMIT_%s:1]" % r.id)
            o.append("#   QS_ClientEventLimitCount %d %d AW_LIMIT_%s" % (max(1, int(n) + r.burst), per, r.id))
    if pol.content.get("http_header"):
        vals = usage_values(pol.content)
        if vals:
            o.append("")
            o.append("# IETF aipref Content-Usage header (draft, not binding).")
            o.append("<IfModule headers_module>")
            o.append("    Header always set Content-Usage %s" % q(vals))
            o.append("</IfModule>")
    return "\n".join(o).rstrip("\n") + "\n"


def build(ctx):
    return {"apache/agentwall.conf": conf(ctx)}
