# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Traefik dynamic configuration (file provider), v3 and v2 flavours.

Traefik picks the matching router with the highest priority, so first-match
order becomes descending priorities, all above the application's own router.
Classes are rebuilt from User-Agent regexes (HeaderRegexp) and ClientIP
lists from the cached ranges. Deny uses an ipAllowList that admits nobody
(255.255.255.255/32), which answers 403 without needing a plugin.
"""

import re

from ..policy import glob_regex
from .robots import usage_values

DEFAULT_SERVICE = "app@docker"
TRAP_SERVICE = "agentwall-traps"
DENY_RANGE = "255.255.255.255/32"


def yq(text):
    """YAML single-quoted scalar."""
    return "'%s'" % text.replace("'", "''")


def bt(text):
    if "`" in text:
        raise ValueError("backtick in Traefik rule value: %r" % text)
    return "`%s`" % text


class Dialect:
    def __init__(self, version):
        self.version = version
        self.allow_mw = "ipAllowList" if version == 3 else "ipWhiteList"

    def ua(self, regexes):
        rx = "(?i)" + (regexes[0] if len(regexes) == 1 else "(?:" + "|".join(regexes) + ")")
        fn = "HeaderRegexp" if self.version == 3 else "HeadersRegexp"
        return "%s(%s, %s)" % (fn, bt("User-Agent"), bt(rx))

    @staticmethod
    def ip(nets):
        parts = ["ClientIP(%s)" % bt(str(n)) for n in nets]
        return parts[0] if len(parts) == 1 else "(" + " || ".join(parts) + ")"

    def path(self, pattern):
        """Router matcher for one path pattern, or None if Traefik cannot express it."""
        if "?" in pattern:
            pp, qp = pattern.split("?", 1)
            if "*" in pp or "$" in pp or not pp:
                return None
            m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)=(.*)$", qp)
            if not m or "&" in qp:
                return None
            key, val = m.group(1), m.group(2)
            vre = glob_regex(val) if val else ""
            if self.version == 3:
                qm = "QueryRegexp(%s, %s)" % (bt(key), bt("^" + vre if vre else ".*"))
            else:
                if "{" in vre or "}" in vre:
                    return None
                qm = "Query(%s)" % bt("%s={aw:%s.*}" % (key, vre))
            return "(Path(%s) && %s)" % (bt(pp), qm)
        body = pattern[:-1] if pattern.endswith("*") else pattern
        if "*" not in body and "$" not in body:
            return "PathPrefix(%s)" % bt(body)
        rx = glob_regex(pattern)
        if self.version == 3:
            return "PathRegexp(%s)" % bt("^" + rx)
        if "{" in rx or "}" in rx or not rx.startswith("/"):
            return None
        tail = rx[1:]
        tail = tail[:-1] if tail.endswith("$") else tail + ".*"
        return "Path(%s)" % bt("/{aw:%s}" % tail)


def class_items(ctx, d):
    """(category, verification, bot or None, expression) for every request class."""
    items = []
    spoof_flags = ctx.flags.by_flag("spoofed")
    score_flags = ctx.flags.by_flag("score-deny") + ctx.flags.by_flag("score-limit")
    not_spoof = (" && !" + d.ip(spoof_flags)) if spoof_flags else ""
    for s in ctx.bots:
        good, other = ctx.classes(s)
        if good:
            nets = d.ip(ctx.bot_nets(s))
            items.append((good[0], good[1], s.name, "%s && %s%s" % (d.ua([s.ua_regex]), nets, not_spoof)))
            items.append(("spoofed", "spoofed", s.name, "%s && !%s" % (d.ua([s.ua_regex]), nets)))
        else:
            items.append((other[0], other[1], s.name, d.ua([s.ua_regex]) + not_spoof))
    if spoof_flags:
        items.append(("spoofed", "spoofed", None, d.ip(spoof_flags)))
    for s in ctx.libraries:
        extra = (" && !" + d.ip(score_flags + spoof_flags)) if (score_flags or spoof_flags) else ""
        items.append(("scraper-library", "none", s.name, d.ua([s.ua_regex]) + extra))
    any_bot = d.ua([s.ua_regex for s in ctx.bots]) if ctx.bots else None
    if score_flags:
        e = d.ip(score_flags)
        if any_bot:
            e += " && !" + any_bot
        if spoof_flags:
            e += " && !" + d.ip(spoof_flags)
        items.append(("high-score", "none", None, e))
    every = [s.ua_regex for s in ctx.traffic]
    human = "!" + d.ua(every) if every else "PathPrefix(`/`)"
    if len(ctx.flags):
        human += " && !" + d.ip(score_flags + spoof_flags)
    items.append(("human", "none", None, human))
    return items


def _flag_expr(ctx, d, flags):
    nets = []
    for f in sorted(flags):
        nets += ctx.flags.by_flag(f)
    return d.ip(nets) if nets else None


def rule_expr(ctx, d, r, items, warnings):
    """Traefik rule for one decision entry, or None when it can never match."""
    parts = []
    if r.flags:
        fe = _flag_expr(ctx, d, r.flags)
        if fe is None:
            return None
        parts.append(fe)
    if r.categories or r.vstates or r.bots is not None:
        sel = [e for (c, v, b, e) in items
               if (not r.categories or c in r.categories) and (not r.vstates or v in r.vstates)
               and (r.bots is None or b in r.bots)]
        if not sel:
            return None
        parts.append(sel[0] if len(sel) == 1 else "(" + " || ".join("(%s)" % e for e in sel) + ")")
    if r.methods:
        ms = ["Method(%s)" % bt(m) for m in sorted(r.methods)]
        parts.append(ms[0] if len(ms) == 1 else "(" + " || ".join(ms) + ")")
    if r.paths:
        ps = []
        for p in r.paths:
            m = d.path(p)
            if m is None:
                warnings.append("traefik v%d: [%s] path %r cannot be expressed and was left out"
                                % (d.version, r.section, p))
            else:
                ps.append(m)
        if not ps:
            return None
        parts.append(ps[0] if len(ps) == 1 else "(" + " || ".join(ps) + ")")
    host = ctx.options.get("host")
    if host:
        parts.insert(0, "Host(%s)" % bt(host))
    if not parts:
        return "PathPrefix(`/`)"
    return " && ".join(parts)


def dynamic(ctx, version):
    d = Dialect(version)
    pol = ctx.policy
    service = ctx.options.get("traefik_service") or DEFAULT_SERVICE
    eps = ctx.options.get("traefik_entrypoints") or ["websecure"]
    tls = ctx.options.get("traefik_tls", True)
    items = class_items(ctx, d)
    warnings = []
    table = pol.table
    traps = ctx.options.get("traps")
    # Entries after the last non-allow one can be left to the application router.
    last = max([i for i, r in enumerate(table) if r.action not in ("allow", "log-only")] or [-1])
    header = ctx.header("traefik").rstrip("\n").split("\n")
    o = header + [
        "#",
        "# Traefik v%d dynamic configuration for the file provider." % version,
        "# Routers below take priority over the application router and send allowed",
        "# requests to the service %s (set with --traefik-service)." % service,
        "# Deny answers 403 through an %s that admits nobody.%s" % (d.allow_mw, "" if traps else
                                                                  " Without --traps, challenge"),
        "# and tarpit go to the trap server." if traps else
        "# and tarpit answer 429 through a strict shared rate limit.",
        "# ClientIP matches the TCP peer address. Behind another proxy or a CDN, configure",
        "# the entry point's forwardedHeaders.trustedIPs or verification will fail.",
        "",
        "http:",
        "  routers:",
    ]
    used_mw = set()
    limits = []
    content_vals = usage_values(pol.content) if pol.content.get("http_header") else ""
    n = len(table)
    if traps:
        o.extend(_trap_routers(ctx, d, traps, items, eps, tls, service, 100000 + (n + 1) * 10, warnings))
    for i, r in enumerate(table):
        if i > last:
            break
        expr = rule_expr(ctx, d, r, items, warnings)
        name = "aw-" + r.id.replace("_", "-")
        if expr is None:
            o.append("    # %s: never matches with the current ranges and flags, left out" % r.section)
            continue
        mws = []
        target = service
        if r.action == "deny":
            mws.append("aw-deny")
            target = "noop@internal"
        elif r.action == "challenge" and traps:
            mws.append("aw-challenge")
        elif r.action == "tarpit" and traps:
            mws.append("aw-tarpit")
            target = TRAP_SERVICE
        elif r.action in ("challenge", "tarpit"):
            mws.append("aw-challenge")
            target = "noop@internal"
        elif r.action == "limit" and r.rate:
            mw = "aw-limit-" + r.id.replace("_", "-")
            mws.append(mw)
            limits.append((mw, r))
        if target == service and content_vals:
            mws.append("aw-content-usage")
        used_mw.update(mws)
        o.append("    # %s: %s -> %s" % (r.section, r.describe(), r.action_text()))
        o.append("    %s:" % name)
        o.append("      rule: %s" % yq(expr))
        o.append("      priority: %d" % (100000 + (n - i) * 10))
        o.append("      entryPoints:")
        o.extend("        - %s" % yq(e) for e in eps)
        o.append("      service: %s" % yq(target))
        if mws:
            o.append("      middlewares:")
            o.extend("        - %s" % yq(m) for m in mws)
        if tls:
            o.append("      tls: {}")
    o.append("  middlewares:")
    o.append("    aw-deny:")
    o.append("      %s:" % d.allow_mw)
    o.append("        sourceRange:")
    o.append("          - %s" % yq(DENY_RANGE))
    if traps:
        o.append("    # Proof-of-work page from the trap server unless the request has a valid cookie.")
        o.append("    aw-challenge:")
        o.append("      forwardAuth:")
        o.append("        address: %s" % yq("%s%s/challenge/check" % (traps.url, traps.prefix)))
        o.append("    aw-tarpit:")
        o.append("      replacePath:")
        o.append("        path: %s" % yq(traps.prefix + "/tarpit/"))
    else:
        o.append("    # One bucket per Host shared by every client: after the first request of the day")
        o.append("    # (answered 418 by noop@internal) everything gets 429.")
        o.append("    aw-challenge:")
        o.append("      rateLimit:")
        o.append("        average: 1")
        o.append("        period: 24h")
        o.append("        burst: 1")
        o.append("        sourceCriterion:")
        o.append("          requestHost: true")
    for mw, r in limits:
        num, unit = r.rate
        average = int(num) if num == int(num) else None
        period = "1s" if unit == "s" else "1m"
        if average is None:
            average, period = max(1, int(round(num * (60 if unit == "s" else 1)))), "1m"
        o.append("    %s:" % mw)
        o.append("      rateLimit:")
        o.append("        average: %d" % average)
        o.append("        period: %s" % period)
        # Traefik lets 'burst' requests through at once, nginx burst + 1: align on nginx.
        o.append("        burst: %d" % (r.burst + 1))
        if r.limit_by == "bot":
            o.append("        sourceCriterion:")
            o.append("          requestHeaderName: %s" % yq("User-Agent"))
    if content_vals:
        o.append("    aw-content-usage:")
        o.append("      headers:")
        o.append("        customResponseHeaders:")
        o.append("          Content-Usage: %s" % yq(content_vals))
    if traps:
        o.append("  services:")
        o.append("    %s:" % TRAP_SERVICE)
        o.append("      loadBalancer:")
        o.append("        servers:")
        o.append("          - url: %s" % yq(traps.url))
    for w in warnings:
        if w not in ctx.warnings:
            ctx.warnings.append(w)
    return "\n".join(o) + "\n"


def _trap_routers(ctx, d, traps, items, eps, tls, service, priority, warnings):
    """Routers for trap paths and the trap prefix, above every policy router."""
    ms = []
    for p in traps.patterns:
        if "*" not in p:
            ms.append("Path(%s)" % bt(p))
            continue
        m = d.path(p + "$")
        if m is None:
            warnings.append("traefik v%d: trap path %r cannot be expressed and was left out" % (d.version, p))
        else:
            ms.append(m)
    ms.append("PathPrefix(%s)" % bt(traps.prefix + "/"))
    sink = traps.sinkhole.patterns
    if sink and d.version == 3:
        ms.extend("PathRegexp(%s)" % bt(p) for p in sink)
    elif sink:
        warnings.append("traefik v2: the %d sinkhole patterns need PathRegexp (v3) and were left out; "
                        "those paths still reach the application" % len(sink))
    paths = "(" + " || ".join(ms) + ")"
    host = ctx.options.get("host")
    if host:
        paths = "Host(%s) && %s" % (bt(host), paths)
    o = []
    search = [e for (c, v, b, e) in items if c == "verified-search"]

    def router(name, rule, prio, target, comment):
        o.append("    # %s" % comment)
        o.append("    %s:" % name)
        o.append("      rule: %s" % yq(rule))
        o.append("      priority: %d" % prio)
        o.append("      entryPoints:")
        o.extend("        - %s" % yq(e) for e in eps)
        o.append("      service: %s" % yq(target))
        if tls:
            o.append("      tls: {}")

    if search:
        sel = search[0] if len(search) == 1 else "(" + " || ".join("(%s)" % e for e in search) + ")"
        router("aw-traps-search", "%s && %s" % (paths, sel), priority + 10, service,
               "agentwall traps: verified search engines never see trap responses")
    router("aw-traps", paths, priority, TRAP_SERVICE,
           "agentwall traps (built with --traps %s): trap paths and prefix go to the trap server" % traps.label)
    return o


def build(ctx):
    return {"traefik/agentwall-v3.yml": dynamic(ctx, 3),
            "traefik/agentwall-v2.yml": dynamic(ctx, 2)}

