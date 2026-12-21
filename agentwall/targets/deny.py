# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Deny rules for specific request shapes: nginx, Apache, Traefik, ModSecurity/Coraza, Cloudflare.

Used by 'exposure --emit-rules' (deny paths that should never be public) and
by 'vpatch' (temporary virtual patches for a vulnerable endpoint). One rule
is a set of conditions that must all hold:

    paths    whole-path patterns, '*' matches any run of characters ('/'
             included); matched case-insensitively against the decoded path
             without the query string
    methods  HTTP methods, empty for any
    query    name=value pairs (value may use '*') that must be in the query
             string; a name alone (no '=') means the parameter is present
    args     name=value pairs looked up in the query string or the request
             body (like PHP's $_REQUEST). Only ModSecurity/Coraza can read the
             body: the other targets deny the query string form and say in a
             comment that the body form is not covered.
    routes   WordPress REST routes such as /plugin/v1/action. Each one is
             denied both as /wp-json/<route> and as ?rest_route=<route> on any
             path, since WordPress serves both.

nginx, Apache and Cloudflare match the raw query string; a parameter name
written with percent escapes can get past them, while Traefik and
ModSecurity/Coraza decode arguments first. Every output is deterministic:
the same rules always give the same bytes.
"""

import json
import re

from ..policy import escape

MODSEC_BASE_ID = 9524000
DENY_RANGE = "255.255.255.255/32"


class DenyRule:
    def __init__(self, rid, note="", paths=(), methods=(), query=(), args=(), routes=(), expires="",
                 covers=""):
        if not re.match(r"^[a-z0-9][a-z0-9_.-]*$", rid):
            raise ValueError("deny rule id %r: use a-z, 0-9, '.', '_' and '-'" % rid)
        self.id = rid
        self.note = (note or "").replace("\n", " ")
        self.paths = [p for p in paths if p]
        self.methods = [m.upper() for m in methods if m]
        self.query = [_pair(x) for x in query if x]
        self.args = [_pair(x) for x in args if x]
        self.routes = ["/" + r.strip().strip("/") for r in routes if r and r.strip("/")]
        self.expires = expires or ""
        self.covers = covers or ""
        for p in self.paths:
            if not p.startswith("/"):
                raise ValueError("deny rule %s: path %r must start with '/'" % (rid, p))
        if not (self.paths or self.routes):
            raise ValueError("deny rule %s: needs paths or routes" % rid)
        if any(p.strip("/*") == "" for p in self.paths) and not (self.query or self.args):
            raise ValueError("deny rule %s: a path matching everything needs query or args conditions" % rid)

    @property
    def comment(self):
        bits = [self.id]
        if self.covers:
            bits.append("covers " + self.covers)
        if self.note:
            bits.append(self.note)
        if self.expires:
            bits.append("expires " + self.expires)
        return " | ".join(bits)

    def params(self, body_too):
        """The parameter conditions a target can check: query plus args (args only if body_too)."""
        return self.query + (self.args if body_too else [])

    def variants(self):
        """(path regex or None, extra query pair or None) alternatives, any of which matches."""
        out = [(path_regex(p), None) for p in self.paths]
        for r in self.routes:
            out.append((path_regex("/wp-json" + r), None))
            out.append((None, ("rest_route", r)))
        return out


def _pair(text):
    text = text.strip()
    if "=" in text:
        k, v = text.split("=", 1)
        return (k.strip(), v.strip())
    return (text, None)


def path_regex(pattern):
    """Anchored, case-insensitive-ready regex for a whole-path pattern."""
    return "^" + ".*".join(escape(part) for part in pattern.split("*")) + "$"


def _enc(c):
    """A literal character of a query value, also accepted percent-encoded."""
    if c.isalnum() or c in "-_.":
        return escape(c)
    return "(?:%s|%%%02X)" % (escape(c), ord(c))


def value_regex(value):
    if value is None:
        return None
    return ".*".join("".join(_enc(c) for c in part) for part in value.split("*"))


def raw_query_regex(name, value):
    """Regex fragment for name=value inside a raw query string (no anchors around the whole)."""
    n = escape(name)
    if value is None:
        return "(?:^|&)%s(?:=|&|$)" % n
    return "(?:^|&)%s=%s(?:&|$)" % (n, value_regex(value))


def _header(tool, rules, extra=()):
    lines = ["# Written by agentwall %s; changes here are overwritten." % tool,
             "# %d rule(s). Each rule's comment names what it covers%s." % (
                 len(rules), " and when it expires" if any(r.expires for r in rules) else "")]
    lines.extend(("# " + e) if e else "" for e in extra)
    return lines


# --------------------------------------------------------------------- nginx

def nginx_q(text):
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def nginx(rules, tool="vpatch", var=None):
    """{'http': text for http { }, 'server': text for every server { }}."""
    var = var or "$aw_" + tool.replace("-", "_")
    http = _header(tool, rules, (
        "Include once inside http { }:   include .../%s-http.conf;" % tool,
        "and %s-server.conf inside every server { } it should protect." % tool,
        "The key is METHOD:normalised path?raw query string; the first matching line wins.", ""))
    http.append("map \"$request_method:$uri?$args\" %s {" % var)
    http.append("    default \"\";")
    for r in rules:
        http.append("    # " + r.comment)
        lines, skipped = _key_lines(r)
        if skipped:
            http.append("    # " + skipped)
        for rx in lines:
            http.append("    %s %s;" % (nginx_q("~*" + rx), nginx_q(r.id)))
    http.append("}")
    server = _header(tool, rules, ("Include inside every server { } (before its locations):",
                                   "  include .../%s-server.conf;" % tool, ""))
    server.append("if (%s != \"\") {" % var)
    server.append("    return 403;")
    server.append("}")
    return {"http": "\n".join(http) + "\n", "server": "\n".join(server) + "\n"}


def _body_note(rule):
    if not rule.args:
        return ""
    return ("body parameters (%s) are not visible here: only the query string form is denied; "
            "use the ModSecurity/Coraza rule for the body" % ", ".join(k for k, _ in rule.args))


def _key_lines(rule):
    """Regexes over 'METHOD:path?query' for nginx (raw query)."""
    m = "(?:%s)" % "|".join(escape(x) for x in rule.methods) if rule.methods else "[A-Z]+"
    params = rule.query + rule.args
    out = []
    for prx, extra in rule.variants():
        p = prx[1:-1] if prx else "[^?]*"
        conds = list(params) + ([extra] if extra else [])
        q = "".join("(?=(?:.*&)?%s)" % raw_query_regex(k, v)[len("(?:^|&)"):] for k, v in conds)
        # nginx: '?' separates path and $args (always present, maybe empty)
        out.append("^%s:%s\\?%s" % (m, p, q))
    return out, _body_note(rule)


# -------------------------------------------------------------------- Apache

def apache(rules, tool="vpatch"):
    o = _header(tool, rules, ("Include inside every <VirtualHost> to protect (needs mod_rewrite):",
                              "  Include .../%s-apache.conf" % tool, ""))
    o.append("<IfModule !rewrite_module>")
    o.append("    Error \"%s-apache.conf needs mod_rewrite (a2enmod rewrite)\"" % tool)
    o.append("</IfModule>")
    o.append("RewriteEngine On")
    for r in rules:
        o.append("")
        o.append("# " + r.comment)
        if r.args:
            o.append("# " + _body_note(r))
        for prx, extra in r.variants():
            if r.methods:
                o.append("RewriteCond %%{REQUEST_METHOD} ^(?:%s)$" % "|".join(escape(x) for x in r.methods))
            if prx and prx != "^.*$":
                o.append("RewriteCond %%{REQUEST_URI} %s [NC]" % _ap(prx))
            for k, v in r.query + r.args + ([extra] if extra else []):
                o.append("RewriteCond %%{QUERY_STRING} %s [NC]" % _ap(raw_query_regex(k, v)))
            o.append("RewriteRule ^ - [F,L]")
    return "\n".join(o) + "\n"


def _ap(rx):
    if " " in rx:
        return '"%s"' % rx
    return rx


# ------------------------------------------------------------------- Traefik

def _bt(text):
    if "`" in text:
        raise ValueError("backtick in Traefik rule value: %r" % text)
    return "`%s`" % text


def _yq(text):
    return "'%s'" % text.replace("'", "''")


def traefik(rules, version=3, tool="vpatch", entrypoints=("websecure",), tls=True, priority=200000):
    allow_mw = "ipAllowList" if version == 3 else "ipWhiteList"
    o = _header(tool, rules, (
        "Traefik v%d dynamic configuration for the file provider. The routers take" % version,
        "priority over the application routers and answer 403 through an %s" % allow_mw,
        "that admits nobody. Set entryPoints to yours.", ""))
    o.append("http:")
    o.append("  routers:")
    n = 0
    for r in rules:
        exprs, note = _traefik_exprs(r, version)
        o.append("    # " + r.comment)
        if note:
            o.append("    # " + note)
        for e in exprs:
            n += 1
            o.append("    aw-%s-%s-%d:" % (tool, r.id.replace(".", "-").replace("_", "-"), n))
            o.append("      rule: %s" % _yq(e))
            o.append("      priority: %d" % (priority + 1000 - n))
            o.append("      entryPoints:")
            o.extend("        - %s" % _yq(x) for x in entrypoints)
            o.append("      service: 'noop@internal'")
            o.append("      middlewares:")
            o.append("        - 'aw-%s-deny'" % tool)
            if tls:
                o.append("      tls: {}")
    if n == 0:
        o[-1] = "  routers: {}"
    o.append("  middlewares:")
    o.append("    aw-%s-deny:" % tool)
    o.append("      %s:" % allow_mw)
    o.append("        sourceRange:")
    o.append("          - %s" % _yq(DENY_RANGE))
    return "\n".join(o) + "\n"


def _traefik_exprs(rule, version):
    note = _body_note(rule)
    out = []
    for prx, extra in rule.variants():
        parts = []
        if prx and prx != "^.*$":
            if version == 3:
                parts.append("PathRegexp(%s)" % _bt("(?i)" + prx))
            else:
                lit = _literal(prx)
                pre = _literal("^" + prx[1:-3] + "$") if prx.endswith(".*$") else None
                if lit is not None:
                    parts.append("Path(%s)" % _bt(lit))
                elif pre is not None:
                    parts.append("PathPrefix(%s)" % _bt(pre))
                else:
                    note = (note + "; " if note else "") + "a path with an inner '*' cannot be written for Traefik v2"
                    continue
        if rule.methods:
            ms = ["Method(%s)" % _bt(m) for m in rule.methods]
            parts.append(ms[0] if len(ms) == 1 else "(" + " || ".join(ms) + ")")
        for k, v in rule.query + rule.args + ([extra] if extra else []):
            if version == 3:
                vr = "(?i)^" + (".*".join(escape(x) for x in v.split("*")) if v is not None else ".*") + "$"
                parts.append("QueryRegexp(%s, %s)" % (_bt(k), _bt(vr)))
            else:
                if v is None or "*" in v:
                    note = (note + "; " if note else "") + "Traefik v2 needs an exact value for %s" % k
                    parts = None
                    break
                parts.append("Query(%s)" % _bt("%s=%s" % (k, v)))
        if parts:
            out.append(" && ".join(parts))
    if version == 2 and out:
        note = (note + "; " if note else "") + "Traefik v2 matches paths and values case-sensitively"
    return out, note


def _literal(prx):
    body = prx[1:-1]
    if ".*" in body:
        return None
    return re.sub(r"\\(.)", r"\1", body)


# ------------------------------------------------------- ModSecurity / Coraza

def _ms(text):
    """Inside a double-quoted directive argument: only the quote needs escaping
    (regex backslashes are passed through as written, like in the CRS)."""
    return text.replace('"', '\\"')


def modsecurity(rules, tool="vpatch", base_id=MODSEC_BASE_ID):
    """SecRule chains for ModSecurity v2/v3 and Coraza, phase 2 so ARGS include the body."""
    o = _header(tool, rules, (
        "ModSecurity (v2 or v3) or Coraza rules. Load after the OWASP CRS setup file;",
        "ids %d-%d are reserved for this file." % (base_id, base_id + 999), ""))
    rid = base_id
    for r in rules:
        o.append("# " + r.comment)
        for prx, extra in r.variants():
            rid += 1
            if rid >= base_id + 1000:
                raise ValueError("more than 999 ModSecurity rules")
            msg = "agentwall %s %s" % (tool, r.id)
            chain = []
            if prx:
                chain.append(("REQUEST_FILENAME", "@rx (?i)%s" % prx, "t:none,t:urlDecodeUni,t:normalizePath"))
            if r.methods:
                chain.append(("REQUEST_METHOD", "@within %s" % " ".join(r.methods), "t:none"))
            for k, v in r.query + ([extra] if extra else []):
                chain.append(_ms_arg("ARGS_GET", k, v))
            for k, v in r.args:
                chain.append(_ms_arg("ARGS", k, v))
            first = True
            for i, (var, op, tr) in enumerate(chain):
                last = i == len(chain) - 1
                acts = [tr]
                if first:
                    acts = ["id:%d" % rid, "phase:2", "deny", "status:403", "log",
                            "msg:'%s'" % msg.replace("'", ""), "tag:'agentwall/%s'" % tool] + acts
                    if r.expires:
                        acts.append("tag:'expires/%s'" % r.expires)
                if not last:
                    acts.append("chain")
                indent = "" if first else "    "
                o.append('%sSecRule %s "%s" "%s"' % (indent, var, _ms(op), ",".join(acts)))
                first = False
        o.append("")
    return "\n".join(o).rstrip("\n") + "\n"


def _ms_arg(collection, k, v):
    var = "%s:%s" % (collection, k)
    if v is None:
        return ("&" + var, "@gt 0", "t:none")
    if "*" in v:
        return (var, "@rx (?i)^%s$" % ".*".join(escape(x) for x in v.split("*")), "t:none")
    return (var, "@streq %s" % v, "t:none,t:lowercase" if v == v.lower() else "t:none")


# ---------------------------------------------------------------- Cloudflare

def _cs(text):
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def cloudflare_expr(rule):
    alts = []
    for prx, extra in rule.variants():
        parts = []
        if prx and prx != "^.*$":
            lit = _literal(prx)
            if lit is not None:
                parts.append("lower(http.request.uri.path) eq %s" % _cs(lit.lower()))
            else:
                parts.append("lower(http.request.uri.path) matches %s" % _cs(prx.lower()))
        if rule.methods:
            parts.append("http.request.method in {%s}" % " ".join(_cs(m) for m in rule.methods))
        for k, v in rule.query + rule.args + ([extra] if extra else []):
            if v is None:
                parts.append("len(http.request.uri.args[%s]) > 0" % _cs(k))
            elif "*" in v:
                parts.append("any(lower(http.request.uri.args[%s][*]) matches %s)" % (
                    _cs(k), _cs("^" + ".*".join(escape(x) for x in v.lower().split("*")) + "$")))
            else:
                parts.append("any(lower(http.request.uri.args[%s][*]) eq %s)" % (_cs(k), _cs(v.lower())))
        alts.append("(" + (" and ".join(parts) or "true") + ")")
    return " or ".join(alts)


def cloudflare(rules, tool="vpatch"):
    out, skipped = [], []
    for r in rules:
        if r.args:
            skipped.append({"rule": r.id, "why": "query string form only: " + _body_note(r)})
        out.append({"description": ("agentwall %s: %s" % (tool, r.comment))[:500], "expression": cloudflare_expr(r),
                    "action": "block", "enabled": True})
    doc = {"rules": out, "note": "WAF custom rules; query parameters only (no request body). "
                                 "No API calls are made: add them yourself."}
    if skipped:
        doc["partial"] = skipped
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


TARGETS = ("nginx", "apache", "traefik", "modsecurity", "cloudflare")


def build(rules, targets, tool="vpatch", traefik_entrypoints=("websecure",), traefik_tls=True):
    """{file name: text} for the chosen targets."""
    files = {}
    for t in targets:
        if t == "nginx":
            n = nginx(rules, tool)
            files["%s-http.conf" % tool] = n["http"]
            files["%s-server.conf" % tool] = n["server"]
        elif t == "apache":
            files["%s-apache.conf" % tool] = apache(rules, tool)
        elif t == "traefik":
            files["%s-traefik-v3.yml" % tool] = traefik(rules, 3, tool, traefik_entrypoints, traefik_tls)
            files["%s-traefik-v2.yml" % tool] = traefik(rules, 2, tool, traefik_entrypoints, traefik_tls)
        elif t == "modsecurity":
            files["%s-modsecurity.conf" % tool] = modsecurity(rules, tool)
        elif t == "cloudflare":
            files["%s-cloudflare.json" % tool] = cloudflare(rules, tool)
        else:
            raise ValueError("unknown target %r (use %s)" % (t, ", ".join(TARGETS)))
    return files
