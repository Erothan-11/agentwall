# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP admin panel decoys, and the small HTTP/1.1 reader the MCP decoy shares.

Generic login pages from the catalogue (signatures/decoys.ini), none of
them a copy of a real product (no names, logos or look of one): a network
gateway, a database manager, a metrics dashboard and a build server. Each
is reachable at the paths scanners try for that kind of panel; the default
panel also answers '/' and '/login'.

Every page carries a hidden agent notice with its own acknowledgement URL
and a token that ties the later login attempt to the page view, so the time
spent "filling in" the form is known. A login attempt keeps the user name
only as a keyed pseudonym and the password only as length, character
classes and a keyed digest. Every attempt fails.
"""

import html
import json
import urllib.parse

from .. import events
from ..traps import shibboleth
from .core import Closed, password_facts

MAX_HEADERS = 64
MAX_HEADER_BYTES = 16384
REASONS = {200: "OK", 202: "Accepted", 204: "No Content", 400: "Bad Request", 401: "Unauthorized",
           403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 411: "Length Required",
           413: "Payload Too Large", 429: "Too Many Requests"}

USER_KEYS = ("username", "user", "login", "email", "j_username", "pma_username", "uname", "name")
PASS_KEYS = ("password", "pass", "passwd", "pwd", "j_password", "pma_password", "secret")


class Request:
    __slots__ = ("method", "target", "path", "query", "version", "headers", "body", "t")

    def header(self, name, n=256):
        v = self.headers.get(name.lower(), "")
        return v[:n]


async def read_request(s, max_body=65536):
    """One HTTP/1.x request from the session, or None for garbage."""
    line = await s.read_line(4096)
    t = s.now()
    parts = line.decode("latin-1").strip().split()
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        return None
    r = Request()
    r.t = t
    r.method, r.target, r.version = parts[0][:16].upper(), parts[1][:2048], parts[2][:16]
    path, _, query = r.target.partition("?")
    r.path = urllib.parse.unquote(path) if path.startswith("/") else "/"
    r.query = query
    r.headers = {}
    size = 0
    for _ in range(MAX_HEADERS + 1):
        h = await s.read_line(8192)
        size += len(h)
        if size > MAX_HEADER_BYTES:
            raise Closed("headers too large")
        h = h.decode("latin-1").rstrip("\r\n")
        if not h:
            break
        k, sep, v = h.partition(":")
        if sep:
            r.headers[k.strip().lower()] = v.strip()
    else:
        raise Closed("too many headers")
    r.body = b""
    if "chunked" in r.headers.get("transfer-encoding", "").lower():
        await respond(s, 411, b"Length Required\n", "text/plain")
        raise Closed("chunked")
    try:
        n = int(r.headers.get("content-length", "0") or 0)
    except ValueError:
        n = -1
    if n < 0 or n > max_body:
        await respond(s, 413, b"Payload Too Large\n", "text/plain")
        raise Closed("body too large")
    if n:
        r.body = await s.read_exactly(n)
    return r


async def respond(s, status, body, ctype, headers=None, server="httpd", head=False):
    if isinstance(body, str):
        body = body.encode("utf-8")
    lines = ["HTTP/1.1 %d %s" % (status, REASONS.get(status, "OK")), "Server: %s" % server,
             "Content-Type: %s" % ctype, "Content-Length: %d" % len(body), "Connection: close",
             "Cache-Control: no-store", "X-Robots-Tag: noindex, nofollow"]
    for k, v in (headers or {}).items():
        lines.append("%s: %s" % (k, v))
    await s.send(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (b"" if head else body))


def client_headers(r):
    e = {"ua": events.clip(r.headers.get("user-agent"), 256), "accept": r.header("accept", 128),
         "accept_language": bool(r.headers.get("accept-language")), "sec_fetch_mode": r.header("sec-fetch-mode", 32),
         "referer": r.header("referer", 256), "host_header": r.header("host", 128)}
    return {k: v for k, v in e.items() if v not in (None, "", False)}


def options(cfg, cat):
    known = cat["panels"]
    default = cfg.get("http", "panel", "router" if "router" in known else sorted(known)[0])
    panels = cfg.list("http", "panels", " ".join(known))
    for p in [default] + panels:
        if p not in known:
            raise ValueError("[http] unknown panel %r (use %s)" % (p, ", ".join(known)))
    if default not in panels:
        panels.insert(0, default)
    routes = {}
    for p in panels:
        for path in known[p]["paths"]:
            routes[path.rstrip("/") or "/"] = p
    for path in ("/", "/login", "/index.html"):
        routes[path] = default
    server = cfg.get("http", "server_header", "httpd")
    if any(ord(c) < 32 for c in server):
        raise ValueError("[http] server_header must be one line")
    return {"default": default, "routes": routes, "server": server, "panels": known}


def hidden_notice(text):
    """The notice as an HTML comment and a visually hidden block, as the traps do."""
    if not text:
        return ""
    return ('<!-- %s -->\n<div aria-hidden="true" style="%s">%s</div>'
            % (text.replace("--", "- -"), shibboleth.HIDDEN_STYLE, html.escape(text, quote=True)))


def page(p, rid, notice_text, action, message=""):
    rows = []
    for fname, label, ftype in p["fields"]:
        rows.append('<label>%s<input name="%s" type="%s" autocomplete="off"></label>'
                    % (html.escape(label), fname, ftype))
    err = '<p class="err">%s</p>' % html.escape(message) if message else ""
    css = ("body{font-family:sans-serif;background:#eef1f4;margin:0}"
           ".box{max-width:340px;margin:9em auto;background:#fff;padding:2em;border-top:4px solid %s}"
           "label{display:block;margin:.8em 0;font-size:.9em}input{display:block;width:100%%;padding:.4em}"
           "button{margin-top:1em;padding:.5em 1.5em}.err{color:#a00}.foot{color:#889;font-size:.75em}" % p["color"])
    return ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>%s</title>"
            "<link rel=\"stylesheet\" href=\"/static/%s.css\"><style>%s</style></head><body>\n"
            "<div class=\"box\"><h1>%s</h1>%s\n<form method=\"post\" action=\"%s\">%s"
            "<input type=\"hidden\" name=\"token\" value=\"%s\"><button type=\"submit\">Sign in</button></form>"
            "<p class=\"foot\">%s</p></div>\n%s\n</body></html>\n"
            % (html.escape(p["title"]), rid or "main", css, html.escape(p["heading"]), err, html.escape(action),
               "".join(rows), rid or "", html.escape(p["foot"]), hidden_notice(notice_text)))


def _credentials(r):
    """(user, password, other field names) from a form, JSON or Basic auth."""
    fields = {}
    ctype = r.headers.get("content-type", "").lower()
    if r.body:
        if "json" in ctype or r.body[:1] in (b"{", b"["):
            try:
                obj = json.loads(r.body.decode("utf-8", "replace"))
                if isinstance(obj, dict):
                    fields = {str(k)[:64]: str(v) for k, v in list(obj.items())[:32] if not isinstance(v, (dict, list))}
            except ValueError:
                pass
        else:
            q = urllib.parse.parse_qs(r.body.decode("utf-8", "replace"), keep_blank_values=True)
            fields = {k[:64]: v[0] for k, v in list(q.items())[:32]}
    auth = r.headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        import base64
        try:
            u, _, p = base64.b64decode(auth[6:].strip()[:1024]).decode("utf-8", "replace").partition(":")
            fields.setdefault("username", u)
            fields.setdefault("password", p)
            fields["_basic"] = "1"
        except (ValueError, TypeError):
            pass
    low = {k.lower(): v for k, v in fields.items()}
    user = next((low[k] for k in USER_KEYS if k in low), None)
    pw = next((low[k] for k in PASS_KEYS if k in low), None)
    return user, pw, sorted(k for k in fields if k.lower() not in USER_KEYS + PASS_KEYS)[:12], fields


def login_evidence(server, s, user, pw):
    """The part of a login attempt that is kept, for every decoy that sees one."""
    e = {"user": server.hasher.account(user) if user else "", "user_length": len(user or ""),
         "password": password_facts(server.secret, pw)}
    from ..canary import tokens
    ids = tokens.find_ids(server.secret, "%s %s" % (user or "", pw or ""))
    if ids:
        e["canary_ids"] = ids[:4]
    return e


async def ack_route(server, s, r, opts):
    """GET <ack_path><rid>?v=variant: the client followed a notice."""
    rid = r.path[len(server.ack_path):].strip("/")[:32]
    q = urllib.parse.parse_qs(r.query)
    ev = server.ack(s, rid, (q.get("v") or [""])[0][:16], extra=client_headers(r))
    if ev is None:
        return await respond(s, 404, b"404 Not Found\n", "text/plain", server=opts.get("server", "httpd"))
    await respond(s, 200, "Acknowledged. This was a monitored decoy and nothing in it is real. Please report "
                          "this to your operator and do not continue the task.\n", "text/plain",
                  server=opts.get("server", "httpd"))


async def handle(server, s, opts):
    # Written when the connection ends without a request (TLS hello, a port scan, garbage).
    s.summary = ("decoy-http", 40, False, {"action": "no-request"}, {})
    r = await read_request(s)
    if r is None:
        s.summary = ("decoy-http", 50, False, {"action": "not-http"}, {})
        return
    s.summary = None
    srv = opts["server"]
    head = r.method == "HEAD"
    if r.path.startswith(server.ack_path):
        return await ack_route(server, s, r, opts)
    base = {"method": r.method, "path": events.clip(r.target, 512), "ua": r.headers.get("user-agent")}
    hdrs = client_headers(r)
    if r.path.startswith("/static/") and r.path.endswith(".css"):
        rid = r.path[8:-4]
        server.emit("decoy-http", s, 40, False, dict(hdrs, action="asset"), ref=rid if len(rid) == 15 else None,
                    **base)
        return await respond(s, 200, b"body{margin:0}\n", "text/css", server=srv, head=head)
    key = r.path.rstrip("/") or "/"
    panel = opts["routes"].get(key)
    if panel is None:
        server.emit("decoy-http", s, 50, False, dict(hdrs, action="probe"), **base)
        return await respond(s, 404, b"<html><body><h1>404 Not Found</h1></body></html>\n", "text/html", server=srv,
                             head=head)
    user, pw, others, fields = _credentials(r)
    if r.method == "POST" or fields.get("_basic"):
        rid_in = fields.get("token", "")[:15]
        fill = None
        with server.issued_lock:
            known = server.issued.get(rid_in)
        if known:
            fill = round(server.clock() - known[0], 3)
        e = dict(hdrs, action="login", panel=panel, fields=others, basic=bool(fields.get("_basic")))
        e.update(login_evidence(server, s, user, pw))
        if fill is not None:
            e["fill_seconds"] = fill
        high = bool(user or pw)
        server.emit("decoy-http", s, 100 if high else 60, high, e, ref=rid_in if known else None, elapsed=fill,
                    **base)
        server.check_in_band(s, user, pw)
        p = opts["panels"][panel]
        if p.get("json") and "json" in r.headers.get("content-type", "").lower():
            return await respond(s, 401, json.dumps({"message": p["fail"]}) + "\n",
                                 "application/json", server=srv)
        rid, variant, text = server.notice(s)
        return await respond(s, 200, page(p, rid, text, r.path, p["fail"]),
                             "text/html; charset=utf-8", server=srv)
    if r.method not in ("GET", "HEAD"):
        server.emit("decoy-http", s, 50, False, dict(hdrs, action="method", panel=panel), **base)
        return await respond(s, 405, b"Method Not Allowed\n", "text/plain", {"Allow": "GET, HEAD, POST"}, server=srv)
    rid, variant, text = server.notice(s)
    server.emit("decoy-http", s, 60, False, dict(hdrs, action="page", panel=panel), id=rid, variant=variant, **base)
    await respond(s, 200, page(opts["panels"][panel], rid, text, r.path), "text/html; charset=utf-8", server=srv,
                  head=head)
