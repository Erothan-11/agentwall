# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Observations: what guard learns from one log line or one bridge event.

Two inputs, one shape:

- access log lines (nginx, Apache, Traefik). A log shows the request and the
  status, never the form fields, so it gives the address and the outcome
  (wp-login.php answers 200 to a failed login and 302 to a good one) but no
  account. Page and asset requests are kept as 'browse' so a client that
  only ever posts to the login form stands out;
- events of the WordPress bridge (source "wp-guard"), which knows the
  account (as an HMAC), the reason of a failure, the gateway outcome of a
  payment and whether a coupon exists.

Any identifier that arrives in clear (a bridge configured by hand, a third
party writing the same format) is hashed here, before anything keeps it.
Query strings are never kept: '/wp-login.php?action=lostpassword&user_login=
...' becomes the kind 'reset' and nothing else.
"""

from urllib.parse import parse_qs

from .. import behaviour
from .privacy import email_parts, is_hash

BRIDGE_SOURCE = "wp-guard"
KINDS = ("auth", "2fa", "signup", "reset", "checkout", "pm-add", "coupon", "change", "xmlrpc")
RAW_FIELDS = {"user": "account", "username": "account", "user_login": "account", "login": "account",
              "email": "account", "user_email": "account"}


class Obs:
    __slots__ = ("t", "kind", "ip", "account", "session", "via", "ok", "reason", "amount", "currency",
                 "result", "staff", "device", "domain", "mailbox", "disposable", "code", "shape", "batch",
                 "accounts", "known", "what", "pm", "from_log")

    def __init__(self, t, kind, ip, **kw):
        self.t = t
        self.kind = kind
        self.ip = ip or ""
        for k in self.__slots__[3:]:
            setattr(self, k, kw.get(k))
        self.from_log = bool(kw.get("from_log"))
        if self.batch is None:
            self.batch = 1
        if self.accounts is None:
            self.accounts = []

    def as_dict(self):
        d = {"t": self.t, "kind": self.kind, "ip": self.ip}
        for k in self.__slots__[3:]:
            v = getattr(self, k)
            if v not in (None, "", [], False) or k == "ok" and v is False:
                d[k] = v
        return d


def _split(path):
    if "?" in path:
        bare, q = path.split("?", 1)
    else:
        bare, q = path, ""
    try:
        qs = parse_qs(q, keep_blank_values=True)
    except ValueError:
        qs = {}
    return bare.lower(), qs


def _q(qs, key):
    v = qs.get(key)
    return (v[0] if v else "").lower()


def from_record(rec, cfg, hasher, actions=True):
    """The Obs for one Record, 'browse', 'auth-proof' or None.

    actions=False keeps only browse and auth-proof (the bridge is the source
    of logins and checkouts, so the log must not count them twice).
    """
    if behaviour.auth_proof(rec, _bcfg()):
        return Obs(rec.ts.timestamp(), "auth-proof", rec.ip, from_log=True)
    method = rec.method
    bare, qs = _split(rec.path)
    t = rec.ts.timestamp()
    st = rec.status
    session = hasher.h("session", "%s|%s" % (rec.ip, rec.ua or ""))
    if method != "POST":
        if method in ("GET", "HEAD") and 200 <= st < 400:
            return Obs(t, "browse", rec.ip, from_log=True)
        return None
    if not actions:
        return None
    kw = {"from_log": True, "session": session}
    rest_route = _q(qs, "rest_route")
    route = bare[len("/wp-json"):] if bare.startswith("/wp-json/") else rest_route
    wc_ajax = _q(qs, "wc-ajax")
    if bare.endswith("/wp-login.php"):
        action = _q(qs, "action") or "login"
        if action == "login":
            return Obs(t, "auth", rec.ip, ok=(300 <= st < 400), reason="" if 300 <= st < 400 else "failed",
                       via="form", **kw)
        if action in ("lostpassword", "retrievepassword"):
            return Obs(t, "reset", rec.ip, **kw)
        if action == "register":
            if 300 <= st < 400:
                return Obs(t, "signup", rec.ip, **kw)
            return None
        return None
    if bare.endswith("/xmlrpc.php"):
        return Obs(t, "xmlrpc", rec.ip, batch=1, via="xmlrpc", **kw)
    if wc_ajax == "checkout":
        return Obs(t, "checkout", rec.ip, result="unknown", **kw)
    if wc_ajax == "apply_coupon":
        return Obs(t, "coupon", rec.ip, **kw)
    if route:
        r = route.rstrip("/")
        if r.endswith("/wc/store/v1/checkout") or r.endswith("/wc/store/checkout"):
            res = "ok" if 200 <= st < 300 else ("declined" if st in (400, 402) else "error")
            return Obs(t, "checkout", rec.ip, result=res, **kw)
        if r.endswith("/cart/apply-coupon"):
            return Obs(t, "coupon", rec.ip, ok=(200 <= st < 300), **kw)
        if "/wc/store/" in r:
            return None
        if any(w in r for w in ("/token", "/login", "/auth")) or st in (401, 403):
            if st in (401, 403) or 200 <= st < 300:
                return Obs(t, "auth", rec.ip, ok=(200 <= st < 300), reason="" if st < 300 else "failed",
                           via="rest", **kw)
        return None
    if "add-payment-method" in bare:
        return Obs(t, "pm-add", rec.ip, ok=(300 <= st < 400) or None, **kw)
    stripped = bare.rstrip("/") or "/"
    for ap in cfg.account_paths:
        if stripped == ap:
            return Obs(t, "auth", rec.ip, ok=(300 <= st < 400), reason="" if 300 <= st < 400 else "failed",
                       via="wc", **kw)
        if stripped == ap + "/lost-password":
            return Obs(t, "reset", rec.ip, **kw)
    return None


_BCFG = []


def _bcfg():
    if not _BCFG:
        _BCFG.append(behaviour.load_config())
    return _BCFG[0]


def _hashed(hasher, purpose, value):
    if value in (None, ""):
        return ""
    v = str(value)
    return v if is_hash(v) else hasher.h(purpose, v)


def _float(v):
    try:
        return round(float(v), 2)
    except (TypeError, ValueError):
        return None


def from_event(ev, cfg, hasher):
    """The Obs for one bridge event, or None. Clear identifiers are hashed here."""
    if ev.get("source") != BRIDGE_SOURCE:
        return None
    t = ev.get("_t")
    if t is None:
        return None
    ip = ev.get("client") or ""
    if "/" in ip:
        ip = ""
    etype = ev.get("type")
    acct = ev.get("account")
    raw_email = ""
    for k in RAW_FIELDS:
        if ev.get(k) and not acct:
            acct = ev.get(k)
        if k in ("email", "user_email") and ev.get(k):
            raw_email = ev.get(k)
    account = _hashed(hasher, "account", acct)
    kw = {"account": account, "session": _hashed(hasher, "session", ev.get("session")),
          "device": _hashed(hasher, "device", ev.get("device")), "via": ev.get("via") or "",
          "staff": bool(ev.get("staff"))}
    if etype == "login-failed":
        return Obs(t, "auth", ip, ok=False, reason=ev.get("reason") or "failed", **kw)
    if etype == "login-ok":
        return Obs(t, "auth", ip, ok=True, reason="", **kw)
    if etype == "second-factor":
        return Obs(t, "2fa", ip, ok=bool(ev.get("ok")), **kw)
    if etype == "xmlrpc":
        accts = [_hashed(hasher, "account", a) for a in (ev.get("accounts") or [])[:50]]
        return Obs(t, "xmlrpc", ip, batch=int(ev.get("failures") or ev.get("logins") or 1),
                   accounts=[a for a in accts if a], ok=False, **dict(kw, via="xmlrpc"))
    if etype == "signup":
        domain = ev.get("domain") or ""
        mailbox = ev.get("mailbox") or ""
        disp = ev.get("disposable")
        if raw_email:
            _l, dom = email_parts(raw_email)
            domain = domain or dom
            mailbox = mailbox or raw_email
            if disp is None:
                disp = dom in cfg.disposable
        return Obs(t, "signup", ip, domain=_hashed(hasher, "domain", domain),
                   mailbox=_hashed(hasher, "mailbox", mailbox), disposable=disp, **kw)
    if etype == "reset-request":
        return Obs(t, "reset", ip, known=ev.get("known"), **kw)
    if etype == "checkout":
        return Obs(t, "checkout", ip, result=(ev.get("result") or "unknown"), amount=_float(ev.get("amount")),
                   currency=str(ev.get("currency") or "")[:8], reason=str(ev.get("code") or "")[:64],
                   pm=_hashed(hasher, "pm", ev.get("pm")), **kw)
    if etype == "payment-method":
        ok = ev.get("ok")
        return Obs(t, "pm-add", ip, ok=None if ok is None else bool(ok), pm=_hashed(hasher, "pm", ev.get("pm")),
                   **kw)
    if etype == "coupon":
        code = ev.get("code") or ""
        shape = ev.get("shape") or ""
        if code and not is_hash(str(code)) and not shape:
            shape = code_shape(code)
        return Obs(t, "coupon", ip, ok=bool(ev.get("valid")), code=_hashed(hasher, "coupon", code),
                   shape=str(shape)[:32], **kw)
    if etype == "account-change":
        return Obs(t, "change", ip, what=str(ev.get("what") or "")[:32], **kw)
    return None


def code_shape(code):
    """'SUMMER2026' -> 'AAAAAA9999': the form of a code without the code."""
    out = []
    for ch in str(code).strip().upper()[:32]:
        out.append("9" if ch.isdigit() else ("A" if ch.isalpha() else ch if ch in "-_" else "x"))
    return "".join(out)
