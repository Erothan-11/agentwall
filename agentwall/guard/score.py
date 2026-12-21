# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoring of login, signup, reset and checkout abuse per entity.

An entity is one of:

    ip        a client address
    network   its /24 or /48 (only once two or more addresses are seen)
    account   an account HMAC (bridge events only)
    session   a WooCommerce session HMAC (bridge), or address + User-Agent (log)
    domain    an email domain HMAC, for signups
    site      the whole site, for signup bursts

Each entity keeps its observations of the last [guard] window (signups:
signup_window) and is scored from them, 0-100, the same way the behaviour
score of phase 1 works: signals with points and a reason each, capped at
100. Signals belong to families; a finding needs at least one signal of a
primary family (logins, cards, coupons, signups, resets, takeover) and is
named after the strongest one:

    stuffing          many accounts failing from one source, many unknown names
    spraying          many existing accounts, one or two tries each, slowly
    login-failures    many failed logins seen in the access log (accounts unknown)
    brute-force       many failures on one account from one source
    account-attack    one account failing from many networks
    xmlrpc-stuffing   logins tried in bulk through xmlrpc.php
    card-testing      many checkouts or payment methods, mostly declined, small amounts
    coupon-guessing   many invalid coupon codes, often of one shape
    signup-abuse      many signups from one source or domain, disposable domains, one mailbox
    signup-burst      many signups on the whole site
    reset-flood       many password reset requests
    takeover-risk     a new device and a new network, then a sensitive change; 2FA failures

Two rules keep this safe to act on:

- only address and network findings can be actionable, and only for
  patterns that involve many accounts or payments; a finding about one
  account (brute force, account attack, takeover risk) asks the bridge for
  a delay or a second factor, never for a ban;
- a client that proved credentials (a staff login, a POS or an app using
  the WooCommerce API: behaviour.auth_proof) is scored and reported but
  never actionable, inside auth_window of that proof.
"""

import math
from collections import Counter, OrderedDict, deque

from .. import report as rpt
from .observe import Obs
from .privacy import network_of

PRIMARY = ("auth", "card", "coupon", "signup", "reset", "ato")
FAMILY = {
    "many_accounts": "auth", "failure_ratio": "auth", "unknown_users": "auth", "brute_force": "auth",
    "many_networks": "auth", "xmlrpc": "auth", "failures": "auth",
    "signin_only": "behaviour", "pacing": "behaviour", "under_limit": "behaviour",
    "declines": "card", "small_amounts": "card", "payment_methods": "card", "checkouts": "card",
    "coupons": "coupon", "coupon_shape": "coupon",
    "signups": "signup", "disposable": "signup", "mailbox": "signup", "site_signups": "signup",
    "resets": "reset",
    "new_device": "ato", "second_factor": "ato",
}
UNKNOWN_REASONS = ("unknown-user", "invalid_username", "invalid_email")
_WHAT = {"auth": "login", "xmlrpc": "xmlrpc", "coupon": "coupon", "checkout": "checkout", "pm-add": "payment-method",
         "reset": "reset", "signup": "signup"}
ACTIONABLE_KINDS = ("stuffing", "spraying", "xmlrpc-stuffing", "login-failures", "card-testing",
                    "coupon-guessing", "signup-abuse", "reset-flood")


def _ramp(x, lo, hi):
    if hi <= lo:
        return 1.0 if x >= hi else 0.0
    return max(0.0, min(1.0, (x - lo) / float(hi - lo)))


class Finding:
    def __init__(self, etype, key, score, kind, reasons, counts, first, last):
        self.etype = etype
        self.key = key
        self.score = score
        self.kind = kind
        self.reasons = reasons
        self.counts = counts
        self.first = first
        self.last = last
        self.authenticated = False
        self.actionable = False
        self.high = False
        self.ip = ""            # the only address of a session, when there is one
        self.redundant = False  # a network finding that one of its addresses already explains

    @property
    def families(self):
        return sorted({FAMILY[r["signal"]] for r in self.reasons if r["points"] >= 10})

    @property
    def confidence(self):
        return "high" if self.high else ("medium" if self.actionable else "low")

    def as_dict(self):
        return {"entity": self.etype, "key": self.key, "score": self.score, "kind": self.kind,
                "reasons": self.reasons, "counts": self.counts, "first": self.first, "last": self.last,
                "authenticated": self.authenticated, "actionable": self.actionable, "high": self.high,
                "confidence": self.confidence, "families": self.families,
                **({"ip": self.ip} if self.ip else {})}

    def reason_text(self, n=3):
        return "; ".join(r["detail"] for r in self.reasons[:n])


class Entity:
    __slots__ = ("etype", "key", "obs", "since_eval", "finding", "best", "emitted", "new_login")

    def __init__(self, etype, key):
        self.etype = etype
        self.key = key
        self.obs = deque()
        self.since_eval = 0
        self.finding = None
        self.best = None
        self.emitted = None      # (kind, score) of the last event written
        self.new_login = None    # time of a login from a new device and a new network


class LRU(OrderedDict):
    def __init__(self, maxsize):
        super().__init__()
        self.maxsize = max(1, int(maxsize))
        self.evicted = 0

    def get_or_create(self, key, factory):
        v = OrderedDict.get(self, key)
        if v is None:
            v = factory()
            self[key] = v
            if len(self) > self.maxsize:
                self.popitem(last=False)
                self.evicted += 1
        else:
            self.move_to_end(key)
        return v


class Scorer:
    def __init__(self, cfg, hasher, state=None, proofs=None):
        """proofs: {ip: [times]} of authenticated requests known in advance
        (analyse reads the whole input first, so a POS that logs in later
        in the day is exempt for the earlier hours too)."""
        self.cfg = cfg
        self.hasher = hasher
        self.state = state
        self.entities = LRU(cfg.max_entities)
        self.browse = LRU(cfg.max_entities)
        self.auth_until = LRU(cfg.max_entities)
        self.proofs = proofs or {}
        self.staff_accounts = set()
        self.disposable_hashes = {hasher.domain(d) for d in cfg.disposable}
        self.saw_logs = False
        self.counts = Counter()

    # --- trust ---
    def authenticated(self, ip, t):
        if not ip:
            return False
        if OrderedDict.get(self.auth_until, ip, 0) > t:
            return True
        times = self.proofs.get(ip)
        if times:
            from bisect import bisect_left
            i = bisect_left(times, t - self.cfg.auth_window)
            return i < len(times) and times[i] <= t + self.cfg.auth_window
        return False

    def _trust(self, ip, t):
        self.auth_until[ip] = max(OrderedDict.get(self.auth_until, ip, 0), t + self.cfg.auth_window)

    # --- input ---
    def feed(self, obs):
        """One observation. Returns the entities whose finding changed."""
        self.counts["observations"] += 1
        if obs.from_log:
            self.saw_logs = True
        if obs.kind == "browse":
            self.browse.get_or_create(obs.ip, lambda: deque(maxlen=8)).append(obs.t)
            return []
        if obs.kind == "auth-proof":
            self._trust(obs.ip, obs.t)
            return []
        if obs.ip and self.cfg.ignored(obs.ip):
            self.counts["ignored"] += 1
            return []
        self.counts[obs.kind] += 1
        if obs.kind == "auth" and obs.ok:
            if obs.staff:
                self._trust(obs.ip, obs.t)
                if obs.account:
                    self.staff_accounts.add(obs.account)
            if obs.account and self.state is not None:
                net = self.hasher.h("network", network_of(obs.ip)) if obs.ip else ""
                new_d, new_n, had = self.state.login(obs.account, obs.device, net, obs.t, obs.staff)
                if had and new_d and new_n:
                    ent = self._entity("account", obs.account)
                    ent.new_login = obs.t
        changed = []
        for etype, key in self._keys(obs):
            ent = self._entity(etype, key)
            self._add(ent, obs)
            f = self._maybe_eval(ent, obs.t)
            if f is not None:
                changed.append(ent)
        if obs.kind == "xmlrpc" and obs.accounts:
            for a in obs.accounts:
                ent = self._entity("account", a)
                self._add(ent, Obs(obs.t, "auth", obs.ip, account=a, ok=False, reason="xmlrpc", via="xmlrpc"))
                if self._maybe_eval(ent, obs.t) is not None:
                    changed.append(ent)
        return changed

    def _entity(self, etype, key):
        return self.entities.get_or_create((etype, key), lambda: Entity(etype, key))

    def _keys(self, o):
        out = []
        if o.ip:
            out.append(("ip", o.ip))
            net = network_of(o.ip)
            if net:
                out.append(("network", net))
        if o.account and o.kind in ("auth", "2fa", "reset", "change", "checkout", "pm-add", "coupon"):
            out.append(("account", o.account))
        if o.session and not o.from_log and o.kind in ("auth", "checkout", "pm-add", "coupon"):
            out.append(("session", o.session))
        if o.kind == "signup":
            if o.domain:
                out.append(("domain", o.domain))
            out.append(("site", "signups"))
        return out

    def _add(self, ent, obs):
        q = ent.obs
        q.append(obs)
        horizon = max(self.cfg.window, self.cfg.signup_window)
        while q and (q[0].t < obs.t - horizon or len(q) > self.cfg.max_window_obs):
            q.popleft()
        ent.since_eval += 1

    def _maybe_eval(self, ent, t):
        n = len(ent.obs)
        if n > 200 and ent.since_eval < 10:
            return None
        return self.evaluate(ent, t)

    def evaluate(self, ent, t=None):
        if not ent.obs:
            return None
        t = ent.obs[-1].t if t is None else t
        ent.since_eval = 0
        f = self._score(ent, t)
        ent.finding = f
        if f is not None and (ent.best is None or f.score >= ent.best.score):
            ent.best = f
        return f

    def finish(self):
        """Score every entity once more (the last observations may not have been scored)."""
        for ent in list(self.entities.values()):
            if ent.since_eval:
                self.evaluate(ent)

    # --- scoring ---
    def _score(self, ent, now):
        cfg, t, w = self.cfg, self.cfg.t, self.cfg.w
        if ent.etype == "network":
            ips = {o.ip for o in ent.obs if o.t >= now - cfg.signup_window}
            if len(ips) < 2:
                return None
        win = [o for o in ent.obs if o.t >= now - cfg.window]
        su_win = [o for o in ent.obs if o.kind == "signup" and o.t >= now - cfg.signup_window]
        reasons = []
        counts = {}

        def add(name, strength, detail):
            pts = w.get(name, 0) * strength
            if pts >= 1:
                reasons.append({"signal": name, "points": round(pts, 1), "detail": detail})

        # --- logins ---
        auth = [o for o in win if o.kind in ("auth", "xmlrpc")]
        fails = [o for o in auth if o.ok is False]
        n_fail = sum(o.batch for o in fails)
        n_ok = sum(1 for o in auth if o.ok)
        xml_posts = [o for o in auth if o.kind == "xmlrpc" and o.ok is None]
        acct_fail = Counter()
        for o in fails:
            if o.account:
                acct_fail[o.account] += o.batch if o.kind == "auth" else 1
            for a in o.accounts:
                acct_fail[a] += 1
        tried = {o.account for o in auth if o.account} | {a for o in auth for a in o.accounts}
        unknown = sum(o.batch for o in fails if o.reason in UNKNOWN_REASONS)
        counts.update({"login_failures": n_fail, "logins_ok": n_ok, "accounts_failed": len(acct_fail)})
        accounts_known = any(o.account or o.accounts for o in auth)
        many = False
        if ent.etype in ("ip", "network", "session"):
            if len(acct_fail) >= t["accounts_min"]:
                many = True
                add("many_accounts", _ramp(len(acct_fail), t["accounts_min"] - 1, t["accounts_min"] * 4),
                    "%d accounts failed to log in" % len(acct_fail))
            elif not accounts_known and n_fail >= t["fails_min"]:
                add("failures", _ramp(n_fail, t["fails_min"] - 1, t["fails_min"] * 3) * 0.8,
                    "%d failed logins (access log: accounts unknown)" % n_fail)
            if n_fail and n_fail + n_ok >= t["fails_min"]:
                ratio = n_fail / float(n_fail + n_ok)
                counts["failure_ratio"] = round(ratio, 3)
                add("failure_ratio", _ramp(ratio, t["failure_ratio"] - 0.1, 1.0),
                    "%.0f%% of %d logins failed" % (ratio * 100, n_fail + n_ok))
            if unknown >= 5:
                share = unknown / float(n_fail)
                if share >= t["unknown_share"]:
                    add("unknown_users", _ramp(share, t["unknown_share"] - 0.1, 1.0),
                        "%.0f%% of the failures were for usernames that do not exist" % (share * 100))
            xb = sum(o.batch for o in auth if o.kind == "xmlrpc" and o.ok is False)
            if xb >= t["xmlrpc_batch"]:
                add("xmlrpc", _ramp(xb, t["xmlrpc_batch"] - 1, t["xmlrpc_batch"] * 5),
                    "%d logins tried through xmlrpc.php" % xb)
            elif len(xml_posts) >= t["xmlrpc_min"] and ent.etype == "ip" and not self._browsed(ent.key, xml_posts):
                add("xmlrpc", _ramp(len(xml_posts), t["xmlrpc_min"] - 1, t["xmlrpc_min"] * 4) * 0.8,
                    "%d POSTs to xmlrpc.php and no page fetched" % len(xml_posts))
        top_acct = acct_fail.most_common(1)
        if top_acct and top_acct[0][1] >= t["fails_min"] and not many:
            add("brute_force", _ramp(top_acct[0][1], t["fails_min"] - 1, t["fails_min"] * 2),
                "%d failures on one account" % top_acct[0][1])
        if ent.etype == "account":
            nets = {network_of(o.ip) for o in fails if o.ip}
            nets.discard("")
            counts["networks"] = len(nets)
            if len(nets) >= t["networks_min"]:
                add("many_networks", _ramp(len(nets), t["networks_min"] - 1, t["networks_min"] * 2),
                    "failed logins from %d networks" % len(nets))
        tf = [o for o in win if o.kind == "2fa" and not o.ok]
        if len(tf) >= t["twofa_min"]:
            add("second_factor", _ramp(len(tf), t["twofa_min"] - 1, t["twofa_min"] * 3),
                "%d second-factor failures" % len(tf))

        # how the sensitive requests were made: logins, resets, signups,
        # coupons and payments that did not succeed
        attempts = [o for o in win if (o.kind in ("auth", "xmlrpc", "coupon", "checkout", "pm-add") and o.ok is not True
                                       and o.result != "ok") or o.kind in ("reset", "signup")] \
            if ent.etype in ("ip", "network", "session") else []
        if attempts and (reasons or len(attempts) >= t["pacing_min"]):
            if ent.etype == "ip" and self.saw_logs and len(attempts) >= t["signin_only_min"] and \
                    not self._browsed(ent.key, attempts):
                what = sorted({_WHAT.get(o.kind, o.kind) for o in attempts})
                add("signin_only", 1.0, "%d %s requests and no page or asset fetched before them"
                    % (len(attempts), "/".join(what)))
            times = sorted(o.t for o in attempts)
            if len(times) >= t["pacing_min"]:
                gaps = [b - a for a, b in zip(times, times[1:])]
                mean = sum(gaps) / len(gaps)
                if mean >= 1.0:
                    sd = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps))
                    cv = sd / mean
                    counts["pacing_cv"] = round(cv, 3)
                    if cv < t["pacing_cv"]:
                        add("pacing", 1.0 - _ramp(cv, t["pacing_cv"] * 0.4, t["pacing_cv"]),
                            "one attempt every %.0fs (+/- %.1fs)" % (mean, sd))
            if cfg.rate_limit and len(times) >= t["pacing_min"]:
                lim, per = cfg.rate_limit
                buckets = Counter(int(x // per) for x in times)
                near = [c for c in buckets.values() if math.ceil(lim * 0.6) <= c <= lim]
                if len(near) >= 3 and max(buckets.values()) <= lim:
                    add("under_limit", _ramp(len(near), 2, 6),
                        "kept under the rate limit of %d per %ds in %d periods (at most %d)"
                        % (lim, per, len(near), max(buckets.values())))

        # --- payments ---
        co = [o for o in win if o.kind == "checkout"]
        counts["checkouts"] = len(co)
        if len(co) >= t["checkout_min"]:
            declined = sum(1 for o in co if o.result in ("declined", "error", "failed"))
            ok = sum(1 for o in co if o.result == "ok")
            known = declined + ok
            counts["declined"] = declined
            if known >= max(3, t["checkout_min"] * 0.6):
                ratio = declined / float(known)
                if ratio >= t["decline_ratio"]:
                    add("declines", _ramp(ratio, t["decline_ratio"] - 0.1, 0.9) * _ramp(declined, 2, t["checkout_min"] * 2),
                        "%d of %d payments declined" % (declined, known))
            elif len(co) >= t["checkout_min"] * 2:
                add("checkouts", _ramp(len(co), t["checkout_min"] * 2 - 1, t["checkout_min"] * 6) * 0.8,
                    "%d checkout attempts (outcome not in the access log)" % len(co))
            amounts = [o.amount for o in co if o.amount is not None]
            if len(amounts) >= t["checkout_min"]:
                small = sum(1 for a in amounts if a <= cfg.small_amount)
                share = small / float(len(amounts))
                if share >= t["small_share"]:
                    add("small_amounts", _ramp(share, t["small_share"] - 0.1, 1.0),
                        "%d of %d payments of %.2f or less" % (small, len(amounts), cfg.small_amount))
        pms = {o.pm for o in win if o.kind in ("checkout", "pm-add") and o.pm}
        adds = [o for o in win if o.kind == "pm-add" and o.ok is not True]
        n_pm = max(len(pms), len(adds))
        if n_pm >= t["pm_min"]:
            what = "%d different payment methods" % len(pms) if len(pms) >= len(adds) else \
                "%d failed or unconfirmed attempts to add a payment method" % len(adds)
            add("payment_methods", _ramp(n_pm, t["pm_min"] - 1, t["pm_min"] * 2), what)

        # --- coupons ---
        cp = [o for o in win if o.kind == "coupon" and o.ok is not True]
        codes = {o.code for o in cp if o.code}
        n_bad = len(codes) if codes else len(cp)
        counts["coupon_failures"] = len(cp)
        if n_bad >= t["coupon_min"]:
            add("coupons", _ramp(n_bad, t["coupon_min"] - 1, t["coupon_min"] * 4),
                ("%d invalid coupon codes" % n_bad) if codes else "%d coupon attempts (validity not in the access log)" % n_bad)
            shapes = Counter(o.shape for o in cp if o.shape)
            if shapes:
                shape, n = shapes.most_common(1)[0]
                if n >= t["shape_min"]:
                    add("coupon_shape", _ramp(n, t["shape_min"] - 1, t["shape_min"] * 3),
                        "%d of them shaped %s" % (n, shape))

        # --- signups ---
        if su_win:
            counts["signups"] = len(su_win)
            if ent.etype == "site":
                if len(su_win) >= t["site_signups"]:
                    # alert only (no action for the site), so the threshold alone is enough
                    add("site_signups", 0.85 + 0.15 * _ramp(len(su_win), t["site_signups"], t["site_signups"] * 3),
                        "%d signups on the site in %s" % (len(su_win), _dur(cfg.signup_window)))
            else:
                if len(su_win) >= t["signup_min"]:
                    add("signups", _ramp(len(su_win), t["signup_min"] - 1, t["signup_min"] * 3),
                        "%d signups in %s" % (len(su_win), _dur(cfg.signup_window)))
                disp = sum(1 for o in su_win if o.disposable or o.domain in self.disposable_hashes)
                counts["disposable"] = disp
                if len(su_win) >= 3 and disp / float(len(su_win)) >= t["disposable_share"]:
                    add("disposable", min(1.0, disp / float(len(su_win)) / 0.6),
                        "%d of %d with a disposable email domain" % (disp, len(su_win)))
                boxes = Counter(o.mailbox for o in su_win if o.mailbox)
                if boxes:
                    box_n = boxes.most_common(1)[0][1]
                    if box_n >= t["mailbox_min"]:
                        add("mailbox", _ramp(box_n, t["mailbox_min"] - 1, t["mailbox_min"] * 2),
                            "%d signups for one mailbox (+tags or dots)" % box_n)

        # --- resets ---
        rs = [o for o in win if o.kind == "reset"]
        if rs:
            racc = {o.account for o in rs if o.account}
            counts["resets"] = len(rs)
            counts["reset_accounts"] = len(racc)
            if len(rs) >= t["reset_min"]:
                if ent.etype == "account":
                    nets = {network_of(o.ip) for o in rs if o.ip}
                    add("resets", _ramp(len(rs), t["reset_min"] - 1, t["reset_min"] * 4),
                        "%d password reset requests for this account from %d network(s)" % (len(rs), len(nets)))
                elif racc:
                    if len(racc) >= t["reset_min"]:
                        add("resets", _ramp(len(racc), t["reset_min"] - 1, t["reset_min"] * 3),
                            "password reset requested for %d accounts" % len(racc))
                    else:
                        add("resets", 0.5 * _ramp(len(rs), t["reset_min"] - 1, t["reset_min"] * 4),
                            "%d password reset requests for %d account(s)" % (len(rs), len(racc)))
                else:
                    add("resets", 0.8 * _ramp(len(rs), t["reset_min"] - 1, t["reset_min"] * 4),
                        "%d password reset requests (access log: accounts unknown)" % len(rs))

        # --- takeover ---
        if ent.etype == "account" and ent.new_login and ent.new_login >= now - cfg.window:
            after = [o for o in win if o.t >= ent.new_login and
                     (o.kind == "change" or o.kind in ("pm-add", "checkout"))]
            if after:
                what = sorted({o.what or o.kind for o in after})
                add("new_device", 1.0, "login from a new device and a new network, then %s" % ", ".join(what))

        if not reasons:
            return None
        fam_pts = Counter()
        for r in reasons:
            fam_pts[FAMILY[r["signal"]]] += r["points"]
        primary = [(fam_pts[f], f) for f in PRIMARY if fam_pts[f] > 0]
        if not primary:
            return None
        reasons.sort(key=lambda r: -r["points"])
        score = int(round(min(100.0, sum(r["points"] for r in reasons))))
        fam = max(primary)[1]
        kind = self._kind(fam, reasons, counts, auth, fails, unknown, ent)
        first = win[0].t if win else (su_win[0].t if su_win else ent.obs[0].t)
        f = Finding(ent.etype, ent.key, score, kind, reasons, counts, first, ent.obs[-1].t)
        ips = {o.ip for o in ent.obs if o.ip}
        f.counts["addresses"] = len(ips)
        if ent.etype == "session" and len(ips) == 1:
            f.ip = next(iter(ips))
        self._judge(f, ent, ips, now)
        return f

    def _browsed(self, ip, attempts):
        """True when the address fetched a page or an asset before or during these attempts."""
        b = OrderedDict.get(self.browse, ip)
        if not b:
            return False
        lo = min(o.t for o in attempts) - self.cfg.window
        hi = max(o.t for o in attempts)
        return any(lo <= x <= hi for x in b)

    def _kind(self, fam, reasons, counts, auth, fails, unknown, ent):
        names = {r["signal"] for r in reasons}
        if fam == "auth":
            if "many_accounts" in names:
                if "xmlrpc" in names and max(r["points"] for r in reasons if r["signal"] == "xmlrpc") >= \
                        max(r["points"] for r in reasons if r["signal"] == "many_accounts"):
                    return "xmlrpc-stuffing"
                n_fail = sum(o.batch for o in fails)
                per_acct = n_fail / float(max(1, counts["accounts_failed"]))
                times = sorted(o.t for o in fails)
                mean_gap = (times[-1] - times[0]) / (len(times) - 1) if len(times) > 1 else 0
                if unknown / float(max(1, n_fail)) < 0.2 and per_acct <= 2.0 and mean_gap >= 20:
                    return "spraying"
                return "stuffing"
            if "xmlrpc" in names:
                return "xmlrpc-stuffing"
            if "many_networks" in names:
                return "account-attack"
            if "brute_force" in names:
                return "brute-force"
            return "login-failures"
        if fam == "card":
            return "card-testing"
        if fam == "coupon":
            return "coupon-guessing"
        if fam == "signup":
            return "signup-burst" if ent.etype == "site" else "signup-abuse"
        if fam == "reset":
            return "reset-flood"
        return "takeover-risk"

    def _judge(self, f, ent, ips, now):
        cfg = self.cfg
        if ent.etype == "network":
            # A network adds nothing when a single one of its addresses already
            # shows the same thing; it matters when the pattern is spread out.
            same = []
            for ip in ips:
                m = OrderedDict.get(self.entities, ("ip", ip))
                if m is not None and m.finding is not None and m.finding.kind == f.kind and \
                        m.finding.score >= cfg.alert:
                    same.append((m.finding.score, ip))
            if len(same) == 1 and max(same)[0] >= f.score - 5:
                f.counts["covered_by"] = same[0][1]
                f.redundant = True
                return
            f.counts["flagged_addresses"] = len(same)
        if ent.etype == "ip":
            f.authenticated = self.authenticated(ent.key, now)
            internal = rpt._internal(ent.key)
        elif ent.etype == "network":
            f.authenticated = any(self.authenticated(ip, now) for ip in ips)
            internal = rpt._internal(ent.key.split("/", 1)[0])
        else:
            f.authenticated = any(self.authenticated(ip, now) for ip in ips) and ent.etype == "session"
            internal = False
        if ent.etype == "account" and ent.key in self.staff_accounts:
            f.counts["staff_account"] = True
        if internal:
            f.counts["internal_address"] = True
        if ent.etype not in ("ip", "network") or f.authenticated or internal:
            return
        if f.kind not in ACTIONABLE_KINDS or f.score < cfg.alert:
            return
        names = {r["signal"] for r in f.reasons}
        if f.kind in ("stuffing", "spraying") and f.counts.get("accounts_failed", 0) < cfg.t["accounts_min"]:
            return
        if f.kind == "xmlrpc-stuffing" and "xmlrpc" not in names:
            return
        if f.kind == "reset-flood" and f.counts.get("reset_accounts", 0) < cfg.t["reset_min"]:
            return
        if f.kind == "login-failures" and not ({"signin_only"} & names and {"pacing", "under_limit"} & names):
            return
        f.actionable = True
        strong = sum(1 for r in f.reasons if r["points"] >= 10)
        f.high = f.score >= cfg.high and (len(f.families) >= 2 or strong >= 3) and f.kind != "login-failures"


def _dur(s):
    from ..respond.config import fmt_duration
    return fmt_duration(s)
