# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""From signals to decisions, through the safety rails.

The [rule:] sections of respond.ini are tried in file order; the first one
whose conditions hold proposes an action. The proposal then has to pass,
in this order:

  1. minimum evidence: min_signals different signals, or one high-confidence
     signal (a canary used, the agent notice followed, a clear trap pattern);
  2. target width: never wider than /24 (IPv4) or /48 (IPv6) unless
     [safety] allow_wide = yes;
  3. allowlist, private ranges and the host's own addresses;
  4. verified clients: verified search engines and crawlers, and anything
     inside a published crawler range, are never banned or challenged; they
     can only be limited, and only when the policy limits them too;
  5. pardons: an address unbanned by hand is left alone for a while;
  6. active bans: an address already banned is not banned again, only
     extended when the new decision would last longer;
  7. mode and breaker: in report-only mode, or while the circuit breaker is
     open, the decision is recorded and nothing is applied. In enforce mode,
     more than max_bans_per_minute new bans in a minute, or more than
     max_active_bans at once, trips the breaker: respond stops applying,
     alerts, and stays in report-only until 'respond resume'.

Every outcome, including the refusals, is written to the decision log.
"""

import ipaddress
import socket

from .config import PRIVATE, fmt_duration

APPLY = ("applied", "extended")


class Decision:
    def __init__(self, subject, target, action, outcome, rule="", detail="", ttl=0, level=0,
                 signals=None, refs=None, mode="report"):
        self.subject = subject
        self.target = target
        self.action = action
        self.outcome = outcome
        self.rule = rule
        self.detail = detail
        self.ttl = ttl
        self.level = level
        self.signals = signals or []
        self.refs = refs or []
        self.mode = mode
        self.ban_id = None
        self.previous = None       # Ban being extended

    @property
    def applies(self):
        return self.outcome in APPLY

    def as_dict(self):
        return {"subject": self.subject, "target": self.target, "action": self.action, "outcome": self.outcome,
                "rule": self.rule, "detail": self.detail, "ttl": self.ttl, "level": self.level,
                "mode": self.mode, "ban_id": self.ban_id, "signals": self.signals}


def normalise(target):
    """'203.0.113.7', '203.0.113.7/32' -> '203.0.113.7'; networks keep their prefix."""
    net = ipaddress.ip_network(str(target).strip(), strict=False)
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def as_net(target):
    return ipaddress.ip_network(target, strict=False)


def own_addresses():
    """Addresses of this host, best effort and without network traffic."""
    out = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.add(info[4][0].split("%", 1)[0])
    except (socket.gaierror, OSError, UnicodeError):
        pass
    nets = []
    for a in out:
        try:
            nets.append(ipaddress.ip_network(a))
        except ValueError:
            pass
    return nets


class Decider:
    def __init__(self, cfg, state, engine=None, alert=None):
        self.cfg = cfg
        self.state = state
        self.engine = engine
        self.alert = alert or (lambda *a, **k: None)
        self.protected = list(cfg.allowlist)
        if cfg.allow_own_addresses:
            self.protected += own_addresses()
        self.index = {}
        self.reload()

    # --- active bans in memory ---
    def reload(self):
        self.index = {(b.mode, b.target): b for b in self.state.active()}
        self.net_index = [(as_net(b.target), b) for b in self.index.values() if "/" in b.target]
        self.pardons = self.state.get_meta("pardons", {}) or {}

    def covering(self, target, now, mode):
        """The active ban of this mode ('enforce' or 'report') covering target, or None."""
        b = self.index.get((mode, target))
        if b is not None and b.expires > now and b.status == "active":
            return b
        if self.net_index:
            net = as_net(target)
            for n, b in self.net_index:
                if b.mode == mode and b.status == "active" and b.expires > now and n.version == net.version \
                        and net.subnet_of(n):
                    return b
        return None

    def mode(self):
        if self.cfg.mode != "enforce":
            return "report"
        return "enforce" if self.state.breaker().get("state") != "open" else "report"

    # --- checks shared with manual bans ---
    def protection(self, target, allow_limit=False):
        """Why target must not be banned, or ''."""
        net = as_net(target)
        maxp = self.cfg.max_prefix_v4 if net.version == 4 else self.cfg.max_prefix_v6
        if net.prefixlen < maxp:
            return "wider than /%d" % maxp
        for p in self.protected:
            if p.version == net.version and p.overlaps(net):
                return "allowlisted (%s)" % p
        if not self.cfg.allow_private:
            for p in PRIVATE:
                if p.version == net.version and p.overlaps(net):
                    return "private or reserved range (%s)" % p
        if self.engine is not None:
            if not allow_limit and self.engine.in_published(target):
                return "inside a published crawler range"
            if net.prefixlen == net.max_prefixlen:
                v = self.engine.verified_ips.get(str(net.network_address))
                if v and not allow_limit:
                    return "verified %s" % v
            else:
                for ip in list(self.engine.verified_ips.keys()):
                    try:
                        a = ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    if a.version == net.version and a in net and not allow_limit:
                        return "contains verified %s %s" % (self.engine.verified_ips.get(ip), ip)
        return ""

    # --- automatic decisions ---
    def _match(self, subject, sigs):
        names = set(sigs)
        score = max([s.points for n, s in sigs.items() if n in ("score", "net-score")] + [0])
        total = sum(s.points for s in sigs.values())
        for r in self.cfg.rules:
            if r.signals and not (r.signals & names):
                continue
            if r.require and not r.require <= names:
                continue
            if r.min_score is not None and score < r.min_score:
                continue
            if r.min_points is not None and total < r.min_points:
                continue
            if subject.is_net and not ({"net-score", "guard-net"} & (r.signals | r.require)):
                continue
            return r
        return None

    def evaluate(self, subject, sig_now, now=None):
        """A Decision for this subject when its signals changed, else None.

        sig_now is the time of the request or event (signals age by it); now
        is the clock bans are created with (wall time live, the same in replay).
        """
        now = sig_now if now is None else now
        sigs = subject.active_signals(sig_now, self.cfg.window)
        if not sigs:
            subject.fingerprint = None
            return None
        fp = tuple(sorted((n, int(s.points) // 10, s.high) for n, s in sigs.items()))
        if fp == subject.fingerprint:
            return None
        subject.fingerprint = fp
        rule = self._match(subject, sigs)
        if rule is None:
            return None
        sig_list = [s.as_dict() for s in sorted(sigs.values(), key=lambda s: -s.points)]
        refs = [r for s in sigs.values() for r in s.refs][:20]
        target = subject.network if (subject.is_net or rule.scope == "network") else subject.key
        if not target:
            return None
        target = normalise(target)
        d = Decision(subject.key, target, rule.action, "", rule.name, "", rule.ttl, 0, sig_list, refs)
        d.mode = self.mode()

        # 1. evidence
        high = [n for n, s in sigs.items() if s.high and n in self.cfg.high_confidence]
        if rule.action != "alert" and len(sigs) < self.cfg.min_signals and not high:
            weak = [n for n in sorted(sigs) if n in self.cfg.high_confidence]
            return self._done(d, now, "insufficient-evidence", "%d signal(s) (%s), need %d or one high-confidence signal%s"
                              % (len(sigs), ", ".join(sorted(sigs)), self.cfg.min_signals,
                                 " (%s not confident enough yet)" % ", ".join(weak) if weak else ""))
        if rule.action == "alert":
            self.alert("decision", "agentwall respond: %s" % target,
                       "rule %s matched %s: %s" % (rule.name, target, "; ".join(s["detail"] for s in sig_list[:3])))
            return self._done(d, now, "alert", "alert only")

        # Authenticated: staff, POS, shop apps, or stolen credentials. Never
        # banned automatically; anything that still fires is worth an alert.
        if getattr(subject, "auth_until", 0) > sig_now:
            self.alert("authenticated", "agentwall respond: authenticated client %s" % target,
                       "rule %s matched %s, which proved credentials (logged-in or API request) "
                       "within the auth window: %s. Not banned; check the account."
                       % (rule.name, target, "; ".join(s["detail"] for s in sig_list[:3])))
            return self._done(d, now, "protected", "authenticated client (credentials shown in the last %dh)"
                              % int(self.engine.bcfg.auth_window // 3600 if self.engine else 24))

        # 2-4. protections
        allow_limit = rule.action == "limit" and (subject.policy_action == "limit" or not subject.verified)
        why = self.protection(target, allow_limit=allow_limit)
        if not why and subject.verified and rule.action != "limit":
            why = "verified %s" % (subject.bot or "client")
        if not why and subject.vstatus == "pending":
            why = "reverse DNS verification still pending"
        if why:
            return self._done(d, now, "protected", why)
        if subject.verified and rule.action == "limit" and subject.policy_action != "limit":
            return self._done(d, now, "protected", "verified %s; the policy does not limit it" % subject.bot)

        # 5. pardons
        until = self.pardons.get(target)
        if until and until > now:
            return self._done(d, now, "pardoned", "unbanned by hand, left alone until %s" % _iso(until))

        # TTL with escalation
        ttl = rule.ttl
        if rule.escalate and rule.action == "ban" and self.cfg.ladder:
            level = self.state.previous_bans(target, now - self.cfg.repeat_window, d.mode)
            d.level = level
            if level:
                ttl = max(ttl, self.cfg.ladder[min(level, len(self.cfg.ladder) - 1)])
        ttl = max(self.cfg.min_ttl, min(self.cfg.max_ttl, ttl))
        d.ttl = ttl

        # 6. already active
        cur = self.covering(target, now, d.mode)
        if cur is not None:
            if cur.target == target and cur.action == d.action and cur.mode == d.mode and \
                    now + ttl > cur.expires + 60:
                d.previous = cur
                if d.mode == "enforce":
                    return self._done(d, now, "extended", "until %s (was %s)" % (_iso(now + ttl), _iso(cur.expires)))
                return self._done(d, now, "report-only", "would extend until %s" % _iso(now + ttl))
            return self._done(d, now, "already-active", "covered by ban %d on %s (%s) until %s"
                              % (cur.id, cur.target, cur.action, _iso(cur.expires)))

        # 7. mode and breaker
        if d.mode != "enforce":
            outcome = "breaker-open" if self.cfg.mode == "enforce" else "report-only"
            return self._done(d, now, outcome, "%s %s for %s (not applied)" % (d.action, target, fmt_duration(ttl)))
        recent = self.state.bans_since(now - 60, "enforce")
        active = self.state.count_active("enforce")
        trip = ""
        if recent >= self.cfg.max_bans_per_minute:
            trip = "%d new bans in the last minute (max_bans_per_minute = %d)" % (recent, self.cfg.max_bans_per_minute)
        elif active >= self.cfg.max_active_bans:
            trip = "%d active bans (max_active_bans = %d)" % (active, self.cfg.max_active_bans)
        if trip:
            self.state.trip(now, trip)
            d.mode = "report"
            self.alert("breaker", "agentwall respond: circuit breaker open",
                       "Stopped applying bans: %s. Decisions are still logged. Check 'agentwall respond bans' "
                       "and run 'agentwall respond resume' when it is safe." % trip, force=True)
            return self._done(d, now, "breaker-tripped", trip)
        return self._done(d, now, "applied", "%s %s for %s" % (d.action, target, fmt_duration(ttl)))

    def _done(self, d, now, outcome, detail):
        d.outcome = outcome
        d.detail = detail
        st = self.state
        if outcome in ("applied", "report-only", "breaker-open", "breaker-tripped") and d.previous is None:
            reason = "%s: %s" % (d.rule, d.signals[0]["detail"] if d.signals else "")
            d.ban_id = st.add_ban(d.target, d.action, d.mode, d.rule, reason[:500], [s["signal"] for s in d.signals],
                                  d.signals, d.refs, d.level, d.ttl, now)
            b = st.get_ban(d.ban_id)
            self.index[(b.mode, d.target)] = b
            if "/" in d.target:
                self.net_index.append((as_net(d.target), b))
        elif d.previous is not None and outcome in ("extended", "report-only"):
            p = d.previous
            st.extend_ban(p.id, now + d.ttl, d.ttl, max(p.level, d.level), d.rule,
                          ("%s: %s" % (d.rule, d.signals[0]["detail"] if d.signals else ""))[:500],
                          [s["signal"] for s in d.signals], d.signals, d.refs)
            d.ban_id = p.id
            p.expires = now + d.ttl
            p.ttl = d.ttl
        st.log_decision(now, d.subject, d.target, d.action, outcome, d.rule, detail,
                        [s["signal"] for s in d.signals], d.ban_id)
        return d

    # --- manual ---
    def manual(self, target, ttl, reason, now, force=False, apply=False, action="ban"):
        target = normalise(target)
        why = self.protection(target)
        if why and not force:
            raise ValueError("refusing to ban %s: %s (use --force if you are sure)" % (target, why))
        mode = "enforce" if (apply or self.mode() == "enforce") else "report"
        for b in self.state.active(target=target):
            self.state.end_ban(b.id, now, "replaced", "manual ban")
        sig = [{"signal": "manual", "points": 100, "detail": reason or "manual ban", "high": True}]
        d = Decision("cli", target, action, "applied" if mode == "enforce" else "report-only", "manual",
                     reason or "manual ban", ttl, 0, sig, [], mode)
        d.ban_id = self.state.add_ban(target, action, mode, "manual", reason or "manual ban", ["manual"], sig, [],
                                      0, ttl, now)
        pard = self.state.get_meta("pardons", {}) or {}
        if target in pard:
            del pard[target]
            self.state.set_meta("pardons", pard)
        self.state.log_decision(now, "cli", target, action, d.outcome, "manual", reason or "manual ban", ["manual"],
                                d.ban_id)
        self.reload()
        return d

    def unban(self, target, now, pardon=3600, why="manual unban"):
        target = normalise(target)
        ended = []
        for b in self.state.active(target=target):
            self.state.end_ban(b.id, now, "unbanned", why)
            ended.append(b)
        if pardon:
            pard = {k: v for k, v in (self.state.get_meta("pardons", {}) or {}).items() if v > now}
            pard[target] = now + pardon
            self.state.set_meta("pardons", pard)
        self.state.log_decision(now, "cli", target, "unban", "unbanned", "manual", why, [], ended[0].id if ended else None)
        self.reload()
        return ended


def _iso(t):
    import time as _t
    return _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(t))
