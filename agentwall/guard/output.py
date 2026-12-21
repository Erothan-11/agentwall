# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The analyse pipeline and what comes out of it: report, events, decisions.

Events use the shared format (agentwall/events.py) with source "guard" and
type "guard-<kind>". Address findings carry the address in 'client'; network
findings carry the /24 or /48; account, session and domain findings carry
only the HMAC in 'account', 'session' or 'domain' and no client, so respond
can never ban anything because of them.

The decision file is what the WordPress bridge reads: per address, network,
account HMAC, session HMAC and domain HMAC, an action (delay, challenge,
second-factor, block), the areas it applies to (login, checkout, coupon,
signup, reset) and an end time. An account can get a delay or a second
factor, never a block.
"""

import json
import time

from .. import __version__, events as evmod
from ..report import C, _cut, _section, _table
from . import observe
from .score import Scorer
from .state import write_private_json

DECISIONS_SCHEMA = "agentwall-guard-decisions/1"
AREAS = {
    "stuffing": ["login"], "spraying": ["login"], "login-failures": ["login"], "brute-force": ["login"],
    "account-attack": ["login"], "xmlrpc-stuffing": ["login"], "takeover-risk": ["login"],
    "card-testing": ["checkout", "payment-method"], "coupon-guessing": ["coupon"],
    "signup-abuse": ["signup"], "signup-burst": ["signup"], "reset-flood": ["reset"],
}
TABLES = {"ip": "ips", "network": "networks", "account": "accounts", "session": "sessions", "domain": "domains"}


# --- pipeline ---

def observations(cfg, hasher, records=(), evs=(), stats=None):
    """Observations from Records and events, in time order."""
    out = []
    evs = list(evs)
    have_bridge = any(e.get("source") == observe.BRIDGE_SOURCE for e in evs)
    actions = cfg.log_actions == "yes" or (cfg.log_actions == "auto" and not have_bridge)
    n_rec = 0
    for r in records:
        n_rec += 1
        o = observe.from_record(r, cfg, hasher, actions=actions)
        if o is not None:
            out.append(o)
    n_ev = 0
    for e in evs:
        o = observe.from_event(e, cfg, hasher)
        if o is not None:
            n_ev += 1
            out.append(o)
    out.sort(key=lambda o: o.t)
    if stats is not None:
        stats.update({"requests": n_rec, "bridge_events": n_ev, "log_actions": actions})
    return out


def proofs_of(obs):
    """{ip: [times]} of authenticated requests and staff logins."""
    out = {}
    for o in obs:
        if o.kind == "auth-proof" or (o.kind == "auth" and o.ok and o.staff):
            out.setdefault(o.ip, []).append(o.t)
    for v in out.values():
        v.sort()
    return out


def analyse(cfg, hasher, obs, state=None):
    """Score every observation. Returns (scorer, findings, authenticated)."""
    sc = Scorer(cfg, hasher, state=state, proofs=proofs_of(obs))
    for o in obs:
        sc.feed(o)
    sc.finish()
    best = [e.best for e in sc.entities.values() if e.best is not None]
    best = [f for f in best if not f.redundant]
    flagged = sorted([f for f in best if f.score >= cfg.alert and not f.authenticated],
                     key=lambda f: (-f.score, f.etype, f.key))
    auth = sorted([f for f in best if f.authenticated and f.score >= cfg.delay_at], key=lambda f: (-f.score, f.key))
    return sc, flagged, auth


# --- events ---

def to_event(f):
    client = None
    extra = {}
    if f.etype == "ip":
        client = f.key
    elif f.etype == "network":
        client = f.key
    elif f.etype == "session":
        client = f.ip or None
        extra["session"] = f.key
    elif f.etype == "account":
        extra["account"] = f.key
    elif f.etype == "domain":
        extra["domain"] = f.key
    evidence = {"kind": f.kind, "entity": f.etype, "reasons": [r["detail"] for r in f.reasons[:6]],
                "signals": [r["signal"] for r in f.reasons], "counts": f.counts, "confidence": f.confidence,
                "high": f.high, "actionable": f.actionable, "authenticated": f.authenticated,
                "first": evmod.iso(f.first), "last": evmod.iso(f.last)}
    return evmod.make("guard", "guard-" + f.kind, client, t=f.last, score=f.score,
                      signal="guard-net" if f.etype == "network" else "guard", evidence=evidence, **extra)


# --- decisions ---

def action_for(f, cfg):
    """(action, areas) for one finding, or (None, None)."""
    if f.authenticated or f.score < cfg.delay_at or f.etype == "site":
        return None, None
    areas = AREAS.get(f.kind, ["login"])
    s = f.score
    if f.etype in ("ip", "network"):
        if not f.actionable:
            return "delay", areas
        if s >= cfg.block_at and f.high:
            return "block", areas
        if s >= cfg.challenge_at:
            return "challenge", areas
        return "delay", areas
    if f.etype == "account":
        if s >= cfg.second_factor_at:
            return "second-factor", areas
        return "delay", areas
    if f.etype in ("session", "domain"):
        if f.kind in ("card-testing", "coupon-guessing", "signup-abuse") and s >= cfg.block_at:
            return "block", areas
        if s >= cfg.challenge_at:
            return "challenge", areas
        return "delay", areas
    return None, None


def decisions(findings, cfg, hasher, now=None):
    now = time.time() if now is None else now
    out = {"schema": DECISIONS_SCHEMA, "generated": int(now), "mode": cfg.mode,
           "secret_id": hasher.fingerprint(), "delay_seconds": cfg.delay_seconds, "delay_max": cfg.delay_max}
    for t in TABLES.values():
        out[t] = {}
    for f in findings:
        action, areas = action_for(f, cfg)
        if action is None:
            continue
        until = int(f.last + cfg.decision_ttl)
        if until <= now:
            continue
        table = out[TABLES[f.etype]]
        cur = table.get(f.key)
        if cur is None or cur["score"] < f.score:
            table[f.key] = {"action": action, "areas": areas, "until": until, "score": f.score, "kind": f.kind}
    return out


def write_decisions(path, data):
    write_private_json(path, data, mode=0o644)


def count_decisions(data):
    return {t: len(data.get(t) or {}) for t in TABLES.values()}


# --- rendering ---

def _key(f, width=24):
    if f.etype in ("account", "session", "domain"):
        return "%s:%s" % (f.etype, f.key[:12])
    return f.key


def render_json(result, out):
    json.dump(result, out, indent=2, sort_keys=False, default=str)
    out.write("\n")


def result_dict(cfg, sc, flagged, auth, stats, dec=None):
    return {"tool": "agentwall", "version": __version__, "command": "guard analyse", "mode": cfg.mode,
            "inputs": stats, "observations": dict(sc.counts), "findings": [f.as_dict() for f in flagged],
            "authenticated": [f.as_dict() for f in auth],
            "decisions": count_decisions(dec) if dec else None}


def render_terminal(cfg, sc, flagged, auth, stats, out, top=20, dec=None):
    out.write("%sagentwall guard%s %s, mode %s\n" % (C.BOLD, C.NC, __version__, cfg.mode))
    c = sc.counts
    kinds = ", ".join("%s %d" % (k, c[k]) for k in observe.KINDS if c.get(k))
    out.write("  %d requests, %d bridge events; %d observations (%s)\n"
              % (stats.get("requests", 0), stats.get("bridge_events", 0), c.get("observations", 0), kinds or "none"))
    if stats.get("requests") and not stats.get("log_actions"):
        out.write("  logins and checkouts taken from the bridge events; the access log only adds browsing and "
                  "authenticated requests\n")
    _section(out, "Findings (score %d or more)" % cfg.alert)
    if not flagged:
        out.write("  none\n")
    else:
        rows = []
        for f in flagged[:top]:
            rows.append([_key(f), f.score, f.kind, f.confidence, "yes" if f.actionable else "no",
                         _cut(f.reason_text(3), 90)])
        _table(out, ["entity", "score", "kind", "confidence", "actionable", "reasons"], rows,
               ["<", ">", "<", "<", "<", "<"])
        if len(flagged) > top:
            out.write("  ... %d more (--top)\n" % (len(flagged) - top))
    if auth:
        _section(out, "Authenticated (staff, POS, apps): scored, never acted on")
        rows = [[_key(f), f.score, f.kind, _cut(f.reason_text(2), 80)] for f in auth[:top]]
        _table(out, ["entity", "score", "would be", "reasons"], rows, ["<", ">", "<", "<"])
    if dec is not None:
        n = count_decisions(dec)
        _section(out, "Decisions for the bridge")
        out.write("  %s\n" % ", ".join("%s %d" % (k, v) for k, v in n.items()))
