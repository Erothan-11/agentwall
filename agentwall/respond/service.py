# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The respond service: engine, decisions, state, backends and alerts together.

Used three ways: the long-running daemon ('respond run'), the offline replay
of historical logs with a simulated clock ('respond replay'), and the one-shot
commands (ban, unban, sync). The daemon never blocks on a backend: bans are
batched and handed to one worker thread per backend, and the results come
back to be stored with the ban.
"""

import ipaddress
import time
from collections import Counter

from .. import __version__
from . import backends as bk
from .alerts import RespondNotifier
from .decide import Decider
from .engine import Engine
from .sources import LOG
from .state import State


class Service:
    def __init__(self, cfg, state=None, backends=None, notifier=None, clock=None, engine=None, runner=None):
        self.cfg = cfg
        self.state = state or State(cfg.state)
        self.engine = engine or Engine(cfg)
        self.notifier = notifier if notifier is not None else RespondNotifier.from_config(cfg)
        self.decider = Decider(cfg, self.state, self.engine, alert=self.notifier)
        self.runner = runner or bk.Runner(dry_run=cfg.dry_run)
        self.backends = backends if backends is not None else bk.build(cfg, self.runner)
        self.act = bk.Actuators(self.backends)
        self.clock = clock or time.time
        self.hits = Counter()
        self.pending = []
        self.recorded = {}
        self.decisions = Counter()
        self.started = None
        self.last = Counter()
        self.lines_window = []
        self.processed = 0
        self.sources = None
        self.failures = Counter()

    # --- lifecycle ---
    def preload(self, now=None):
        """Give the backends the active enforce bans. File based backends
        (nginx) rewrite the whole file, so they must know every ban, not
        only the one being changed."""
        now = self.clock() if now is None else now
        active = [bk.Item.from_ban(b, now) for b in self.state.active(now, mode="enforce")]
        for b in self.backends:
            b.load([it for it in active if not b.refuse(it)])

    def start(self, threads=True):
        now = self.clock()
        self.started = now
        self.preload(now)
        if threads:
            self.act.start()
            self.act.submit("ensure", [])

    def stop(self):
        self.flush_pending()
        self.act.submit("flush", None)
        time.sleep(0.2)
        self.drain_results()
        self.write_status(final=True)
        self.act.stop()
        if self.notifier is not None:
            self.notifier.close()

    # --- processing ---
    def process(self, kind, item, now=None):
        """One record or event. Returns the decisions it produced."""
        now = self.clock() if now is None else now
        self.processed += 1
        if kind == LOG:
            subjects = self.engine.on_record(item)
            ip = item.ip
            sig_now = item.ts.timestamp()
        else:
            subjects = self.engine.on_event(item)
            ip = item.get("client")
            sig_now = item.get("_t") or now
        out = []
        if ip:
            b = self.decider.covering(ip, now, "enforce") or self.decider.covering(ip, now, "report") \
                if "/" not in str(ip) else None
            if b is not None:
                self.hits[b.id] += 1
        for s in subjects:
            self._evidence(s, sig_now)
            d = self.decider.evaluate(s, sig_now, now) if subjects else None
            if d is not None:
                self.decisions[d.outcome] += 1
                self._after(d, now)
                out.append(d)
        return out

    def _evidence(self, s, ts):
        """Store new or changed signals for 'respond explain'."""
        seen = self.recorded.setdefault(s.key, {})
        for name, sig in s.signals.items():
            key = (int(sig.points) // 10, sig.high, sig.detail if name in ("canary", "shibboleth", "trap") else "")
            if seen.get(name) != key:
                seen[name] = key
                self.state.add_evidence(sig.ts or ts, s.key, name, sig.points, sig.detail, sig.refs[:5])
        if len(self.recorded) > self.cfg.max_clients:
            self.recorded.clear()

    def _after(self, d, now):
        if d.outcome in ("applied", "extended") and d.mode == "enforce":
            b = self.state.get_ban(d.ban_id)
            self.pending.append(bk.Item.from_ban(b, now))
        if d.outcome in ("applied", "report-only", "breaker-open", "extended"):
            verb = {"applied": "banned", "extended": "extended", "report-only": "would ban",
                    "breaker-open": "would ban (breaker open)"}[d.outcome]
            if d.action != "ban":
                verb = verb.replace("ban", d.action)
            body = "%s %s for %s, rule %s\n%s" % (
                verb, d.target, _dur(d.ttl), d.rule, "\n".join("  %s (%s)" % (s["detail"], s["signal"])
                                                               for s in d.signals[:4]))
            self.notifier("ban", "agentwall respond: %s %s" % (verb, d.target), body, d.as_dict())

    def flush_pending(self):
        if self.pending:
            items, self.pending = self.pending, []
            self.act.submit("apply", items)

    def drain_results(self):
        now = self.clock()
        n = 0
        while True:
            try:
                name, op, res = self.act.results.get_nowait()
            except Exception:
                break
            n += 1
            for bid, (status, detail) in res.items():
                if bid is not None:
                    st = status if op == "apply" else ("removed" if status == "applied" else status)
                    self.state.set_backend(bid, name, st, detail, now)
                if status == "failed":
                    self.failures[name] += 1
                    self.notifier("backend-failure", "agentwall respond: backend %s failed" % name,
                                  "%s %s failed: %s" % (name, op, detail))
        return n

    def expire(self, now=None):
        now = self.clock() if now is None else now
        due = self.state.due(now)
        if not due:
            return []
        for b in due:
            self.state.end_ban(b.id, now, "expired", "ttl")
            self.engine.forget_decision(b.target)
        items = [bk.Item.from_ban(b, now) for b in due if b.mode == "enforce"]
        manual = [b for b in self.backends if not b.self_expiring]
        if items and manual:
            for b in manual:
                q = self.act.queues.get(b.name)
                if q is not None:
                    q.put(("remove", items))
        self.decider.reload()
        return due

    def flush_hits(self, now):
        if self.hits:
            self.state.add_hits(dict(self.hits), now)
            self.hits.clear()

    def tick(self, now=None):
        now = self.clock() if now is None else now
        self.flush_pending()
        self.drain_results()
        if now - self.last["expire"] >= 5:
            self.last["expire"] = now
            self.expire(now)
            self.flush_hits(now)
            self.decider.reload()
            # Bans and unbans made by 'respond ban/unban' in another process:
            # list keeping backends (nginx) get the current set before writing.
            active = [bk.Item.from_ban(b, now) for b in self.state.active(now, mode="enforce")]
            for b in self.backends:
                if not b.self_expiring:
                    q = self.act.queues.get(b.name)
                    if q is not None:
                        q.put(("load", [it for it in active if not b.refuse(it)]))
            self.act.submit("flush", None)
        if now - self.last["purge"] >= 3600:
            self.last["purge"] = now
            self.state.purge(now, self.cfg.retention, self.cfg.evidence_retention)
        if now - self.last["status"] >= self.cfg.status_interval:
            self.last["status"] = now
            self.write_status()
        if self.notifier is not None:
            self.notifier.tick(now)

    # --- status ---
    def throughput(self):
        now = time.time()
        self.lines_window.append((now, self.processed))
        self.lines_window = [x for x in self.lines_window if now - x[0] <= 60]
        a, b = self.lines_window[0], self.lines_window[-1]
        return round((b[1] - a[1]) / (b[0] - a[0]), 1) if b[0] > a[0] else 0.0

    def write_status(self, final=False):
        st = {"version": __version__, "pid": _pid(), "updated": time.time(), "started": self.started,
              "running": not final, "mode": self.cfg.mode, "breaker": self.state.breaker(),
              "processed": self.processed, "lines_per_second": self.throughput(),
              "engine": self.engine.stats(), "decisions": dict(self.decisions),
              "active_bans": self.state.count_active("enforce"),
              "active_report": self.state.count_active("report"),
              "backends": {b.name: dict(self.act.health.get(b.name, {})) for b in self.backends},
              "sources": self.sources.status() if self.sources else [],
              "queue": self.sources.q.qsize() if self.sources else 0}
        self.state.set_meta("status", st)
        if self.sources:
            self.state.set_meta("positions", self.sources.positions())
        return st

    # --- daemon loop ---
    def run(self, sources, stop):
        self.sources = sources
        self.start()
        sources.start()
        self.write_status()
        try:
            while not stop.is_set():
                batch = sources.get_batch(500, timeout=0.5)
                for kind, item in batch:
                    self.process(kind, item)
                self.tick()
                if not batch and sources.streams_done() and sources.q.empty():
                    break
        finally:
            sources.stop()
            self.stop()


def _pid():
    import os
    return os.getpid()


def _dur(s):
    from .config import fmt_duration
    return fmt_duration(s)


# --- replay ---------------------------------------------------------------------

def replay(cfg, records, evs, classification=None):
    """Run the whole engine over historical data with a simulated clock.

    Nothing is applied anywhere: decisions go to an in-memory database as if
    the mode were enforce, so the breaker and the rate limits behave as they
    would live. Returns a dict with bans, outcomes and the estimated effect on
    human-likely clients (from the phase 1 classification of the same logs).
    """
    cfg.mode = "enforce"
    state = State(":memory:")
    clock = [0.0]
    svc = Service(cfg, state=state, backends=[], notifier=RespondNotifier(), clock=lambda: clock[0])
    items = [(r.ts.timestamp(), 0, LOG, r) for r in records] + [(e["_t"], 1, "event", e) for e in evs]
    items.sort(key=lambda x: (x[0], x[1]))
    t_wall = time.time()
    for t, _o, kind, item in items:
        clock[0] = t
        svc.process(kind, item, now=t)
        if t - svc.last["expire"] >= 60:
            svc.last["expire"] = t
            svc.expire(t)
            svc.flush_hits(t)
    elapsed = time.time() - t_wall
    if items:
        svc.flush_hits(items[-1][0])
    bans = list(reversed(state.bans(limit=100000)))
    humans, human_reqs = _human_index(records, classification)
    by_ip = {}
    for r in records:
        by_ip.setdefault(r.ip, []).append(r.ts.timestamp())
    addrs = {}
    for ip in by_ip:
        try:
            addrs[ip] = ipaddress.ip_address(ip)
        except ValueError:
            pass
    blocked_by = {}
    for b in bans:
        if b.mode != "enforce":
            continue
        net = ipaddress.ip_network(b.target, strict=False)
        end = min(b.expires, b.ended or b.expires)
        inside = [b.target] if "/" not in b.target else \
            [ip for ip, a in addrs.items() if a.version == net.version and a in net]
        reqs, clients, hclients, hreqs = 0, set(), set(), 0
        for ip in inside:
            n = sum(1 for t in by_ip.get(ip, ()) if b.created <= t < end)
            if n:
                reqs += n
                clients.add(ip)
                if ip in humans:
                    hclients.add(ip)
                    hreqs += n
        blocked_by[b.id] = {"requests": reqs, "clients": len(clients), "human_clients": sorted(hclients),
                            "human_requests": hreqs}
    all_h = set()
    for v in blocked_by.values():
        all_h.update(v["human_clients"])
    decisions = Counter(d["outcome"] for d in state.decisions(limit=1000000))
    return {"tool": "agentwall", "version": __version__, "command": "respond replay",
            "requests": len(records), "events": len(evs), "seconds": round(elapsed, 3),
            "lines_per_second": round((len(records) + len(evs)) / elapsed, 1) if elapsed > 0 else None,
            "period": [items[0][0], items[-1][0]] if items else None,
            "bans": [_ban_row(b, blocked_by.get(b.id)) for b in bans],
            "outcomes": dict(decisions),
            "humans": {"clients": len(humans), "requests": human_reqs, "affected_clients": sorted(all_h),
                       "blocked_requests": sum(v["human_requests"] for v in blocked_by.values())},
            "breaker": state.breaker(), "engine": svc.engine.stats(), "_state": state}


def _human_index(records, cl):
    """Addresses whose every request phase 1 classifies as human-likely."""
    if cl is None:
        return set(), 0
    cats = {}
    for r, c in zip(records, cl.cats):
        cats.setdefault(r.ip, set()).add(c)
    humans = {ip for ip, cs in cats.items() if cs == {"human"}}
    return humans, sum(1 for r in records if r.ip in humans)


def _ban_row(b, eff):
    d = {"id": b.id, "target": b.target, "action": b.action, "mode": b.mode, "rule": b.rule, "level": b.level,
         "ttl": b.ttl, "created": b.created, "expires": b.expires, "signals": b.signals, "reason": b.reason,
         "hits": b.hits, "status": b.status}
    if eff:
        d.update({"blocked_requests": eff["requests"], "human_clients": eff["human_clients"]})
    return d
