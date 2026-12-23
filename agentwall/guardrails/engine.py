# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guard: a policy plus the state, audit log, events and alerts around it.

Every enforcement point (the MCP proxies, the agent hooks, the library API)
goes through Guard.check() before a call and Guard.result() after it:

  check   policy decision, then rate limits and budgets (per session), then
          one audit record, then a guardrail-deny or guardrail-ask event
          and an alert when configured
  result  size of the result, injection patterns and hidden characters in
          its text (the mcp-audit patterns), secrets in it; one audit
          record, guardrail-injection event and alert when flagged

Rate and budget state is in memory for one long-lived process (the
proxies) or in a small sqlite file shared by the hook processes of a
session (each tool call runs a new hook process).
"""

import json
import os
import sqlite3
import threading
import time

from .. import events
from ..dconfig import load_secret
from ..mcpaudit import tools as mtools
from . import redaction
from .audit import AuditLog
from .policy import RANK, Decision, Reason, canonical

RESULT_SCAN_LIMIT = 1024 * 1024


class MemoryState:
    def __init__(self):
        self.calls = []
        self.written = []
        self.lock = threading.Lock()

    def add(self, session, tool, t):
        with self.lock:
            self.calls.append((session, tool, t))
            if len(self.calls) > 200000:
                self.calls = self.calls[-100000:]

    def count(self, session, tool=None, since=None):
        with self.lock:
            return sum(1 for s, tl, t in self.calls if s == session and (tool is None or tl == tool) and
                       (since is None or t >= since))

    def add_writes(self, session, paths, t):
        with self.lock:
            for p in paths:
                self.written.append((session, p, t))
            if len(self.written) > 50000:
                self.written = self.written[-25000:]

    def written_of(self, session, paths):
        with self.lock:
            mine = set(p for s, p, _t in self.written if s == session)
        return [p for p in paths if p in mine]

    def close(self):
        pass


class SqliteState:
    def __init__(self, path):
        path = os.path.expanduser(path)
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=10, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("CREATE TABLE IF NOT EXISTS calls (session TEXT, tool TEXT, t REAL)")
            self.db.execute("CREATE INDEX IF NOT EXISTS calls_st ON calls (session, tool, t)")
            self.db.execute("CREATE TABLE IF NOT EXISTS written (session TEXT, path TEXT, t REAL)")
            self.db.execute("CREATE INDEX IF NOT EXISTS written_sp ON written (session, path)")
            self.db.execute("DELETE FROM calls WHERE t < ?", (time.time() - 7 * 86400,))
            self.db.execute("DELETE FROM written WHERE t < ?", (time.time() - 7 * 86400,))
            self.db.commit()

    def add(self, session, tool, t):
        with self.lock:
            self.db.execute("INSERT INTO calls VALUES (?, ?, ?)", (session, tool, t))
            self.db.commit()

    def count(self, session, tool=None, since=None):
        q, a = "SELECT COUNT(*) FROM calls WHERE session = ?", [session]
        if tool is not None:
            q += " AND tool = ?"
            a.append(tool)
        if since is not None:
            q += " AND t >= ?"
            a.append(since)
        with self.lock:
            return self.db.execute(q, a).fetchone()[0]

    def add_writes(self, session, paths, t):
        with self.lock:
            self.db.executemany("INSERT INTO written VALUES (?, ?, ?)", [(session, p, t) for p in paths])
            self.db.commit()

    def written_of(self, session, paths):
        with self.lock:
            return [p for p in paths if self.db.execute(
                "SELECT 1 FROM written WHERE session = ? AND path = ? LIMIT 1", (session, p)).fetchone()]

    def close(self):
        with self.lock:
            self.db.close()


def result_texts(result, limit=RESULT_SCAN_LIMIT):
    """The strings of a tool result (MCP content items, structured content, any JSON), bounded."""
    out, total = [], 0

    def walk(o):
        nonlocal total
        if total > limit:
            return
        if isinstance(o, str):
            out.append(o[:limit - total])
            total += len(o)
        elif isinstance(o, dict):
            for k, v in o.items():
                if k in ("data", "blob") and isinstance(v, str) and len(v) > 256:
                    continue        # base64 images and binary resources
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(result)
    return out


def scan_result(sig, result):
    """Flags for a tool result: injection:<pattern>, hidden-unicode, secret:<kind>."""
    flags = []
    for text in result_texts(result):
        kinds, tagtext, clean = mtools.scan_hidden(text)
        if kinds.get("tag") or kinds.get("bidi"):
            if "hidden-unicode" not in flags:
                flags.append("hidden-unicode")
        hay = clean + ("\n" + tagtext if tagtext else "")
        for name, rx in sig.injection:
            f = "injection:%s" % name
            if f not in flags and rx.search(hay):
                flags.append(f)
        for s in redaction.find_secrets(sig, [text], results=True):
            f = "secret:%s" % s["kind"]
            if f not in flags:
                flags.append(f)
    return flags


def result_size(result):
    if result is None:
        return 0
    if isinstance(result, (bytes, bytearray)):
        return len(result)
    if isinstance(result, str):
        return len(result.encode("utf-8", "replace"))
    return len(json.dumps(result, ensure_ascii=False, default=str).encode("utf-8", "replace"))


def make_notifier(policy, sender=None):
    """A RespondNotifier from [alerts], or None when nothing is configured."""
    g = policy.get
    if not (g("alerts", "ntfy") or g("alerts", "webhook") or (g("alerts", "mail_to") and g("alerts", "smtp_host"))
            or sender):
        return None
    from ..respond.alerts import RespondNotifier
    on = [w if w.startswith("guardrail-") else "guardrail-" + w
          for w in (g("alerts", "on", "deny injection tamper").replace(",", " ").split())]

    def num(k, d):
        try:
            return float(g("alerts", k, str(d)))
        except ValueError:
            raise ValueError("[alerts] %s must be a number" % k)
    return RespondNotifier(ntfy=g("alerts", "ntfy"), webhook=g("alerts", "webhook"),
                           ntfy_token=g("alerts", "ntfy_token"),
                           mail_to=g("alerts", "mail_to").replace(",", " ").split(),
                           mail_from=g("alerts", "mail_from"), smtp_host=g("alerts", "smtp_host"),
                           smtp_port=int(num("smtp_port", 25)), smtp_user=g("alerts", "smtp_user"),
                           smtp_password=os.environ.get(g("alerts", "smtp_password_env", "AGENTWALL_SMTP_PASSWORD"),
                                                        ""),
                           smtp_starttls=g("alerts", "smtp_starttls", "no").lower() in ("yes", "true", "on", "1"),
                           on=on, min_interval=num("min_interval", 60), max_per_hour=int(num("max_per_hour", 30)),
                           timeout=num("timeout", 10), sender=sender)


class Guard:
    def __init__(self, policy, source="api", audit=True, audit_path=None, state="memory", events_out=None,
                 notifier=None, key=None, agent=None):
        self.policy = policy
        self.sig = policy.sig
        self.source = source
        self.agent = agent
        if key is None and policy.audit_key_file:
            key = load_secret(policy.audit_key_file, create=False)
        self.key = key
        path = audit_path if audit_path is not None else (policy.audit_log if audit else "")
        self.audit = AuditLog(path, key, policy.audit_max_bytes, policy.audit_backups) if path else None
        if state == "memory":
            self.state = MemoryState()
        elif state in (None, "", "policy"):
            self.state = SqliteState(policy.state) if policy.state else MemoryState()
        else:
            self.state = SqliteState(state)
        out = policy.events_out if events_out is None else events_out
        self.events = events.EventWriter(out) if out else None
        self.notifier = notifier
        self.lock = threading.Lock()

    def close(self):
        self.state.close()
        if self.events is not None:
            self.events.close()

    # --- before the call ---------------------------------------------------

    def evaluate(self, tool, args, context=None):
        """Policy plus rate limits and budgets, without writing anything (explain, test)."""
        ctx = dict(context or {})
        d = self.policy.evaluate(tool, args, ctx)
        if d.decision != "deny":
            self._limits(d, ctx)
        return d

    def _limits(self, d, ctx):
        p = self.policy.profile(ctx.get("profile"))
        session = str(ctx.get("session") or "default")
        names = list(dict.fromkeys([d.tool, d.raw_tool]))
        rules = self.policy.rules_for(p, names)
        now = time.time()
        if p.budget and self.state.count(session) >= p.budget:
            self._deny(d, "budget", "session budget of %d calls used up" % p.budget)
            return
        for r in rules:
            if r.budget and self.state.count(session, d.tool) >= r.budget:
                self._deny(d, "budget:%s" % r.glob, "%d calls of %s per session used up" % (r.budget, d.tool))
                return
        rate = next((r.rate for r in rules if r.rate), None) or p.rate
        if rate:
            n, secs = rate
            if self.state.count(session, d.tool, now - secs) >= n:
                self._deny(d, "rate", "more than %d calls of %s in %g s" % (n, d.tool, secs))
                return
        level = p.shell["run_written"]
        if d.runs and level != "allow":
            hit = self.state.written_of(session, list(dict.fromkeys(d.runs)))
            if hit:
                d.reasons.append(Reason(level, "shell:run-written",
                                        "runs %s, which the agent wrote in this session" % hit[0].replace("\\", "/")))
                if RANK[level] > RANK[d.decision]:
                    d.decision, d.rule = level, "shell:run-written"

    @staticmethod
    def _deny(d, rule, detail):
        d.reasons.append(Reason("deny", rule, detail))
        d.decision, d.rule = "deny", rule

    def check(self, tool, args, context=None):
        ctx = dict(context or {})
        with self.lock:
            d = self.evaluate(tool, args, ctx)
            if d.decision != "deny":
                session = str(ctx.get("session") or "default")
                self.state.add(session, d.tool, time.time())
                if d.writes_to:
                    self.state.add_writes(session, list(dict.fromkeys(d.writes_to)), time.time())
        self.record_call(d, args, ctx)
        return d

    def record_call(self, d, args, ctx):
        rec = None
        if self.audit is not None:
            rec = self.audit.append({
                "event": "call", "source": ctx.get("source") or self.source, "agent": ctx.get("agent") or self.agent,
                "profile": d.profile, "session": ctx.get("session"), "call_id": _s(ctx.get("call_id")),
                "server": ctx.get("server"), "tool": d.tool, "raw_tool": d.raw_tool if d.raw_tool != d.tool else None,
                "decision": d.decision, "rule": d.rule,
                "reasons": [r.rule for r in d.reasons if r.level != "allow"][:10],
                "detail": d.message if d.decision != "allow" else None,
                "args_digest": redaction.args_digest(args, self.key), "args_bytes": result_size(args),
                "args_preview": redaction.preview(self.sig, args, self.policy.preview_chars),
                "secrets": d.secrets or None, "redacted": True if d.updated_args is not None else None,
                "flags": [r.rule for r in d.reasons if r.level == "flag"] or None,
            })
            self._tamper_check()
        if d.decision in ("deny", "ask"):
            kind = "guardrail-" + d.decision
            self._event(kind, d.tool, ctx, {"decision": d.decision, "rule": d.rule, "detail": d.message,
                                            "profile": d.profile,
                                            "args_preview": redaction.preview(self.sig, args, 200),
                                            "audit_seq": rec.get("seq") if rec else None})
        return rec

    # --- after the call ----------------------------------------------------

    def result(self, tool, result, context=None, error=None, duration_ms=None, server=None):
        """Record a result. Returns the flags (injection:..., hidden-unicode, secret:...)."""
        return self.result_ex(tool, result, context, error, duration_ms, server)[0]

    def result_ex(self, tool, result, context=None, error=None, duration_ms=None, server=None):
        """Record a result. Returns (flags, redacted): redacted is a copy of the result with its secrets
        replaced by [redacted] when result_secrets = redact found any, else None."""
        ctx = dict(context or {})
        name = canonical(tool, server or ctx.get("server"))
        flags = scan_result(self.sig, result) if self.policy.scan_results and result is not None else []
        redacted = None
        if self.policy.result_secrets_mode == "redact" and any(f.startswith("secret:") for f in flags):
            red, kinds = redaction.redact_result(self.sig, result)
            if kinds:
                redacted = red
        rec = None
        if self.audit is not None:
            rec = self.audit.append({
                "event": "result", "source": ctx.get("source") or self.source, "agent": ctx.get("agent") or self.agent,
                "profile": ctx.get("profile") or self.policy.default_profile, "session": ctx.get("session"),
                "call_id": _s(ctx.get("call_id")), "server": server or ctx.get("server"), "tool": name,
                "result_bytes": result_size(result), "result_error": bool(error) or None,
                "duration_ms": duration_ms, "flags": flags or None,
                "result_preview": redaction.preview(self.sig, result, 200, results=True) if flags else None,
                "result_redacted": True if redacted is not None else None,
            })
            self._tamper_check()
        inj = [f for f in flags if f.startswith(("injection:", "hidden-unicode"))]
        if inj:
            self._event("guardrail-injection", name, ctx, {"flags": flags, "profile": ctx.get("profile"),
                                                           "audit_seq": rec.get("seq") if rec else None,
                                                           "preview": redaction.preview(self.sig, result, 200, results=True)})
        return flags, redacted

    def note(self, event, context=None, **fields):
        """A record that is not a call or a result (proxy start and stop, cancellations, upstream errors)."""
        if self.audit is None:
            return None
        ctx = dict(context or {})
        rec = {"event": event, "source": ctx.get("source") or self.source, "session": ctx.get("session"),
               "profile": ctx.get("profile"), "agent": ctx.get("agent") or self.agent}
        rec.update(fields)
        out = self.audit.append(rec)
        self._tamper_check()
        return out

    def _tamper_check(self):
        if self.audit is not None and self.audit.last_tamper:
            msg = self.audit.last_tamper
            self.audit.last_tamper = None
            self._event("guardrail-tamper", None, {}, {"detail": msg, "log": self.audit.path})

    def _event(self, kind, tool, ctx, evidence):
        if self.events is not None:
            self.events.write(events.make("guardrails", kind, None, tool=tool, session=_s(ctx.get("session")),
                                          profile=evidence.get("profile") or ctx.get("profile"),
                                          agent=ctx.get("agent") or self.agent,
                                          evidence={k: v for k, v in evidence.items() if v is not None}))
        if self.notifier is not None:
            body = "%s %s: %s" % (kind, tool or "", evidence.get("detail") or ", ".join(evidence.get("flags") or []))
            try:
                self.notifier(kind, "agentwall guardrails: %s" % kind, body[:1000], evidence)
            except Exception:  # alerts never break enforcement
                pass


def _s(v):
    return None if v is None else str(v)


def decision_for_error(tool, profile, message):
    """The decision used when the guard itself fails: deny, so a broken policy never opens the door."""
    d = Decision(str(tool), profile or "", "deny", "error")
    d.reasons.append(Reason("deny", "error", message))
    return d
