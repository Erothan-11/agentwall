# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""guardrails: tool allowlists, argument validation and an audit log for the AI agents you run.

Library use, for agents written in Python:

    from agentwall import guardrails

    g = guardrails.load("policy.ini", profile="coding-in-repo")
    d = g.check("Bash", {"command": "rm -rf /"}, {"session": "s1"})
    d.decision   # 'deny'; d.message says why, d.reasons lists every rule

    @g.guarded("files.read_file")
    def read_file(path): ...

or guardrails.check(tool, args, context) with the policy named in
$AGENTWALL_GUARDRAILS_POLICY. A guarded function raises GuardrailDenied when
the call is denied, and also when it needs a confirmation and no on_ask
callback approved it.
"""

import functools
import inspect
import os
import threading

from .engine import Guard
from .policy import Decision, Policy

__all__ = ["check", "load", "Guardrails", "GuardrailDenied", "Decision", "Policy"]


class GuardrailDenied(PermissionError):
    def __init__(self, decision):
        super().__init__("agentwall guardrails: %s %s" % (decision.tool, decision.message))
        self.decision = decision


class Guardrails:
    """A loaded policy with its guard; check() and the guarded() decorator."""

    def __init__(self, policy, profile=None, session=None, agent=None, audit=True, state="memory", **kw):
        self.policy = policy if isinstance(policy, Policy) else Policy(policy)
        self.profile = profile
        self.session = session
        self.guard = Guard(self.policy, source="api", audit=audit, state=state, agent=agent, **kw)

    def _ctx(self, context):
        ctx = {"profile": self.profile, "session": self.session}
        ctx.update({k: v for k, v in (context or {}).items() if v is not None})
        return ctx

    def check(self, tool, args=None, context=None):
        return self.guard.check(tool, args or {}, self._ctx(context))

    def result(self, tool, result, context=None, error=None):
        return self.guard.result(tool, result, self._ctx(context), error=error)

    def guarded(self, tool=None, on_ask=None, record_result=True):
        """Decorator: check every call of the function against the policy before running it.

        Arguments are bound to the parameter names, so {'path': ...} is what
        the rules see. on_ask(decision) -> bool approves or refuses 'ask'.
        """
        def wrap(fn):
            name = tool or fn.__name__
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            def inner(*a, **k):
                try:
                    bound = sig.bind(*a, **k)
                    args = dict(bound.arguments)
                except TypeError:
                    args = {"args": list(a), **k}
                d = self.check(name, args)
                if d.decision == "deny" or (d.decision == "ask" and not (on_ask and on_ask(d))):
                    raise GuardrailDenied(d)
                if d.updated_args is not None:
                    bound = sig.bind(**d.updated_args) if set(d.updated_args) <= set(sig.parameters) else None
                    if bound is not None:
                        a, k = bound.args, bound.kwargs
                try:
                    out = fn(*a, **k)
                except Exception as e:
                    if record_result:
                        self.result(name, str(e), error=True)
                    raise
                if record_result:
                    self.result(name, out)
                return out
            return inner
        return wrap


def load(path, profile=None, **kw):
    return Guardrails(path, profile=profile, **kw)


_DEFAULT = {}
_LOCK = threading.Lock()


def check(tool, args=None, context=None, policy=None):
    """Decision for one call with the policy given or $AGENTWALL_GUARDRAILS_POLICY (loaded once)."""
    path = policy or os.environ.get("AGENTWALL_GUARDRAILS_POLICY")
    if not path:
        raise ValueError("no policy: pass policy= or set AGENTWALL_GUARDRAILS_POLICY")
    with _LOCK:
        g = _DEFAULT.get(path)
        if g is None:
            g = _DEFAULT[path] = Guardrails(path)
    return g.check(tool, args or {}, context)
