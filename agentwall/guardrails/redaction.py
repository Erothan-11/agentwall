# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Secrets in tool arguments and results: found, replaced, never stored.

Two sets of detectors: the provider key rules of keywatch (signatures/
keywatch.ini, with demo keys AWFAKE-<rule>-... accepted so examples and
tests hold nothing shaped like a real key) and the [secrets] regexes of
signatures/guardrails.ini (private key blocks, cloud and forge tokens, JWTs,
credentials in URLs, Authorization headers). Tool results also get the
[result-secrets] patterns: KEY=value and KEY: value lines whose name says
password, secret, token or key, and the WordPress define() of DB_PASSWORD and
the salts; redact_result() replaces them before the model reads the result.
Whatever goes into the audit
log, an event or a message passes through preview(), which also applies the
host redactor (passwords on command lines, bearer tokens, long opaque
strings). Only the kind, a redacted form and a short digest of a secret are
ever kept.
"""

import hashlib
import hmac
import json
import threading

from ..host import redact as hredact
from ..keywatch import detectors as kw

R = hredact.R
GENERIC = ("assignment", "assignment-quoted")
_DET = {}
_LOCK = threading.Lock()


def _detector():
    with _LOCK:
        if "d" not in _DET:
            try:
                _DET["d"] = kw.Detector(kw.Signatures(), demo=True)
            except (OSError, ValueError):
                _DET["d"] = None
        return _DET["d"]


def _span(m):
    """The part of a match that is the secret: the group named v when the pattern has one (the value of
    KEY=value), else the whole match."""
    if "v" in m.re.groupindex and m.group("v") is not None:
        return m.start("v"), m.end("v")
    return m.start(), m.end()


def _spans(sig, s, results=False):
    """[(start, end, kind)] of the secrets in one string. results adds the [result-secrets] patterns
    (KEY=value assignments and the like), which are only applied to what a tool returns."""
    out = []
    det = _detector()
    if det is not None and len(s) <= 4 * kw.MAX_LINE:
        offset = 0
        for line in s.split("\n"):
            for rule in det.rules:
                for m in rule.regex.finditer(line):
                    key = m.group(1)
                    if not key:
                        continue
                    body = key[rule.prefix_len(key):]
                    if det.placeholder(body) or not det._classes_ok(rule, key) or kw.entropy(body) < rule.min_entropy:
                        continue
                    if rule.context:
                        continue          # context-only shapes (32 hex ...) are too noisy for arguments
                    out.append((offset + m.start(1), offset + m.end(1), "%s-key" % rule.provider.lower()))
            for m in kw.DEMO_RE.finditer(line):
                if m.group(1) in det.sigs.by_name:
                    out.append((offset + m.start(), offset + m.end(), "demo-key"))
            offset += len(line) + 1
    for name, rx in list(sig.secrets) + (list(getattr(sig, "result_secrets", ())) if results else []):
        for m in rx.finditer(s):
            a, b = _span(m)
            if b > a:
                out.append((a, b, name))
    out.sort()
    merged = []
    for a, b, k in out:
        if merged and a < merged[-1][1]:
            pa, pb, pk = merged[-1]
            # the provider's name says more than "assignment" when both matched the same value
            merged[-1] = (pa, max(pb, b), k if pk in GENERIC and k not in GENERIC else pk)
        else:
            merged.append((a, b, k))
    return merged


def short_digest(value):
    return "sha256:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


def _redacted_form(value):
    return kw.redacted(value) if len(value) >= 12 else R


def find_secrets(sig, strings, results=False):
    out = []
    for s in strings:
        for a, b, kind in _spans(sig, s, results):
            v = s[a:b]
            out.append({"kind": kind, "redacted": _redacted_form(v) if kind != "private-key" else R,
                        "digest": short_digest(v)})
    return out


def redact_string(sig, s, results=False):
    spans = _spans(sig, s, results)
    for a, b, kind in reversed(spans):
        s = s[:a] + R + s[b:]
    return s


BINARY_KEYS = ("data", "blob")


def redact_result(sig, obj):
    """(copy of a tool result with every secret replaced by [redacted], [kinds]); ([], unchanged) when none.

    Keeps the shape (dicts, lists, numbers, booleans), so the copy can stand in for the result. Base64
    images and binary resources (data, blob) are left alone: a pattern matching inside them would
    corrupt them, and they reach the model as images, not text."""
    kinds = []

    def walk(o, key=None):
        if isinstance(o, dict):
            return {k: walk(v, k) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v) for v in o]
        if isinstance(o, str):
            if key in BINARY_KEYS and len(o) > 256:
                return o
            spans = _spans(sig, o, True)
            for a, b, kind in reversed(spans):
                o = o[:a] + R + o[b:]
                if kind not in kinds:
                    kinds.append(kind)
            return o
        return o

    red = walk(obj)
    return (red, kinds) if kinds else (obj, [])


def redact_args(sig, obj, results=False):
    """A copy of the arguments with every secret replaced by [redacted]; the rest unchanged."""
    if isinstance(obj, dict):
        return {k: redact_args(sig, v, results) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_args(sig, v, results) for v in obj]
    if isinstance(obj, str):
        return redact_string(sig, obj, results)
    return obj


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str).encode("utf-8", "surrogatepass")


def args_digest(obj, key=None):
    """Digest of the full arguments: HMAC-SHA256 with the audit key when there is one (no guessing of short
    secrets from the digest), else SHA-256."""
    data = canonical(obj)
    if key:
        return "hmac-sha256:" + hmac.new(key, b"agentwall-guardrails-args\0" + data, hashlib.sha256).hexdigest()
    return "sha256:" + hashlib.sha256(data).hexdigest()


def preview(sig, obj, limit=300, results=False):
    """Redacted, bounded text of arguments or a result (results=True), for logs and messages."""
    try:
        red = redact_args(sig, obj, results)
        text = red if isinstance(red, str) else json.dumps(red, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = str(obj)
    return hredact.text(text, limit)
