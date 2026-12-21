# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Detectors for AI provider keys, and their redacted form.

A key that matches is never kept: the finding holds the rule, the provider,
a redacted form (the prefix and the last four characters) and a SHA-256
digest, and the line it was found on is kept only after the key is cut out
and the rest of the line passed through host.redact. Code that needs the
key itself (--verify-own) gets it through a callback while the line is in
memory, and nothing else does.

Rules live in signatures/keywatch.ini. Each one is a regex plus checks
against false positives: entropy of the part after the prefix, character
classes, placeholder words, and for shapes that are not distinctive on their
own (32 alphanumeric characters, 32 hex) a context word near the match.
"""

import configparser
import hashlib
import math
import os
import re

from ..host import redact as hredact

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SIGNATURES = os.path.join(ROOT, "signatures", "keywatch.ini")
LEVELS = ("high", "medium", "low")
RANK = {"high": 0, "medium": 1, "low": 2}
ALLOW = "keywatch:allow"
ALLOW_NEXT = "keywatch:allow-next-line"
# Demo and test keys: AWFAKE-<rule>-<body>. Accepted only with demo=True, so
# examples can show findings without holding anything shaped like a real key.
DEMO_RE = re.compile(r"\bAWFAKE-([a-z0-9]+(?:-[a-z0-9]+)*?)-([A-Za-z0-9]{12,})\b")
MAX_LINE = 64 * 1024


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


def entropy(s):
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = float(len(s))
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / n * math.log(c / n, 2) for c in counts.values())


def digest(value):
    """The digest kept for a key: sha256:<first 16 hex characters>."""
    return "sha256:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


def full_digest(value):
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def default_show(key):
    head = key[:16]
    cut = max(head.rfind("-"), head.rfind("_"))
    return cut + 1 if cut > 0 else 0


def redacted(key, show=None):
    """prefix...last4. Short keys keep less, so at least half stays hidden."""
    n = default_show(key) if show is None else int(show)
    n = min(n, len(key) // 3)
    tail = 4 if len(key) >= 24 else 2
    return "%s...%s" % (key[:n], key[-tail:])


class Rule:
    def __init__(self, name, sec, path):
        self.name = name
        self.provider = sec.get("provider", name).strip()
        self.what = sec.get("what", "").strip()
        try:
            self.regex = re.compile(sec["regex"].strip())
        except (KeyError, re.error) as e:
            raise ValueError("%s: [rule:%s] bad or missing regex: %s" % (path, name, e))
        if self.regex.groups < 1:
            raise ValueError("%s: [rule:%s] the regex needs a group for the key" % (path, name))
        self.level = sec.get("level", "high").strip()
        self.no_context = sec.get("no_context", "").strip() or None
        for lv in (self.level, self.no_context):
            if lv is not None and lv not in LEVELS:
                raise ValueError("%s: [rule:%s] level must be high, medium or low" % (path, name))
        self.context = [w.lower() for w in _words(sec.get("context", ""))]
        self.context_lines = int(sec.get("context_lines", "3") or 3)
        self.min_entropy = float(sec.get("min_entropy", "3.0") or 3.0)
        self.require = set(_words(sec.get("require", "")))
        self.kinds = []
        for item in (sec.get("kinds", "") or "").split(","):
            if ":" in item:
                p, label = item.split(":", 1)
                self.kinds.append((p.strip(), label.strip()))
        self.kinds.sort(key=lambda kv: -len(kv[0]))
        show = sec.get("show", "").strip()
        self.show = int(show) if show else None
        pre = sec.get("prefix", "").strip()
        self.prefix = re.compile(pre) if pre else None
        self.verify = sec.get("verify", "").strip()
        ep = sec.get("endpoint", "").strip()
        self.endpoint = re.compile(ep) if ep else None

    def kind(self, key):
        for p, label in self.kinds:
            if key.startswith(p):
                return label
        return "key"

    def prefix_len(self, key):
        """Characters of the key that are its fixed prefix (kept in the redacted form)."""
        if self.show is not None:
            return self.show
        if self.prefix is not None:
            m = self.prefix.match(key)
            if m:
                return m.end()
        for p, _ in self.kinds:
            if key.startswith(p):
                return len(p)
        return default_show(key)


class Signatures:
    def __init__(self, path=None):
        self.path = path or DEFAULT_SIGNATURES
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None,
                                       delimiters=("=",), strict=False)
        cp.optionxform = str
        with open(self.path, encoding="utf-8") as f:
            cp.read_file(f)
        self.rules = [Rule(s[5:], cp[s], self.path) for s in cp.sections() if s.startswith("rule:")]
        if not self.rules:
            raise ValueError("%s: no [rule:...] sections" % self.path)
        ph = cp["placeholders"] if cp.has_section("placeholders") else {}
        self.placeholder_words = [w.lower() for w in _words(ph.get("words", ""))]
        self.repeat = int(ph.get("repeat", "6") or 6)
        self.columns = {}
        if cp.has_section("usage-columns"):
            for k, v in cp.items("usage-columns"):
                self.columns[k] = [w.lower() for w in _words(v)]
        self.by_name = {r.name: r for r in self.rules}


class Detector:
    """Finds keys in lines of text. Thread-compatible, keeps no state between calls."""

    def __init__(self, sigs, demo=False, rules=None):
        self.sigs = sigs
        self.rules = [r for r in sigs.rules if not rules or r.name in rules]
        self.demo = demo
        self._repeat = re.compile(r"(.)\1{%d,}" % max(2, sigs.repeat - 1))

    def placeholder(self, body):
        low = body.lower()
        if any(w in low for w in self.sigs.placeholder_words):
            return True
        return bool(self._repeat.search(body))

    def _classes_ok(self, rule, key):
        if "upper" in rule.require and not any(c.isupper() for c in key):
            return False
        if "lower" in rule.require and not any(c.islower() for c in key):
            return False
        if "digit" in rule.require and not any(c.isdigit() for c in key):
            return False
        return True

    def scan_lines(self, lines, first_line=1, hook=None, lo=0, hi=None):
        """Findings for a list of lines (strings). hook(rule, key, finding) sees each key once.

        Only lines[lo:hi] are searched; the others are context.

        Every finding: rule, provider, what_kind, what, level, redacted, digest,
        line, column, context (bool), allowed (inline allow comment),
        preview (the line, key cut out and redacted), endpoint (Azure).
        """
        out = []
        low = None
        hi = len(lines) if hi is None else hi
        for i in range(lo, hi):
            line = lines[i]
            if len(line) > MAX_LINE:
                line = line[:MAX_LINE]
            spans = []
            for rule in self.rules:
                for m in rule.regex.finditer(line):
                    key = m.group(1)
                    if not key:
                        continue
                    spans.append((rule, key, m.start(1), m.end(1)))
            if self.demo:
                for m in DEMO_RE.finditer(line):
                    rule = self.sigs.by_name.get(m.group(1))
                    if rule is not None:
                        spans.append((rule, m.group(0), m.start(), m.end(), True))
            if not spans:
                continue
            if low is None:
                low = [s.lower() for s in lines]
            kept = []
            for sp in spans:
                rule, key, a, b = sp[:4]
                demo = len(sp) > 4
                n = rule.prefix_len(key)
                body = key[n:] if not demo else key.split("-", 2)[-1]
                if not demo:
                    if self.placeholder(body) or not self._classes_ok(rule, key):
                        continue
                    if entropy(body) < rule.min_entropy:
                        continue
                level, ctx = rule.level, True
                endpoint = None
                window = None
                if rule.context or rule.endpoint:
                    lo, hi = max(0, i - rule.context_lines), min(len(lines), i + rule.context_lines + 1)
                    window = "\n".join(low[lo:hi])
                if rule.context and not demo:
                    ctx = any(w in window for w in rule.context)
                    if not ctx:
                        if rule.no_context is None:
                            continue
                        level = rule.no_context
                if rule.endpoint is not None:
                    m2 = rule.endpoint.search(window)
                    endpoint = m2.group(1) if m2 else None
                kept.append((RANK[level], -(b - a), a, b, rule, key, level, ctx, endpoint, demo))
            kept.sort(key=lambda k: (k[0], k[1]))
            chosen = []
            for k in kept:
                if any(not (k[3] <= c[2] or k[2] >= c[3]) for c in chosen):
                    continue
                chosen.append(k)
            if not chosen:
                continue
            allowed = ALLOW in line and ALLOW_NEXT not in line
            if not allowed and i > 0 and ALLOW_NEXT in lines[i - 1]:
                allowed = True
            preview = self.preview(line, [(c[2], c[3], c[4], c[5]) for c in chosen], self.rules)
            for c in sorted(chosen, key=lambda c: c[2]):
                _, _, a, b, rule, key, level, ctx, endpoint, demo = c
                label = rule.kind(key) if not demo else "demo key"
                f = {"rule": rule.name, "provider": rule.provider, "what_kind": label,
                     "what": rule.what, "level": level, "redacted": redacted(key, rule.prefix_len(key) if not demo
                                                                            else len("AWFAKE-" + rule.name + "-")),
                     "digest": digest(key), "line": first_line + i, "column": a + 1, "context": ctx,
                     "allowed": allowed, "preview": preview}
                if endpoint:
                    f["endpoint"] = endpoint
                if demo:
                    f["demo"] = True
                if hook is not None:
                    hook(rule, key, f)
                out.append(f)
        return out

    @staticmethod
    def preview(line, spans, rules=(), limit=160):
        """The line with every key replaced by its redacted form, the rest redacted too."""
        marks = []
        s = line
        for j, (a, b, rule, key) in enumerate(sorted(spans, key=lambda x: -x[0])):
            tok = "\x00KW%d\x00" % j
            marks.append((tok, "<%s %s>" % (rule.provider, redacted(key, rule.prefix_len(key)))))
            s = s[:a] + tok + s[b:]
        for r in rules:     # anything else key-shaped on the line, even if it failed the checks
            s = r.regex.sub(lambda m: m.group(0).replace(m.group(1), hredact.R) if m.group(1) else m.group(0), s)
        s = s.strip()
        # cut before redacting so the window around the first key is kept
        first = min(s.find("\x00KW"), max(0, len(s) - limit)) if "\x00KW" in s else 0
        if len(s) > limit and first > limit // 3:
            s = "..." + s[first - limit // 3:]
        parts = re.split(r"(\x00KW\d+\x00)", s)
        s = "".join(x if x.startswith("\x00KW") else hredact.text(x.replace("\x00", ""), limit=10 * limit)
                    for x in parts)
        for tok, rep in marks:
            s = s.replace(tok, rep)
        if len(s) > limit + 40:
            s = s[:limit + 40] + "..."
        return s


def scan_text(detector, text, hook=None):
    return detector.scan_lines(text.splitlines(), 1, hook)
