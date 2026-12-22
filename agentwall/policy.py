# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Policy files: parsing, the ordered decision table, evaluation and lint.

A policy is an INI file. [match:<name>] sections are tried in file order and
the first one that matches a request decides; when none matches, the
fallbacks built from [defaults] decide. See docs/policy.md.

Every request is reduced to one key string

    flag|category|verification|bot|METHOD|/raw/request?target

and every rule to a regular expression over that key. The same expressions
are written into the nginx map and the Apache rewrite chain, and used here by
the simulator, so what the simulation reports is what the server will do.
"""

import configparser
import os
import re

from .signatures import PURPOSES
from .verify import VERIFIED, SPOOFED

ACTIONS = ("allow", "deny", "limit", "challenge", "tarpit", "log-only")
BLOCKING = ("deny", "challenge", "tarpit")
CATEGORIES = ("human", "verified-search", "verified-ai-crawler", "ai-user-fetch",
              "unverified-ai-ua", "unverified-bot-ua", "spoofed", "scraper-library", "high-score")
BOT_CATEGORIES = ("verified-search", "verified-ai-crawler", "ai-user-fetch", "unverified-ai-ua",
                  "unverified-bot-ua", "spoofed")
VSTATES = ("verified", "unverifiable", "spoofed", "none")
FLAGS = ("score-deny", "score-limit", "spoofed")
USER_FETCH_PURPOSES = ("user-action", "ai-assistant-fetch")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE")
SIGNAL_FORMATS = ("content-usage", "content-signal")

KEYS = {
    "policy": ("name", "description"),
    "defaults": ("human", "verified", "unknown", "spoofed", "limit_above", "deny_above",
                 "rate", "burst", "limit_by"),
    "content": ("training", "search", "ai_input", "signals", "http_header", "ai_txt",
                "llms_txt", "site_name", "site_summary"),
    "match": ("category", "bot", "operator", "purpose", "verified", "paths", "methods",
              "action", "rate", "burst", "limit_by", "note"),
}
DEFAULTS = {"human": "allow", "verified": "allow", "unknown": "log-only", "spoofed": "deny",
            "limit_above": "60", "deny_above": "85", "rate": "60/min", "burst": "20",
            "limit_by": "client"}

_RATE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(?:r\s*)?/\s*(s|sec|second|m|min|minute)\s*$", re.I)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SPECIAL = set(".^$*+?()[]{}|\\")


class PolicyError(ValueError):
    pass


class Finding:
    LEVELS = ("error", "warning", "note")

    def __init__(self, level, line, message, where=""):
        self.level = level
        self.line = line
        self.message = message
        self.where = where

    def as_dict(self):
        return {"level": self.level, "line": self.line, "where": self.where, "message": self.message}

    def format(self, path):
        loc = "%s:%s" % (path, self.line) if self.line else path
        where = " [%s]" % self.where if self.where else ""
        return "%s: %s:%s %s" % (loc, self.level, where, self.message)


def _split(value):
    return [v for v in re.split(r"[\s,]+", value or "") if v]


def _yesno(value):
    v = (value or "").strip().lower()
    if v in ("yes", "y", "true", "1", "on", "allow"):
        return True
    if v in ("no", "n", "false", "0", "off", "deny"):
        return False
    return None


def escape(text):
    """Escape for Python re, PCRE (nginx, Apache) and RE2 (Traefik) alike."""
    return "".join("\\" + c if c in _SPECIAL else c for c in text)


def glob_regex(pattern):
    """A path pattern as a regex fragment (no leading ^).

    Patterns are prefixes of the raw request target (path plus query string).
    '*' matches any run of characters, including '/'. A trailing '$' anchors
    the end. Everything else is literal, '?' included.
    """
    anchored = pattern.endswith("$")
    body = pattern[:-1] if anchored else pattern
    out = ".*".join(escape(part) for part in body.split("*"))
    if out.endswith(".*") and not anchored:
        out = out[:-2]
    return out + ("$" if anchored else "")


def literal_prefix(pattern):
    """The part of a pattern before its first wildcard or end anchor."""
    return re.split(r"[*$]", pattern, 1)[0]


def is_plain_prefix(pattern):
    """True when the pattern is a literal prefix, optionally ending in '*'."""
    body = pattern[:-1] if pattern.endswith("*") else pattern
    return "*" not in body and "$" not in body


def pattern_covers(a, b):
    """True if every request target matched by pattern b is matched by a."""
    if a == b:
        return True
    if not is_plain_prefix(a):
        return False
    return literal_prefix(b).startswith(literal_prefix(a))


def parse_rate(text):
    """'30/min' -> (30.0, 'm'); '2/s' -> (2.0, 's'). None when unreadable."""
    m = _RATE_RE.match(text or "")
    if not m:
        return None
    n = float(m.group(1))
    unit = "s" if m.group(2).lower().startswith("s") else "m"
    if n <= 0:
        return None
    return n, unit


def rate_per_second(rate):
    n, unit = rate
    return n if unit == "s" else n / 60.0


def rate_text(rate):
    n, unit = rate
    num = ("%d" % n) if n == int(n) else ("%g" % n)
    return "%s/%s" % (num, "s" if unit == "s" else "min")


def slug(text):
    s = re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").lower()
    return s or "rule"


class Rule:
    """One entry of the decision table: a [match:] section or a fallback."""

    def __init__(self, name, line, kind="rule"):
        self.name = name
        self.line = line
        self.kind = kind            # "rule" or "default"
        self.categories = None      # set or None (any)
        self.bots = None            # set of signature names or None (any)
        self.bot_terms = {}         # what selected the bots, for messages
        self.vstates = None         # set or None
        self.methods = None         # set or None
        self.paths = None           # list of patterns or None
        self.action = "log-only"
        self.rate = None            # (n, unit) for limit
        self.burst = 0
        self.limit_by = "client"
        self.note = ""
        self.regex = ""
        self.id = ""
        self.flags = None           # fallbacks only: set of flags or None
        self._compiled = None

    @property
    def section(self):
        return ("match:" + self.name) if self.kind == "rule" else self.name


    def compiled(self):
        if self._compiled is None:
            self._compiled = re.compile(self.regex)
        return self._compiled

    def matches(self, key):
        return self.compiled().match(key) is not None

    def describe(self):
        """A one-line description of what the entry selects."""
        parts = []
        if self.flags:
            parts.append("flag " + "/".join(sorted(self.flags)))
        if self.categories:
            parts.append("category " + " ".join(c for c in CATEGORIES if c in self.categories))
        if self.vstates:
            parts.append("verification " + " ".join(v for v in VSTATES if v in self.vstates))
        if self.bots is not None:
            names = sorted(self.bots)
            parts.append("bots " + (" ".join(names[:6]) + (" (+%d)" % (len(names) - 6) if len(names) > 6 else "")
                                    if names else "(none)"))
        if self.methods:
            parts.append("methods " + " ".join(sorted(self.methods)))
        if self.paths:
            parts.append("paths " + " ".join(self.paths))
        return ", ".join(parts) or "everything"

    def action_text(self):
        if self.action == "limit" and self.rate:
            return "%s %s burst %d%s" % (self.action, rate_text(self.rate), self.burst,
                                         " per bot" if self.limit_by == "bot" else "")
        return self.action

    def as_dict(self):
        return {"id": self.id, "name": self.name, "kind": self.kind, "line": self.line,
                "action": self.action,
                "rate": rate_text(self.rate) if self.rate else None,
                "rate_per_second": round(rate_per_second(self.rate), 6) if self.rate else None,
                "burst": self.burst if self.rate else None,
                "limit_by": self.limit_by if self.rate else None,
                "categories": sorted(self.categories) if self.categories else None,
                "verification": sorted(self.vstates) if self.vstates else None,
                "bots": sorted(self.bots) if self.bots is not None else None,
                "methods": sorted(self.methods) if self.methods else None,
                "paths": list(self.paths) if self.paths else None,
                "flags": sorted(self.flags) if self.flags else None,
                "key_regex": self.regex, "note": self.note or None}


def _alt(values):
    vals = sorted(values)
    if len(vals) == 1:
        return escape(vals[0])
    return "(?:" + "|".join(escape(v) for v in vals) + ")"


def build_regex(flags=None, categories=None, vstates=None, bots=None, methods=None, paths=None):
    seg = "[^|]*"
    parts = [
        _alt(flags) if flags else seg,
        _alt(categories) if categories else seg,
        _alt(vstates) if vstates else seg,
        (_alt(bots) if bots else "(?!)") if bots is not None else seg,
        _alt(methods) if methods else seg,
    ]
    rx = "^" + r"\|".join(parts) + r"\|"
    if paths:
        frags = [glob_regex(p) for p in paths]
        rx += frags[0] if len(frags) == 1 else "(?:" + "|".join(frags) + ")"
    # Drop trailing catch-all segments so the expressions stay short.
    tail = r"\|" + seg
    while rx.endswith(tail + r"\|"):
        rx = rx[:-len(tail + r"\|")] + r"\|"
    if rx == "^" + seg + r"\|":
        rx = "^"
    return rx


def make_key(flag, category, vstate, bot, method, target):
    return "%s|%s|%s|%s|%s|%s" % (flag or "", category, vstate, bot or "", method or "-", target or "")


def bot_class(sig, status):
    """(category, verification) for a request whose User-Agent matched sig."""
    if sig.is_library:
        return "scraper-library", "none"
    if status == SPOOFED:
        return "spoofed", "spoofed"
    user_fetch = sig.ai and sig.purpose in USER_FETCH_PURPOSES
    if status == VERIFIED:
        if not sig.ai:
            return "verified-search", "verified"
        return ("ai-user-fetch" if user_fetch else "verified-ai-crawler"), "verified"
    if user_fetch:
        return "ai-user-fetch", "unverifiable"
    return ("unverified-ai-ua" if sig.ai else "unverified-bot-ua"), "unverifiable"


def request_class(sig, status, flag):
    """(category, verification) with the same precedence as the nginx maps."""
    if flag == "spoofed":
        return "spoofed", "spoofed"
    if sig is not None and not sig.is_library:
        return bot_class(sig, status)
    if flag in ("score-deny", "score-limit"):
        return "high-score", "none"
    if sig is not None:
        return "scraper-library", "none"
    return "human", "none"


def categories_for_verified(value):
    """Categories a rule with verified=yes/no can still match."""
    if value is True:
        return {"verified-search", "verified-ai-crawler", "ai-user-fetch"}
    return set(CATEGORIES) - {"verified-search", "verified-ai-crawler"}


class Policy:
    def __init__(self, path):
        self.path = path
        self.name = ""
        self.description = ""
        self.defaults = {}
        self.content = {}
        self.rules = []
        self.fallbacks = []
        self.findings = []
        self.lines = {}
        self.text = ""
        self.signatures = []
        self.builtins = []

    @property
    def table(self):
        return self.builtins + self.rules + self.fallbacks

    @property
    def errors(self):
        return [f for f in self.findings if f.level == "error"]

    def entry(self, rid):
        for r in self.table:
            if r.id == rid:
                return r
        return None

    def evaluate(self, key):
        for r in self.table:
            if r.matches(key):
                return r
        return self.fallbacks[-1]

    @property
    def limit_above(self):
        return self.defaults["limit_above"]

    @property
    def deny_above(self):
        return self.defaults["deny_above"]

    def score_flag(self, score):
        """Flag for a behaviour score under this policy's thresholds."""
        if score is None:
            return ""
        if self.deny_above and score >= self.deny_above:
            return "score-deny"
        if self.limit_above and score >= self.limit_above:
            return "score-limit"
        return ""

    def as_dict(self):
        return {"name": self.name, "description": self.description,
                "defaults": {k: (rate_text(v) if k == "rate" else v) for k, v in self.defaults.items()},
                "content": self.content,
                "rules": [r.as_dict() for r in self.rules],
                "fallbacks": [r.as_dict() for r in self.fallbacks]}


def _scan_lines(text):
    """Line numbers of sections and keys: {(section, key or None): line}."""
    lines, section = {}, None
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip()
            lines.setdefault((section, None), n)
            continue
        if raw[:1] in " \t":
            continue  # continuation line
        m = re.match(r"^([^=:]+?)\s*[=:]", s)
        if m and section is not None:
            lines.setdefault((section, m.group(1).strip().lower()), n)
    return lines


def parse(text, path, signatures):
    """Parse policy text. Problems are collected in Policy.findings."""
    pol = Policy(path)
    pol.text = text
    pol.signatures = signatures
    pol.lines = _scan_lines(text)
    F = pol.findings

    def line(section, key=None):
        return pol.lines.get((section, key)) or pol.lines.get((section, None))

    def err(section, key, msg, level="error"):
        F.append(Finding(level, line(section, key), msg, section))

    cp = configparser.ConfigParser(interpolation=None, strict=True, default_section="__none__",
                                   inline_comment_prefixes=None)
    cp.optionxform = str.lower
    try:
        cp.read_string(text, source=path)
    except configparser.Error as e:
        lineno = getattr(e, "lineno", None)
        msg = getattr(e, "message", str(e)).splitlines()[0]
        F.append(Finding("error", lineno, msg))
        return pol

    by_name = {s.name.lower(): s for s in signatures}
    for section in cp.sections():
        kind = "match" if section.startswith("match:") else section
        if kind not in KEYS:
            err(section, None, "unknown section (expected [policy], [defaults], [content] or [match:<name>])")
            continue
        for key in cp[section]:
            if key not in KEYS[kind]:
                err(section, key, "unknown key %r" % key)

    # [policy]
    if cp.has_section("policy"):
        pol.name = cp.get("policy", "name", fallback="").strip()
        pol.description = cp.get("policy", "description", fallback="").strip()

    # [defaults]
    d = dict(DEFAULTS)
    if cp.has_section("defaults"):
        d.update({k: v.strip() for k, v in cp["defaults"].items() if k in DEFAULTS})
    defaults = {}
    for key in ("human", "verified", "unknown", "spoofed"):
        if d[key] not in ACTIONS:
            err("defaults", key, "unknown action %r (use %s)" % (d[key], ", ".join(ACTIONS)))
            d[key] = DEFAULTS[key]
        defaults[key] = d[key]
    for key in ("limit_above", "deny_above"):
        v = d[key].lower()
        if v in ("off", "no", "none", "0"):
            defaults[key] = None
            continue
        try:
            n = int(v)
            if not 1 <= n <= 100:
                raise ValueError
            defaults[key] = n
        except ValueError:
            err("defaults", key, "%s must be a score between 1 and 100, or off" % key)
            defaults[key] = int(DEFAULTS[key])
    if defaults["limit_above"] and defaults["deny_above"] and defaults["limit_above"] >= defaults["deny_above"]:
        err("defaults", "limit_above", "limit_above (%d) must be lower than deny_above (%d)"
            % (defaults["limit_above"], defaults["deny_above"]))
    rate = parse_rate(d["rate"])
    if rate is None:
        err("defaults", "rate", "cannot read rate %r (use N/s or N/min)" % d["rate"])
        rate = parse_rate(DEFAULTS["rate"])
    defaults["rate"] = rate
    try:
        defaults["burst"] = int(d["burst"])
        if defaults["burst"] < 0:
            raise ValueError
    except ValueError:
        err("defaults", "burst", "burst must be a whole number >= 0")
        defaults["burst"] = int(DEFAULTS["burst"])
    if d["limit_by"] not in ("client", "bot"):
        err("defaults", "limit_by", "limit_by must be client or bot")
        d["limit_by"] = "client"
    defaults["limit_by"] = d["limit_by"]
    pol.defaults = defaults

    # [content]
    content = {"training": None, "search": None, "ai_input": None, "signals": [],
               "http_header": False, "ai_txt": True, "llms_txt": False,
               "site_name": "", "site_summary": ""}
    if cp.has_section("content"):
        c = cp["content"]
        for key in ("training", "search", "ai_input"):
            if key in c and c[key].strip():
                v = _yesno(c[key])
                if v is None:
                    err("content", key, "%s must be yes or no" % key)
                content[key] = v
        for key in ("http_header", "ai_txt", "llms_txt"):
            if key in c:
                v = _yesno(c[key])
                if v is None:
                    err("content", key, "%s must be yes or no" % key)
                else:
                    content[key] = v
        sig_fmts = [s.lower() for s in _split(c.get("signals", ""))]
        for s in sig_fmts:
            if s not in SIGNAL_FORMATS:
                err("content", "signals", "unknown signal format %r (use %s)" % (s, ", ".join(SIGNAL_FORMATS)))
        content["signals"] = [s for s in SIGNAL_FORMATS if s in sig_fmts]
        content["site_name"] = c.get("site_name", "").strip()
        content["site_summary"] = " ".join(c.get("site_summary", "").split())
    pol.content = content

    # [match:<name>] rules, in file order
    used_ids = set()
    for index, section in enumerate(s for s in cp.sections() if s.startswith("match:")):
        name = section[len("match:"):].strip()
        r = Rule(name, line(section))
        if not _NAME_RE.match(name):
            err(section, None, "rule names use letters, digits, '-', '_' and '.'")
        s = cp[section]
        if "category" in s:
            cats = set(_split(s["category"]))
            for c in sorted(cats - set(CATEGORIES)):
                err(section, "category", "unknown category %r (use %s)" % (c, ", ".join(CATEGORIES)))
            r.categories = cats & set(CATEGORIES) or None
        bots = None
        if "bot" in s:
            names = set()
            for b in _split(s["bot"]):
                sig = by_name.get(b.lower())
                if sig is None:
                    err(section, "bot", "unknown bot %r (see 'agentwall signatures')" % b)
                else:
                    names.add(sig.name)
            bots = names
            r.bot_terms["bot"] = s["bot"].strip()
        if "operator" in s:
            ops = {o.strip().lower() for o in re.split(r",", s["operator"]) if o.strip()}
            known = {sig.operator.lower() for sig in signatures}
            for o in sorted(ops - known):
                err(section, "operator", "unknown operator %r" % o)
            names = {sig.name for sig in signatures if sig.operator.lower() in ops}
            bots = names if bots is None else bots & names
            r.bot_terms["operator"] = s["operator"].strip()
        if "purpose" in s:
            purposes = set(_split(s["purpose"]))
            for p in sorted(purposes - set(PURPOSES)):
                err(section, "purpose", "unknown purpose %r (use %s)" % (p, ", ".join(PURPOSES)))
            names = {sig.name for sig in signatures if sig.purpose in purposes}
            bots = names if bots is None else bots & names
            r.bot_terms["purpose"] = s["purpose"].strip()
        r.bots = bots
        if "verified" in s:
            v = _yesno(s["verified"])
            if v is None:
                err(section, "verified", "verified must be yes or no")
            else:
                r.vstates = {"verified"} if v else {"unverifiable", "spoofed", "none"}
        if "methods" in s:
            ms = {m.upper() for m in _split(s["methods"])}
            for m in sorted(ms - set(METHODS)):
                err(section, "methods", "unknown method %r" % m, level="warning")
            r.methods = ms or None
        if "paths" in s:
            paths = _split(s["paths"])
            for p in paths:
                if not p.startswith("/"):
                    err(section, "paths", "path pattern %r must start with '/'" % p)
                elif "$" in p[:-1]:
                    err(section, "paths", "'$' is only allowed at the end of %r" % p)
                elif "|" in p:
                    err(section, "paths", "'|' is not allowed in path patterns (%r)" % p)
            r.paths = paths or None
        action = s.get("action", "").strip()
        if not action:
            err(section, "action", "action is required (%s)" % ", ".join(ACTIONS))
            action = "log-only"
        elif action not in ACTIONS:
            err(section, "action", "unknown action %r (use %s)" % (action, ", ".join(ACTIONS)))
            action = "log-only"
        r.action = action
        if action == "limit":
            r.rate = defaults["rate"]
            r.burst = defaults["burst"]
            r.limit_by = defaults["limit_by"]
            if "rate" in s:
                rt = parse_rate(s["rate"])
                if rt is None:
                    err(section, "rate", "cannot read rate %r (use N/s or N/min)" % s["rate"])
                else:
                    r.rate = rt
            if "burst" in s:
                try:
                    r.burst = int(s["burst"])
                    if r.burst < 0:
                        raise ValueError
                except ValueError:
                    err(section, "burst", "burst must be a whole number >= 0")
            if "limit_by" in s:
                if s["limit_by"].strip() not in ("client", "bot"):
                    err(section, "limit_by", "limit_by must be client or bot")
                else:
                    r.limit_by = s["limit_by"].strip()
        else:
            for key in ("rate", "burst", "limit_by"):
                if key in s:
                    why = ("the tarpit caps its own cost ([maze] in the traps config)" if action == "tarpit"
                           else "it is only used with action = limit")
                    err(section, key, "%s ignored: %s" % (key, why), level="warning")
        r.note = " ".join(s.get("note", "").split())
        rid = "r%d_%s" % (index + 1, slug(name))
        while rid in used_ids:
            rid += "_"
        used_ids.add(rid)
        r.id = rid
        r.regex = build_regex(None, r.categories, r.vstates, r.bots, r.methods, r.paths)
        pol.rules.append(r)

    pol.fallbacks = _fallbacks(pol)
    pol.builtins = [_builtin()]
    return pol


PUBLIC_FILES = ("/robots.txt", "/ai.txt", "/llms.txt")


def _builtin():
    """robots.txt and friends stay readable for everyone, so a denied bot can learn why."""
    r = Rule("builtin.public-files", None, kind="builtin")
    r.id = "b_public_files"
    r.action = "allow"
    r.methods = {"GET", "HEAD"}
    r.paths = [p + "$" for p in PUBLIC_FILES]
    r.regex = build_regex(methods=r.methods, paths=r.paths)
    return r


def _fallbacks(pol):
    d = pol.defaults
    out = []

    def add(rid, name, action, key, **sel):
        r = Rule(name, pol.lines.get(("defaults", key)) or pol.lines.get(("defaults", None)), kind="default")
        r.id = rid
        r.action = action
        r.flags = sel.get("flags")
        r.categories = sel.get("categories")
        r.vstates = sel.get("vstates")
        if action == "limit":
            r.rate, r.burst, r.limit_by = d["rate"], d["burst"], d["limit_by"]
        r.regex = build_regex(r.flags, r.categories, r.vstates)
        out.append(r)

    add("d_spoofed", "defaults.spoofed", d["spoofed"], "spoofed", categories={"spoofed"})
    if d["deny_above"]:
        add("d_score_deny", "defaults.deny_above", "deny", "deny_above", flags={"score-deny"})
    if d["limit_above"]:
        add("d_score_limit", "defaults.limit_above", "limit", "limit_above",
            flags={"score-limit", "score-deny"} if not d["deny_above"] else {"score-limit"})
    add("d_verified", "defaults.verified", d["verified"], "verified", vstates={"verified"})
    add("d_human", "defaults.human", d["human"], "human", categories={"human"})
    add("d_unknown", "defaults.unknown", d["unknown"], "unknown")
    return out


def load(path, signatures):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    pol = parse(text, path, signatures)
    if pol.errors:
        raise PolicyError("%s has errors:\n  %s\nrun 'agentwall policy check %s' for details"
                          % (path, "\n  ".join(e.format(os.path.basename(path)) for e in pol.errors[:10]),
                             path))
    return pol


# --- Lint ---------------------------------------------------------------

def _covers_set(a, b):
    """a and b are sets or None (None = anything). True if a includes b."""
    if a is None:
        return True
    if b is None:
        return False
    return b <= a


def _effective_categories(r):
    cats = set(r.categories) if r.categories else set(CATEGORIES)
    if r.vstates == {"verified"}:
        cats &= categories_for_verified(True)
    elif r.vstates:
        cats &= categories_for_verified(False)
    if r.bots is not None:
        cats -= {"human", "high-score"}
    return cats


def _paths_cover(a, b):
    if a is None:
        return True
    if b is None:
        return False
    return all(any(pattern_covers(pa, pb) for pa in a) for pb in b)


def shadows(a, b):
    """True if rule a (earlier) matches every request rule b matches."""
    return (_covers_set(a.categories, b.categories) or
            (a.categories is not None and _effective_categories(b) <= a.categories)) and \
        _covers_set(a.vstates, b.vstates) and _covers_set(a.bots, b.bots) and \
        _covers_set(a.methods, b.methods) and _paths_cover(a.paths, b.paths)


def _broad(r):
    """No path restriction, or a pattern that covers the whole site."""
    return r.paths is None or any(is_plain_prefix(p) and literal_prefix(p) == "/" for p in r.paths)


def lint(pol):
    """Return findings (parse findings plus policy checks), sorted by line."""
    out = list(pol.findings)
    if pol.errors:
        return sorted(out, key=lambda f: (f.line or 0))
    sigs = {s.name: s for s in pol.signatures}
    search_bots = {s.name for s in pol.signatures if not s.ai and s.purpose == "search" and s.verify}
    d = pol.defaults

    def add(level, r, msg):
        out.append(Finding(level, r.line, msg, r.section))

    for i, r in enumerate(pol.rules):
        cats = _effective_categories(r)
        if not cats:
            add("warning", r, "never matches: the categories exclude each other with verified=%s"
                % ("yes" if r.vstates == {"verified"} else "no"))
            continue
        if r.bots is not None and not r.bots:
            add("warning", r, "never matches: no known bot fits %s"
                % ", ".join("%s=%s" % kv for kv in sorted(r.bot_terms.items())))
            continue
        if r.bots is not None:
            only_tokens = [b for b in r.bots if b in sigs and (sigs[b].regex is None or sigs[b].forged)]
            if only_tokens and len(only_tokens) == len(r.bots):
                add("note", r, "%s only exist as robots.txt tokens: this rule shapes robots.txt; a request "
                    "that carries one is forged and counts as spoofed" % ", ".join(sorted(only_tokens)))
        for prev in pol.rules[:i]:
            if shadows(prev, r):
                add("warning", r, "unreachable: [match:%s] (line %s) already matches everything this rule "
                    "matches" % (prev.name, prev.line))
                break
        hits_search = ("verified-search" in cats and (r.vstates is None or "verified" in r.vstates) and
                       (r.bots is None or r.bots & search_bots))
        if hits_search and _broad(r) and (r.methods is None or "GET" in r.methods):
            if r.action in BLOCKING:
                add("warning", r, "%s applies to verified search engines on the whole site; "
                    "pages will drop out of search results" % r.action)
            elif r.action == "limit":
                add("note", r, "rate-limits verified search engines; check crawl stats after enabling")
        hits_humans = "human" in cats and r.bots is None
        if hits_humans:
            if r.action in BLOCKING:
                add("warning", r, "%s also applies to human visitors%s" % (
                    r.action, " on every page" if _broad(r) else " on " + " ".join(r.paths)))
            elif r.action == "limit" and _broad(r):
                add("note", r, "rate-limits human visitors site-wide; run 'policy simulate' to check "
                    "the false positives")
        if r.action in ("challenge", "tarpit"):
            add("note", r, "%s needs the trap server: build with 'policy build --traps CONFIG', "
                "otherwise nginx, Apache and Traefik answer 429" % r.action)
        if pol.content.get("training") is False and r.action in ("allow", "log-only", "limit") and \
                "verified-ai-crawler" in cats and _broad(r):
            trainers = {s.name for s in pol.signatures if s.purpose == "training" and s.ai}
            if r.bots is None or r.bots & trainers:
                add("note", r, "[content] says training = no, but this rule lets training crawlers "
                    "fetch pages; robots.txt will still ask them not to train")

    blocks_spoofed = any(r.action in BLOCKING and (r.categories is None or "spoofed" in r.categories)
                         and r.bots is None and r.vstates in (None, {"unverifiable", "spoofed", "none"})
                         and _broad(r) for r in pol.rules)
    if d["spoofed"] not in BLOCKING and not blocks_spoofed:
        out.append(Finding("warning", pol.lines.get(("defaults", "spoofed")) or pol.lines.get(("defaults", None)),
                           "spoofed bots are not blocked (defaults.spoofed = %s and no rule denies them)"
                           % d["spoofed"], "defaults"))
    if d["human"] not in ("allow", "log-only"):
        out.append(Finding("warning", pol.lines.get(("defaults", "human")), "defaults.human = %s applies to "
                           "every visitor no rule matched" % d["human"], "defaults"))
    search_allowed = any(r.action in ("allow", "log-only") and r.bots is None and _broad(r) and
                         r.vstates in (None, {"verified"}) and
                         (r.categories is None or "verified-search" in r.categories) for r in pol.rules)
    if d["verified"] in BLOCKING and not search_allowed:
        out.append(Finding("warning", pol.lines.get(("defaults", "verified")), "defaults.verified = %s blocks "
                           "verified search engines that no rule allows" % d["verified"], "defaults"))
    if not pol.rules:
        out.append(Finding("note", None, "no [match:] rules: only the defaults apply"))
    return sorted(out, key=lambda f: (f.line or 0, Finding.LEVELS.index(f.level)))
