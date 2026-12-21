# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Version comparison and affected-range matching for WordPress components.

Versions are compared the way plugin authors write them, close to PHP's
version_compare: numeric parts compared as numbers, missing parts count as 0
(1.2 == 1.2.0 == 1.2.0.0), and a pre-release is lower than its release:

    1.2.0-dev < 1.2.0-alpha < 1.2.0-beta2 < 1.2.0-RC1 < 1.2.0 < 1.2.0-p1 < 1.2.1

'v' prefixes and build metadata after '+' are ignored. A version that cannot
be read gives None, and a range check on None gives None (unknown), never
True or False: the caller decides what an unknown version means.

Ranges are written in any of these forms (feed data or vpatch-rules.ini):

    *                      every version
    <= 1.4.2   < 2.0       upper bound
    >= 1.0, < 1.5          both bounds, comma separated
    1.0 - 1.4.2            inclusive range ('* - 1.4.2' has no lower bound)
    = 1.3.0  or  1.3.0     exactly one version
"""

import re

_PRE = {"dev": -4, "a": -3, "alpha": -3, "b": -2, "beta": -2, "rc": -1, "pre": -1, "preview": -1}
_POST = {"p": 1, "pl": 1, "patch": 1, "post": 1}
_TOKEN = re.compile(r"\d+|[a-z]+")


def parse(text):
    """A comparable tuple for a version string, or None."""
    if text is None:
        return None
    s = str(text).strip().lower()
    if not s or s in ("*", "-", "unknown", "n/a", "none", "trunk"):
        return None
    s = s.split("+", 1)[0]
    if s.startswith("v") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    if not s[:1].isdigit():
        return None
    nums, tail = [], []
    toks = _TOKEN.findall(s)
    i = 0
    while i < len(toks) and toks[i].isdigit():
        nums.append(int(toks[i]))
        i += 1
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    for t in toks[i:]:
        if t.isdigit():
            tail.append((0, int(t)))
        elif t in _PRE:
            tail.append((_PRE[t], 0))
        elif t in _POST:
            tail.append((_POST[t], 0))
        else:
            tail.append((-5, 0))      # unknown words sort below dev
    # Release marker between the numbers and the qualifiers: a release (no
    # qualifier) compares higher than any pre-release of the same numbers.
    return (tuple(nums), tuple(tail) if tail else ((0, 0),))


def compare(a, b):
    """-1, 0 or 1; None if either side cannot be read."""
    pa, pb = parse(a) if not isinstance(a, tuple) else a, parse(b) if not isinstance(b, tuple) else b
    if pa is None or pb is None:
        return None
    na, nb = list(pa[0]), list(pb[0])
    n = max(len(na), len(nb))
    na += [0] * (n - len(na))
    nb += [0] * (n - len(nb))
    if na != nb:
        return -1 if na < nb else 1
    ta, tb = list(pa[1]), list(pb[1])
    n = max(len(ta), len(tb))
    ta += [(0, 0)] * (n - len(ta))
    tb += [(0, 0)] * (n - len(tb))
    if ta == tb:
        return 0
    return -1 if ta < tb else 1


class Range:
    """from_v .. to_v; None for an open end."""

    def __init__(self, from_v=None, from_inclusive=True, to_v=None, to_inclusive=True):
        self.from_v = None if from_v in (None, "", "*") else str(from_v).strip()
        self.to_v = None if to_v in (None, "", "*") else str(to_v).strip()
        self.from_inclusive = bool(from_inclusive)
        self.to_inclusive = bool(to_inclusive)
        for v in (self.from_v, self.to_v):
            if v is not None and parse(v) is None:
                raise ValueError("cannot read version %r in a range" % v)

    def contains(self, version):
        """True, False, or None when the version cannot be read."""
        if parse(version) is None:
            return None
        if self.from_v is not None:
            c = compare(version, self.from_v)
            if c < 0 or (c == 0 and not self.from_inclusive):
                return False
        if self.to_v is not None:
            c = compare(version, self.to_v)
            if c > 0 or (c == 0 and not self.to_inclusive):
                return False
        return True

    def __str__(self):
        if self.from_v is None and self.to_v is None:
            return "*"
        if self.from_v is None:
            return "%s %s" % ("<=" if self.to_inclusive else "<", self.to_v)
        if self.to_v is None:
            return "%s %s" % (">=" if self.from_inclusive else ">", self.from_v)
        if self.from_v == self.to_v and self.from_inclusive and self.to_inclusive:
            return "= %s" % self.from_v
        if self.from_inclusive and self.to_inclusive:
            return "%s - %s" % (self.from_v, self.to_v)
        return "%s %s, %s %s" % (">=" if self.from_inclusive else ">", self.from_v,
                                 "<=" if self.to_inclusive else "<", self.to_v)

    __repr__ = __str__


_BOUND = re.compile(r"^(<=|>=|<|>|=|==)?\s*(\S+)$")


def parse_range(text):
    """A Range from one of the textual forms in the module docstring."""
    s = (text or "").strip()
    if s in ("", "*"):
        return Range()
    if " - " in s:
        lo, hi = [x.strip() for x in s.split(" - ", 1)]
        return Range(lo, True, hi, True)
    r = Range()
    for part in [p.strip() for p in s.split(",") if p.strip()]:
        m = _BOUND.match(part)
        if not m:
            raise ValueError("cannot read version range %r" % text)
        op, v = m.group(1) or "=", m.group(2)
        if parse(v) is None:
            raise ValueError("cannot read version %r in range %r" % (v, text))
        if op in ("<", "<="):
            r.to_v, r.to_inclusive = v, op == "<="
        elif op in (">", ">="):
            r.from_v, r.from_inclusive = v, op == ">="
        else:
            r.from_v = r.to_v = v
            r.from_inclusive = r.to_inclusive = True
    return r


def parse_ranges(text):
    """Several ranges separated by '|' or ';' (any of them matches)."""
    parts = [p for p in re.split(r"[|;]", text or "") if p.strip()]
    return [parse_range(p) for p in parts] or [Range()]


def affected(version, ranges):
    """True if the version is in any range, False if in none, None if unknown."""
    if parse(version) is None:
        return None
    return any(r.contains(version) for r in ranges)


def lowest_fix(installed, fixed_versions):
    """The lowest fixed version above the installed one (or the lowest at all if unknown)."""
    good = [v for v in fixed_versions or [] if parse(v) is not None]
    if not good:
        return None
    if parse(installed) is not None:
        above = [v for v in good if compare(v, installed) > 0]
        good = above or good
    best = good[0]
    for v in good[1:]:
        if compare(v, best) < 0:
            best = v
    return best
