# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bot signatures loaded from signatures/bots.ini."""

import configparser
import os
import re

PURPOSES = ("training", "search", "user-action", "ai-assistant-fetch",
            "scraper-library", "unknown")
VERIFY_METHODS = ("ranges", "rdns")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "signatures")
DEFAULT_SIGNATURES = os.path.join(DATA_DIR, "bots.ini")


class SignatureError(ValueError):
    pass


class Signature:
    def __init__(self, name, operator, product, purpose, ai, ua_regex, verify,
                 ranges, rdns, docs, robots_token=False, tokens=None, generic=False, forged=False):
        self.name = name
        self.operator = operator
        self.product = product
        self.purpose = purpose
        self.ai = ai
        self.ua_regex = ua_regex
        self.regex = re.compile(ua_regex, re.IGNORECASE) if ua_regex else None
        self.verify = verify          # tuple of methods, empty for none
        self.ranges = ranges          # list of URLs
        self.rdns = rdns              # list of hostname suffixes
        self.docs = docs
        self.robots_token = robots_token
        self.tokens = tokens or [name]  # robots.txt product tokens
        self.generic = generic          # catch-all: no product token, never a robots.txt group
        self.forged = forged            # robots.txt token only: any User-Agent carrying it is forged

    @property
    def is_library(self):
        return self.purpose == "scraper-library"

    def as_dict(self):
        return {"name": self.name, "operator": self.operator, "product": self.product,
                "purpose": self.purpose, "ai": self.ai, "verify": list(self.verify),
                "ranges": self.ranges, "rdns": self.rdns, "docs": self.docs,
                "robots_token": self.robots_token, "tokens": self.tokens, "generic": self.generic,
                "forged": self.forged}

    def __repr__(self):
        return "Signature(%s)" % self.name


def _list(value):
    return [v.strip() for v in re.split(r"[\s,]+", value or "") if v.strip()]


def _bool(value, default=False):
    if value is None or value == "":
        return default
    v = value.strip().lower()
    if v in ("yes", "true", "1", "on"):
        return True
    if v in ("no", "false", "0", "off"):
        return False
    raise SignatureError("not a yes/no value: %r" % value)


def load(path=None):
    """Read a signature file and return a list of Signature in file order."""
    path = path or DEFAULT_SIGNATURES
    cp = configparser.ConfigParser(interpolation=None, default_section="__defaults__")
    cp.optionxform = str.lower
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    sigs = []
    for name in cp.sections():
        s = cp[name]
        where = "%s [%s]" % (os.path.basename(path), name)
        purpose = s.get("purpose", "unknown").strip()
        if purpose not in PURPOSES:
            raise SignatureError("%s: unknown purpose %r" % (where, purpose))
        robots_token = _bool(s.get("robots_token"))
        ua_regex = s.get("ua_regex", "").strip()
        if not ua_regex and not robots_token:
            raise SignatureError("%s: ua_regex is required" % where)
        # A name that only exists as a robots.txt token is never sent by the
        # operator: a User-Agent that carries it was written by someone else.
        forged = robots_token and not ua_regex
        if forged:
            ua_regex = r"\b%s\b" % re.escape(name)
        verify = tuple(m for m in _list(s.get("verify", "none")) if m != "none")
        for m in verify:
            if m not in VERIFY_METHODS:
                raise SignatureError("%s: unknown verify method %r" % (where, m))
        ranges = _list(s.get("ranges"))
        rdns = [x.lower().lstrip(".") for x in _list(s.get("rdns"))]
        if "ranges" in verify and not ranges:
            raise SignatureError("%s: verify = ranges needs a ranges URL" % where)
        if "rdns" in verify and not rdns:
            raise SignatureError("%s: verify = rdns needs rdns suffixes" % where)
        try:
            sig = Signature(name, s.get("operator", name).strip(), s.get("product", name).strip(),
                            purpose, _bool(s.get("ai"), purpose != "scraper-library"),
                            ua_regex, verify, ranges, rdns, s.get("docs", "").strip(),
                            robots_token, _list(s.get("robots_tokens")) or None,
                            _bool(s.get("generic")), forged)
        except re.error as e:
            raise SignatureError("%s: bad ua_regex: %s" % (where, e))
        sigs.append(sig)
    return sigs


class Matcher:
    """Match User-Agent strings to signatures, first match wins."""

    def __init__(self, signatures):
        self.signatures = [s for s in signatures if s.regex is not None]
        self._cache = {}

    def match(self, ua):
        if ua in self._cache:
            return self._cache[ua]
        found = None
        if ua:
            for sig in self.signatures:
                if sig.regex.search(ua):
                    found = sig
                    break
        if len(self._cache) < 200000:
            self._cache[ua] = found
        return found
