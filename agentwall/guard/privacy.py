# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pseudonymous identifiers for guard.

guard never keeps a username, an email address, a coupon code or a session
cookie. Each one is replaced, as early as possible, by a keyed HMAC-SHA256
of its normalised form:

    hmac(secret, purpose + "\\0" + normalised value)[:24 hex]

The secret is per install (a file of 32 random bytes in hex, mode 600) and
is shared with the WordPress bridge, which computes the same values in PHP
(includes/class-awg-events.php). Without the secret a value cannot be
checked against a list of known emails; with it, the operator can still
find one account ('agentwall guard hash --account alice@example.com').
That is pseudonymisation, not anonymisation: under the GDPR the values are
still personal data, which is why retention is short (docs/guard.md).

Normalisation is deliberately simple so that PHP and Python agree: trim
whitespace and lower-case. The 'mailbox' purpose also drops a +tag and, for
gmail.com and googlemail.com, the dots of the local part, so that
alice+1@example.com and alice+2@example.com count as one mailbox.
"""

import hashlib
import hmac
import ipaddress

HASH_HEX = 24
PURPOSES = ("account", "domain", "mailbox", "session", "device", "coupon", "network", "pm", "order")
DOTLESS = ("gmail.com", "googlemail.com")


def normalise(value):
    return str(value or "").strip().lower()


def email_parts(value):
    """(local, domain) of an email address, or (value, '') when it has no '@'."""
    v = normalise(value)
    if "@" not in v:
        return v, ""
    local, _, domain = v.rpartition("@")
    return local, domain


def canonical_mailbox(value):
    local, domain = email_parts(value)
    if not domain:
        return local
    local = local.split("+", 1)[0]
    if domain in DOTLESS:
        local = local.replace(".", "")
        domain = "gmail.com"
    return "%s@%s" % (local, domain)


def network_of(ip_s):
    """The /24 (IPv4) or /48 (IPv6) of an address as text, or ''."""
    try:
        ip = ipaddress.ip_address(ip_s)
    except ValueError:
        return ""
    plen = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network("%s/%d" % (ip, plen), strict=False))


class Hasher:
    def __init__(self, secret):
        if not secret or len(secret) < 16:
            raise ValueError("guard needs a secret of at least 16 bytes")
        self.key = bytes(secret)

    def h(self, purpose, value):
        """The pseudonym of value for one purpose, '' for an empty value."""
        if purpose not in PURPOSES:
            raise ValueError("unknown hash purpose %r" % purpose)
        v = normalise(value)
        if not v:
            return ""
        if purpose == "mailbox":
            v = canonical_mailbox(v)
        msg = (purpose + "\0" + v).encode("utf-8")
        return hmac.new(self.key, msg, hashlib.sha256).hexdigest()[:HASH_HEX]

    def account(self, value):
        return self.h("account", value)

    def domain(self, value):
        return self.h("domain", value)

    def fingerprint(self):
        """A short, non-reversible tag of the secret, to check that bridge and scorer share it."""
        return hashlib.sha256(b"agentwall-guard-secret\0" + self.key).hexdigest()[:12]


def is_hash(value):
    v = str(value or "")
    return len(v) == HASH_HEX and all(c in "0123456789abcdef" for c in v)
