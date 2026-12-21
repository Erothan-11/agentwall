# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The manifest: what a known-good backup held, signed with a key kept elsewhere.

Schema agentwall-backup-manifest/1, JSON (gzip when the name ends in .gz):

  sources[]   label, kind, size, sha256 of the archive, strip, complete,
              entries {path: [type, size, mode, mtime, sha256, link]},
              hits {path: [pattern names]}, magic {path: format}
  databases[] label, file, series, dialect, dumped, tables {name: [rows, bytes]}
  admins[]    platform, site, role, created, key/login/email/domain as HMACs
  schedules[] system tasks (kind, file, user, when, command with secrets masked, id)
  wp_cron[]   site, hook, schedule, args (a hash), id

No clear username, email or password hash is ever written. The signature
is HMAC-SHA256(key, "agentwall-backup-manifest\\0" + canonical JSON of
everything else), with the per-install key from secret_file. Whoever can
rewrite the backups but cannot read that key cannot forge a manifest that
verifies; keep the key on the machine that runs 'verify', not next to the
backups.
"""

import gzip
import hashlib
import hmac
import json
import os
import re
import tempfile

SCHEMA = "agentwall-backup-manifest/1"
DATE_RE = re.compile(r"(?<!\d)(?:\d{4}[-_.]?\d{2}[-_.]?\d{2})"
                     r"(?:[T_.-]?\d{2}[:_.-]?\d{2}(?:[:_.-]?\d{2})?)?(?:Z|[+-]\d{4})?(?!\d)"
                     r"|(?<!\d)\d{10}(?!\d)")


def series(name):
    """A backup name without its date or timestamp: site-2026-12-21.tar.gz -> site.tar.gz."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    s = DATE_RE.sub("", base)
    s = re.sub(r"[-_.]{2,}", lambda m: m.group(0)[-1], s)
    s = re.sub(r"^[-_.]+|[-_]+(?=\.)", "", s)
    return s or base


def canonical(doc):
    body = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def key_id(key):
    return hashlib.sha256(b"agentwall-backup-key\0" + key).hexdigest()[:12]


def sign(doc, key, domain=b"agentwall-backup-manifest"):
    """Add an HMAC signature; domain separates the kinds of signed documents (mcp-audit locks use their own)."""
    mac = hmac.new(key, domain + b"\0" + canonical(doc), hashlib.sha256).hexdigest()
    doc["signature"] = {"alg": "hmac-sha256", "key_id": key_id(key), "value": mac}
    return doc


def check(doc, key, domain=b"agentwall-backup-manifest"):
    """'valid', 'invalid', 'unsigned', 'other-key' (signed with another key) or 'no-key'."""
    sig = doc.get("signature")
    if not sig:
        return "unsigned"
    if key is None:
        return "no-key"
    if sig.get("key_id") != key_id(key):
        return "other-key"
    mac = hmac.new(key, domain + b"\0" + canonical(doc), hashlib.sha256).hexdigest()
    return "valid" if hmac.compare_digest(mac, str(sig.get("value", ""))) else "invalid"


def digest(doc):
    return hashlib.sha256(canonical(doc)).hexdigest()


def save(path, doc):
    """Atomic write, mode 600; gzip when the name ends in .gz."""
    path = os.path.expanduser(path)
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    data = json.dumps(doc, sort_keys=True, indent=None, separators=(",", ":")).encode("ascii") + b"\n"
    if path.endswith(".gz"):
        data = gzip.compress(data, mtime=0)
    fd, tmp = tempfile.mkstemp(prefix=".manifest-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load(path):
    path = os.path.expanduser(path)
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError as e:
        raise ValueError("%s is not a manifest: %s" % (path, e))
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise ValueError("%s is not an agentwall backup manifest (schema %s)" % (
            path, doc.get("schema") if isinstance(doc, dict) else "?"))
    return doc
