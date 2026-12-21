# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The lock file: SHA-256 pins of every tool a server offered when it was reviewed.

Schema agentwall-mcp-lock/1, JSON:

  servers {NAME: {kind, source, tools {TOOL: {sha256, description, schema}},
                  packages {registryType:identifier or remote:url: sha256}}}

A tool's sha256 covers its name, description and inputSchema (canonical
JSON); the description and schema hashes say which part changed. A server
that silently changes a description after it was approved (a "rug pull")
shows up on the next 'verify'. With a key the lock carries an HMAC-SHA256
signature made with the helper of 'backup' (agentwall/backup/manifest.py),
under its own domain, so a backup manifest key cannot sign a lock by
accident and the other way round.
"""

import json
import os
import tempfile

from ..backup import manifest as mf
from ..events import iso
from . import tools as toolmod
from .finding import make, visible

SCHEMA = "agentwall-mcp-lock/1"
DOMAIN = b"agentwall-mcp-lock"


def build(manifests, previous=None, notes=None):
    servers = {}
    for m in manifests:
        if m.error:
            continue
        if m.server in servers and notes is not None:
            notes.append("server %s appears in more than one manifest; %s wins" % (m.server, m.source))
        entry = {"kind": m.kind, "source": os.path.basename(m.source), "tools": {}, "packages": {}}
        for t in m.tools:
            entry["tools"][t["name"]] = toolmod.tool_pin(t)
        if m.kind == "server.json":
            entry["packages"] = toolmod.package_pins(m.meta)
        servers[m.server] = entry
    prev = previous or {}
    return {"schema": SCHEMA, "created": prev.get("created") or iso(), "updated": iso(), "servers": servers}


def merge(previous, doc, servers):
    """previous with only the named servers replaced by doc's (pin --server)."""
    out = dict(previous)
    out["servers"] = dict(previous.get("servers", {}))
    for s in servers:
        if s in doc["servers"]:
            out["servers"][s] = doc["servers"][s]
    out["updated"] = doc["updated"]
    out.pop("signature", None)
    return out


def save(path, doc, key=None):
    doc = dict(doc)
    doc.pop("signature", None)
    if key is not None:
        mf.sign(doc, key, DOMAIN)
    path = os.path.expanduser(path)
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".mcp-lock-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
            json.dump(doc, f, indent=2, sort_keys=True, ensure_ascii=True)   # reviewable in a diff
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return doc


def load(path):
    with open(os.path.expanduser(path), encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise ValueError("%s is not an agentwall mcp-audit lock" % path)
    return doc


def check_signature(doc, key, path, sigs):
    """([findings], note). Raises ValueError when the lock cannot be checked with the key given."""
    status = mf.check(doc, key, DOMAIN)
    if status == "valid":
        return [], "lock signature valid (key %s)" % mf.key_id(key)
    if status == "unsigned":
        return [], "the lock is not signed" + ("; 'pin --key-file' signs it" if key is None else "")
    if status == "no-key":
        raise ValueError("%s is signed (key %s): pass --key-file to check it" % (
            path, (doc.get("signature") or {}).get("key_id")))
    if status == "other-key":
        raise ValueError("%s was signed with key %s, the key given is %s" % (
            path, (doc.get("signature") or {}).get("key_id"), mf.key_id(key)))
    return [make(sigs, "lock-tampered", "the signature of %s does not match its content: it was edited after "
                                        "'pin', or the pins cannot be trusted" % path, file=path)], \
        "lock signature INVALID"


def compare(doc, manifests, sigs, partial=False):
    """Findings for tools and packages that differ from the lock."""
    out = []
    locked = doc.get("servers", {})
    seen = set()
    for m in manifests:
        if m.error:
            continue
        seen.add(m.server)
        loc = dict(file=m.source, server=m.server)
        old = locked.get(m.server)
        if old is None:
            out.append(make(sigs, "server-unpinned", "server %s (%d tools) has no entry in the lock; review it and "
                                                     "run 'mcp-audit pin'" % (m.server, len(m.tools)), **loc))
            continue
        now = {t["name"]: toolmod.tool_pin(t) for t in m.tools}
        was = old.get("tools", {})
        for name in sorted(set(now) - set(was)):
            out.append(make(sigs, "tool-added", "new tool %s" % visible(name, 80), tool=name, where="tools",
                            sha256=now[name]["sha256"][:16], **loc))
        for name in sorted(set(was) - set(now)):
            out.append(make(sigs, "tool-removed", "tool %s is gone" % visible(name, 80), tool=name, where="tools",
                            **loc))
        for name in sorted(set(now) & set(was)):
            a, b = was[name], now[name]
            if a.get("sha256") == b["sha256"]:
                continue
            parts = []
            if a.get("description") != b["description"]:
                parts.append("description")
            if a.get("schema") != b["schema"]:
                parts.append("input schema")
            out.append(make(sigs, "tool-changed", "tool %s changed since it was pinned: %s" % (
                visible(name, 80), " and ".join(parts) or "content"), tool=name, where="tools",
                changed=parts, old=a.get("sha256", "")[:16], new=b["sha256"][:16], **loc))
        if m.kind == "server.json":
            pn, po = toolmod.package_pins(m.meta), old.get("packages", {})
            for k in sorted(set(pn) | set(po)):
                if pn.get(k) != po.get(k):
                    what = "added" if k not in po else ("removed" if k not in pn else "changed")
                    out.append(make(sigs, "package-changed", "%s %s since it was pinned" % (k, what),
                                    where="packages", package=k, **loc))
    if not partial:
        for s in sorted(set(locked) - seen):
            out.append(make(sigs, "server-missing", "pinned server %s is not in the manifests given" % s, server=s))
    return out
