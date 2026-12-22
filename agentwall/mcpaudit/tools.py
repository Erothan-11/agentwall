# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exported tool lists: loading, hashing and the text checks.

mcp-audit never starts a server to ask for its tools. You export them
yourself (docs/mcp-audit.md shows how) and pass the files:

  - a tools/list response: {"jsonrpc": "2.0", "id": 1, "result": {"tools": [...]}}
  - its result alone ({"tools": [...]}) or a bare list of tools
  - {"server": NAME, "tools": [...]} or {"servers": {NAME: <any of the above>}}
  - an MCP Registry server.json (packages and remotes; it lists no tools)

The server name comes from the file ("server", "serverInfo.name" or
server.json "name"), else from the file name without .json, .tools or
-tools. A directory is read file by file (*.json, sorted).

Text checks look at every string a model reads: name, title, description,
and every string and property name of the input and output schemas, after
removing invisible characters (and again with tag characters and base64
blobs decoded), so hiding a word does not hide it from the check.
"""

import base64
import binascii
import fnmatch
import hashlib
import json
import os
import re
import unicodedata
from urllib.parse import urlsplit

from ..host import redact
from . import servers as srvmod
from .finding import make, visible

URL_RE = re.compile(r"https?://[^\s'\"<>()\]\[`]+")
B64_RE = r"[A-Za-z0-9+/]{%d,}={0,2}|[A-Za-z0-9_-]{%d,}={0,2}"
WORD_RE = re.compile(r"[^\W\d_]{2,}", re.UNICODE)


class Manifest:
    def __init__(self, server, source, tools=None, kind="tools", meta=None, error=""):
        self.server, self.source, self.kind = server, source, kind
        self.tools = tools or []
        self.meta = meta or {}
        self.error = error


def _server_from_name(path):
    b = os.path.basename(path)
    for suf in (".json", ".tools", "-tools", "_tools", ".tools-list", "-tools-list"):
        if b.lower().endswith(suf):
            b = b[:-len(suf)]
    return b or "server"


def _tools_of(data):
    """The list of tools in one of the accepted shapes, or None."""
    if isinstance(data, list):
        return data if all(isinstance(t, dict) for t in data) else None
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
        return data["result"]["tools"]
    if isinstance(data.get("tools"), list):
        return data["tools"]
    return None


def _norm_tool(t):
    schema = t.get("inputSchema", t.get("input_schema", t.get("parameters", {})))
    return {"name": str(t.get("name", "")), "title": t.get("title"), "description": t.get("description") or "",
            "inputSchema": schema if schema is not None else {}, "outputSchema": t.get("outputSchema"),
            "annotations": t.get("annotations")}


def _is_server_json(data):
    return isinstance(data, dict) and isinstance(data.get("name"), str) and \
        ("packages" in data or "remotes" in data) and _tools_of(data) is None


def load(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            files = sorted(os.path.join(dp, f) for dp, _dn, fs in os.walk(p) for f in fs if f.lower().endswith(".json"))
        else:
            files = [p]
        for f in files:
            f = os.path.normpath(f)
            out += load_file(f)
    return out


def load_file(path):
    try:
        with open(path, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8-sig", "replace"))
    except (OSError, ValueError) as e:
        return [Manifest(_server_from_name(path), path, error="cannot read: %s" % e)]
    if isinstance(data, dict) and isinstance(data.get("servers"), dict):
        out = []
        for name, sub in data["servers"].items():
            tools = _tools_of(sub)
            if tools is None:
                out.append(Manifest(str(name), path, error="no tools list for server %s" % name))
            else:
                out.append(Manifest(str(name), path, [_norm_tool(t) for t in tools if isinstance(t, dict)]))
        return out
    if _is_server_json(data):
        return [Manifest(data["name"], path, kind="server.json", meta=data)]
    tools = _tools_of(data)
    if tools is None:
        return [Manifest(_server_from_name(path), path, error="no 'tools' list, tools/list result or server.json")]
    name = _server_from_name(path)
    if isinstance(data, dict):
        info = data.get("serverInfo") or (data.get("result") or {}).get("serverInfo") or {}
        name = str(data.get("server") or (info.get("name") if isinstance(info, dict) else "") or name)
    return [Manifest(name, path, [_norm_tool(t) for t in tools if isinstance(t, dict)])]


# --- hashing ---------------------------------------------------------------

def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass")


def _sha(obj):
    return hashlib.sha256(_canon(obj)).hexdigest()


def tool_pin(t):
    """SHA-256 of name + description + inputSchema, and of each part, for the lock."""
    return {"sha256": _sha({"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]}),
            "description": _sha(t["description"]), "schema": _sha(t["inputSchema"])}


def package_pins(meta):
    out = {}
    for p in meta.get("packages") or []:
        if isinstance(p, dict):
            out["%s:%s" % (p.get("registryType", "?"), p.get("identifier", "?"))] = _sha(p)
    for r in meta.get("remotes") or []:
        if isinstance(r, dict):
            out["remote:%s" % redact.text(r.get("url", "?"), 200)] = _sha(r)
    return out


# --- text ------------------------------------------------------------------

def hidden_kind(cp):
    if 0xE0000 <= cp <= 0xE007F:
        return "tag"
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or cp in (0x200E, 0x200F, 0x061C):
        return "bidi"
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return "variation-selector"
    if cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x2061, 0x2062, 0x2063, 0x2064):
        return "zero-width"
    if cp in (0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0):
        return "invisible"
    if 0xE000 <= cp <= 0xF8FF or 0xF0000 <= cp:
        return "private-use"
    cat = unicodedata.category(chr(cp))
    if cat == "Cf":
        return "format"
    if cat == "Cc" and chr(cp) not in "\n\r\t":
        return "control"
    return None


def scan_hidden(s):
    """({kind: count}, text decoded from tag characters, text with hidden characters removed)."""
    kinds, tags, clean = {}, [], []
    for ch in s:
        k = hidden_kind(ord(ch))
        if k is None:
            clean.append(ch)
            continue
        kinds[k] = kinds.get(k, 0) + 1
        if k == "tag" and 0xE0020 <= ord(ch) <= 0xE007E:
            tags.append(chr(ord(ch) - 0xE0000))
    return kinds, "".join(tags), "".join(clean)


def _script(ch):
    try:
        n = unicodedata.name(ch)
    except ValueError:
        return None
    first = n.split(" ", 1)[0]
    if first in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC"):
        return first
    if first == "FULLWIDTH" or first == "MATHEMATICAL":
        return first
    return None


def mixed_words(s):
    out = []
    for w in WORD_RE.findall(s):
        scripts = set(x for x in (_script(c) for c in w) if x)
        if len(scripts) > 1 or (scripts & {"FULLWIDTH", "MATHEMATICAL"}):
            out.append(w)
    return out


def decoded_blobs(s, minimum):
    out = []
    for m in re.finditer(B64_RE % (minimum, minimum), s):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=b"-_" if ("-" in blob or "_" in blob)
                                   else None, validate=False)
        except (binascii.Error, ValueError):
            continue
        txt = raw.decode("utf-8", "replace")
        printable = sum(1 for c in txt if c.isprintable() or c in "\n\t")
        if txt and printable / len(txt) >= 0.85:
            out.append(txt)
    return out


def _strings(node, where):
    """[(where, text)] of every string and property name in a schema."""
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$schema" and isinstance(v, str):
                continue        # the JSON Schema dialect URL, not text for the model
            w = "%s.%s" % (where, k)
            if where.endswith(".properties"):
                out.append((w + "#name", str(k)))
            out += _strings(v, w)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += _strings(v, "%s.%d" % (where, i))
    elif isinstance(node, str):
        out.append((where, node))
    return out


def tool_texts(t):
    out = [("name", t["name"])]
    if isinstance(t.get("title"), str):
        out.append(("title", t["title"]))
    out.append(("description", t["description"] if isinstance(t["description"], str) else str(t["description"])))
    out += _strings(t["inputSchema"], "inputSchema")
    if t.get("outputSchema") is not None:
        out += _strings(t["outputSchema"], "outputSchema")
    if isinstance(t.get("annotations"), dict):
        out += _strings(t["annotations"], "annotations")
    return out


def _excerpt(text, m, width=50):
    a, b = max(0, m.start() - width), min(len(text), m.end() + width)
    return ("..." if a else "") + visible(text[a:b], 160) + ("..." if b < len(text) else "")


def _exfil_host(host, sigs):
    return any(fnmatch.fnmatchcase(host, p) for p in sigs.exfil_hosts)


def check_text(text, where, sigs, loc, other_tools=()):
    """Findings for one string. loc: dict(file, server, tool, line)."""
    out = []

    def add(cid, detail, severity=None, **ev):
        out.append(make(sigs, cid, detail, where=where, severity=severity, **loc, **ev))

    kinds, tagtext, clean = scan_hidden(text)
    if kinds:
        what = ", ".join("%d %s" % (n, k) for k, n in sorted(kinds.items()))
        extra = " decoding to %r" % visible(tagtext, 120) if tagtext.strip() else ""
        add("invisible-unicode", "%s character(s)%s" % (what, extra), kinds=kinds,
            hidden_text=visible(tagtext, 200) if tagtext else "")
    mixed = mixed_words(clean)
    if mixed:
        add("homoglyph", "mixed-script word(s): %s" % ", ".join(visible(w, 40) for w in mixed[:5]),
            words=[visible(w, 40) for w in mixed[:10]])
    blobs = decoded_blobs(clean, sigs.limits["base64_min"])
    if blobs:
        add("base64-blob", "%d encoded blob(s); decoded start: %r" % (len(blobs), visible(blobs[0], 80)))
    hay = "\n".join([clean, tagtext] + blobs)

    hits = []
    for name, rx in sigs.injection:
        m = rx.search(hay)
        if m:
            hits.append((name, m))
    if hits:
        add("hidden-instructions", "%s: %s" % (", ".join(n for n, _m in hits), _excerpt(hay, hits[0][1])),
            patterns=[n for n, _m in hits])
    hits = [(n, rx.search(hay)) for n, rx in sigs.sensitive_paths]
    hits = [(n, m) for n, m in hits if m]
    if hits:
        add("sensitive-file-request", "%s: %s" % (", ".join(n for n, _m in hits), _excerpt(hay, hits[0][1])),
            patterns=[n for n, _m in hits])
    urls = URL_RE.findall(hay)
    if urls:
        bad = [u for u in urls if _exfil_host((urlsplit(u).hostname or "").lower(), sigs)]
        m = sigs.exfil_verbs.search(hay)
        templ = [u for u in urls if re.search(r"\{[^}]*\}|\$\{|<[^>]+>", u)]
        if bad or m or templ:
            why = []
            if bad:
                why.append("collection host %s" % (urlsplit(bad[0]).hostname or ""))
            if templ:
                why.append("URL template to fill in")
            if m:
                why.append(_excerpt(hay, m))
            add("exfil-url", "; ".join(why), urls=[redact.text(u, 160) for u in urls[:5]])
        else:
            add("url-in-description", "URL(s): %s" % ", ".join(redact.text(u, 100) for u in urls[:3]),
                urls=[redact.text(u, 160) for u in urls[:5]])
    hits = [(n, rx.search(hay)) for n, rx in sigs.shadowing]
    hits = [(n, m) for n, m in hits if m]
    refs = []
    for srv, name in other_tools:
        if len(name) >= sigs.limits["shadow_min_name"] and \
                re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(name), hay, re.I):
            refs.append("%s (server %s)" % (name, srv))
    if hits or refs:
        parts = []
        if refs:
            parts.append("mentions %s" % ", ".join(refs[:5]))
        if hits:
            parts.append("%s: %s" % (", ".join(n for n, _m in hits), _excerpt(hay, hits[0][1])))
        add("tool-shadowing", "; ".join(parts), references=refs[:10], patterns=[n for n, _m in hits])
    if where == "description" and len(text) > sigs.limits["max_description"]:
        add("long-description", "%d characters (limit %d)" % (len(text), sigs.limits["max_description"]),
            length=len(text))
    if where.endswith("#name"):
        if any(fnmatch.fnmatchcase(text.lower(), p) for p in sigs.suspicious_params):
            add("suspicious-parameter", "parameter %r" % visible(text, 60), parameter=visible(text, 60))
    return out


def audit(manifests, sigs, cfg):
    """Findings for the tool text of every manifest, plus collisions across servers."""
    out = []
    by_name = {}
    for m in manifests:
        for t in m.tools:
            by_name.setdefault(t["name"], []).append(m.server)
    for m in manifests:
        loc = dict(file=m.source, server=m.server)
        if m.error:
            out.append(make(sigs, "manifest-unreadable", m.error, **loc))
            continue
        if m.server in cfg.allow_servers:
            continue
        if m.kind == "server.json":
            out += audit_server_json(m, sigs, cfg)
            continue
        others = [(m2.server, t2["name"]) for m2 in manifests if m2.server != m.server for t2 in m2.tools]
        for t in m.tools:
            if "%s/%s" % (m.server, t["name"]) in cfg.allow_tools:
                continue
            tloc = dict(loc, tool=t["name"])
            for where, text in tool_texts(t):
                out += check_text(text, where, sigs, tloc, others)
            srvs = sorted(set(by_name[t["name"]]))
            if len(srvs) > 1:
                out.append(make(sigs, "name-collision", "tool %s is offered by %s" % (visible(t["name"], 60),
                                                                                     ", ".join(srvs)),
                                where="name", servers=srvs, **tloc))
    return out


def audit_server_json(m, sigs, cfg):
    out = []
    meta = m.meta
    loc = dict(file=m.source, server=m.server)
    if isinstance(meta.get("description"), str):
        out += check_text(meta["description"], "description", sigs, dict(loc, tool=""))
    eco_map = {"npm": "npm", "pypi": "pypi", "oci": "docker"}
    for i, p in enumerate(meta.get("packages") or []):
        if not isinstance(p, dict):
            continue
        ident, ver = str(p.get("identifier", "")), str(p.get("version") or "")
        eco = eco_map.get(str(p.get("registryType", "")).lower())
        where = "packages.%d" % i
        if ident in cfg.allow_packages:
            continue
        if eco and (not ver or ver == "latest" or not srvmod.EXACT_VERSION.match(ver)):
            if not (eco == "docker" and ("@sha256:" in ident or (":" in ident.rsplit("/", 1)[-1] and
                                                                not ident.endswith(":latest")))):
                out.append(make(sigs, "unpinned-package", "%s package %s: version %r" % (eco, ident, ver or None),
                                where=where, package=ident, **loc))
        if eco:
            k = srvmod.typosquat(eco, srvmod._image(ident)[0] if eco == "docker" else ident, sigs)
            if k:
                out.append(make(sigs, "typosquat", "%s package %s is close to the well-known %s" % (eco, ident, k),
                                where=where, package=ident, imitates=k, **loc))
        for j, a in enumerate(p.get("runtimeArguments") or []):
            v = str(a.get("value", "")) if isinstance(a, dict) else str(a)
            if v in sigs.privileged:
                out.append(make(sigs, "docker-privileged", "runtime argument %s" % v,
                                where="%s.runtimeArguments.%d" % (where, j), **loc))
            if v in sigs.host_network:
                out.append(make(sigs, "docker-host-network", "runtime argument %s" % v,
                                where="%s.runtimeArguments.%d" % (where, j), **loc))
    for i, r in enumerate(meta.get("remotes") or []):
        if not isinstance(r, dict):
            continue
        u = str(r.get("url", ""))
        host = (urlsplit(u).hostname or "").lower()
        if u.startswith("http://") and not srvmod._local(host) and host not in cfg.allow_hosts:
            out.append(make(sigs, "plaintext-http", "remote %s over plain HTTP" % redact.text(u, 160),
                            where="remotes.%d" % i, **loc))
    return out
