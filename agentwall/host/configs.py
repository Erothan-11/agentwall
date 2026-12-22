# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Agent and MCP configuration files: baseline and changes.

An attacker, or an agent steered by injected content, that wants to keep
access through the agents on a host edits their configs: a new MCP server
that runs its own command, a hook that runs on every tool call, an
ANTHROPIC_BASE_URL pointing at a proxy, approvals switched off. This module
records a baseline of the configs listed in signatures/host.ini
[agent-configs] and reports what changed, with the changes that matter
first:

  new MCP server        +50   a server name that was not there
  changed MCP server    +35   same name, other command, args, url or env
  new command           +45   a hook, status line, helper or notify command
  approvals disabled    +60   a [config-risks] key now has a risky value
  broad allow           +40   an allow-list entry such as Bash(*) appeared
  other relevant key    +15   permissions, sandbox, trust, env...
  file content          +10   only keys that are not kept changed

Only the relevant keys are kept (MCP definitions, commands, permissions,
approval, sandbox and trust settings, env), never the rest of a file:
~/.claude.json, for one, also holds project history. Values of keys that
look secret (env, headers, tokens, passwords) are kept as a digest only,
and every other value passes the redaction rules.
"""

import fnmatch
import hashlib
import json
import os
import re

from . import redact
from ..events import iso

SCHEMA = "agentwall-host-configs/1"
RELEVANT = ("permissions", "permissions.*", "*allowedTools*", "*disallowedTools*", "*autoApprove*", "*alwaysAllow*",
            "*approval*", "*Approval*", "*sandbox*", "*trust*", "*yolo*", "*bypass*", "*Bypass*", "hooks", "env",
            "defaultMode", "*enableAllProjectMcpServers*", "*enabledMcpjsonServers*", "*apiKeyHelper*",
            "*permission*", "*Permission*", "GOOSE_*", "*auto_run*", "*yes*")
URLISH = re.compile(r"(?i)(url|host|endpoint|base|proxy)$")
FALSEY = ("", "false", "no", "0", "off", "null", "none")


# --- parsing ---------------------------------------------------------------

def _strip_jsonc(text):
    """JSON with // and /* */ comments and trailing commas (VS Code, Zed) as plain JSON."""
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _toml_value(v):
    v = v.strip()
    if not v:
        return ""
    if v[0] in "\"'":
        q = v[0]
        if v.startswith(q * 3):
            return v[3:].split(q * 3, 1)[0]
        end = v.find(q, 1)
        while q == '"' and end > 0 and v[end - 1] == "\\":
            end = v.find(q, end + 1)
        s = v[1:end] if end > 0 else v[1:]
        return s.replace('\\"', '"').replace("\\\\", "\\") if q == '"' else s
    if v[0] == "[":
        inner = v.strip()[1:-1]
        items, cur, depth, quote = [], "", 0, None
        for ch in inner:
            if quote:
                cur += ch
                if ch == quote:
                    quote = None
                continue
            if ch in "\"'":
                quote = ch
                cur += ch
            elif ch in "[{":
                depth += 1
                cur += ch
            elif ch in "]}":
                depth -= 1
                cur += ch
            elif ch == "," and depth == 0:
                items.append(cur)
                cur = ""
            else:
                cur += ch
        if cur.strip():
            items.append(cur)
        return [_toml_value(x) for x in items if x.strip()]
    if v[0] == "{":
        d = {}
        for part in re.findall(r'([A-Za-z0-9_."-]+)\s*=\s*("[^"]*"|\'[^\']*\'|[^,}]+)', v):
            d[part[0].strip('"')] = _toml_value(part[1])
        return d
    v = v.split("#", 1)[0].strip()
    if v in ("true", "false"):
        return v == "true"
    return v


def _toml_key(k):
    return [p.strip().strip('"').strip("'") for p in re.findall(r'"[^"]*"|\'[^\']*\'|[^.]+', k.strip())]


def parse_toml(text):
    """Enough TOML for agent configs: tables, dotted keys, strings, arrays, inline tables."""
    root = {}
    cur = root
    pending = None
    for raw in text.splitlines():
        line = raw.strip()
        if pending is not None:
            pending[1] += " " + line
            if pending[1].count("[") <= pending[1].count("]"):
                _toml_set(cur, pending[0], _toml_value(pending[1]))
                pending = None
            continue
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^\[\[?([^\]]+)\]\]?$", line)
        if m:
            cur = root
            for p in _toml_key(m.group(1)):
                cur = cur.setdefault(p, {}) if isinstance(cur.get(p, {}), dict) else {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            if v.strip().startswith("[") and v.count("[") > v.count("]"):
                pending = [k, v.strip()]
                continue
            _toml_set(cur, k, _toml_value(v))
    return root


def _toml_set(table, k, v):
    parts = _toml_key(k)
    for p in parts[:-1]:
        table = table.setdefault(p, {})
    table[parts[-1]] = v


def parse_yaml(text):
    """Indentation-based reading of simple YAML (mappings, '- ' lists, scalars). No anchors or flow style."""
    root = {}
    stack = [(-1, root)]
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() in ("---", "..."):
            continue
        ind = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        item = line.startswith("- ") or line == "-"
        while len(stack) > 1 and (stack[-1][0] > ind or (stack[-1][0] == ind and not
                                                         (item and isinstance(stack[-1][1], (list, _Lazy))))):
            stack.pop()
        parent = stack[-1][1]
        if item:
            body = line[1:].strip()
            if not isinstance(parent, (list, _Lazy)):
                continue
            if ":" in body and not body.startswith(("'", '"')):
                d = {}
                parent.append(d)
                k, v = body.split(":", 1)
                _yaml_put(d, k, v, ind + 2, stack, push_dict=True)
            else:
                parent.append(_yaml_scalar(body))
            continue
        if ":" not in line:
            continue
        target = parent.as_dict() if isinstance(parent, _Lazy) else parent
        if not isinstance(target, dict):
            continue
        k, v = line.split(":", 1)
        _yaml_put(target, k, v, ind, stack)
    return _resolve(root)


def _yaml_put(target, k, v, ind, stack, push_dict=False):
    k = k.strip().strip('"').strip("'")
    v = v.strip()
    if push_dict:
        stack.append((ind - 1, target))     # its other keys sit at ind, so they must not pop it
    if v == "" or v.startswith("#"):
        stack.append((ind, _Lazy(target, k)))
    else:
        target[k] = _yaml_scalar(v)


class _Lazy:
    """A YAML key with no inline value: a list or a mapping, decided by its first child."""

    def __init__(self, parent, key):
        self.parent = parent
        self.key = key
        self.value = None
        parent[key] = self

    def as_dict(self):
        if self.value is None:
            self.value = {}
            self.parent[self.key] = self.value
        return self.value if isinstance(self.value, dict) else {}

    def append(self, v):
        if self.value is None:
            self.value = []
            self.parent[self.key] = self.value
        if isinstance(self.value, list):
            self.value.append(v)


def _resolve(node):
    if isinstance(node, _Lazy):
        return _resolve(node.value) if node.value is not None else None
    if isinstance(node, dict):
        return {k: _resolve(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve(v) for v in node]
    return node


def _yaml_scalar(v):
    v = v.split(" #", 1)[0].strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if v.lower() in ("true", "yes", "on"):
        return True
    if v.lower() in ("false", "no", "off"):
        return False
    if v.startswith("[") and v.endswith("]"):
        return [_yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    return v


def parse(path):
    """(format, data or None, error)."""
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8-sig", "replace")      # Windows editors often write a BOM
    ext = os.path.splitext(path)[1].lower()
    if not text.strip():
        # an empty file is an empty config (VS Code creates an empty user mcp.json)
        return {".toml": "toml", ".yaml": "yaml", ".yml": "yaml"}.get(ext, "json"), {}, ""
    try:
        if ext == ".toml":
            return "toml", parse_toml(text), ""
        if ext in (".yaml", ".yml"):
            return "yaml", parse_yaml(text), ""
        try:
            return "json", json.loads(text), ""
        except ValueError:
            return "json", json.loads(_strip_jsonc(text)), ""
    except (ValueError, TypeError, AttributeError, IndexError, KeyError) as e:
        return ext.lstrip(".") or "text", None, "cannot parse: %s" % e


def flatten(data, prefix=""):
    out = {}
    if isinstance(data, dict):
        for k, v in data.items():
            out.update(flatten(v, "%s.%s" % (prefix, k) if prefix else str(k)))
    elif isinstance(data, list):
        if not data:
            out[prefix] = "[]"
        for i, v in enumerate(data):
            out.update(flatten(v, "%s.%d" % (prefix, i)))
    else:
        if isinstance(data, bool):
            data = "true" if data else "false"
        elif data is None:
            data = "null"
        out[prefix] = str(data)
    return out


# --- what is kept ----------------------------------------------------------

def _prefix(key, patterns, ci=False):
    """The shortest prefix of a dotted key matching one of the patterns, or None."""
    parts = key.split(".")
    for n in range(1, len(parts) + 1):
        p = ".".join(parts[:n])
        for pat in patterns:
            if (fnmatch.fnmatchcase(p.lower(), pat.lower()) if ci else fnmatch.fnmatchcase(p, pat)):
                return p
    return None


def _stored(key, value):
    parts = key.split(".")
    secretish = any(redact.secret_key(p) for p in parts) or any(p.lower() in ("env", "headers", "environment")
                                                                 for p in parts[:-1])
    if secretish and not URLISH.search(parts[-1]):
        return redact.digest(value)
    return redact.text(value, 200)


def summarise(path, name, sigs, ignore_keys=()):
    st = os.stat(path)
    with open(path, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    fmt, data, err = parse(path)
    entry = {"name": name, "sha256": sha, "size": st.st_size, "mtime": st.st_mtime, "format": fmt, "keys": {},
             "servers": {}, "error": err}
    if data is None:
        return entry
    flat = flatten(data)
    servers = {}
    for k, v in flat.items():
        if ignore_keys and any(fnmatch.fnmatchcase(k, p) for p in ignore_keys):
            continue
        mp = _prefix(k, sigs.mcp_keys)
        keep = mp is not None or _prefix(k, sigs.command_keys) is not None or \
            _prefix(k, [r[0] for r in sigs.risks], ci=True) is not None or _prefix(k, RELEVANT) is not None
        if not keep:
            continue
        entry["keys"][k] = _stored(k, v)
        if mp is not None and len(k) > len(mp) + 1:
            server = mp + "." + k[len(mp) + 1:].split(".", 1)[0]
            servers.setdefault(server, []).append((k, entry["keys"][k]))
    for s, items in servers.items():
        entry["servers"][s] = hashlib.sha256(json.dumps(sorted(items)).encode()).hexdigest()[:16]
    return entry


# --- discovery, baseline, diff ---------------------------------------------

def default_homes(users_file="/etc/passwd"):
    homes = []
    if users_file and os.path.exists(users_file):
        with open(users_file, encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.strip().split(":")
                if len(p) >= 7 and (p[5] == "/root" or p[5].startswith("/home/")) and os.path.isdir(p[5]):
                    homes.append(p[5])
    me = os.path.expanduser("~")
    if os.path.isdir(me) and me not in homes:
        homes.append(me)
    return homes


def discover(sigs, homes, projects=(), root="", ignore_paths=()):
    """[(name, path)] of config files that exist now."""
    out = []
    seen = set()
    for name, paths in sigs.agent_configs:
        for p in paths:
            if p.startswith("~/"):
                cands = [os.path.join(h, *p[2:].split("/")) for h in homes]
            elif p.startswith("/"):
                cands = [os.path.join(root, *p[1:].split("/")) if root else p]
            else:
                cands = [os.path.join(d, *p.split("/")) for d in projects]
            for c in cands:
                c = os.path.abspath(c)
                if c in seen or not os.path.isfile(c):
                    continue
                if any(fnmatch.fnmatchcase(c, pat) for pat in ignore_paths):
                    continue
                seen.add(c)
                out.append((name, c))
    return out


def snapshot(files, sigs, ignore_keys=()):
    out = {}
    for name, path in files:
        try:
            out[path] = summarise(path, name, sigs, ignore_keys)
        except OSError as e:
            out[path] = {"name": name, "error": str(e), "keys": {}, "servers": {}, "sha256": ""}
    return out


def load_baseline(path):
    with open(os.path.expanduser(path), encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError("%s is not an agentwall host config baseline" % path)
    return data


def save_baseline(path, files, previous=None):
    path = os.path.expanduser(path)
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    data = {"schema": SCHEMA, "created": (previous or {}).get("created") or iso(), "updated": iso(), "files": files}
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)
    return data


def risky(keys, sigs):
    """[(key, value, why)] for keys that turn approvals off or allow everything."""
    out = []
    for k, v in keys.items():
        lv = str(v).lower()
        for pat, vals in sigs.risks:
            if fnmatch.fnmatchcase(k.lower(), pat.lower()):
                if (vals == ["*"] and lv not in FALSEY) or lv in [x.lower() for x in vals]:
                    out.append((k, v, "approvals disabled"))
                    break
        else:
            if re.search(r"(?i)(allow|approve)", k) and not re.search(r"(?i)disallow|deny", k) and v in sigs.broad_allow:
                out.append((k, v, "broad allow"))
    return out


def _commands(keys, sigs):
    return {k: v for k, v in keys.items() if _prefix(k, sigs.command_keys) and not _prefix(k, sigs.mcp_keys)}


def compare(old, new, sigs, cfg):
    """Findings for files added, removed or changed between two snapshots."""
    findings = []
    for path in sorted(set(old) | set(new)):
        o, n = old.get(path), new.get(path)
        if o is not None and n is not None and o.get("sha256") == n.get("sha256"):
            continue
        sig = []
        name = (n or o).get("name", "")
        if n is None:
            sig.append(("removed", 10, "the file was removed"))
            findings.append(_finding(cfg, path, name, "removed", sig, []))
            continue
        status = "added" if o is None else "changed"
        o = o or {"keys": {}, "servers": {}}
        ok, nk = o.get("keys", {}), n.get("keys", {})
        changes = []
        for s in sorted(set(n["servers"]) - set(o["servers"])):
            desc = " ".join("%s=%s" % (k[len(s) + 1:], v) for k, v in sorted(nk.items())
                            if k.startswith(s + ".") and re.search(r"(command|args|url|cmd|type)", k[len(s):]))
            sig.append(("new-mcp-server", 50, "new MCP server %s %s" % (s, desc[:200])))
        for s in sorted(set(n["servers"]) & set(o["servers"])):
            if n["servers"][s] != o["servers"][s]:
                sig.append(("changed-mcp-server", 35, "MCP server %s changed" % s))
        for s in sorted(set(o["servers"]) - set(n["servers"])):
            sig.append(("removed-mcp-server", 10, "MCP server %s removed" % s))
        oc, nc = _commands(ok, sigs), _commands(nk, sigs)
        for k in sorted(nc):
            if oc.get(k) != nc[k]:
                sig.append(("new-command", 45, "command %s = %s" % (k, nc[k])))
        old_risk = {(k, v) for k, v, _w in risky(ok, sigs)}
        for k, v, why in risky(nk, sigs):
            if (k, v) not in old_risk:
                sig.append(("approvals-disabled" if why == "approvals disabled" else "broad-allow",
                            60 if why == "approvals disabled" else 40, "%s: %s = %s" % (why, k, v)))
        flagged = {d[2].split(" = ")[0].split(": ", 1)[-1] for d in sig}
        for k in sorted(set(ok) | set(nk)):
            if ok.get(k) != nk.get(k):
                changes.append({"key": k, "old": ok.get(k), "new": nk.get(k)})
        other = [c for c in changes if c["key"] not in flagged and not _prefix(c["key"], sigs.mcp_keys)
                 and c["key"] not in nc]
        if other:
            sig.append(("relevant-key", 15, "%d other relevant key(s) changed" % len(other)))
        if not sig:
            sig.append(("content", 10, "content changed outside the kept keys"))
        f = _finding(cfg, path, name, status, sig, changes[:40])
        if status == "added":
            f["score"] = max(f["score"], 30)
            f["level"] = cfg.level(f["score"])
        if n.get("error"):
            f["error"] = n["error"]
        findings.append(f)
    findings.sort(key=lambda f: -f["score"])
    return findings


def _finding(cfg, path, name, status, sig, changes):
    score = min(100, sum(s[1] for s in sig))
    return {"kind": "agent-config", "type": "host-agent-config", "score": score, "level": cfg.level(score),
            "path": path, "config": name, "status": status, "key": path,
            "signals": [{"name": a, "points": b, "detail": c} for a, b, c in sig], "changes": changes}


def inventory(snap, sigs):
    """What the current configs say, for the baseline summary: servers, commands and risky values."""
    out = []
    for path, e in sorted(snap.items()):
        keys = e.get("keys", {})
        out.append({"path": path, "config": e.get("name"), "servers": sorted(e.get("servers", {})),
                    "commands": len(_commands(keys, sigs)),
                    "risky": ["%s: %s = %s" % (w, k, v) for k, v, w in risky(keys, sigs)], "error": e.get("error", "")})
    return out
