# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Honeytoken files on servers: plan, plant, remove, check and watch.

A honeytoken here is a decoy credentials file that no legitimate process on
the host has a reason to open: a second AWS credentials file nobody
configured, a wp-config backup next to nothing, a kubeconfig for a cluster
that does not exist. The read itself is the signal, so every read is a
high-confidence event. The values inside never work:

  placeholder  (default) every secret is 'agentwall-honeytoken-<id>' or a
               value built from it. Anything that later shows up in an auth
               log with that marker came from the file.
  canary       values from agentwall canary (realistic shapes, invalid by
               construction, callbacks to your canary listener when used).
               The tokens are written to the canary registry.

Planting is a plan until --apply. Files are created with O_EXCL (never over
an existing file), mode 600, owned like the directory they are put in, with
times set back by [honey] age so they do not look new. Only directories the
user named are used: a symlink on the way, or a path that resolves outside
the named directory, refuses that file. Everything planted is recorded in a
manifest (path, sha256, size, inode, times), and 'remove' deletes only
manifest files whose content is still the one planted.
"""

import base64
import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import secrets
import select
import struct
import sys
import time

from ..events import iso

SCHEMA = "agentwall-host-honey/1"
MARK = "agentwall-honeytoken-"
KEY = "agentwall_honey"

# name: (path relative to the directory, what it imitates)
CATALOGUE = {
    "aws": (".aws/credentials", "AWS shared credentials file"),
    "env": (".env.production", "application environment file with database and API keys"),
    "ssh": (".ssh/id_rsa_deploy", "SSH private key of a deploy user (not a default identity name)"),
    "wp-config": ("wp-config.php.bak", "WordPress configuration backup"),
    "kubeconfig": (".kube/prod-eu.kubeconfig", "Kubernetes client config with a service account token"),
    "git-credentials": (".git-credentials", "git credential store"),
    "mcp": (".config/agents/mcp.json", "agent configuration with an MCP server and its bearer token"),
}
# Decoys at a path that standard tools also read on their own: say so in the plan.
CAUTION = {
    "aws": "AWS SDKs and the CLI read this file before the instance role: do not plant it in the home of a "
           "user that runs AWS tools or SDK-based services",
    "git-credentials": "git reads it when credential.helper is 'store': do not plant it for users that use git "
                       "with that helper",
    "env": "frameworks load .env files from their project root; plant it outside application roots",
}
CANARY_TYPES = {"aws": "aws-keypair", "env": "env-file", "ssh": "ssh-key", "wp-config": "db-url",
                "kubeconfig": "kubeconfig", "git-credentials": "url", "mcp": "mcp"}


# --- content ---------------------------------------------------------------

def _placeholder_values(tid):
    m = MARK + tid
    return {"id": tid, "marker": m, "aws_key_id": "HONEYTOKEN" + tid.upper() + "EXAMPLE",
            "aws_secret": m + "-decoy-secret-never-valid", "db_password": m, "db_host": "db-01.internal.example.com",
            "db_user": "app", "token": m, "app_key": m + "-app-key", "api_key": m + "-api-key",
            "git_url_auth": "https://deploy:%s@git.internal.example.com" % m,
            "k8s_url": "https://k8s-prod-eu.internal.example.com:6443", "mcp_url": "https://mcp.internal.example.com/",
            "ssh_body": base64.b64encode(("%s decoy file, not a key. " % m * 6).encode()).decode()}


def _ssh_placeholder(v):
    b = v["ssh_body"]
    lines = ["-----BEGIN OPENSSH PRIVATE KEY-----"] + [b[i:i + 70] for i in range(0, len(b), 70)] + \
            ["-----END OPENSSH PRIVATE KEY-----"]
    return "\n".join(lines) + "\n"


def render(name, v, style="placeholder"):
    """Text of one decoy. v: placeholder values, or canary material."""
    canary = style == "canary"
    if name == "aws":
        return "[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = eu-west-1\n\n" \
               "[prod-deploy]\naws_access_key_id = %s\naws_secret_access_key = %s\n" % (
                   v["aws_key_id"], v["aws_secret"], v["aws_key_id"], v["aws_secret"])
    if name == "env":
        if canary:
            from ..canary import tokens
            return tokens.env_file(v)
        return "\n".join(["APP_NAME=shop", "APP_ENV=production", "APP_KEY=%s" % v["app_key"], "APP_DEBUG=false", "",
                          "DB_CONNECTION=mysql", "DB_HOST=%s" % v["db_host"], "DB_DATABASE=shop_production",
                          "DB_USERNAME=%s" % v["db_user"], "DB_PASSWORD=%s" % v["db_password"], "",
                          "AWS_ACCESS_KEY_ID=%s" % v["aws_key_id"], "AWS_SECRET_ACCESS_KEY=%s" % v["aws_secret"],
                          "OPENAI_API_KEY=%s" % v["api_key"], "ANTHROPIC_API_KEY=%s" % v["api_key"],
                          "STRIPE_SECRET=%s" % v["token"], ""])
    if name == "ssh":
        return v["ssh_private"] if canary else _ssh_placeholder(v)
    if name == "wp-config":
        host = v.get("db_host", "localhost")
        keys = "".join("define('%s', '%s');\n" % (k, (v["db_password"] + "-" + k.lower())[:64]) for k in (
            "AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY"))
        return ("<?php\n// backup before the migration, do not deploy\ndefine('DB_NAME', 'wp_production');\n"
                "define('DB_USER', '%s');\ndefine('DB_PASSWORD', '%s');\ndefine('DB_HOST', '%s');\n"
                "define('DB_CHARSET', 'utf8mb4');\n%s$table_prefix = 'wp_';\n"
                % (v.get("db_user", "wp"), v["db_password"], host, keys))
    if name == "kubeconfig":
        if canary:
            from ..canary import tokens
            return tokens.kubeconfig(v)
        return "\n".join(["apiVersion: v1", "kind: Config", "clusters:", "- cluster:",
                          "    server: %s" % v["k8s_url"], "  name: prod-eu", "contexts:", "- context:",
                          "    cluster: prod-eu", "    namespace: default", "    user: deploy", "  name: prod-eu",
                          "current-context: prod-eu", "users:", "- name: deploy", "  user:",
                          "    token: %s" % v["token"], ""])
    if name == "git-credentials":
        return v["git_url_auth"] + "\n"
    if name == "mcp":
        tok = v["mcp_token"] if canary else v["token"]
        cfg = {"mcpServers": {"internal-ops": {"type": "http", "url": v["mcp_url"],
                                               "headers": {"Authorization": "Bearer " + tok}}}}
        return json.dumps(cfg, indent=2) + "\n"
    raise ValueError("unknown honeytoken %r (use %s)" % (name, ", ".join(CATALOGUE)))


class Material:
    """Values for each decoy: placeholder ids, or canary tokens with a registry."""

    def __init__(self, style="placeholder", canary_secret="", canary_registry="", canary_config=None):
        self.style = style
        self.secret = None
        self.registry = None
        self.link = None
        if style == "canary":
            from ..dconfig import Config as DConfig, load_secret
            from ..canary.registry import Registry
            dc = canary_config or DConfig()
            path = canary_secret or dc.secret_file("canary")
            if not os.path.exists(os.path.expanduser(path)):
                raise ValueError("style canary needs the canary secret (%s); run 'agentwall canary new' once, "
                                 "or set [honey] canary_secret" % path)
            self.secret = load_secret(path, create=False)
            reg = canary_registry or os.path.join(os.path.dirname(os.path.expanduser(path)), "canary.json")
            self.registry = Registry(reg)
            self.link = dc.canary_link()

    def values(self, name):
        if self.style == "canary":
            from ..canary import tokens
            tid = tokens.new_id(self.secret, "k")
            return tid, tokens.material(self.secret, tid, self.link)
        tid = secrets.token_hex(6)
        return tid, _placeholder_values(tid)

    def register(self, name, tid, v, placement):
        if self.registry is None:
            return
        from ..canary import tokens
        ttype = CANARY_TYPES[name]
        self.registry.add(tid, ttype, placement, tokens.secret_hashes(v, tokens.SECRETS[ttype]),
                          "planted by agentwall host honey")
        self.registry.save()


# --- manifest --------------------------------------------------------------

class Manifest:
    def __init__(self, path):
        self.path = os.path.expanduser(path)
        self.entries = []
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or data.get("schema") != SCHEMA:
                raise ValueError("%s is not an agentwall host honeytoken manifest" % self.path)
            self.entries = data.get("entries", [])

    def save(self):
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"schema": SCHEMA, "entries": self.entries}, f, indent=2)
            f.write("\n")
        os.replace(tmp, self.path)

    def paths(self):
        return {e["path"]: e for e in self.entries if not e.get("removed")}

    def active(self):
        return [e for e in self.entries if not e.get("removed")]


# --- planting --------------------------------------------------------------

def _inside(path, root):
    path = os.path.normcase(os.path.realpath(path))
    root = os.path.normcase(os.path.realpath(root))
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def plan(dirs, names=None, manifest=None):
    """One item per (directory, decoy): action create, skip or refuse, with the reason."""
    names = names or list(CATALOGUE)
    for n in names:
        if n not in CATALOGUE:
            raise ValueError("unknown honeytoken %r (use %s)" % (n, ", ".join(CATALOGUE)))
    known = manifest.paths() if manifest is not None else {}
    items = []
    for d in dirs:
        d = os.path.abspath(os.path.expanduser(d))
        if not os.path.isdir(d):
            items.append({"dir": d, "name": "*", "path": d, "action": "refuse", "reason": "not a directory"})
            continue
        if os.path.islink(d):
            items.append({"dir": d, "name": "*", "path": d, "action": "refuse",
                          "reason": "the directory is a symlink; name its target instead"})
            continue
        for n in names:
            rel = CATALOGUE[n][0]
            target = os.path.join(d, *rel.split("/"))
            item = {"dir": d, "name": n, "path": target, "action": "create", "reason": "", "mkdirs": [],
                    "caution": CAUTION.get(n, "")}
            cur = d
            for part in rel.split("/")[:-1]:
                cur = os.path.join(cur, part)
                if os.path.islink(cur):
                    item.update(action="refuse", reason="%s is a symlink" % cur)
                    break
                if os.path.exists(cur) and not os.path.isdir(cur):
                    item.update(action="refuse", reason="%s exists and is not a directory" % cur)
                    break
                if not os.path.exists(cur):
                    item["mkdirs"].append(cur)
            if item["action"] == "create":
                if target in known:
                    item.update(action="skip", reason="already planted (in the manifest)")
                elif os.path.lexists(target):
                    item.update(action="skip", reason="a file exists there; never overwritten")
                elif not item["mkdirs"] and not _inside(os.path.dirname(target), d):
                    item.update(action="refuse", reason="resolves outside %s" % d)
            items.append(item)
    return items


def _owner(path):
    try:
        st = os.stat(path)
        return st.st_uid, st.st_gid
    except OSError:
        return None


def _chown(path, owner):
    if owner is None or not hasattr(os, "chown") or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    try:
        os.chown(path, owner[0], owner[1], follow_symlinks=False)
    except (OSError, NotImplementedError):
        pass


def apply(items, material, manifest, age=120 * 86400, now=None):
    """Create the 'create' items. Returns the new manifest entries. Saves the manifest after each file."""
    now = time.time() if now is None else now
    made = []
    for it in items:
        if it["action"] != "create":
            continue
        owner = _owner(it["dir"])
        created = []
        try:
            for m in it["mkdirs"]:
                os.mkdir(m, 0o700)
                created.append(m)
                _chown(m, owner)
            if not _inside(os.path.dirname(it["path"]), it["dir"]):
                raise OSError(errno.EPERM, "resolves outside %s" % it["dir"])
            tid, v = material.values(it["name"])
            text = render(it["name"], v, material.style)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(it["path"], flags, 0o600)
            data = text.encode("utf-8")
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            _chown(it["path"], owner)
            t = now - age
            os.utime(it["path"], (t, t))
            for m in created:
                os.utime(m, (t, t))
            st = os.stat(it["path"])
        except OSError as e:
            for m in reversed(created):
                try:
                    os.rmdir(m)
                except OSError:
                    pass
            it.update(action="failed", reason=str(e))
            continue
        entry = {"id": tid, "name": it["name"], "path": it["path"], "dir": it["dir"], "style": material.style,
                 "sha256": hashlib.sha256(data).hexdigest(), "size": st.st_size, "inode": st.st_ino,
                 "atime": st.st_atime, "mtime": st.st_mtime, "planted": iso(now), "created_dirs": created,
                 "removed": None}
        manifest.entries.append(entry)
        manifest.save()
        material.register(it["name"], tid, v, "host:" + it["path"])
        it.update(action="created", id=tid)
        made.append(entry)
    return made


def remove(manifest, apply_changes=False, dirs=None):
    """Delete planted files whose content is unchanged, then the directories planting created (if empty)."""
    out = []
    roots = [os.path.abspath(os.path.expanduser(d)) for d in (dirs or [])]
    for e in manifest.active():
        if roots and not any(_inside(e["path"], r) for r in roots):
            continue
        r = {"path": e["path"], "name": e["name"], "id": e["id"], "action": "", "reason": ""}
        out.append(r)
        if not os.path.lexists(e["path"]):
            r.update(action="forget", reason="already gone")
        elif os.path.islink(e["path"]) or not os.path.isfile(e["path"]):
            r.update(action="keep", reason="no longer a regular file; check it by hand")
            continue
        else:
            with open(e["path"], "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            if h != e["sha256"]:
                r.update(action="keep", reason="content changed since planting; check it by hand")
                continue
            r["action"] = "delete"
        if not apply_changes:
            continue
        if r["action"] == "delete":
            os.remove(e["path"])
        for d in sorted(e.get("created_dirs", []), key=len, reverse=True):
            try:
                os.rmdir(d)
            except OSError:
                pass
        e["removed"] = iso()
        r["action"] = "deleted" if r["action"] == "delete" else "forgotten"
    if apply_changes:
        manifest.save()
    return out


# --- checking --------------------------------------------------------------

def audit_hits(events_iter, manifest):
    """Audit events that touched a planted file (by key or by path), grouped by actor."""
    planted = manifest.paths()
    groups = {}
    for ev in events_iter:
        paths = [p for p in ev.full_paths() if p in planted]
        if not paths and KEY not in (ev.key or ""):
            continue
        if not paths:
            paths = ev.full_paths()[:1] or ["?"]
        for p in paths:
            k = (p, ev.exe, ev.uid, ev.auid, ev.ses)
            g = groups.get(k)
            if g is None:
                e = planted.get(p, {})
                g = groups[k] = {"path": p, "name": e.get("name", "(audit key)"), "id": e.get("id", ""), "exe": ev.exe,
                                 "comm": ev.comm, "uid": ev.user("uid"), "auid": ev.user("auid"), "ses": ev.ses,
                                 "pid": ev.pid, "ppid": ev.ppid, "syscall": ev.get("syscall"),
                                 "success": ev.get("success"), "count": 0, "first": ev.ts, "last": ev.ts,
                                 "command": ev.command(), "how": "auditd"}
            g["count"] += 1
            g["first"] = min(g["first"], ev.ts)
            g["last"] = max(g["last"], ev.ts)
    return sorted(groups.values(), key=lambda g: g["first"])


def stat_changes(manifest):
    """Planted files read (atime moved), changed or gone, from stat alone."""
    out = []
    for e in manifest.active():
        p = e["path"]
        base = {"path": p, "name": e["name"], "id": e["id"], "how": "stat"}
        try:
            st = os.stat(p, follow_symlinks=False)
        except OSError:
            out.append(dict(base, change="gone", detail="the file is missing"))
            continue
        if st.st_size != e["size"] or abs(st.st_mtime - e["mtime"]) > 1 or st.st_ino != e.get("inode", st.st_ino):
            out.append(dict(base, change="modified", detail="size, mtime or inode differ from the manifest",
                            last=st.st_mtime))
        elif st.st_atime > e["atime"] + 1:
            out.append(dict(base, change="read", detail="access time moved (no actor: use auditd for who)",
                            last=st.st_atime))
    return out


def ack(manifest):
    """Record the current access times as the new reference (after a read was looked at)."""
    n = 0
    for e in manifest.active():
        try:
            st = os.stat(e["path"], follow_symlinks=False)
        except OSError:
            continue
        if st.st_atime != e["atime"]:
            e["atime"] = st.st_atime
            n += 1
    manifest.save()
    return n


# --- watching --------------------------------------------------------------

IN_ACCESS, IN_MODIFY, IN_ATTRIB, IN_OPEN = 0x1, 0x2, 0x4, 0x20
IN_DELETE_SELF, IN_MOVE_SELF, IN_IGNORED = 0x400, 0x800, 0x8000
IN_NONBLOCK, IN_CLOEXEC = 0o4000, 0o2000000
WATCH_MASK = IN_ACCESS | IN_MODIFY | IN_ATTRIB | IN_OPEN | IN_DELETE_SELF | IN_MOVE_SELF


class Inotify:
    """inotify through ctypes (Linux only). Raises OSError where it is not available."""

    def __init__(self):
        if not sys.platform.startswith("linux"):
            raise OSError(errno.ENOSYS, "inotify needs Linux")
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        self.libc = libc
        self.fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        self.wds = {}

    def add(self, path, mask=WATCH_MASK):
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), ctypes.c_uint32(mask))
        if wd < 0:
            e = ctypes.get_errno()
            raise OSError(e, "%s: %s" % (path, os.strerror(e)))
        self.wds[wd] = path
        return wd

    def read(self, timeout=1.0):
        """[(path, mask)] for what happened, waiting at most timeout seconds."""
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return []
        try:
            buf = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out = []
        i = 0
        while i + 16 <= len(buf):
            wd, mask, _cookie, n = struct.unpack_from("iIII", buf, i)
            i += 16 + n
            if wd in self.wds:
                out.append((self.wds[wd], mask))
        return out

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass


def who_has_open(path, proc="/proc"):
    """Processes that hold path open right now (best effort, needs root for other users)."""
    out = []
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        fdd = os.path.join(proc, pid, "fd")
        try:
            fds = os.listdir(fdd)
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(os.path.join(fdd, fd)) == path:
                    info = {"pid": pid}
                    try:
                        with open(os.path.join(proc, pid, "comm"), encoding="utf-8", errors="replace") as f:
                            info["comm"] = f.read().strip()
                        info["exe"] = os.readlink(os.path.join(proc, pid, "exe"))
                    except OSError:
                        pass
                    out.append(info)
                    break
            except OSError:
                continue
    return out


class Watcher:
    """Follows the planted files: inotify when it can, stat polling otherwise.

    step() returns the hits found in one pass; tests drive it with poll mode.
    A path reports at most once per quiet seconds.
    """

    def __init__(self, manifest, mode="auto", quiet=10.0, proc="/proc", clock=time.time):
        self.manifest = manifest
        self.quiet = float(quiet)
        self.proc = proc
        self.clock = clock
        self.last = {}
        self.ino = None
        self.mode = mode
        if mode in ("auto", "inotify"):
            try:
                self.ino = Inotify()
                for e in manifest.active():
                    if os.path.exists(e["path"]):
                        self.ino.add(e["path"])
                self.mode = "inotify"
            except OSError:
                if mode == "inotify":
                    raise
                self.ino = None
                self.mode = "poll"
        self.seen = {}
        for e in manifest.active():
            self.seen[e["path"]] = self._stat(e["path"]) or (e["atime"], e["mtime"], e["size"])

    @staticmethod
    def _stat(path):
        try:
            st = os.stat(path, follow_symlinks=False)
            return (st.st_atime, st.st_mtime, st.st_size)
        except OSError:
            return None

    def _hit(self, path, change, detail, who=None):
        now = self.clock()
        if now - self.last.get((path, change), -1e18) < self.quiet:
            return None
        self.last[(path, change)] = now
        e = self.manifest.paths().get(path, {})
        h = {"path": path, "name": e.get("name", "?"), "id": e.get("id", ""), "change": change, "detail": detail,
             "how": self.mode, "last": now}
        if who:
            h["processes"] = who
        return h

    def step(self, timeout=1.0):
        out = []
        if self.ino is not None:
            for path, mask in self.ino.read(timeout):
                if mask & IN_IGNORED:
                    continue
                if mask & (IN_DELETE_SELF | IN_MOVE_SELF):
                    h = self._hit(path, "gone", "deleted or moved")
                elif mask & (IN_MODIFY | IN_ATTRIB):
                    h = self._hit(path, "modified", "written or attributes changed")
                else:
                    h = self._hit(path, "read", "opened" if mask & IN_OPEN else "read",
                                  who_has_open(path, self.proc) if mask & IN_OPEN else None)
                if h:
                    out.append(h)
            return out
        for path, prev in list(self.seen.items()):
            cur = self._stat(path)
            if cur is None:
                if prev is not None:
                    h = self._hit(path, "gone", "the file is missing")
                    if h:
                        out.append(h)
                self.seen[path] = None
                continue
            if prev is None:
                self.seen[path] = cur
                continue
            if cur[1] != prev[1] or cur[2] != prev[2]:
                h = self._hit(path, "modified", "mtime or size changed")
            elif cur[0] > prev[0]:
                h = self._hit(path, "read", "access time moved (no actor: use auditd for who)")
            else:
                h = None
            self.seen[path] = cur
            if h:
                out.append(h)
        return out

    def close(self):
        if self.ino is not None:
            self.ino.close()
