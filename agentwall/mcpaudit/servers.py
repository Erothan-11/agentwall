# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Agent and MCP configs: where they are, which servers they define, and what
is risky about each server and about the settings around them.

Static only. Nothing here starts a server, resolves a package or opens a
connection; the configs are read and never written. Parsing (JSON with
comments, TOML, YAML), flattening and the risky-settings rules are the ones
of 'agentwall host configs' (agentwall/host/configs.py).
"""

import fnmatch
import glob
import ipaddress
import os
import re
import shlex
from urllib.parse import urlsplit

from ..host import configs as hostcfg
from ..host import redact
from .finding import make

SERVER_HINTS = ("command", "cmd", "url", "serverUrl", "httpUrl", "uri", "args")
SERVER_TYPES = ("stdio", "sse", "http", "streamable-http", "streamableHttp", "local", "remote")
PLACEHOLDER = re.compile(r"^\s*(\$\{?[A-Za-z_][\w:.\-]*\}?|\$\{(input|env|config|workspaceFolder|userHome)[^}]*\}|"
                         r"\{\{[^}]*\}\}|<[^>]*>|%[A-Za-z_]\w*%|(your|my|replace|insert|enter|changeme|xxx+|"
                         r"placeholder|example|redacted)[\w .<>-]*)\s*$", re.I)
NOT_SECRET_KEY = re.compile(r"(?i)(env_?var|_var|envvar|_file|_path|_dir|_url|url|_host|host|_env|scopes?)$")
DIGEST = re.compile(r"(^|@)sha(256|512):[0-9a-fA-F]{64,128}$")
DOCKER_VALUE_OPTS = {"-e", "--env", "-v", "--volume", "--mount", "--network", "--net", "--name", "-p", "--publish",
                     "-w", "--workdir", "-u", "--user", "--env-file", "--entrypoint", "--cap-add", "--cap-drop",
                     "--security-opt", "--pid", "--ipc", "--uts", "--userns", "-l", "--label", "--platform",
                     "--add-host", "--device", "--memory", "-m", "--cpus", "--restart", "--hostname", "-h",
                     "--log-driver", "--log-opt", "--tmpfs", "--ulimit", "--gpus", "--runtime", "--pull",
                     "--dns", "--expose", "--group-add", "--network-alias", "--stop-signal", "--shm-size", "--cidfile"}
EXACT_VERSION = re.compile(r"^v?\d+(\.\d+){0,3}([-+][0-9A-Za-z.\-]+)?$")
LOCAL_HOSTS = ("localhost", "ip6-localhost")


# --- discovery -------------------------------------------------------------

def _is_abs(p):
    return p.startswith("/") or bool(re.match(r"^[A-Za-z]:/", p))


def _under_root(root, p):
    p = re.sub(r"^[A-Za-z]:", "", p).lstrip("/")
    return os.path.join(root, *p.split("/"))


def discover(sigs, homes=(), projects=(), root="", system=True):
    """[(name, path)] of the config files that exist, in signature order."""
    out, seen = [], set()
    for name, paths in sigs.locations:
        for p in paths:
            p = p.replace("\\", "/")
            if p.startswith("~/"):
                cands = [os.path.join(h, *p[2:].split("/")) for h in homes]
            elif _is_abs(p):
                if not system and not root:
                    continue
                cands = [_under_root(root, p) if root else p]
            else:
                cands = [os.path.join(d, *p.split("/")) for d in projects]
            for c in cands:
                for m in (sorted(glob.glob(c)) if "*" in c else [c]):
                    m = os.path.abspath(m)
                    if m in seen or not os.path.isfile(m):
                        continue
                    seen.add(m)
                    out.append((name, m))
    return out


def guess_name(sigs, path):
    base = os.path.basename(path)
    for name, paths in sigs.locations:
        for p in paths:
            if os.path.basename(p.replace("\\", "/")) == base:
                return name
    return "file"


# --- servers in a config ---------------------------------------------------

def _looks_like_server(v):
    if not isinstance(v, dict):
        return False
    if any(k in v for k in SERVER_HINTS):
        return True
    return str(v.get("type", "")).lower() in [t.lower() for t in SERVER_TYPES]


def _select(data, pattern):
    """[(dotted path, node)] for a dotted fnmatch pattern ('*' is one level)."""
    nodes = [("", data)]
    for part in pattern.split("."):
        nxt = []
        for path, node in nodes:
            if not isinstance(node, dict):
                continue
            for k, v in node.items():
                if fnmatch.fnmatchcase(str(k), part):
                    nxt.append(("%s.%s" % (path, k) if path else str(k), v))
        nodes = nxt
    return nodes


class Server:
    def __init__(self, name, keypath, raw, file="", config=""):
        self.name, self.keypath, self.raw, self.file, self.config = str(name), keypath, raw, file, config
        cmd = raw.get("command", raw.get("cmd"))
        args = raw.get("args") or []
        env = raw.get("env") or raw.get("environment") or raw.get("envs") or {}
        if isinstance(cmd, dict):                      # Zed: command {path, args, env}
            args = cmd.get("args") or args
            env = cmd.get("env") or env
            cmd = cmd.get("path") or cmd.get("command")
        if isinstance(cmd, list):                      # opencode: command [prog, args...]
            args = [str(a) for a in cmd[1:]] + list(args if isinstance(args, list) else [args])
            cmd = cmd[0] if cmd else ""
        if isinstance(args, str):
            args = _split(args)
        cmd = "" if cmd is None else str(cmd)
        if cmd and not args and " " in cmd.strip() and not os.path.exists(cmd):
            parts = _split(cmd)
            cmd, args = (parts[0], parts[1:]) if parts else (cmd, [])
        self.command = cmd
        self.args = [str(a) for a in args]
        self.env = {str(k): ("" if v is None else str(v)) for k, v in env.items()} if isinstance(env, dict) else {}
        hdr = raw.get("headers") or raw.get("http_headers") or {}
        if not hdr and isinstance(raw.get("requestInit"), dict):
            hdr = raw["requestInit"].get("headers") or {}
        self.headers = {str(k): str(v) for k, v in hdr.items()} if isinstance(hdr, dict) else {}
        self.url = str(raw.get("url") or raw.get("serverUrl") or raw.get("httpUrl") or raw.get("uri") or "")
        t = str(raw.get("type") or raw.get("transport") or "").lower()
        if self.url:
            self.transport = "sse" if t == "sse" or self.url.rstrip("/").endswith("/sse") else "http"
        elif self.command:
            self.transport = "stdio"
        else:
            self.transport = t or "unknown"

    @property
    def argv(self):
        return ([self.command] if self.command else []) + self.args


def _split(s):
    try:
        return shlex.split(s, posix=True)
    except ValueError:
        return s.split()


def servers_in(data, sigs, file="", config=""):
    out, seen = [], set()
    for pat in sigs.server_keys:
        for path, node in _select(data, pat):
            items = []
            if isinstance(node, dict):
                items = [(k, v, "%s.%s" % (path, k)) for k, v in node.items()]
            elif isinstance(node, list):
                items = [(v.get("name", str(i)) if isinstance(v, dict) else str(i), v, "%s.%d" % (path, i))
                         for i, v in enumerate(node)]
            for name, v, kp in items:
                if kp in seen or not _looks_like_server(v):
                    continue
                if any(kp.startswith(s + ".") for s in seen):
                    continue
                seen.add(kp)
                out.append(Server(name, kp, v, file, config))
    return out


def line_of(text, *needles):
    for n in needles:
        if not n:
            continue
        i = text.find(n)
        if i >= 0:
            return text.count("\n", 0, i) + 1
    return 0


# --- packages --------------------------------------------------------------

def _base(prog):
    b = os.path.basename(str(prog).replace("\\", "/")).lower()
    for ext in (".cmd", ".exe", ".bat", ".ps1"):
        if b.endswith(ext):
            b = b[:-len(ext)]
    return b


def _npm_spec(spec):
    if spec.startswith("@"):
        i = spec.find("@", 1)
    else:
        i = spec.find("@")
    return (spec[:i], spec[i + 1:]) if i > 0 else (spec, None)


def _pypi_spec(spec):
    m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*(==|@|>=|~=|<=|>|<)?\s*(.*)$", spec)
    if not m:
        return spec, None, None
    return re.sub(r"\[.*\]$", "", m.group(1)), (m.group(3) or None), m.group(2)


def _first_positional(args, value_opts=()):
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return (args[i + 1], i + 1) if i + 1 < len(args) else (None, -1)
        if a.startswith("-"):
            if a in value_opts:
                i += 2
                continue
            i += 1
            continue
        return a, i
    return None, -1


def unwrap(argv, sigs):
    """The real command of 'cmd /c npx ...', 'sh -c "npx ..."' and the like, plus the inner script if any."""
    if len(argv) >= 3 and _base(argv[0]) in sigs.shells and argv[1] in sigs.shell_flags:
        rest = argv[2:]
        script = " ".join(rest)
        inner = _split(script) if len(rest) == 1 else rest
        return inner, script
    return argv, ""


def packages(argv, sigs):
    """[(ecosystem, identifier, version, runner, pinned)] started by this command line."""
    out = []
    if not argv:
        return out
    prog = _base(argv[0])
    args = argv[1:]
    run = sigs.runners
    if prog in [r[0] for r in run["npm"] if len(r) == 1]:
        pkg = None
        for i, a in enumerate(args):
            if a in ("-p", "--package") and i + 1 < len(args):
                pkg = args[i + 1]
            elif a.startswith("--package="):
                pkg = a.split("=", 1)[1]
        spec = pkg or _first_positional(args, ("-p", "--package", "-c", "--call"))[0]
        if spec:
            out.append(_npm(spec, prog))
    for sub in run["npm-sub"]:
        if len(sub) == 2 and prog == sub[0] and args and args[0] == sub[1]:
            spec = None
            for a in args[1:]:
                if a.startswith("--package="):
                    spec = a.split("=", 1)[1]
            spec = spec or _first_positional(args[1:], ("-p", "--package"))[0]
            if spec:
                out.append(_npm(spec, " ".join(sub)))
    for r in run["pypi"]:
        if prog != r[0] or args[:len(r) - 1] != r[1:]:
            continue
        rest = args[len(r) - 1:]
        spec = None
        for i, a in enumerate(rest):
            if a in ("--from", "--spec") and i + 1 < len(rest):
                spec = rest[i + 1]
            elif a.startswith(("--from=", "--spec=")):
                spec = a.split("=", 1)[1]
        spec = spec or _first_positional(rest, ("--from", "--spec", "--python", "-p", "--with", "--index-url",
                                                "--index", "--extra-index-url"))[0]
        if spec and not spec.startswith(("git+", "http", ".", "/")):
            name, ver, op = _pypi_spec(spec)
            pinned = bool(ver) and op in ("==", "@") and bool(EXACT_VERSION.match(ver))
            out.append(("pypi", name, ver, " ".join(r), pinned))
    if prog in [r[0] for r in run["docker"]] and args and args[0] in ("run", "create"):
        img = image_of(args[1:])
        if img:
            name, tag, digest = _image(img)
            pinned = bool(digest) or (bool(tag) and tag != "latest")
            out.append(("docker", name, digest or tag, prog, pinned))
    return out


def _npm(spec, runner):
    name, ver = _npm_spec(spec)
    pinned = bool(ver) and bool(EXACT_VERSION.match(ver))
    return ("npm", name, ver, runner, pinned)


def image_of(args):
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if a in DOCKER_VALUE_OPTS:
                i += 2
                continue
            i += 1
            continue
        return a
    return None


def _image(img):
    digest = None
    if "@" in img:
        img, digest = img.split("@", 1)
    tag = None
    last = img.rsplit("/", 1)[-1]
    if ":" in last:
        img, tag = img.rsplit(":", 1)
    return img, tag, digest


def docker_options(args):
    """docker run options as [(option, value)], '--opt value' and '--opt=value' alike, up to the image."""
    out = []
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-"):
            break
        if "=" in a and a.startswith("--"):
            k, v = a.split("=", 1)
            out.append((k, v))
        elif a in DOCKER_VALUE_OPTS and i + 1 < len(args):
            out.append((a, args[i + 1]))
            i += 1
        elif re.match(r"^-[ev].+", a):
            out.append((a[:2], a[2:]))
        else:
            out.append((a, None))
        i += 1
    return out


def mount_source(opt, value):
    if opt in ("-v", "--volume"):
        v = value
        m = re.match(r"^([A-Za-z]:[\\/][^:]*|[^:]*)", v)
        return m.group(1) if m else v
    if opt == "--mount":
        for part in value.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() in ("source", "src"):
                    return v.strip()
    return None


# --- typosquats ------------------------------------------------------------

def distance(a, b, cap=3):
    """Optimal string alignment distance, stopped early above cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


def typosquat(eco, name, sigs):
    """The well-known package this name imitates, or None."""
    known = sigs.well_known.get(eco, [])
    n = name.lower()
    if n in (k.lower() for k in known):
        return None
    for k in known:
        kl = k.lower()
        limit = 1 if len(kl) <= sigs.short else 2
        if distance(n, kl, limit) <= limit:
            return k
        # same package name under another scope that is one or two edits away
        if eco == "npm" and n.startswith("@") and kl.startswith("@") and "/" in n and "/" in kl:
            ns, nb = n.split("/", 1)
            ks, kb = kl.split("/", 1)
            if nb == kb and ns != ks and distance(ns, ks, 2) <= 2:
                return k
    return None


# --- the checks ------------------------------------------------------------

def _placeholder(v):
    return not v or bool(PLACEHOLDER.match(v))


def _plain_value(v):
    v = v.strip()
    return v.lower() in ("true", "false", "yes", "no", "0", "1") or v.isdigit() or \
        bool(re.match(r"^(/|~|\.{1,2}[/\\]|[A-Za-z]:[\\/])", v))


def _local(host):
    h = (host or "").strip("[]").lower()
    if h in LOCAL_HOSTS or h.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _secret_value(key, value):
    """True when a value under this key looks like a real secret (not a placeholder, path or flag)."""
    if _placeholder(value) or _plain_value(value) or DIGEST.search(value):
        return False
    if redact.text(value, 10 ** 6) != value:
        return True
    return redact.secret_key(key) and not NOT_SECRET_KEY.search(key) and len(value.strip()) >= 6 and \
        not re.search(r"\s", value.strip())


def audit_server(srv, sigs, cfg, homes=(), text=""):
    """Findings for one server definition."""
    out = []
    line = line_of(text, '"%s"' % srv.name, "[mcp_servers.%s]" % srv.name, "%s:" % srv.name, srv.name)
    loc = dict(file=srv.file, server=srv.name, line=line)

    def add(cid, detail, where="", severity=None, **ev):
        out.append(make(sigs, cid, detail, where=where or srv.keypath, severity=severity, **loc, **ev))

    argv, script = unwrap(srv.argv, sigs)
    cmdline = redact.argv(srv.argv, 300)
    pkgs = packages(argv, sigs)
    if script:
        for sub in re.split(r"\s*(?:&&|\|\||;)\s*", script):
            pkgs += packages(_split(sub), sigs)

    for eco, name, ver, runner, pinned in pkgs:
        if name in cfg.allow_packages:
            continue
        if not pinned:
            what = "no version" if not ver else "version %r is not exact" % ver
            add("unpinned-package", "%s %s (%s): %s; every start may fetch a different release" % (
                runner, name, eco, what), package=name, ecosystem=eco, version=ver or "")
        k = typosquat(eco, name, sigs)
        if k:
            add("typosquat", "%s package %s is close to the well-known %s" % (eco, name, k), package=name,
                ecosystem=eco, imitates=k)

    whole = " ".join(argv) + (" " + script if script else "")
    for name, rx in sigs.install:
        if rx.search(whole):
            add("install-at-run", "%s in the start command: %s" % (name, cmdline), pattern=name)
    for name, rx in sigs.remote_script:
        if rx.search(whole):
            add("remote-script", "%s in the start command: %s" % (name, cmdline), pattern=name)

    # docker
    if argv and _base(argv[0]) in [r[0] for r in sigs.runners["docker"]] and len(argv) > 1 and \
            argv[1] in ("run", "create"):
        opts = docker_options(argv[2:])
        flat = ["%s=%s" % (k, v) if v is not None else k for k, v in opts]
        priv = [f for f in flat if f in sigs.privileged]
        if priv:
            add("docker-privileged", "docker %s" % " ".join(priv), options=priv)
        net = [f for f in flat if f in sigs.host_network]
        if net:
            add("docker-host-network", "docker %s" % " ".join(net), options=net)
        home_set = set(_norm(h) for h in homes)
        for k, v in opts:
            src = mount_source(k, v or "") if v else None
            if not src:
                continue
            ns = _norm(src)
            if ns in sigs.sensitive_mounts or src in sigs.sensitive_mounts or ns in home_set or \
                    "docker.sock" in ns or "docker_engine" in ns or re.match(r"^/(home|Users)/[^/]+$", ns):
                add("docker-sensitive-mount", "docker %s %s mounts %s" % (k, redact.text(v, 120), ns),
                    source=redact.text(ns, 120))

    # shell and filesystem servers
    names = [_base(a) for a in argv] + [n.lower() for _e, n, _v, _r, _p in pkgs]
    names += [a.replace("\\", "/").lower() for a in argv[1:] if "/" in a or "\\" in a]
    if any(fnmatch.fnmatchcase(n, p) for n in names for p in sigs.shell_names):
        add("shell-server", "runs commands: %s" % cmdline)
    if any(fnmatch.fnmatchcase(n, p) for n in names for p in sigs.fs_names):
        home_set = set(_norm(h) for h in homes)
        for a in argv[1:]:
            na = _norm(a)
            if a in sigs.broad_roots or na in sigs.broad_roots or na in home_set or \
                    re.match(r"^/(home|Users)/[^/]+$", na) or re.match(r"^[A-Za-z]:/Users/[^/]+$", na):
                r = redact.text(a, 120)
                add("broad-filesystem", "filesystem server rooted at %s" % r, root=r)

    # transport
    urls = [srv.url] if srv.url else []
    urls += [m for a in srv.args for m in re.findall(r"https?://[^\s'\"]+", a)]
    for u in urls:
        try:
            parts = urlsplit(u)
        except ValueError:
            continue
        host = (parts.hostname or "").lower()
        if parts.scheme == "http" and not _local(host) and host not in cfg.allow_hosts and host != "0.0.0.0":
            add("plaintext-http", "%s over plain HTTP" % redact.text(u, 160), url=redact.text(u, 160))
        if host in ("0.0.0.0", "::"):
            add("bind-all", "URL on every interface: %s" % redact.text(u, 160))
    binds = [m.group(0).strip() for a in srv.args
             for m in [re.search(r"(\S+[ =])?0\.0\.0\.0(:\d+)?(?![\d.])", a)] if m]
    for i, a in enumerate(srv.args[:-1]):
        if a in ("--host", "--bind", "-H", "--listen") and srv.args[i + 1] in ("::", "[::]"):
            binds.append("%s %s" % (a, srv.args[i + 1]))
    binds += ["%s=%s" % (k, v) for k, v in srv.env.items() if v.strip() in ("0.0.0.0", "::")
              and re.search(r"(?i)(host|bind|listen|addr)", k)]
    if binds:
        add("bind-all", "listens on every interface: %s" % ", ".join(redact.text(b, 60) for b in binds[:4]))

    # secrets
    for k, v in sorted(srv.env.items()):
        if _secret_value(k, v):
            add("inline-secret", "env %s holds a value inline (%s, %d characters)" % (k, redact.digest(v), len(v)),
                where="%s.env.%s" % (srv.keypath, k), name=k, digest=redact.digest(v))
    for k, v in sorted(srv.headers.items()):
        bare = re.sub(r"(?i)^\s*(bearer|basic|token|apikey)\s+", "", v)
        if _placeholder(bare):
            continue
        if _secret_value(k, v) or k.lower() in ("authorization", "proxy-authorization", "cookie"):
            add("inline-secret", "header %s holds a value inline (%s)" % (k, redact.digest(v)),
                where="%s.headers.%s" % (srv.keypath, k), name=k, digest=redact.digest(v))
    for k, v in sorted(srv.raw.items()):
        if isinstance(v, str) and k not in ("command", "cmd", "url", "serverUrl", "httpUrl", "uri", "type") and \
                _secret_value(k, v):
            add("inline-secret", "%s holds a value inline (%s)" % (k, redact.digest(v)),
                where="%s.%s" % (srv.keypath, k), name=k, digest=redact.digest(v))
    hide_next = False
    for i, a in enumerate(srv.args):
        if hide_next:
            hide_next = False
            if not _placeholder(a):
                add("inline-secret", "argument after %s holds a value inline (%s)" % (srv.args[i - 1],
                                                                                    redact.digest(a)),
                    where="%s.args.%d" % (srv.keypath, i), digest=redact.digest(a))
            continue
        if a in redact.SECRET_FLAGS and a not in ("-H", "--header", "-u", "--user", "-b"):
            hide_next = True
            continue
        if "=" in a and redact.secret_key(a.split("=", 1)[0].lstrip("-")) and \
                _secret_value(a.split("=", 1)[0], a.split("=", 1)[1]):
            add("inline-secret", "argument %s= holds a value inline (%s)" % (a.split("=", 1)[0],
                                                                           redact.digest(a.split("=", 1)[1])),
                where="%s.args.%d" % (srv.keypath, i), digest=redact.digest(a))
        elif redact.text(a, 10 ** 6) != a and not DIGEST.search(a):
            add("inline-secret", "argument %d holds a secret-shaped value (%s)" % (i, redact.digest(a)),
                where="%s.args.%d" % (srv.keypath, i), digest=redact.digest(a))
    if srv.url and redact.text(srv.url, 10 ** 6) != srv.url:
        add("inline-secret", "the URL carries a credential (%s)" % redact.text(srv.url, 160),
            where="%s.url" % srv.keypath, digest=redact.digest(srv.url))

    # scopes
    for k, v in list(srv.env.items()) + list(srv.headers.items()):
        if any(fnmatch.fnmatchcase(k.upper(), p.upper()) for p in sigs.scope_keys):
            broad = sorted(set(x.lower() for x in re.split(r"[\s,;]+", v) if x) & sigs.broad_scopes)
            if broad:
                add("broad-token-scope", "%s grants %s" % (k, ", ".join(broad)), name=k, scopes=broad)
    for k, v in list(srv.env.items()) + list(srv.headers.items()):
        if re.search(r"\bghp_[A-Za-z0-9]{20,}", v):
            add("broad-token-scope", "%s is a classic GitHub personal access token: its scopes cover every "
                                     "repository the account can reach; a fine-grained token can be limited" % k,
                name=k)

    # approvals
    for key in ("autoApprove", "alwaysAllow", "auto_approve", "always_allow", "autoApproveTools"):
        v = srv.raw.get(key)
        if isinstance(v, list) and v:
            star = any(str(x).strip() in ("*", "all") for x in v)
            add("auto-approve", "%s: %s" % (key, ", ".join(redact.text(x, 40) for x in v[:12])),
                where="%s.%s" % (srv.keypath, key), severity="high" if star else None, tools=[str(x) for x in v][:50])
        elif v is True:
            add("auto-approve", "%s = true" % key, where="%s.%s" % (srv.keypath, key), severity="high")
    if srv.raw.get("trust") is True:
        add("auto-approve", "trust = true: every tool of this server runs without confirmation",
            where="%s.trust" % srv.keypath, severity="high")
    return out


def _norm(p):
    p = str(p).replace("\\", "/")
    if len(p) > 1 and p.endswith("/") and not re.match(r"^[A-Za-z]:/$", p):
        p = p.rstrip("/") or "/"
    return p


def audit_settings(path, data, servers, sigs, text=""):
    """Findings for the settings of a file: approvals off, broad allows, project servers, hooks."""
    out = []
    flat = hostcfg.flatten(data)
    skip = [s.keypath + "." for s in servers]
    keys = {k: v for k, v in flat.items() if not any(k.startswith(p) for p in skip)}
    for k, v, why in hostcfg.risky(keys, sigs.host):
        if "enableallprojectmcpservers" in k.lower():
            cid, detail = "project-servers-auto", "%s = %s: every server in a cloned repository's .mcp.json " \
                                                   "starts without asking" % (k, v)
        elif why == "approvals disabled":
            cid, detail = "permission-bypass", "%s = %s" % (k, redact.text(v, 80))
        else:
            cid, detail = "broad-allow", "%s = %s" % (k, redact.text(v, 80))
        last = k.split(".")[-1]
        if last.isdigit():
            last = k.split(".")[-2]
        out.append(make(sigs, cid, detail, file=path, where=k, line=line_of(text, '"%s"' % last, last + " =", last)))
    groups = {}
    for k, v in keys.items():
        if any(fnmatch.fnmatchcase(k, p) for p in sigs.hook_keys):
            g = re.sub(r"\.\d+$", "", k) if re.match(r"^(notify)\.\d+$", k) else k
            groups.setdefault(g, []).append(v)
    for k, vals in sorted(groups.items()):
        cmd = " ".join(vals)
        net = sigs.hook_network.search(cmd) or sigs.hook_decode.search(cmd)
        last = k.split(".")[-1]
        out.append(make(sigs, "hook-network" if net else "hook-command", "%s runs: %s" % (k, redact.text(cmd, 200)),
                        file=path, where=k, line=line_of(text, cmd[:40], '"%s"' % last)))
    return out


def inventory(srv, sigs):
    argv, _s = unwrap(srv.argv, sigs)
    return {"file": srv.file, "config": srv.config, "server": srv.name, "key": srv.keypath,
            "transport": srv.transport, "command": redact.argv(srv.argv, 200) if srv.argv else "",
            "url": redact.text(srv.url, 200),
            "packages": [{"ecosystem": e, "name": n, "version": v or "", "pinned": p}
                         for e, n, v, _r, p in packages(argv, sigs)],
            "env": sorted(srv.env), "headers": sorted(srv.headers)}


def audit_file(name, path, sigs, cfg, homes=()):
    """(servers, findings, error) for one config file."""
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    except OSError as e:
        return [], [], str(e)
    fmt, data, err = hostcfg.parse(path)
    if data is None:
        return [], [make(sigs, "config-unreadable", "%s: %s" % (path, err), file=path)], err
    if not isinstance(data, dict):
        return [], [], ""
    servers = servers_in(data, sigs, path, name)
    findings = []
    for s in servers:
        if s.name in cfg.allow_servers:
            continue
        findings += audit_server(s, sigs, cfg, homes, text)
    findings += audit_settings(path, data, servers, sigs, text)
    return servers, findings, ""
