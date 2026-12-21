# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Enforcement backends and the machinery shared by all of them.

Every backend gets batches of items (address or network, action, TTL,
reason) and must be idempotent: applying a ban twice, or removing one that
is already gone, is not an error. Commands run with a timeout and an argv
list (never a shell). With dry_run the exact commands and HTTP calls are
printed and nothing is executed.

The Actuators class runs each backend on its own thread with its own queue,
so a slow or broken backend never holds up the others or the engine; the
results come back on a queue the daemon reads.
"""

import hashlib
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

UA = "agentwall-respond/0.1"


class Item:
    __slots__ = ("ban_id", "target", "action", "ttl", "expires", "reason", "rule", "signals")

    def __init__(self, ban_id, target, action, ttl, expires, reason="", rule="", signals=None):
        self.ban_id = ban_id
        self.target = target
        self.action = action
        self.ttl = int(max(1, ttl))
        self.expires = expires
        self.reason = reason or ""
        self.rule = rule or ""
        self.signals = signals or []

    @property
    def is_net(self):
        return "/" in self.target

    @property
    def v6(self):
        return ":" in self.target

    @classmethod
    def from_ban(cls, b, now):
        return cls(b.id, b.target, b.action, max(1, int(b.expires - now)), b.expires, b.reason, b.rule, b.signals)

    def as_dict(self):
        return {"target": self.target, "action": self.action, "ttl": self.ttl,
                "expires": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.expires)),
                "reason": self.reason, "rule": self.rule, "signals": self.signals}


class CommandError(RuntimeError):
    pass


class Runner:
    """Runs commands and HTTP requests, or prints them in dry-run mode."""

    def __init__(self, dry_run=False, out=None):
        self.dry_run = dry_run
        self.out = out or sys.stdout
        self.lock = threading.Lock()
        self.calls = []

    def _say(self, text):
        with self.lock:
            self.out.write(text + "\n")
            self.out.flush()

    def run(self, argv, input_text=None, timeout=10.0, check=True, ok_codes=(0,), readonly=False):
        """Run argv. In dry-run mode print it instead, unless readonly (state reads for diffs)."""
        argv = list(argv)
        self.calls.append(("run", argv, input_text))
        if self.dry_run and not readonly:
            line = "would run: %s" % " ".join(shlex.quote(a) for a in argv)
            if input_text:
                line += " <<'EOF'\n%sEOF" % (input_text if input_text.endswith("\n") else input_text + "\n")
            self._say(line)
            return 0, "", ""
        try:
            kw = {"input": input_text} if input_text is not None else {"stdin": subprocess.DEVNULL}
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                               timeout=timeout, **kw)
        except FileNotFoundError:
            raise CommandError("%s: command not found" % argv[0])
        except subprocess.TimeoutExpired:
            raise CommandError("%s: timed out after %gs" % (argv[0], timeout))
        if check and p.returncode not in ok_codes:
            msg = [l.strip() for l in (p.stderr or p.stdout or "").splitlines() if l.strip()]
            # nft prints the offending line and a caret line after the message,
            # nginx -t prints "syntax is ok" before its [emerg] line.
            errs = [l for l in msg if l.lower().startswith("error")
                    or "[emerg]" in l or "[error]" in l or "[crit]" in l]
            text = (errs[0] if errs else (msg[0] if msg else "no output"))[:300]
            raise CommandError("%s exited with %d: %s" % (" ".join(argv[:3]), p.returncode, text))
        return p.returncode, p.stdout, p.stderr

    def http(self, method, url, body=None, headers=None, timeout=10.0, show_body=True, secret_headers=(),
             readonly=False):
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body, separators=(",", ":")).encode("utf-8")
        hdrs = {"User-Agent": UA}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        hdrs.update(headers or {})
        self.calls.append(("http", method, url, data))
        if self.dry_run and not readonly:
            shown = {k: ("<redacted>" if k.lower() in ("authorization",) or k in secret_headers else v)
                     for k, v in hdrs.items() if k != "User-Agent"}
            line = "would %s %s" % (method, url)
            if shown:
                line += "  headers: %s" % json.dumps(shown, sort_keys=True)
            if data is not None and show_body:
                line += "\n  body: %s" % data.decode("utf-8")
            self._say(line)
            return 200, {}
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(4 * 1024 * 1024)
                code = resp.status
        except urllib.error.HTTPError as e:
            raw = e.read(65536)
            code = e.code
        except (urllib.error.URLError, OSError) as e:
            raise CommandError("%s %s: %s" % (method, url, getattr(e, "reason", e)))
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            payload = {"_raw": raw[:300].decode("utf-8", "replace")}
        return code, payload


class Backend:
    """Base class. Subclasses set name and supports, and implement _apply/_remove."""

    name = "backend"
    supports = ("ban",)
    self_expiring = False      # the backend drops entries at their TTL on its own

    def __init__(self, section, runner, options=None):
        self.section = section
        self.runner = runner
        self.options = options or {}
        self.timeout = section.float("timeout", 10) if section is not None else 10.0
        self.sudo = section.bool("sudo", False) if section is not None else False
        self.ready = False

    def run(self, argv, input_text=None, check=True, ok_codes=(0,), readonly=False):
        argv = (["sudo", "-n"] + list(argv)) if self.sudo else list(argv)
        return self.runner.run(argv, input_text, self.timeout, check, ok_codes, readonly)

    def ensure(self):
        """Create whatever the backend needs (tables, sets, chains). Idempotent."""
        self.ready = True

    def refuse(self, item):
        """Why this backend leaves item alone, or ''."""
        if item.action not in self.supports:
            return "%s does not support %s" % (self.name, item.action)
        return ""

    def apply(self, items):
        """{ban id: (status, detail)} for every item; status applied, skipped or failed."""
        out, todo = {}, []
        for it in items:
            why = self.refuse(it)
            if why:
                out[it.ban_id] = ("skipped", why)
            else:
                todo.append(it)
        if todo:
            if not self.ready:
                self.ensure()
            out.update(self._apply(todo))
        return out

    def remove(self, items):
        todo = [it for it in items if not self.refuse(it)]
        out = {it.ban_id: ("skipped", self.refuse(it)) for it in items if self.refuse(it)}
        if todo:
            if not self.ready:
                self.ensure()
            out.update(self._remove(todo))
        return out

    def load(self, items):
        """Tell a backend that keeps its own list (nginx file) which bans are active, without applying."""
        return None

    def current(self):
        """Targets the backend holds now (set of strings), or None when it cannot be read."""
        return None

    def flush(self, now):
        """Called on every daemon tick, for deferred work (coalesced reloads)."""
        return None

    def _apply(self, items):
        raise NotImplementedError

    def _remove(self, items):
        raise NotImplementedError


def all_ok(items, detail="ok"):
    return {it.ban_id: ("applied", detail) for it in items}


def all_failed(items, err):
    return {it.ban_id: ("failed", str(err)) for it in items}


def env_secret(name):
    if not name:
        return ""
    return os.environ.get(name, "")


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


REGISTRY = {}


def register(cls):
    REGISTRY[cls.name] = cls
    return cls


def load_all():
    # Imported for their register() side effect.
    from . import cloudflare, crowdsec, fail2ban, ipset, nftables, nginx, webhook, wordpress  # noqa: F401
    return REGISTRY


def build(cfg, runner, only=None):
    """Backend instances for every enabled [backend:...] section."""
    reg = load_all()
    out = []
    for name in cfg.backends:
        if only and name not in only:
            continue
        out.append(reg[name](cfg.backend(name), runner))
    return out


class Actuators:
    """One worker thread per backend; results come back on self.results."""

    def __init__(self, backends):
        self.backends = list(backends)
        self.results = queue.Queue()
        self.queues = {}
        self.health = {b.name: {"ok": 0, "failed": 0, "last_error": "", "last_error_at": None, "pending": 0}
                       for b in self.backends}
        self.threads = []

    def start(self):
        for b in self.backends:
            q = queue.Queue(maxsize=1000)
            self.queues[b.name] = q
            t = threading.Thread(target=self._work, args=(b, q), name="aw-backend-" + b.name, daemon=True)
            t.start()
            self.threads.append(t)

    def _work(self, b, q):
        while True:
            job = q.get()
            if job is None:
                return
            op, items = job
            self.results.put((b.name, op, self._call(b, op, items)))
            self.health[b.name]["pending"] = q.qsize()

    def _call(self, b, op, items):
        try:
            if op == "apply":
                res = b.apply(items)
            elif op == "remove":
                res = b.remove(items)
            elif op == "flush":
                res = b.flush(items) or {}
            elif op == "ensure":
                b.ensure()
                res = {}
            elif op == "load":
                b.load(items)
                res = {}
            else:
                res = {}
        except Exception as e:  # isolation: one failing backend reports, never raises
            res = all_failed(items if isinstance(items, list) else [], "%s: %s" % (e.__class__.__name__, e))
            if not res:
                res = {None: ("failed", "%s: %s" % (e.__class__.__name__, e))}
        h = self.health[b.name]
        for status, detail in res.values():
            if status == "failed":
                h["failed"] += 1
                h["last_error"] = detail
                h["last_error_at"] = time.time()
            elif status == "applied":
                h["ok"] += 1
        return res

    def submit(self, op, items):
        for b in self.backends:
            q = self.queues.get(b.name)
            if q is None:
                continue
            try:
                q.put_nowait((op, list(items) if isinstance(items, list) else items))
            except queue.Full:
                self.results.put((b.name, op, all_failed(items if isinstance(items, list) else [],
                                                         "backend queue full")))

    def run_now(self, op, items, timeout=60.0):
        """Run op on every backend in parallel and wait: {backend: {ban id: (status, detail)}}."""
        out = {}
        threads = []

        def one(b):
            out[b.name] = self._call(b, op, items)

        for b in self.backends:
            t = threading.Thread(target=one, args=(b,), daemon=True)
            t.start()
            threads.append((b, t))
        deadline = time.time() + timeout
        for b, t in threads:
            t.join(max(0.0, deadline - time.time()))
            if t.is_alive():
                out[b.name] = all_failed(items if isinstance(items, list) else [], "timed out")
        return out

    def stop(self):
        for q in self.queues.values():
            try:
                q.put_nowait(None)
            except queue.Full:
                pass
