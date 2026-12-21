# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""nginx: a deny include file, tested before every reload.

    deny_file   'deny <address>;' lines, for http { } or server { }:
                    include /etc/nginx/agentwall/respond-deny.conf;
    flags_file  optional, 'limit' and 'challenge' decisions as geo entries:
                    geo $aw_respond { default ""; include /etc/nginx/agentwall/respond-flags.conf; }
                then use $aw_respond in your own limit_req zone key or map.

Files are written atomically (temporary file and rename), 'nginx -t' runs
before each reload and the previous files are put back when it fails.
Reloads are coalesced: at most one per min_reload_interval seconds, the
rest wait for the next daemon tick. For nginx in a container set
test_command and reload_command to 'docker exec NAME nginx -t' and
'docker exec NAME nginx -s reload', and mount the directory into it.
"""

import os
import shlex
import time

from . import Backend, CommandError, all_failed, register

HEADER = ("# Written by agentwall respond; changes here are overwritten.\n"
          "# %s\n")


@register
class Nginx(Backend):
    name = "nginx"
    supports = ("ban", "limit", "challenge")
    self_expiring = False

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.deny_file = section.path("deny_file", "/etc/nginx/agentwall/respond-deny.conf")
        self.flags_file = section.path("flags_file", "")
        self.test_cmd = shlex.split(section.get("test_command", "nginx -t"))
        self.reload_cmd = shlex.split(section.get("reload_command", "nginx -s reload"))
        self.min_interval = section.float("min_reload_interval", 10)
        self.entries = {}          # target -> Item
        self.dirty = False
        self.last_reload = 0.0
        self.waiting = []          # ban ids applied but not reloaded yet

    def refuse(self, item):
        why = super().refuse(item)
        if not why and item.action != "ban" and not self.flags_file:
            return "nginx: %s needs flags_file" % item.action
        return why

    def ensure(self):
        if not self.runner.dry_run and not os.path.exists(self.deny_file):
            self._write_all(time.time())     # an empty file, so 'include' works from the start
        self.ready = True

    def render(self, now):
        deny, flags = [], []
        for t in sorted(self.entries):
            it = self.entries[t]
            if it.expires <= now:
                continue
            until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(it.expires))
            if it.action == "ban":
                deny.append("deny %s;  # %s until %s\n" % (t, it.rule or "-", until))
            else:
                flags.append("%s %s;  # %s until %s\n" % (t, it.action, it.rule or "-", until))
        d = HEADER % "include inside http { } or server { }" + "".join(deny)
        f = HEADER % 'include inside: geo $aw_respond { default ""; include THIS_FILE; }' + "".join(flags)
        return d, f

    @staticmethod
    def _atomic(path, text):
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)

    @staticmethod
    def _read(path):
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return None

    def _write_all(self, now):
        deny, flags = self.render(now)
        files = [(self.deny_file, deny)] + ([(self.flags_file, flags)] if self.flags_file else [])
        if self.runner.dry_run:
            for path, text in files:
                self.runner._say("would write %s:\n%s" % (path, text.rstrip("\n")))
            return files, {}
        old = {path: self._read(path) for path, _t in files}
        changed = False
        for path, text in files:
            if old[path] != text:
                self._atomic(path, text)
                changed = True
        return files, (old if changed else None)

    def _commit(self, now, force=False):
        """Write, test and reload when due. Returns '' or an error message."""
        if not self.dirty:
            return ""
        if not force and now - self.last_reload < self.min_interval:
            return "pending"
        self.dirty = False
        _files, old = self._write_all(now)
        if old is None:
            return ""
        try:
            self.run(self.test_cmd)
        except CommandError as e:
            for path, text in old.items():
                if text is None:
                    try:
                        os.remove(path)
                    except OSError:
                        pass
                else:
                    self._atomic(path, text)
            return "nginx -t failed, previous file restored: %s" % e
        try:
            self.run(self.reload_cmd)
        except CommandError as e:
            return "reload failed: %s" % e
        self.last_reload = now
        return ""

    def _result(self, items, err, done):
        if err == "pending":
            self.waiting.extend(it.ban_id for it in items)
            return {it.ban_id: ("applied", "written at next reload") for it in items}
        if err:
            self.dirty = True
            return all_failed(items, err)
        return {it.ban_id: ("applied", done) for it in items}

    def _apply(self, items):
        for it in items:
            self.entries[it.target] = it
        self.dirty = True
        return self._result(items, self._commit(time.time()), "written and reloaded")

    def _remove(self, items):
        for it in items:
            self.entries.pop(it.target, None)
        self.dirty = True
        return self._result(items, self._commit(time.time()), "removed and reloaded")

    def flush(self, now=None):
        err = self._commit(now or time.time(), force=now is None)
        if err and err != "pending":
            return {bid: ("failed", err) for bid in (self.waiting or [None])}
        if not err:
            self.waiting = []
        return {}

    def load(self, items):
        """Replace everything with these items (sync)."""
        new = {it.target: it for it in items}
        if ({t: (i.action, i.ban_id, int(i.expires)) for t, i in new.items()} !=
                {t: (i.action, i.ban_id, int(i.expires)) for t, i in self.entries.items()}):
            self.dirty = True
        self.entries = new

    def current(self):
        text = self._read(self.deny_file) or ""
        out = set()
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("deny "):
                out.add(line[5:].split(";", 1)[0].strip())
        if self.flags_file:
            for line in (self._read(self.flags_file) or "").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    out.add(line.split()[0])
        return out

