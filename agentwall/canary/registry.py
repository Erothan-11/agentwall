# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The canary registry: which token was placed where.

A JSON file with one entry per token: id, type, placement, creation time,
revocation time and SHA-256 hashes of the secret values. The values
themselves are not stored; they are derived again from the shared secret
when needed ('canary show --material').
"""

import json
import os
import time

from ..events import iso

SCHEMA = "agentwall-canary/1"


class Registry:
    def __init__(self, path):
        self.path = os.path.expanduser(path)
        self.tokens = []
        self._mtime = None
        self.load()

    def load(self):
        if not os.path.exists(self.path):
            self.tokens = []
            return
        with open(self.path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or data.get("schema") != SCHEMA:
            raise ValueError("%s is not an agentwall canary registry" % self.path)
        self.tokens = data.get("tokens", [])
        self._mtime = os.path.getmtime(self.path)

    def reload_if_changed(self):
        try:
            m = os.path.getmtime(self.path)
        except OSError:
            return
        if m != self._mtime:
            self.load()

    def save(self):
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"schema": SCHEMA, "tokens": self.tokens}, f, indent=2)
            f.write("\n")
        os.replace(tmp, self.path)
        self._mtime = os.path.getmtime(self.path)

    def add(self, tid, ttype, placement, hashes, note=""):
        entry = {"id": tid, "type": ttype, "placement": placement, "created": iso(time.time()),
                 "revoked": None, "note": note, "sha256": hashes}
        self.tokens.append(entry)
        return entry

    def get(self, tid):
        for t in self.tokens:
            if t["id"] == tid:
                return t
        return None

    def revoke(self, tid):
        t = self.get(tid)
        if t is None:
            raise ValueError("no token %s in %s" % (tid, self.path))
        if not t.get("revoked"):
            t["revoked"] = iso(time.time())
        return t
