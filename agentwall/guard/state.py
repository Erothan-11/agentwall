# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What guard remembers between runs: devices and networks seen per account.

Only pseudonyms and times are stored (no address, no username, no User-
Agent): for each account HMAC, the device HMACs and network HMACs of its
good logins with the time each was last seen, and whether the account
belongs to staff. It is what 'new device and new network, then a sensitive
action' needs, and nothing else. Entries older than [guard] retention are
dropped on every save and by 'agentwall guard purge'. The file is written
atomically with mode 600.
"""

import json
import os
import tempfile

SCHEMA = "agentwall-guard-state/1"
MAX_PER_ACCOUNT = 20


class State:
    def __init__(self, path=None):
        self.path = path
        self.accounts = {}
        self.meta = {}
        if path and path != ":memory:" and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if data.get("schema") != SCHEMA:
                raise ValueError("%s is not a guard state file" % path)
            self.accounts = data.get("accounts") or {}
            self.meta = data.get("meta") or {}

    def login(self, account, device, network, t, staff=False):
        """Record a good login. Returns (new_device, new_network, had_history)."""
        a = self.accounts.setdefault(account, {"d": {}, "n": {}, "s": False, "l": t})
        had = bool(a["d"] or a["n"])
        new_d = bool(device) and device not in a["d"]
        new_n = bool(network) and network not in a["n"]
        if device:
            a["d"][device] = max(t, a["d"].get(device, 0))
        if network:
            a["n"][network] = max(t, a["n"].get(network, 0))
        for k in ("d", "n"):
            if len(a[k]) > MAX_PER_ACCOUNT:
                for old in sorted(a[k], key=a[k].get)[:len(a[k]) - MAX_PER_ACCOUNT]:
                    del a[k][old]
        a["s"] = bool(a["s"] or staff)
        a["l"] = max(a["l"], t)
        return new_d, new_n, had

    def is_staff(self, account):
        a = self.accounts.get(account)
        return bool(a and a.get("s"))

    def purge(self, now, retention):
        """Drop what is older than retention. Returns the number of values removed."""
        cutoff = now - retention
        removed = 0
        for acct in list(self.accounts):
            a = self.accounts[acct]
            for k in ("d", "n"):
                for v in [v for v, ts in a[k].items() if ts < cutoff]:
                    del a[k][v]
                    removed += 1
            if a["l"] < cutoff or not (a["d"] or a["n"]):
                del self.accounts[acct]
                removed += 1
        return removed

    def clear(self):
        n = len(self.accounts)
        self.accounts = {}
        return n

    def stats(self):
        times = [a["l"] for a in self.accounts.values()]
        return {"accounts": len(self.accounts),
                "devices": sum(len(a["d"]) for a in self.accounts.values()),
                "networks": sum(len(a["n"]) for a in self.accounts.values()),
                "oldest": min(times) if times else None, "newest": max(times) if times else None}

    def save(self):
        if not self.path or self.path == ":memory:":
            return
        write_private_json(self.path, {"schema": SCHEMA, "meta": self.meta, "accounts": self.accounts})


def write_private_json(path, data, mode=0o600):
    """Atomic write (temporary file and rename) with restrictive permissions."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".guard-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
