# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Persistent state of respond: bans, decisions, evidence and control flags.

One sqlite file (WAL mode), so the daemon and the command line can use it
at the same time: 'respond ban', 'unban' and 'resume' write here, the
daemon picks the changes up on its next tick. Bans survive restarts, and
'respond sync' puts the active ones back into the backends after a reboot
or a firewall flush.

Retention is short by default (strategy.md, Boundaries): decisions and ended
bans are deleted after [respond] retention (30 days), evidence lines after
evidence_retention (7 days). Active bans are always kept.
"""

import json
import os
import sqlite3
import threading
import time

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS bans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    action TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    rule TEXT,
    reason TEXT,
    signals TEXT,
    evidence TEXT,
    refs TEXT,
    level INTEGER DEFAULT 0,
    ttl INTEGER NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    ended REAL,
    end_reason TEXT,
    hits INTEGER DEFAULT 0,
    last_hit REAL,
    backends TEXT
);
CREATE INDEX IF NOT EXISTS bans_target ON bans(target);
CREATE INDEX IF NOT EXISTS bans_status ON bans(status, expires);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    subject TEXT NOT NULL,
    target TEXT,
    action TEXT,
    outcome TEXT NOT NULL,
    rule TEXT,
    detail TEXT,
    signals TEXT,
    ban_id INTEGER
);
CREATE INDEX IF NOT EXISTS decisions_subject ON decisions(subject, ts);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    subject TEXT NOT NULL,
    signal TEXT NOT NULL,
    points REAL,
    detail TEXT,
    refs TEXT
);
CREATE INDEX IF NOT EXISTS evidence_subject ON evidence(subject, ts);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def _j(v):
    return json.dumps(v, separators=(",", ":"), sort_keys=True) if v is not None else None


def _uj(v, default=None):
    if v is None:
        return default
    try:
        return json.loads(v)
    except ValueError:
        return default


class Ban:
    FIELDS = ("id", "target", "action", "mode", "status", "rule", "reason", "signals", "evidence", "refs",
              "level", "ttl", "created", "expires", "ended", "end_reason", "hits", "last_hit", "backends")

    def __init__(self, row):
        for k in self.FIELDS:
            setattr(self, k, row[k])
        self.signals = _uj(self.signals, [])
        self.evidence = _uj(self.evidence, [])
        self.refs = _uj(self.refs, [])
        self.backends = _uj(self.backends, {})

    def remaining(self, now):
        return max(0.0, self.expires - now)

    def as_dict(self):
        return {k: getattr(self, k) for k in self.FIELDS}


class State:
    def __init__(self, path):
        self.path = path
        if path != ":memory:":
            d = os.path.dirname(os.path.abspath(path))
            os.makedirs(d, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=15, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            if path != ":memory:":
                self.db.execute("PRAGMA journal_mode=WAL")
                if os.name == "posix":
                    try:
                        os.chmod(path, 0o600)
                    except OSError:
                        pass
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
            if self.get_meta("schema") is None:
                self.set_meta("schema", SCHEMA_VERSION)

    def close(self):
        with self.lock:
            self.db.close()

    def _x(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args)

    # --- meta ---
    def get_meta(self, key, default=None):
        row = self._x("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return _uj(row["value"], default) if row else default

    def set_meta(self, key, value):
        self._x("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (key, _j(value)))

    # --- bans ---
    def add_ban(self, target, action, mode, rule, reason, signals, evidence, refs, level, ttl, now, backends=None):
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO bans(target, action, mode, status, rule, reason, signals, evidence, refs, level, ttl,"
                " created, expires, backends) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (target, action, mode, "active", rule, reason, _j(signals), _j(evidence), _j(refs), level, int(ttl),
                 now, now + ttl, _j(backends or {})))
            return cur.lastrowid

    def get_ban(self, ban_id):
        row = self._x("SELECT * FROM bans WHERE id=?", (ban_id,)).fetchone()
        return Ban(row) if row else None

    def active(self, now=None, mode=None, target=None):
        sql, args = "SELECT * FROM bans WHERE status='active'", []
        if now is not None:
            sql += " AND expires > ?"
            args.append(now)
        if mode:
            sql += " AND mode=?"
            args.append(mode)
        if target:
            sql += " AND target=?"
            args.append(target)
        return [Ban(r) for r in self._x(sql + " ORDER BY created", args).fetchall()]

    def bans(self, limit=200, target=None):
        sql, args = "SELECT * FROM bans", []
        if target:
            sql += " WHERE target=?"
            args.append(target)
        sql += " ORDER BY created DESC, id DESC LIMIT ?"
        args.append(limit)
        return [Ban(r) for r in self._x(sql, args).fetchall()]

    def due(self, now):
        return [Ban(r) for r in self._x("SELECT * FROM bans WHERE status='active' AND expires <= ? ORDER BY expires",
                                        (now,)).fetchall()]

    def end_ban(self, ban_id, now, status="expired", why=""):
        self._x("UPDATE bans SET status=?, ended=?, end_reason=? WHERE id=?", (status, now, why, ban_id))

    def extend_ban(self, ban_id, expires, ttl, level, rule, reason, signals, evidence, refs):
        self._x("UPDATE bans SET expires=?, ttl=?, level=?, rule=?, reason=?, signals=?, evidence=?, refs=? WHERE id=?",
                (expires, int(ttl), level, rule, reason, _j(signals), _j(evidence), _j(refs), ban_id))

    def set_backend(self, ban_id, backend, status, detail, now):
        with self.lock:
            row = self.db.execute("SELECT backends FROM bans WHERE id=?", (ban_id,)).fetchone()
            if not row:
                return
            b = _uj(row["backends"], {})
            b[backend] = {"status": status, "detail": (detail or "")[:300], "at": round(now, 3)}
            self.db.execute("UPDATE bans SET backends=? WHERE id=?", (_j(b), ban_id))

    def add_hits(self, counts, now):
        """counts: {ban id: hits}."""
        with self.lock:
            for bid, n in counts.items():
                self.db.execute("UPDATE bans SET hits=hits+?, last_hit=? WHERE id=?", (n, now, bid))

    def previous_bans(self, target, since, mode):
        """Bans of target that ran their course (not lifted by hand) since 'since': the repeat count."""
        row = self._x("SELECT COUNT(*) AS n FROM bans WHERE target=? AND created >= ? AND mode=? AND action='ban'"
                      " AND status='expired'", (target, since, mode)).fetchone()
        return row["n"]

    def bans_since(self, since, mode="enforce"):
        row = self._x("SELECT COUNT(*) AS n FROM bans WHERE created >= ? AND mode=? AND rule != 'manual'",
                      (since, mode)).fetchone()
        return row["n"]

    def count_active(self, mode=None):
        sql, args = "SELECT COUNT(*) AS n FROM bans WHERE status='active'", []
        if mode:
            sql += " AND mode=?"
            args.append(mode)
        return self._x(sql, args).fetchone()["n"]

    # --- decisions and evidence ---
    def log_decision(self, ts, subject, target, action, outcome, rule, detail, signals, ban_id=None):
        self._x("INSERT INTO decisions(ts, subject, target, action, outcome, rule, detail, signals, ban_id)"
                " VALUES(?,?,?,?,?,?,?,?,?)", (ts, subject, target, action, outcome, rule, detail, _j(signals), ban_id))

    def add_evidence(self, ts, subject, signal, points, detail, refs=None):
        self._x("INSERT INTO evidence(ts, subject, signal, points, detail, refs) VALUES(?,?,?,?,?,?)",
                (ts, subject, signal, points, detail, _j(refs or [])))

    def decisions(self, subject=None, limit=200):
        sql, args = "SELECT * FROM decisions", []
        if subject:
            sql += " WHERE subject=? OR target=?"
            args += [subject, subject]
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self._x(sql, args).fetchall()]

    def evidence(self, subjects, limit=500):
        if not subjects:
            return []
        q = ",".join("?" * len(subjects))
        rows = self._x("SELECT * FROM evidence WHERE subject IN (%s) ORDER BY ts DESC, id DESC LIMIT ?" % q,
                       list(subjects) + [limit]).fetchall()
        return [dict(r) for r in rows]

    def bans_for(self, targets, limit=100):
        if not targets:
            return []
        q = ",".join("?" * len(targets))
        rows = self._x("SELECT * FROM bans WHERE target IN (%s) ORDER BY created DESC LIMIT ?" % q,
                       list(targets) + [limit]).fetchall()
        return [Ban(r) for r in rows]

    def purge(self, now, retention, evidence_retention):
        with self.lock:
            a = self.db.execute("DELETE FROM decisions WHERE ts < ?", (now - retention,)).rowcount
            b = self.db.execute("DELETE FROM bans WHERE status != 'active' AND COALESCE(ended, expires) < ?",
                                (now - retention,)).rowcount
            c = self.db.execute("DELETE FROM evidence WHERE ts < ?", (now - evidence_retention,)).rowcount
        return a + b + c

    # --- breaker ---
    def breaker(self):
        return self.get_meta("breaker", {"state": "closed"})

    def trip(self, now, reason):
        self.set_meta("breaker", {"state": "open", "since": now, "reason": reason})

    def resume(self, now, who="cli"):
        self.set_meta("breaker", {"state": "closed", "since": now, "reason": "resumed by %s" % who})


def now():
    return time.time()
