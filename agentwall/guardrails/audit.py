# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit log of tool calls: append-only JSON lines, hash-chained, optionally signed.

Every record carries 'seq' (1, 2, 3 ... across rotations) and 'prev', the
SHA-256 of the previous record's line as written, so editing, removing or
reordering a record breaks the chain at that point. With a key
(audit_key_file) every record is also signed with HMAC-SHA256 under its own
domain (agentwall-guardrails-audit, the signing helper of backup
manifests), so whoever can write the log but cannot read the key cannot
forge a record or rebuild the chain after an edit.

Cutting records off the end leaves a valid chain, so a small side file,
FILE.head, holds the last seq and hash (signed too) and verify compares
them. Rotation (size, or 'audit rotate') renames FILE to FILE.1 ... FILE.N;
the chain continues into the new file. Records rotated away beyond N are
reported by verify as missing at the start, not as tampering.

Writers on the same machine (one hook process per tool call) take an
exclusive lock on FILE.lock around each append. Arguments are never
stored: only their digest, size and a redacted preview.
"""

import hashlib
import json
import os
import time

from ..backup import manifest
from ..events import iso, parse_ts

SCHEMA = "agentwall-guardrails-audit/1"
DOMAIN = b"agentwall-guardrails-audit"
HEAD_DOMAIN = b"agentwall-guardrails-audit-head"
ZERO = "0" * 64


def line_hash(line):
    if isinstance(line, str):
        line = line.encode("utf-8")
    return hashlib.sha256(line.rstrip(b"\r\n")).hexdigest()


class _Lock:
    """Exclusive inter-process lock on a side file (fcntl on POSIX, msvcrt on Windows)."""

    def __init__(self, path, timeout=10.0):
        self.path, self.timeout, self.f = path, timeout, None

    def __enter__(self):
        self.f = open(self.path, "a+b")
        deadline = time.time() + self.timeout
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    self.f.seek(0)
                    msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() > deadline:
                    self.f.close()
                    raise OSError("could not lock %s within %.0f s" % (self.path, self.timeout))
                time.sleep(0.01)

    def __exit__(self, *exc):
        try:
            if os.name == "nt":
                import msvcrt
                self.f.seek(0)
                msvcrt.locking(self.f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.f.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        self.f.close()


def _last_line(path):
    """The last non-empty line of a file, read from the end."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            end = f.tell()
            pos, buf = end, b""
            while pos > 0:
                step = min(65536, pos)
                pos -= step
                f.seek(pos)
                buf = f.read(step) + buf
                stripped = buf.rstrip(b"\r\n")
                nl = stripped.rfind(b"\n")
                if nl >= 0:
                    return stripped[nl + 1:]
            return buf.rstrip(b"\r\n") or None
    except OSError:
        return None


class AuditLog:
    def __init__(self, path, key=None, max_bytes=10 * 1024 * 1024, backups=5):
        self.path = os.path.expanduser(path)
        self.key = key
        self.max_bytes = max(4096, int(max_bytes))
        self.backups = max(0, int(backups))
        self.last_tamper = None
        self.written = None
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, exist_ok=True)

    @property
    def head_path(self):
        return self.path + ".head"

    def files(self):
        """Existing files, oldest first."""
        out = []
        for i in range(self.backups + 50, 0, -1):
            p = "%s.%d" % (self.path, i)
            if os.path.exists(p):
                out.append(p)
        if os.path.exists(self.path):
            out.append(self.path)
        return out

    def _read_head(self):
        try:
            with open(self.head_path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _write_head(self, seq, h):
        doc = {"schema": SCHEMA + "+head", "seq": seq, "hash": h, "ts": iso()}
        if self.key:
            manifest.sign(doc, self.key, HEAD_DOMAIN)
        tmp = self.head_path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, sort_keys=True)
        os.replace(tmp, self.head_path)

    def _tail(self):
        """(seq, hash) of the last record, from the head file or the log itself."""
        for p in reversed(self.files()):
            last = _last_line(p)
            if last:
                try:
                    rec = json.loads(last.decode("utf-8"))
                    return int(rec.get("seq", 0)), line_hash(last)
                except (ValueError, UnicodeDecodeError):
                    return 0, line_hash(last)
        head = self._read_head()
        if head:
            return int(head.get("seq", 0)), head.get("hash", ZERO)
        return 0, ZERO

    def _rotate(self):
        for i in range(self.backups, 0, -1):
            src = self.path if i == 1 else "%s.%d" % (self.path, i - 1)
            dst = "%s.%d" % (self.path, i)
            if os.path.exists(src):
                os.replace(src, dst)
        if self.backups == 0 and os.path.exists(self.path):
            os.remove(self.path)

    def append(self, record):
        """Write one record (a dict without seq, prev, ts) and return it as written."""
        with _Lock(self.path + ".lock"):
            if os.path.exists(self.path) and os.path.getsize(self.path) >= self.max_bytes:
                self._rotate()
            seq, prev = self._tail()
            head = self._read_head()
            self.last_tamper = None
            if head is not None:
                hseq, hhash = head.get("seq"), head.get("hash")
                bad = hseq != seq or hhash != prev
                if not bad and self.key and manifest.check(head, self.key, HEAD_DOMAIN) != "valid":
                    bad = True
                if bad:
                    self.last_tamper = "the log ends at record %s but the head names record %s" % (seq, hseq)
                    seq, prev = self._write({"event": "tamper", "detail": self.last_tamper}, seq, prev)
            rec = dict(record)
            seq, prev = self._write(rec, seq, prev)
            self._write_head(seq, prev)
        return self.written

    def _write(self, record, seq, prev):
        rec = {"v": SCHEMA, "seq": seq + 1, "ts": record.pop("ts", None) or iso(), "prev": prev}
        rec.update({k: v for k, v in record.items() if v is not None and v != [] and v != ""})
        if self.key:
            manifest.sign(rec, self.key, DOMAIN)
        line = json.dumps(rec, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line + "\n")
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        self.written = rec
        return rec["seq"], line_hash(line)

    def rotate(self):
        with _Lock(self.path + ".lock"):
            if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
                self._rotate()
                return True
        return False

    # --- reading -------------------------------------------------------------

    def records(self):
        """(file, line number, record or None, raw line) in order, oldest first."""
        for p in self.files():
            with open(p, "rb") as f:
                for n, raw in enumerate(f, 1):
                    if not raw.strip():
                        continue
                    try:
                        rec = json.loads(raw.decode("utf-8"))
                        if not isinstance(rec, dict):
                            rec = None
                    except (ValueError, UnicodeDecodeError):
                        rec = None
                    yield p, n, rec, raw

    def verify(self, require_signed=None):
        """{'ok', 'records', 'first_seq', 'last_seq', 'signed', 'problems': [...], 'notes': [...]}."""
        require_signed = bool(self.key) if require_signed is None else require_signed
        problems, notes = [], []
        prev_hash, prev_seq = None, None
        count = signed = 0
        first = None
        for p, n, rec, raw in self.records():
            where = "%s:%d" % (os.path.basename(p), n)
            if rec is None:
                problems.append((where, "not a JSON record"))
                prev_hash, prev_seq = line_hash(raw), None
                continue
            count += 1
            seq = rec.get("seq")
            if first is None:
                first = seq
                if seq != 1:
                    notes.append("the log starts at record %s: earlier records were rotated away or removed" % seq)
            elif prev_seq is not None and seq != prev_seq + 1:
                problems.append((where, "record %s follows record %s" % (seq, prev_seq)))
            if prev_hash is not None and rec.get("prev") != prev_hash:
                problems.append((where, "chain broken: 'prev' does not match the previous record"))
            elif prev_hash is None and seq == 1 and rec.get("prev") != ZERO:
                problems.append((where, "first record does not start the chain"))
            sig = rec.get("signature")
            if sig:
                signed += 1
                state = manifest.check(rec, self.key, DOMAIN) if self.key else "no-key"
                if state in ("invalid", "other-key"):
                    problems.append((where, "signature %s" % state))
            elif require_signed:
                problems.append((where, "record is not signed"))
            prev_hash, prev_seq = line_hash(raw), seq if isinstance(seq, int) else None
        head = self._read_head()
        if head is None:
            if count:
                notes.append("no head file: removal of the last records cannot be detected")
        else:
            if self.key:
                state = manifest.check(head, self.key, HEAD_DOMAIN)
                if state != "valid":
                    problems.append((os.path.basename(self.head_path), "head signature %s" % state))
            hseq = head.get("seq")
            if count == 0 and hseq:
                problems.append(("log", "the head names record %s but the log is empty or missing" % hseq))
            elif isinstance(hseq, int) and prev_seq is not None:
                if hseq > prev_seq:
                    problems.append(("log", "truncated: the head names record %d, the log ends at %d" % (hseq, prev_seq)))
                elif hseq == prev_seq and head.get("hash") != prev_hash:
                    problems.append(("log", "the last record does not match the head"))
                elif hseq < prev_seq:
                    problems.append(("log", "%d record(s) after the head: written without updating it" % (
                        prev_seq - hseq)))
        if self.key is None and signed:
            notes.append("%d signed record(s) not checked: no key given" % signed)
        return {"ok": not problems, "records": count, "first_seq": first, "last_seq": prev_seq, "signed": signed,
                "problems": problems, "notes": notes}

    def show(self, tool=None, decision=None, session=None, profile=None, since=None, event=None, flagged=False,
             limit=0):
        import fnmatch
        out = []
        for _p, _n, rec, _raw in self.records():
            if rec is None:
                continue
            if tool and not fnmatch.fnmatchcase(str(rec.get("tool", "")), tool):
                continue
            if decision and rec.get("decision") not in decision:
                continue
            if session and rec.get("session") != session:
                continue
            if profile and rec.get("profile") != profile:
                continue
            if event and rec.get("event") != event:
                continue
            if flagged and not rec.get("flags"):
                continue
            if since is not None:
                t = parse_ts(rec.get("ts", ""))
                if t is None or t < since:
                    continue
            out.append(rec)
        return out[-limit:] if limit else out
