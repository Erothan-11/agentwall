# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A reader for PHP serialize() output that never builds objects.

WordPress keeps the cron schedule and user capabilities as serialized PHP
arrays. Calling unserialize() on data from a backup is how PHP object
injection works, so this module reads the format itself:

    N;  b:1;  i:-3;  d:0.5;  s:5:"hello";  a:2:{i:0;s:1:"x";s:1:"k";b:1;}

Arrays become dicts (keys int or str, order kept). Objects (O:, C:) and
enums (E:) are not instantiated: they become PHPObject, a dict of the
properties with the class name attached, so a caller can flag them.
References (r:, R:) become None. Depth, item count and input size are
bounded. s:N counts bytes; when a search-and-replace tool has broken the
lengths, the reader falls back to the next '";' and says so (lenient).
"""


class PHPObject(dict):
    """The properties of a serialized object, never an instance of anything."""

    def __init__(self, class_name, props=None):
        super().__init__(props or {})
        self.class_name = class_name

    def __repr__(self):
        return "PHPObject(%r, %s)" % (self.class_name, dict.__repr__(self))


class PHPSerializeError(ValueError):
    pass


class _Parser:
    def __init__(self, data, max_depth, max_items):
        self.d = data
        self.n = len(data)
        self.pos = 0
        self.max_depth = max_depth
        self.items_left = max_items
        self.lenient = False
        self.objects = 0

    def _err(self, msg):
        raise PHPSerializeError("%s at byte %d" % (msg, self.pos))

    def _expect(self, ch):
        if self.d[self.pos:self.pos + len(ch)] != ch:
            self._err("expected %r" % ch.decode("latin-1"))
        self.pos += len(ch)

    def _until(self, ch):
        i = self.d.find(ch, self.pos)
        if i < 0:
            self._err("unterminated value")
        v = self.d[self.pos:i]
        self.pos = i + 1
        return v

    def _int(self, ch=b";"):
        raw = self._until(ch)
        try:
            return int(raw)
        except ValueError:
            self._err("bad integer %r" % raw[:20])

    def _string(self):
        length = self._int(b":")
        self._expect(b'"')
        end = self.pos + length
        if length < 0:
            self._err("negative length")
        if end + 2 <= self.n and self.d[end:end + 2] == b'";':
            s = self.d[self.pos:end]
            self.pos = end + 2
            return s
        # Lengths broken by a search-and-replace: take the next '";'.
        i = self.d.find(b'";', self.pos)
        if i < 0:
            self._err("string length does not match")
        self.lenient = True
        s = self.d[self.pos:i]
        self.pos = i + 2
        return s

    def _text(self, b):
        return b.decode("utf-8", "replace")

    def _members(self, count, depth):
        out = {}
        if count < 0:
            self._err("negative count")
        for _ in range(count):
            self.items_left -= 1
            if self.items_left < 0:
                self._err("too many items")
            k = self.value(depth + 1)
            if isinstance(k, bytes):
                k = self._text(k)
            if not isinstance(k, (int, str)):
                self._err("array key must be an integer or a string")
            out[k] = self.value(depth + 1)
        self._expect(b"}")
        return out

    def value(self, depth=0):
        if depth > self.max_depth:
            self._err("nested too deep")
        if self.pos >= self.n:
            self._err("unexpected end")
        t = self.d[self.pos:self.pos + 1]
        if t == b"N":
            self._expect(b"N;")
            return None
        self.pos += 1
        self._expect(b":")
        if t == b"b":
            return self._int() != 0
        if t == b"i":
            return self._int()
        if t == b"d":
            raw = self._until(b";")
            try:
                return float(raw)
            except ValueError:
                self._err("bad float")
        if t == b"s":
            return self._text(self._string())
        if t == b"a":
            count = self._int(b":")
            self._expect(b"{")
            return self._members(count, depth)
        if t == b"O":
            self.objects += 1
            name = self._text(self._string_noterm())
            count = self._int(b":")
            self._expect(b"{")
            members = self._members(count, depth)
            return PHPObject(name, {str(k): v for k, v in members.items()})
        if t == b"C":
            self.objects += 1
            name = self._text(self._string_noterm())
            length = self._int(b":")
            self._expect(b"{")
            raw = self.d[self.pos:self.pos + length]
            self.pos += length
            self._expect(b"}")
            return PHPObject(name, {"__serialized__": self._text(raw)})
        if t == b"E":
            self.objects += 1
            return PHPObject(self._text(self._string()), {})
        if t in (b"r", b"R"):
            self._int()
            return None
        self._err("unknown type %r" % t.decode("latin-1"))

    def _string_noterm(self):
        """The class name of O: and C:, which ends with '":' instead of '";'."""
        length = self._int(b":")
        self._expect(b'"')
        s = self.d[self.pos:self.pos + length]
        self.pos += length
        self._expect(b'":')
        return s


def loads(data, max_depth=32, max_items=200000, max_bytes=16 * 1024 * 1024):
    """(value, info) where info has 'lenient' and 'objects'. Raises PHPSerializeError."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > max_bytes:
        raise PHPSerializeError("serialized value too large (%d bytes)" % len(data))
    p = _Parser(data, max_depth, max_items)
    v = p.value()
    return v, {"lenient": p.lenient, "objects": p.objects}


def looks_serialized(text):
    t = (text or "").strip()
    return len(t) >= 2 and t[0] in "aObisdNCE" and t[1] in ":;"


def walk_strings(value, depth=0):
    """Every string and object class name inside a value (for pattern checks)."""
    if depth > 40:
        return
    if isinstance(value, PHPObject):
        yield value.class_name
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            for s in walk_strings(v, depth + 1):
                yield s
    elif isinstance(value, str):
        yield value


def has_object(value, depth=0):
    if isinstance(value, PHPObject):
        return True
    if isinstance(value, dict) and depth < 40:
        return any(has_object(v, depth + 1) for v in value.values())
    return False
