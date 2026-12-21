# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Streaming reader for plain SQL dumps (mysqldump, MariaDB, pg_dump).

Nothing is restored and nothing is executed: the dump is read as text, one
statement at a time, and only the rows of the tables a caller asks for are
decoded (see admins.py). Every other INSERT is skipped with a quote-aware
scan, so text inside a post that looks like 'INSERT INTO wp_users' cannot
fake or hide a row. Memory is bounded by the longest statement
(max_statement), not by the size of the dump.

Understood:
  mysqldump / mariadb-dump   CREATE TABLE, INSERT [IGNORE] INTO ... VALUES (...),(...);
                             REPLACE INTO, column lists, _binary/_utf8mb4 introducers, 0x...
  pg_dump (plain format)     CREATE TABLE, COPY ... FROM stdin; with tab-separated rows,
                             --inserts and --column-inserts, E'' strings, ::casts
pg_dump's custom and directory formats are binary: convert them with
'pg_restore -f dump.sql' first.
"""

import re

MYSQL, PG = "mysql", "pg"

CREATE_RE = re.compile(r"^\s*CREATE\s+(?:UNLOGGED\s+|TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
                       r"(?P<name>(?:`[^`]+`|\"[^\"]+\"|[\w$]+)(?:\.(?:`[^`]+`|\"[^\"]+\"|[\w$]+))?)\s*\(", re.I)
INSERT_RE = re.compile(r"^\s*(?:INSERT|REPLACE)\s+(?:LOW_PRIORITY\s+|DELAYED\s+|HIGH_PRIORITY\s+)?(?:IGNORE\s+)?"
                       r"INTO\s+(?P<name>(?:`[^`]+`|\"[^\"]+\"|[\w$]+)(?:\.(?:`[^`]+`|\"[^\"]+\"|[\w$]+))?)"
                       r"\s*(?:\((?P<cols>[^)]*)\))?\s*VALUES\s*", re.I)
COPY_RE = re.compile(r"^COPY\s+(?P<name>(?:\"[^\"]+\"|[\w$]+)(?:\.(?:\"[^\"]+\"|[\w$]+))?)\s*"
                     r"(?:\((?P<cols>[^)]*)\))?\s+FROM\s+stdin\s*;", re.I)
COLUMN_RE = re.compile(r"^\s*(`[^`]+`|\"[^\"]+\"|[A-Za-z_][\w$]*)\s+\S")
NOT_COLUMN = ("primary", "key", "unique", "constraint", "index", "fulltext", "spatial", "check", "foreign",
              "exclude", "like")
DUMP_DONE_RE = re.compile(r"^--\s+Dump completed on\s+(\d{4}-\d\d-\d\d)\s+(\d{1,2}:\d\d:\d\d)")
PG_STARTED_RE = re.compile(r"^--\s+(?:Started|Completed) on\s+(\d{4}-\d\d-\d\d)\s+(\d{1,2}:\d\d:\d\d)")

_TOP = re.compile(r"[^';]*")
_BODY = {"m": re.compile(r"(?:[^'\\]|\\.)*", re.S), "e": re.compile(r"(?:[^'\\]|\\.)*", re.S),
         "p": re.compile(r"[^']*")}

_S_M = r"'(?:[^'\\]|\\.)*'(?:'(?:[^'\\]|\\.)*')*"
_TOK = {
    MYSQL: re.compile(r"\s*(?:(?P<s>" + _S_M + r")|_\w+\s*(?P<b>" + _S_M + r")|(?P<n>NULL\b)"
                      r"|(?P<x>0x[0-9A-Fa-f]*|[xXbB]'[0-9A-Fa-f]*')|(?P<num>[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)"
                      r"|(?P<p>[(),;])|(?P<w>[A-Za-z_][\w.]*(?:\([^()]*\))?))", re.S | re.I),
    PG: re.compile(r"\s*(?:(?P<e>[eE]'(?:[^'\\]|\\.)*'(?:'(?:[^'\\]|\\.)*')*)|(?P<s>'[^']*'(?:'[^']*')*)"
                   r"|(?P<n>NULL\b)|(?P<num>[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)|(?P<c>::\s*[\w ]+(?:\[\])?)"
                   r"|(?P<p>[(),;])|(?P<w>[A-Za-z_][\w.]*(?:\([^()]*\))?))", re.S | re.I),
}
_MY_ESC = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a", "\\": "\\", "'": "'", '"': '"'}
_MY_ESC_RE = re.compile(r"\\(.)", re.S)
_C_ESC = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'"}
_PG_COPY_ESC_RE = re.compile(r"\\(?:([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|(.))", re.S)


class SQLError(ValueError):
    pass


def table_name(raw):
    """Last part of a possibly schema-qualified, quoted name, lower-cased."""
    parts = re.findall(r"`([^`]+)`|\"([^\"]+)\"|([\w$]+)", raw)
    if not parts:
        return raw.strip().lower()
    last = parts[-1]
    return (last[0] or last[1] or last[2]).lower()


def column_list(text):
    return [table_name(c) for c in text.split(",") if c.strip()]


def create_columns(body):
    """Column names of a CREATE TABLE body that starts at its '('."""
    cols = []
    depth = 0
    item = []
    i = 0
    n = len(body)
    quote = None
    items = []
    while i < n:
        c = body[i]
        if quote:
            item.append(c)
            if c == "\\" and quote == "'":
                if i + 1 < n:
                    item.append(body[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'`\"":
            quote = c
            item.append(c)
        elif c == "(":
            depth += 1
            if depth > 1:
                item.append(c)
        elif c == ")":
            depth -= 1
            if depth == 0:
                items.append("".join(item))
                break
            item.append(c)
        elif c == "," and depth == 1:
            items.append("".join(item))
            item = []
        elif depth >= 1:
            item.append(c)
        i += 1
    for it in items:
        m = COLUMN_RE.match(it.strip() + " ")
        if not m:
            continue
        word = m.group(1)
        if word[0] not in "`\"" and word.lower() in NOT_COLUMN:
            continue
        cols.append(table_name(word))
    return cols


def _unescape_mysql(body):
    return _MY_ESC_RE.sub(lambda m: _MY_ESC.get(m.group(1), "\\" + m.group(1)), body)


def _join_doubled(tok, unescape):
    """'a''b' (two adjacent quoted parts) is one string with a quote inside."""
    out = []
    i = 0
    n = len(tok)
    while i < n:
        # tok[i] is an opening quote
        j = i + 1
        buf = []
        while j < n:
            c = tok[j]
            if c == "\\" and unescape:
                buf.append(tok[j:j + 2])
                j += 2
                continue
            if c == "'":
                break
            buf.append(c)
            j += 1
        out.append("".join(buf))
        i = j + 1
    return "'".join(out)


def _str_mysql(tok):
    return _unescape_mysql(_join_doubled(tok, True))


def _str_pg(tok):
    return _join_doubled(tok, False)


def _str_pg_e(tok):
    body = _join_doubled(tok[1:], True)

    def rep(m):
        if m.group(1):
            return chr(int(m.group(1), 8))
        if m.group(2):
            return chr(int(m.group(2), 16))
        c = m.group(3)
        return _C_ESC.get(c, c)
    return _PG_COPY_ESC_RE.sub(rep, body)


def unescape_copy(field):
    if field == "\\N":
        return None
    if "\\" not in field:
        return field

    def rep(m):
        if m.group(1):
            return chr(int(m.group(1), 8))
        if m.group(2):
            return chr(int(m.group(2), 16))
        c = m.group(3)
        return _C_ESC.get(c, c)
    return _PG_COPY_ESC_RE.sub(rep, field)


def scan_state(line, state, dialect):
    """(state, end) after reading line: state is the open string kind or None,
    end the index of the ';' that ends the statement or None."""
    pos = 0
    n = len(line)
    while True:
        if state:
            m = _BODY[state].match(line, pos)
            pos = m.end()
            if pos >= n:
                return state, None
            pos += 1
            state = None
        m = _TOP.match(line, pos)
        pos = m.end()
        if pos >= n:
            return None, None
        if line[pos] == ";":
            return None, pos
        if dialect == PG:
            prev = line[pos - 1] if pos else ""
            prev2 = line[pos - 2] if pos > 1 else ""
            state = "e" if prev in "eE" and prev and not (prev2.isalnum() or prev2 == "_") else "p"
        else:
            state = "m"
        pos += 1


def parse_values(text, dialect):
    """Rows (lists of str/None/raw) of 'VALUES (...),(...);' text."""
    tok = _TOK[dialect]
    rows = []
    row = None
    pos = 0
    n = len(text)
    while pos < n:
        m = tok.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip() == "":
                break
            raise SQLError("cannot read the VALUES list near %r" % text[pos:pos + 40])
        pos = m.end()
        g = m.lastgroup
        if g == "p":
            p = m.group("p")
            if p == "(":
                if row is not None:
                    raise SQLError("nested parenthesis in VALUES")
                row = []
            elif p == ")":
                if row is None:
                    raise SQLError("unbalanced parenthesis in VALUES")
                rows.append(row)
                row = None
            elif p == ";":
                break
            continue
        if g == "c":
            continue
        if row is None:
            raise SQLError("value outside a row")
        if g == "s":
            v = _str_mysql(m.group("s")) if dialect == MYSQL else _str_pg(m.group("s"))
        elif g == "b":
            v = _str_mysql(m.group("b"))
        elif g == "e":
            v = _str_pg_e(m.group("e"))
        elif g == "n":
            v = None
        else:
            v = m.group(g)
        row.append(v)
    if row is not None:
        raise SQLError("row not closed")
    return rows


class TableStats:
    __slots__ = ("rows", "bytes")

    def __init__(self):
        self.rows = 0
        self.bytes = 0


class Dump:
    """What was read from one dump: table statistics, wanted rows, problems."""

    def __init__(self):
        self.dialect = None
        self.dumped = None          # 'YYYY-MM-DD HH:MM:SS' from the footer, when present
        self.tables = {}            # name -> TableStats
        self.columns = {}           # name -> [column names] from CREATE TABLE
        self.rows = {}              # kind -> [(table, prefix, {column: value})]
        self.problems = []
        self.statements = 0
        self.bytes = 0

    def stats(self, name):
        st = self.tables.get(name)
        if st is None:
            st = self.tables[name] = TableStats()
        return st

    def problem(self, msg):
        if len(self.problems) < 50:
            self.problems.append(msg)


def _readline(f, cap):
    """One line of at most cap characters; (line, too_long)."""
    line = f.readline(cap + 1)
    if len(line) <= cap or line.endswith("\n"):
        return line, False
    while True:                       # drop the rest of an oversized line
        more = f.readline(1 << 20)
        if not more or more.endswith("\n"):
            break
    return line, True


def read_dump(f, want, max_statement=256 * 1024 * 1024):
    """Read a text stream. want(table, columns) -> [(kind, prefix, keep, row_filter, use)] or [].

    use is the column list to read the rows with when the dump names none
    (a dump without CREATE TABLE), else None.

    Returns a Dump. Rows whose filter returns False are dropped as they are read,
    and only keep_columns are kept, so a password column never leaves this function.
    """
    d = Dump()
    plans = {}

    def plan(name, cols):
        key = (name, tuple(cols) if cols else None)
        if key not in plans:
            plans[key] = want(name, cols) or []
        return plans[key]

    def take(name, cols, values):
        for kind, prefix, keep, row_filter, use in plan(name, cols):
            use = use or cols
            if len(values) != len(use):
                d.problem("%s: a row has %d values for %d columns" % (name, len(values), len(use)))
                continue
            rec = dict(zip(use, values))
            if row_filter is not None and not row_filter(rec):
                continue
            d.rows.setdefault(kind, []).append((name, prefix, {k: rec.get(k) for k in keep}))

    lineno = 0
    while True:
        line, too_long = _readline(f, max_statement)
        if not line:
            break
        lineno += 1
        d.bytes += len(line)
        if too_long:
            d.problem("line %d is longer than %d characters, skipped" % (lineno, max_statement))
            continue
        if lineno <= 5 and d.dialect is None:
            low = line.lower()
            if "postgresql database dump" in low:
                d.dialect = PG
            elif "mysql dump" in low or "mariadb dump" in low:
                d.dialect = MYSQL
        head = line[:16].upper().lstrip()
        if head.startswith("--"):
            m = DUMP_DONE_RE.match(line) or PG_STARTED_RE.match(line)
            if m:
                d.dumped = "%s %s" % (m.group(1), m.group(2).zfill(8))
            continue
        if head.startswith("CREATE"):
            m = CREATE_RE.match(line)
            if m:
                name = table_name(m.group("name"))
                parts = [line]
                size = len(line)
                state, end = scan_state(line, None, d.dialect or MYSQL)
                while end is None:
                    more, too_long = _readline(f, max_statement)
                    if not more or too_long:
                        break
                    lineno += 1
                    d.bytes += len(more)
                    size += len(more)
                    if size > max_statement:
                        break
                    parts.append(more)
                    state, end = scan_state(more, state, d.dialect or MYSQL)
                d.stats(name)
                d.columns[name] = create_columns("".join(parts)[m.end() - 1:])
            continue
        if head.startswith("COPY"):
            m = COPY_RE.match(line)
            if not m:
                continue
            d.dialect = d.dialect or PG
            name = table_name(m.group("name"))
            cols = column_list(m.group("cols") or "") or d.columns.get(name, [])
            st = d.stats(name)
            active = plan(name, cols)
            while True:
                row, too_long = _readline(f, max_statement)
                if not row:
                    d.problem("%s: COPY data not terminated" % name)
                    break
                lineno += 1
                d.bytes += len(row)
                if row.rstrip("\r\n") == "\\.":
                    break
                st.rows += 1
                st.bytes += len(row)
                if active and not too_long:
                    take(name, cols, [unescape_copy(x) for x in row.rstrip("\r\n").split("\t")])
            continue
        if head.startswith("INSERT") or head.startswith("REPLACE"):
            m = INSERT_RE.match(line)
            if not m:
                continue
            dialect = d.dialect or MYSQL
            name = table_name(m.group("name"))
            cols = column_list(m.group("cols")) if m.group("cols") else d.columns.get(name, [])
            parts = [line[m.end():]]
            size = len(parts[0])
            state, end = scan_state(parts[0], None, dialect)
            while end is None:
                more, too_long = _readline(f, max_statement)
                if not more:
                    break
                lineno += 1
                d.bytes += len(more)
                size += len(more)
                if size > max_statement or too_long:
                    break
                parts.append(more)
                state, end = scan_state(more, state, dialect)
            d.statements += 1
            st = d.stats(name)
            st.bytes += size
            if end is None:
                d.problem("%s: statement near line %d %s" % (
                    name, lineno, "longer than the limit" if size > max_statement else "not terminated"))
                continue
            active = plan(name, cols)
            if not active:
                continue
            text = "".join(parts)
            try:
                rows = parse_values(text, dialect)
            except SQLError as e:
                d.problem("%s: %s" % (name, e))
                continue
            st.rows += len(rows)
            if not cols and not any(a[4] for a in active):
                d.problem("%s: no column names (dump without CREATE TABLE), rows not read" % name)
                continue
            for r in rows:
                take(name, cols, r)
    d.dialect = d.dialect or MYSQL
    return d
