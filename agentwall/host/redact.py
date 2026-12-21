# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Redaction of secrets in command lines, URLs and config values.

host keeps evidence (the commands of a burst, the arguments of an agent,
the values of a config key), and command lines carry secrets often enough:
mysql -pSECRET, curl -H 'Authorization: Bearer ...', TOKEN=... ./deploy.
Everything that goes into a report, an event or a baseline passes through
here first. The rules err on the side of hiding too much.
"""

import hashlib
import re

R = "[redacted]"

# Flags whose next argument is a secret (also --flag=value, handled by NAMED).
SECRET_FLAGS = {
    "--password", "--passwd", "--pass", "--token", "--api-key", "--apikey", "--secret", "--client-secret",
    "--auth", "--auth-token", "--access-token", "--key", "--private-key", "--bearer", "--header", "-H",
    "--user", "-u", "--cookie", "-b", "--oauth2-bearer", "--proxy-user", "--passphrase", "--github-token",
}

MYSQL_LIKE = {"mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "mysqlimport", "mysqlcheck"}

NAME_RE = r"[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|credential|" \
          r"private[_-]?key|session|cookie|signature|bearer)[A-Za-z0-9_.-]*"

PATTERNS = [
    # Authorization headers and bearer tokens
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:(bearer|basic|token)\s+)?\S+"),
     lambda m: m.group(1) + ((m.group(2) + " ") if m.group(2) else "") + R),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), lambda m: m.group(1) + R),
    # name=value and name: value, for names that look secret
    (re.compile(r"(?i)\b(" + NAME_RE + r")(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s&;,'\"]+)"),
     lambda m: m.group(1) + m.group(2) + R),
    # credentials inside URLs
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@"), lambda m: m.group(1) + R + "@"),
    # provider key shapes
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), lambda m: "sk-" + R),
    (re.compile(r"\b(gh[pousr]_|github_pat_|npm_|glpat-|xox[abprs]-)[A-Za-z0-9_-]{8,}"), lambda m: m.group(1) + R),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{12,}"), lambda m: m.group(1) + R),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), lambda m: "jwt:" + R),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
     lambda m: "-----BEGIN PRIVATE KEY-----" + R),
    # long opaque strings: hex or base64 of 32+ characters
    (re.compile(r"(?<![A-Za-z0-9/+_-])[A-Fa-f0-9]{32,}(?![A-Za-z0-9/+_-])"), lambda m: R),
    (re.compile(r"(?<![A-Za-z0-9/+_.-])(?=[A-Za-z0-9+_-]*[0-9])(?=[A-Za-z0-9+_-]*[A-Z])[A-Za-z0-9+_-]{40,}={0,2}"),
     lambda m: R),
]

SECRET_KEY_RE = re.compile(r"(?i)(pass|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|credential|"
                           r"private|cookie|session|bearer|signature)")


def text(s, limit=300):
    """A string with every secret-looking part replaced by [redacted], cut to limit."""
    if s is None:
        return ""
    s = str(s)
    for rx, fn in PATTERNS:
        s = rx.sub(fn, s)
    if len(s) > limit:
        s = s[:limit] + "...(%d more)" % (len(s) - limit)
    return s


def argv(args, limit=300):
    """A command line (list of arguments) as one redacted string."""
    out = []
    hide_next = False
    prog = str(args[0]).replace("\\", "/").rsplit("/", 1)[-1] if args else ""
    for a in args or []:
        a = str(a)
        if hide_next:
            out.append(R)
            hide_next = False
            continue
        if prog in MYSQL_LIKE and a.startswith("-p") and len(a) > 2:
            out.append("-p" + R)
            continue
        if a in SECRET_FLAGS:
            out.append(a)
            hide_next = True
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a) and SECRET_KEY_RE.search(a.split("=", 1)[0]):
            out.append(a.split("=", 1)[0] + "=" + R)
            continue
        out.append(a if not any(c in a for c in " \t\"'") else "'" + a.replace("'", "'\\''") + "'")
    return text(" ".join(out), limit)


def secret_key(name):
    """True when a config key name suggests a secret value (env, headers, tokens)."""
    return bool(SECRET_KEY_RE.search(name or ""))


def digest(value):
    """Stable short digest of a value that must not be stored in clear."""
    return "sha256:" + hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:16]
