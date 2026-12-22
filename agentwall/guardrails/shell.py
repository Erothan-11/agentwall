# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Best-effort analysis of a shell command line before an agent runs it.

The command is cut into simple commands at ; && || | & and newlines, with
quotes, escapes, command substitution ($(...) and backticks), process
substitution (<(...) >(...)), subshell groups and redirections recognised
outside quotes. Each simple command is split with shlex (POSIX rules), its
environment assignments and wrappers (sudo, env, timeout, xargs, nohup ...)
are taken off to find the program that really runs, and 'sh -c STRING',
'eval STRING' and substitutions are analysed again, recursively, up to a
fixed depth.

This is POSIX shell grammar only, and only an approximation of it: aliases,
functions, variables expanded at run time, globbing, cmd.exe and PowerShell
quoting are not modelled. A command that cannot be parsed is reported as
such so a policy can refuse it. Never treat a pass here as proof that a
command is harmless.
"""

import os
import re
import shlex

MAX_DEPTH = 4
MAX_COMMAND = 64 * 1024
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>`|;&()]+")
FILE_EXT_RE = re.compile(r"^[^\s/]+\.[A-Za-z0-9_-]{1,12}$")
# wrapper: the options that take a value (so the value is not the program)
WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "--user", "--group"},
    "doas": {"-u", "-C"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "xargs": {"-I", "-L", "-n", "-P", "-d", "-E", "-s", "-a", "--max-args", "--max-procs", "--delimiter",
              "--arg-file", "--replace", "--max-lines"},
    "su": {"-c", "-s", "--command", "--shell", "-g", "-G"},
    "runuser": {"-u", "-g", "-G", "-c", "-s", "--user", "--group", "--command", "--shell"},
    "stdbuf": {"-i", "-o", "-e"},
    "flock": {"-w", "-E", "--timeout", "--conflict-exit-code"},
    "chroot": {"--userspec", "--groups"},
}


class Analysis:
    """The result: simple commands, operators seen, findings, words and URLs."""

    def __init__(self):
        self.commands = []      # [{"argv": [...], "program": name, "env": [names], "depth": n}]
        self.operators = set()  # chain, pipe, sequence, background, subshell, redirect
        self.findings = []      # [(name, detail)]
        self.redirects = []     # write redirection targets
        self.words = []         # every word of every command, for path and secret checks
        self.urls = []
        self.unparsable = False

    def add(self, name, detail=""):
        if (name, detail) not in self.findings:
            self.findings.append((name, detail))

    @property
    def programs(self):
        return [c["program"] for c in self.commands if c["program"]]


def base(prog):
    p = prog.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1"):
        if p.endswith(ext):
            p = p[:-len(ext)]
    return p


def _matching(s, i, open_ch, close_ch):
    """Index of the bracket closing the one at s[i], or -1. Quotes inside are honoured."""
    depth, j, n = 0, i, len(s)
    quote = None
    while j < n:
        c = s[j]
        if quote:
            if c == "\\" and quote == '"':
                j += 2
                continue
            if c == quote:
                quote = None
        elif c == "\\":
            j += 2
            continue
        elif c in "'\"":
            quote = c
        elif c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def _redirect_target(s, j):
    """(target word, index after it) for a redirection whose operator ends before s[j]."""
    n = len(s)
    while j < n and s[j] in " \t":
        j += 1
    k = j
    quote = None
    while k < n:
        c = s[k]
        if quote:
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c in " \t\n;&|<>()":
            break
        k += 1
    return s[j:k].strip("'\""), k


def scan(command, sig=None, depth=0, out=None):
    """Analysis of one command line. sig: guardrails Signatures (programs lists)."""
    out = out or Analysis()
    if depth > MAX_DEPTH:
        out.add("too-deep", "nesting deeper than %d" % MAX_DEPTH)
        out.unparsable = True
        return out
    if len(command) > MAX_COMMAND:
        out.add("too-long", "%d characters" % len(command))
        out.unparsable = True
        command = command[:MAX_COMMAND]
    segs = []           # raw text of each simple command
    cur = []
    i, n = 0, len(command)
    quote = None
    group_start = True  # at the start of a simple command (for '(' groups)

    def close():
        text = "".join(cur).strip()
        if text:
            segs.append(text)
        del cur[:]

    while i < n:
        c = command[i]
        nxt = command[i + 1] if i + 1 < n else ""
        if quote == "'":
            cur.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\":
            cur.append(command[i:i + 2])
            i += 2
            continue
        if c == "$" and nxt == "(":
            if command[i + 2:i + 3] == "(":       # $(( arithmetic ))
                end = _matching(command, i + 1, "(", ")")
                cur.append(command[i:end + 1] if end > 0 else command[i:])
                i = end + 1 if end > 0 else n
                continue
            end = _matching(command, i + 1, "(", ")")
            inner = command[i + 2:end] if end > 0 else command[i + 2:]
            out.operators.add("subshell")
            out.add("command-substitution", inner[:80])
            scan(inner, sig, depth + 1, out)
            cur.append("__SUBST__")
            i = end + 1 if end > 0 else n
            if end < 0:
                out.unparsable = True
                out.add("unbalanced", "$( without )")
            continue
        if c == "`":
            end = command.find("`", i + 1)
            inner = command[i + 1:end] if end > 0 else command[i + 1:]
            out.operators.add("subshell")
            out.add("command-substitution", inner[:80])
            scan(inner, sig, depth + 1, out)
            cur.append("__SUBST__")
            i = end + 1 if end > 0 else n
            if end < 0:
                out.unparsable = True
                out.add("unbalanced", "` without closing `")
            continue
        if quote == '"':
            cur.append(c)
            if c == '"':
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            cur.append(c)
            group_start = False
            i += 1
            continue
        if c in "<>" and nxt == "(":
            end = _matching(command, i + 1, "(", ")")
            inner = command[i + 2:end] if end > 0 else command[i + 2:]
            out.operators.add("subshell")
            out.add("process-substitution", inner[:80])
            scan(inner, sig, depth + 1, out)
            cur.append("__SUBST__")
            i = end + 1 if end > 0 else n
            continue
        if c == "(" and group_start:
            end = _matching(command, i, "(", ")")
            inner = command[i + 1:end] if end > 0 else command[i + 1:]
            out.operators.add("subshell")
            out.add("subshell-group", inner[:80])
            scan(inner, sig, depth + 1, out)
            i = end + 1 if end > 0 else n
            continue
        if c in ";\n":
            close()
            out.operators.add("sequence")
            group_start = True
            i += 1
            continue
        if c == "&" and nxt == "&":
            close()
            out.operators.add("chain")
            group_start = True
            i += 2
            continue
        if c == "|" and nxt == "|":
            close()
            out.operators.add("chain")
            group_start = True
            i += 2
            continue
        if c == "|":
            close()
            out.operators.add("pipe")
            group_start = True
            i += 2 if nxt == "&" else 1
            continue
        if c == "&" and nxt == ">":         # &> and &>> redirect stdout and stderr
            j = i + 2 + (1 if command[i + 2:i + 3] == ">" else 0)
            target, k = _redirect_target(command, j)
            _redirect(out, target, sig)
            i = k
            continue
        if c == "&":
            close()
            out.operators.add("background")
            group_start = True
            i += 1
            continue
        if c in "<>":
            # drop a file descriptor number written just before (2> 1>)
            if cur and re.match(r"^\d+$", cur[-1]) and (len(cur) < 2 or cur[-2] in " \t"):
                cur.pop()
            j = i + 1
            if c == "<" and nxt == "<":
                j = i + 2 + (1 if command[i + 2:i + 3] in "<-" else 0)   # << <<- <<<
                target, k = _redirect_target(command, j)
                i = k
                continue
            if c == ">" and nxt in ">|":
                j = i + 2
            if command[j:j + 1] == "&":     # >&2, 2>&1
                target, k = _redirect_target(command, j + 1)
                i = k
                continue
            target, k = _redirect_target(command, j)
            if c == ">":
                _redirect(out, target, sig)
            else:
                out.words.append(target)
            i = k
            continue
        if c not in " \t":
            group_start = False
        cur.append(c)
        i += 1
    if quote:
        out.unparsable = True
        out.add("unbalanced", "unclosed %s quote" % quote)
    close()
    for raw in segs:
        _simple(raw, sig, depth, out)
    if depth == 0:
        for w in out.words:
            for u in URL_RE.findall(w):
                if u not in out.urls:
                    out.urls.append(u)
        for u in URL_RE.findall(command):
            if u not in out.urls:
                out.urls.append(u)
    return out


def _redirect(out, target, sig):
    safe = sig.safe_redirects if sig is not None else {"/dev/null", "/dev/stdout", "/dev/stderr", "nul"}
    if not target or target.lower() in safe or target.startswith("&"):
        return
    out.operators.add("redirect")
    out.redirects.append(target)
    out.words.append(target)


def _lists(sig):
    if sig is None:
        return (set(), set(), set(WRAPPER_VALUE_OPTS) | {"nohup", "time", "command", "builtin", "exec"},
                {"sudo", "doas", "su"})
    return sig.shells, sig.interpreters, sig.wrappers, sig.privilege


def _simple(raw, sig, depth, out):
    try:
        argv = shlex.split(raw, posix=True)
    except ValueError as e:
        out.unparsable = True
        out.add("unparsable", "%s: %s" % (e, raw[:80]))
        argv = raw.split()
    shells, interpreters, wrappers, privilege = _lists(sig)
    env = []
    while argv and ASSIGN_RE.match(argv[0]):
        env.append(argv[0].split("=", 1)[0])
        out.words.append(argv[0].split("=", 1)[1])
        argv = argv[1:]
    for name in env:
        if name.upper() in ("LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "PATH", "PROMPT_COMMAND",
                            "BASH_ENV", "ENV"):
            out.add("env-override", name)
    unwrapped = []
    while argv and base(argv[0]) in wrappers:
        w = base(argv[0])
        unwrapped.append(w)
        if w in privilege:
            out.add("privilege", w)
        takes = WRAPPER_VALUE_OPTS.get(w, set())
        j = 1
        while j < len(argv):
            a = argv[j]
            if w in ("env",) and ASSIGN_RE.match(a):
                env.append(a.split("=", 1)[0])
                j += 1
                continue
            if a == "--":
                j += 1
                break
            if a.startswith("-") and len(a) > 1:
                if a in ("-c", "--command") and w in ("su", "runuser"):
                    if j + 1 < len(argv):
                        out.add("shell-c", argv[j + 1][:80])
                        scan(argv[j + 1], sig, depth + 1, out)
                    j = len(argv)
                    break
                if a in ("-S", "--split-string") and w == "env" and j + 1 < len(argv):
                    scan(argv[j + 1], sig, depth + 1, out)
                    j = len(argv)
                    break
                j += 2 if a in takes else 1
                continue
            if w == "timeout" and re.match(r"^\d+(\.\d+)?[smhd]?$", a):
                j += 1
            break
        argv = argv[j:]
    for a in argv:
        out.words.append(a)
    prog = base(argv[0]) if argv else ""
    out.commands.append({"argv": argv, "program": prog, "env": env, "depth": depth, "wrappers": unwrapped})
    if not prog:
        return
    if prog in ("eval", "source", "."):
        out.add("eval", " ".join(argv[1:])[:80])
        if prog == "eval":
            scan(" ".join(argv[1:]), sig, depth + 1, out)
    if prog in shells:
        for j, a in enumerate(argv[1:], 1):
            if a in ("-c", "/c", "/C", "-Command", "-command", "-c:") or (a.startswith("-") and not a.startswith("--")
                                                                         and "c" in a[1:] and prog not in ("pwsh", "powershell", "cmd")):
                if j + 1 < len(argv):
                    out.add("shell-c", argv[j + 1][:80])
                    scan(" ".join(argv[j + 1:]) if prog == "cmd" else argv[j + 1], sig, depth + 1, out)
                break
    if prog in interpreters:
        for a in argv[1:]:
            if a in ("-c", "-e", "--eval", "-E", "-r") or re.match(r"^-[A-Za-z]*[ce]$", a):
                out.add("inline-code", prog)
                break


def path_words(words):
    """The words of a command that look like file names or paths."""
    out = []
    for w in words:
        if not w or w == "__SUBST__" or URL_RE.match(w):
            continue
        if w.startswith("-") and "=" in w:
            w = w.split("=", 1)[1]
        elif w.startswith("-"):
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            v = w.split("=", 1)[1]
            if "/" in v or "\\" in v or v.startswith("~") or v.startswith("."):
                out.append(v)            # if=/dev/sda, of=~/x, VAR=./path
            continue
        if "/" in w or "\\" in w or w.startswith("~") or w.startswith(".") or w.startswith("$HOME") \
                or w.startswith("${HOME}") or FILE_EXT_RE.match(w) or re.match(r"^[A-Za-z]:", w):
            out.append(w)
    return out


def home_expand(w, home=None):
    home = home or os.path.expanduser("~")
    for pre in ("$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE"):
        if w.startswith(pre):
            return home + w[len(pre):]
    if w == "~" or w.startswith("~/") or w.startswith("~\\"):
        return home + w[1:]
    return w
