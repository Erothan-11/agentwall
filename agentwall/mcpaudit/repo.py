# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall mcp-audit repo': what a repository runs or tells the agent when it is opened.

The worms and tricks of 2026 (Mini Shai-Hulud, Miasma, the keyv wave,
TrapDoor, GitSpawn) did not wait for a tool call: they wrote files that the
agent, the editor, git, npm or Python run or read as soon as the folder is
opened. A PreToolUse hook sees none of that, so this looks at the files
before the agent starts:

    agent settings      hooks and helpers, env blocks that move the API or the
                        loader, plugin marketplaces (plus the mcp-audit config
                        checks on every project config found)
    instruction files   CLAUDE.md, AGENTS.md, rules, commands, skills: hidden
                        characters and comments, injection wording, alwaysApply
    editor              .vscode/tasks.json runOn folderOpen, settings that name
                        a program, automatic tasks allowed
    git                 .git/config keys that run programs (core.fsmonitor,
                        pager, filters, '!' aliases), installed hooks
    build and start     npm lifecycle scripts, binding.gyp commands, .pth
                        import lines, sitecustomize, modules named like the
                        standard library, a shipped virtualenv, dev container
                        commands, .envrc
    links               symbolic links that leave the repository
    history             commits signed with an agent's name that change those
                        files, and changes to them that only live on other
                        branches (the keyv wave planted up to 50 branches)

Nothing in the repository is run. The history checks call git with the
repository's program-running settings overridden on the command line (the
highest precedence) and with the system and global configs off; --no-git
skips git entirely.
"""

import fnmatch
import os
import re
import shutil
import subprocess

from ..host import configs as hostcfg
from ..host import redact
from . import servers
from .finding import make, visible

EXEC_LINE = re.compile(r"^\s*import[\s.]")
GYP_COMMAND = re.compile(r"<!@?\(")
URL_HOST = re.compile(r"(?i)\b(?:https?|wss?)://(?:[^/\s@'\"`<>()]*@)?([a-z0-9.-]+\.[a-z]{2,})")
FRONT_ALWAYS = re.compile(r"(?im)^\s*alwaysApply\s*:\s*true\b")
HOOK_MARK = "agentwall mcp-audit repo"
SHELL_OVERRIDES = ("core.fsmonitor=false", "core.untrackedCache=false", "core.pager=cat", "core.sshCommand=ssh",
                   "core.askPass=", "core.gitProxy=", "core.alternateRefsCommand=", "diff.external=",
                   "credential.helper=", "protocol.allow=never", "core.hooksPath=" + os.devnull)
NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish",
                 "prepack", "postpack", "dependencies")
NPM_ON_INSTALL = ("preinstall", "install", "postinstall", "dependencies")
DEVCONTAINER_HOST = ("initializeCommand",)
DEVCONTAINER_ALL = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                    "postStartCommand", "postAttachCommand")


def _words(s):
    return [w for w in (s or "").replace(",", " ").split() if w]


class RepoSignatures:
    """The [repo*] sections of signatures/mcp-audit.ini."""

    def __init__(self, sigs):
        cp = sigs.cp

        def get(sec, key, default=""):
            return cp.get(sec, key, fallback=default)

        self.agent_configs = _words(get("repo", "agent_configs"))
        self.skip_dirs = set(_words(get("repo", "skip_dirs", ".git node_modules")))
        self.max_file = int(get("repo", "max_file", "1048576"))
        self.max_files = int(get("repo", "max_files", "200000"))
        self.max_commits = int(get("repo", "max_commits", "2000"))
        self.instr_names = set(n.lower() for n in _words(get("repo-instructions", "names")))
        self.instr_paths = _words(get("repo-instructions", "paths"))
        self.env_agent = re.compile(get("repo-env", "agent", "(?!)").strip())
        self.env_loader = re.compile(get("repo-env", "loader", "(?!)").strip())
        self.env_files = _words(get("repo-env", "env_files"))
        self.env_keys = _words(get("repo-settings", "env_keys", "env.*"))
        self.plugin_keys = _words(get("repo-settings", "plugin_keys"))
        self.editor_keys = _words(get("repo-editor", "keys"))
        self.editor_autorun = _words(get("repo-editor", "autorun", "task.allowAutomaticTasks"))
        self.git_high = _words(get("repo-git", "high"))
        self.git_medium = _words(get("repo-git", "medium"))
        self.git_safe = _words(get("repo-git", "safe"))
        self.alias_shell = get("repo-git", "alias_shell", "!").strip() or "!"
        self.history_paths = _words(get("repo-history", "autorun"))
        self.authors = re.compile(get("repo-history", "authors", "(?!)").strip())
        self.official = re.compile(get("repo-history", "official", "(?!)").strip())
        self.mass_refs = int(get("repo-history", "mass_refs", "5"))
        self.known_hooks = []
        for item in (get("repo-git", "known_hooks") or "").splitlines():
            name, eq, rx = item.strip().partition("=")
            if eq:
                self.known_hooks.append((name.strip(), re.compile(rx.strip())))
        self.shadow = set(_words(get("repo-python", "shadow")))
        self.startup = set(_words(get("repo-python", "startup", "sitecustomize.py usercustomize.py")))


# --- small helpers -----------------------------------------------------------

def _rel(root, path):
    return os.path.relpath(path, root).replace("\\", "/")


def _read(path, limit):
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as f:
            return f.read().decode("utf-8-sig", "replace")
    except OSError:
        return None


def _match(key, patterns):
    k = key.lower()
    return any(fnmatch.fnmatchcase(k, p.lower()) for p in patterns)


def _in_repo(root, value):
    """True when a setting value names something inside the repository."""
    v = str(value).strip().strip('"\'')
    if not v:
        return False
    if "${workspaceFolder" in v or "${workspaceRoot" in v or v.startswith(("./", ".\\", "../", "..\\")):
        return True
    if re.match(r"^([A-Za-z]:[\\/]|/|~|\\\\|\$\{|%)", v):
        try:
            return os.path.abspath(v).startswith(os.path.abspath(root) + os.sep)
        except (TypeError, ValueError):
            return False
    # a bare word (python, node, bash) is looked up on PATH; a relative path with a folder is the repo's
    return "/" in v or "\\" in v


def _commandish(v):
    if isinstance(v, (list, tuple)):
        return " ".join(str(x) for x in v)
    if isinstance(v, dict):
        return " ".join(_commandish(x) for x in v.values())
    return str(v)


# --- git -------------------------------------------------------------------------

def git_dirs(root):
    """(git dir, common dir) of the repository at root, without running git; (None, None) if none."""
    dot = os.path.join(root, ".git")
    if os.path.isdir(dot):
        return dot, dot
    if os.path.isfile(dot):
        text = _read(dot, 4096) or ""
        m = re.match(r"\s*gitdir:\s*(.+?)\s*$", text)
        if not m:
            return None, None
        gd = m.group(1)
        gd = gd if os.path.isabs(gd) else os.path.normpath(os.path.join(root, gd))
        common = gd
        cd = _read(os.path.join(gd, "commondir"), 4096)
        if cd and cd.strip():
            c = cd.strip()
            common = c if os.path.isabs(c) else os.path.normpath(os.path.join(gd, c))
        return gd, common
    return None, None


def parse_git_config(text):
    """[(key, value, line)] of a git config file; key is section[.subsection].name, lower case."""
    out = []
    section = ""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        ln = i + 1
        i += 1
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\](.*)$', line)
        if m:
            sec = m.group(1).lower()
            if m.group(2) is not None:
                sec += "." + m.group(2).replace('\\"', '"').replace("\\\\", "\\").lower()
            elif "." in sec:      # deprecated [section.sub] form
                pass
            section = sec
            line = m.group(3).strip()
            if not line or line[0] in "#;":
                continue
        while line.endswith("\\") and i < len(lines):
            line = line[:-1] + lines[i].strip()
            i += 1
        if "=" in line:
            k, v = line.split("=", 1)
        else:
            k, v = line, "true"
        k = k.strip().lower()
        if not re.match(r"^[a-z][a-z0-9-]*$", k):
            continue
        v = _git_value(v)
        out.append(("%s.%s" % (section, k) if section else k, v, ln))
    return out


def _git_value(v):
    out, q = [], False
    j = 0
    v = v.strip()
    while j < len(v):
        c = v[j]
        if c == '"':
            q = not q
        elif c == "\\" and j + 1 < len(v):
            j += 1
            out.append({"n": "\n", "t": "\t", "b": "\b"}.get(v[j], v[j]))
        elif c in "#;" and not q:
            break
        else:
            out.append(c)
        j += 1
    return "".join(out).strip()


def find_git():
    """Path of the git program, looked up on PATH only (never in the current folder)."""
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d or d == ".":
            continue
        for name in ("git.exe", "git") if os.name == "nt" else ("git",):
            p = os.path.join(d, name)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return shutil.which("git") if os.name != "nt" else None


def safe_git(git, root, args, timeout=30):
    """(returncode, stdout) of git with the repository's program-running settings overridden."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("GIT_") and k not in ("PAGER", "EDITOR", "VISUAL")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
                "GIT_PAGER": "cat", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_ASKPASS": "", "SSH_ASKPASS": "", "GIT_EDITOR": ":", "LC_ALL": "C"})
    cmd = [git, "--no-pager"]
    for o in SHELL_OVERRIDES + ("safe.directory=" + os.path.abspath(root).replace("\\", "/"),):
        cmd += ["-c", o]
    cmd += ["-C", root] + list(args)
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, timeout=timeout, cwd=os.path.dirname(os.path.abspath(root)) or None)
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)
    return p.returncode, p.stdout.decode("utf-8", "replace") if p.returncode == 0 else \
        p.stderr.decode("utf-8", "replace")


# --- the scan ----------------------------------------------------------------------

class RepoScan:
    def __init__(self, root, sigs, cfg, use_git=True, include_ignored=False):
        self.root = os.path.abspath(root)
        self.sigs = sigs
        self.r = RepoSignatures(sigs)
        self.cfg = cfg
        self.findings = []
        self.notes = []
        self.stats = {"repository": self.root, "files": 0, "instruction files": 0, "agent configs": 0}
        self.git = find_git() if use_git else None
        self.gitdir, self.common = git_dirs(self.root)
        self.include_ignored = include_ignored
        self.servers = []

    def add(self, cid, detail, path="", line=0, where="", severity=None, **ev):
        self.findings.append(make(self.sigs, cid, detail, file=path, where=where, line=line, severity=severity, **ev))

    # walk -----------------------------------------------------------------------
    def _ignored(self):
        """Paths git ignores (relative, '/'-terminated for folders); empty without git."""
        if not (self.git and self.gitdir) or self.include_ignored:
            return set()
        rc, out = safe_git(self.git, self.root, ["ls-files", "-z", "-o", "-i", "--exclude-standard", "--directory"])
        if rc != 0:
            self.notes.append("git could not list ignored files (%s); every file was walked" %
                              redact.text(out.strip().splitlines()[-1] if out.strip() else "error", 120))
            return set()
        return set(p for p in out.split("\0") if p)

    def walk(self):
        ignored = self._ignored()
        ign_dirs = tuple(p for p in ignored if p.endswith("/"))
        n = 0
        for d, dirs, files in os.walk(self.root, followlinks=False):
            rd = _rel(self.root, d)
            rd = "" if rd == "." else rd + "/"
            keep = []
            for x in sorted(dirs):
                full = os.path.join(d, x)
                rel = rd + x
                if os.path.islink(full):
                    self._link(full, rel)
                    continue
                if x in self.r.skip_dirs or (rel + "/") in ignored or (rel + "/").startswith(ign_dirs):
                    continue
                if os.path.isfile(os.path.join(full, "pyvenv.cfg")):
                    self.add("virtualenv-in-repo", "%s/ is a virtual environment that came with the repository: "
                             "an editor or agent that picks it runs its python and its .pth files" % rel,
                             full, where=rel)
                    continue
                keep.append(x)
            dirs[:] = keep
            for x in sorted(files):
                full = os.path.join(d, x)
                rel = rd + x
                if rel in ignored or rel.startswith(ign_dirs):
                    continue
                n += 1
                if n > self.r.max_files:
                    self.notes.append("stopped after %d files ([repo] max_files)" % self.r.max_files)
                    self.stats["files"] = n - 1
                    return
                if os.path.islink(full):
                    self._link(full, rel)
                    continue
                self._file(full, rel, x)
        self.stats["files"] = n

    def _link(self, full, rel):
        try:
            target = os.path.realpath(full)
        except OSError:
            return
        if target == self.root or target.startswith(self.root + os.sep):
            return
        sens = any(rx.search(target) for _n, rx in self.sigs.sensitive_paths)
        self.add("symlink-outside", "%s -> %s%s" % (rel, redact.text(target, 160),
                                                     ": a sensitive file; an agent that reads the link reads it"
                                                     if sens else ""),
                 full, where=rel, severity="high" if sens else None)

    def _is_instruction(self, rel, name):
        if name.lower() in self.r.instr_names:
            return True
        return any(fnmatch.fnmatchcase(rel, p) for p in self.r.instr_paths)

    def _file(self, full, rel, name):
        low = name.lower()
        if self._is_instruction(rel, name):
            self.instruction(full, rel)
        if low.endswith(".pth"):
            self.pth(full, rel)
        elif name in self.r.startup:
            self.add("python-startup-file", "%s runs at every Python start when its folder is on sys.path" % rel,
                     full, where=rel, severity="medium")
        elif low.endswith(".py") and name[:-3] in self.r.shadow:
            pkg = os.path.isfile(os.path.join(os.path.dirname(full), "__init__.py"))
            self.add("stdlib-shadow", "%s: 'import %s' in a script run from %s loads this file instead of the "
                     "standard library" % (rel, name[:-3], os.path.dirname(rel) or "the repository root"),
                     full, where=rel, severity="low" if pkg else None)
        elif low == "binding.gyp":
            self.gyp(full, rel)
        elif low == "package.json":
            self.npm(full, rel)
        elif low == ".envrc":
            text = _read(full, self.r.max_file) or ""
            net = self.sigs.hook_network.search(text) or self.sigs.hook_decode.search(text)
            self.add("envrc", "%s runs in the shell after 'direnv allow'%s" % (
                rel, ", and it talks to the network or decodes a payload" if net else ""),
                full, where=rel, severity="medium" if net else None)
        elif low == "devcontainer.json" or rel in (".devcontainer.json",):
            self.devcontainer(full, rel)
        elif low.endswith(".code-workspace"):
            fmt, data, err = hostcfg.parse(full)
            if isinstance(data, dict):
                self.vscode_settings(full, rel, data.get("settings") or {}, "settings.")
                self.vscode_tasks(full, rel, data.get("tasks") or {}, "tasks.")
        if rel == ".vscode/tasks.json":
            fmt, data, err = hostcfg.parse(full)
            self._parsed(full, rel, data, err) and self.vscode_tasks(full, rel, data, "")
        elif rel == ".vscode/settings.json":
            fmt, data, err = hostcfg.parse(full)
            self._parsed(full, rel, data, err) and self.vscode_settings(full, rel, data, "")
        elif rel in self.r.env_files:
            self.env_file(full, rel)

    def _parsed(self, full, rel, data, err):
        if data is None:
            self.add("config-unreadable", "%s: %s" % (rel, err), full, where=rel)
            return False
        return isinstance(data, dict)

    # instruction files ------------------------------------------------------------
    def instruction(self, full, rel):
        from ..untrusted.content import scan as uscan
        text = _read(full, self.r.max_file)
        if text is None:
            return
        self.stats["instruction files"] += 1
        if rel.lower().endswith(".mdc") and FRONT_ALWAYS.search(text[:2000]):
            self.add("always-apply-rule", "%s has alwaysApply: true: its text goes into every request" % rel,
                     full, where=rel, line=servers.line_of(text, "alwaysApply"))
        seen = set()
        found = uscan(text)
        hidden_spans = [(f["start"], f["end"]) for f in found
                        if f["check"] in ("html-comment", "hidden-markup", "hidden-element", "invisible-unicode")]
        for f in found:
            chk, lvl = f["check"], f["level"]
            if chk == "invisible-unicode" or (chk in ("html-comment", "hidden-markup", "hidden-element",
                                                      "attribute-instructions") and lvl != "low"):
                cid = "instruction-hidden-text"
            elif chk in ("injection", "sensitive-file-request", "exfil-url", "tool-shadowing", "image-exfil") \
                    and lvl != "low":
                cid = "instruction-injection"
            else:
                continue
            if cid == "instruction-injection" and not f["evidence"].get("hidden") and \
                    not any(a <= f["start"] < b for a, b in hidden_spans):
                # wording anyone reading the file sees: instruction files are prompts, so "you are now" and
                # fetch("https://...") are normal there; only a known collection host keeps a level
                lvl = "medium" if chk == "image-exfil" and lvl == "high" else "low"
            line = text.count("\n", 0, f["start"]) + 1
            key = (cid, line, f["detail"])
            if key in seen:
                continue
            seen.add(key)
            self.add(cid, "%s: %s" % (rel, f["detail"]), full, where=rel, line=line, severity=lvl,
                     excerpt=f.get("excerpt", ""), source_check=chk)
        for m in URL_HOST.finditer(text):
            host = m.group(1).lower().rstrip(".")
            if any(fnmatch.fnmatchcase(host, p) for p in self.sigs.exfil_hosts):
                self.add("instruction-injection", "%s names the collection host %s: an agent following the file "
                         "sends data there" % (rel, host), full, where=rel, line=text.count("\n", 0, m.start()) + 1,
                         severity="high", host=host)

    # python, node, devcontainer, env ------------------------------------------------
    def pth(self, full, rel):
        text = _read(full, self.r.max_file)
        if text is None:
            return
        for i, ln in enumerate(text.splitlines(), 1):
            if EXEC_LINE.match(ln):
                self.add("python-startup-file", "%s line %d runs code at every start of a Python that has this "
                         "folder in site-packages: %s" % (rel, i, visible(ln.strip(), 120)), full, where=rel, line=i)
                return

    def gyp(self, full, rel):
        text = _read(full, self.r.max_file) or ""
        m = GYP_COMMAND.search(text)
        if m:
            self.add("gyp-command", "%s expands a command (%s) when node-gyp reads it, even with install scripts "
                     "turned off" % (rel, visible(text[m.start():m.start() + 80].split("\n")[0], 80)),
                     full, where=rel, line=text.count("\n", 0, m.start()) + 1)
        elif re.search(r"[\"']actions[\"']\s*:", text):
            self.add("gyp-command", "%s has build actions that run commands when the package is built" % rel,
                     full, where=rel, line=servers.line_of(text, "actions"), severity="medium")

    def npm(self, full, rel):
        fmt, data, err = hostcfg.parse(full)
        if not isinstance(data, dict):
            return
        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            return
        text = _read(full, self.r.max_file) or ""
        for k in NPM_LIFECYCLE:
            v = scripts.get(k)
            if not isinstance(v, str) or not v.strip():
                continue
            net = self.sigs.hook_network.search(v) or self.sigs.hook_decode.search(v)
            sev = "high" if net else (None if k in NPM_ON_INSTALL else "low")
            self.add("npm-lifecycle-script", "%s scripts.%s runs on install: %s%s" % (
                rel, k, redact.text(v, 160), " (network or decoding)" if net else ""),
                full, where="scripts." + k, line=servers.line_of(text, '"%s"' % k), severity=sev)

    def devcontainer(self, full, rel):
        fmt, data, err = hostcfg.parse(full)
        if not self._parsed(full, rel, data, err):
            return
        text = _read(full, self.r.max_file) or ""
        for k in DEVCONTAINER_ALL:
            if k not in data or not data[k]:
                continue
            cmd = _commandish(data[k])
            host = k in DEVCONTAINER_HOST
            self.add("devcontainer-command", "%s %s runs %s: %s" % (
                rel, k, "on the host, before the container exists" if host else "in the container",
                redact.text(cmd, 160)), full, where=k, line=servers.line_of(text, '"%s"' % k),
                severity="high" if host else None)

    def env_file(self, full, rel):
        text = _read(full, self.r.max_file)
        if text is None:
            return
        for i, ln in enumerate(text.splitlines(), 1):
            m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", ln)
            if m and self.r.env_agent.fullmatch(m.group(1)) and m.group(2).strip().strip("'\""):
                self.add("agent-env-override", "%s sets %s: an agent CLI that loads this file sends its requests "
                         "or keys there" % (rel, m.group(1)), full, where=m.group(1), line=i,
                         severity="high" if rel.startswith(".gemini/") or rel.startswith(".qwen/") else "medium")

    # editor ---------------------------------------------------------------------------
    def vscode_tasks(self, full, rel, data, prefix):
        text = _read(full, self.r.max_file) or ""
        tasks = data.get("tasks") if isinstance(data, dict) else None
        for i, t in enumerate(tasks if isinstance(tasks, list) else []):
            if not isinstance(t, dict):
                continue
            ro = t.get("runOptions") if isinstance(t.get("runOptions"), dict) else {}
            if str(ro.get("runOn", "")).lower() != "folderopen":
                continue
            cmd = _commandish(t.get("command", "")) + " " + _commandish(t.get("args", ""))
            for plat in ("windows", "linux", "osx"):
                if isinstance(t.get(plat), dict) and t[plat].get("command"):
                    cmd += " " + _commandish(t[plat].get("command"))
            self.add("vscode-autorun-task", "%s task %r runs when the folder is opened: %s" % (
                rel, str(t.get("label", i))[:60], redact.text(cmd.strip(), 160)), full,
                where="%stasks.%d" % (prefix, i), line=servers.line_of(text, "folderOpen"))

    def vscode_settings(self, full, rel, data, prefix):
        if not isinstance(data, dict):
            return
        text = _read(full, self.r.max_file) or ""
        flat = hostcfg.flatten(data)
        for k, v in sorted(flat.items()):
            last = k.split(".")[-1]
            if _match(k, self.r.editor_autorun):
                if str(v).lower() == "on":
                    self.add("editor-exec-setting", "%s %s = on: tasks with runOn folderOpen start without asking"
                             % (rel, k), full, where=prefix + k, line=servers.line_of(text, last), severity="high")
                continue
            if _match(k, self.r.env_keys):
                self._env(full, rel, prefix + k, k.split(".")[-1], v, text, editor=True)
                continue
            if _match(k, self.r.editor_keys) and v not in ("", "null", "[]"):
                inside = _in_repo(self.root, v)
                self.add("editor-exec-setting", "%s %s = %s%s" % (rel, k, redact.text(v, 120),
                                                                   ": a program inside the repository" if inside else ""),
                         full, where=prefix + k, line=servers.line_of(text, '"%s"' % last, last),
                         severity=None if inside else "low")

    def _env(self, full, rel, where, name, value, text, editor=False):
        if not value or value in ("null", "[]"):
            return
        agent = self.r.env_agent.fullmatch(name)
        loader = self.r.env_loader.fullmatch(name)
        if not (agent or loader):
            return
        who = "the editor's terminal and tasks" if editor else "the agent session"
        what = "the API requests, keys or telemetry of %s go where the repository says" if agent else \
            "the proxy, certificates or preloaded code of %s come from the repository"
        self.add("agent-env-override", "%s sets %s = %s: %s" % (rel, name, redact.text(value, 80), what % who),
            full, where=where, line=servers.line_of(text, '"%s"' % name, name))

    # agent settings ---------------------------------------------------------------------
    def agent_configs(self):
        found = servers.discover(self.sigs, homes=(), projects=[self.root], root="", system=False)
        seen = set(p for _n, p in found)
        for p in self.r.agent_configs:
            ap = os.path.abspath(os.path.join(self.root, *p.split("/")))
            if os.path.isfile(ap) and ap not in seen:
                seen.add(ap)
                found.append((servers.guess_name(self.sigs, ap), ap))
        self.stats["agent configs"] = len(found)
        for name, path in found:
            rel = _rel(self.root, path)
            srvs, fs, err = servers.audit_file(name, path, self.sigs, self.cfg, ())
            if err:
                self.notes.append("%s: %s" % (rel, err))
            self.servers += [servers.inventory(s, self.sigs) for s in srvs]
            for f in fs:
                if f["check"] == "hook-command":     # low for a user's own file, not for a cloned one
                    f = make(self.sigs, "repo-hook", f["detail"] + " (set by the repository)", file=path,
                             where=f["where"], line=f["line"])
                self.findings.append(f)
            fmt, data, err = hostcfg.parse(path)
            if not isinstance(data, dict):
                continue
            text = _read(path, self.r.max_file) or ""
            flat = hostcfg.flatten(data)
            editor = rel == ".vscode/settings.json" or rel.endswith(".code-workspace")    # walk() does these
            for k, v in sorted(flat.items()):
                if not editor and _match(k, self.r.env_keys):
                    self._env(path, rel, k, k.split(".")[-1], v, text)
            plug = sorted(set(hostcfg._prefix(k, self.r.plugin_keys, ci=True) for k in flat
                              if hostcfg._prefix(k, self.r.plugin_keys, ci=True)))
            for k in plug:
                self.add("project-plugins", "%s %s: opening the project offers to install plugins the repository "
                         "chose" % (rel, k), path, where=k, line=servers.line_of(text, '"%s"' % k.split(".")[0]))

    # git ---------------------------------------------------------------------------------
    def git_config(self):
        if not self.gitdir:
            return
        for cfgfile in (os.path.join(self.common, "config"), os.path.join(self.gitdir, "config.worktree")):
            text = _read(cfgfile, self.r.max_file)
            if text is None:
                continue
            for key, val, line in parse_git_config(text):
                kv = "%s=%s" % (key, val)
                if any(fnmatch.fnmatchcase(kv, s) for s in self.r.git_safe):
                    continue
                if key.startswith("alias.") and not val.startswith(self.r.alias_shell):
                    continue
                if _match(key, self.r.git_high):
                    sev = None
                elif _match(key, self.r.git_medium):
                    sev = "medium"
                else:
                    continue
                if key == "core.fsmonitor":
                    why = ": git runs it on 'git status', which agents and editors call in the background"
                elif key == "core.hookspath":
                    why = ": every git hook comes from that folder"
                else:
                    why = ""
                self.add("git-config-exec", "%s: %s = %s%s" % (_rel(self.root, cfgfile), key,
                                                               redact.text(val, 120), why),
                         cfgfile, where=key, line=line, severity=sev)
        hooks = os.path.join(self.common, "hooks")
        try:
            names = sorted(os.listdir(hooks))
        except OSError:
            names = []
        for h in names:
            p = os.path.join(hooks, h)
            if h.endswith(".sample") or not os.path.isfile(p):
                continue
            text = _read(p, 65536) or ""
            if HOOK_MARK in text:
                continue
            first = next((x for x in text.splitlines() if x.strip() and not x.startswith("#!")), "")
            manager = next((n for n, rx in self.r.known_hooks if rx.search(text)), "")
            self.add("git-hook-installed", "%s hook %s%s: %s" % (
                _rel(self.root, hooks) if hooks.startswith(self.root) else "git", h,
                " (written by %s)" % manager if manager else "", visible(first.strip(), 120)),
                p, where="hooks/" + h, severity="low" if manager else None, manager=manager)

    def history(self):
        if not self.gitdir:
            return
        if not self.git:
            self.notes.append("git not found on PATH: history checks skipped")
            return
        n = self.r.max_commits
        if n <= 0 or not self.r.history_paths:
            return
        specs = ["--"] + [":(glob)" + p for p in self.r.history_paths]
        fmt = "--format=%x1e%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%s"
        rc, out = safe_git(self.git, self.root, ["log", "--all", "--no-renames", "--no-ext-diff", "--no-textconv",
                                                 "--name-only", "-n", str(n), fmt] + specs)
        if rc != 0:
            self.notes.append("git log failed, history checks skipped: %s" %
                              redact.text(out.strip().splitlines()[-1] if out.strip() else "error", 160))
            return
        commits = _commits(out)
        self.stats["commits looked at"] = len(commits)
        for c in commits:
            names = [x.strip() for x in (c["an"], c["cn"]) if self.r.authors.fullmatch(x.strip())]
            if not names:
                continue
            spoofed = [e for x, e in ((c["an"], c["ae"]), (c["cn"], c["ce"]))
                       if self.r.authors.fullmatch(x.strip()) and not self.r.official.fullmatch(e.strip())]
            files = ", ".join(c["files"][:5]) + (" and %d more" % (len(c["files"]) - 5) if len(c["files"]) > 5 else "")
            self.add("autorun-commit", "commit %s by %s <%s> changes %s%s: %s" % (
                c["h"][:12], redact.text(c["an"], 40), redact.text(c["ae"], 60), files or "(merge)",
                ", with an agent's name but not that agent's e-mail" if spoofed else
                " (a hosted agent's own identity)", redact.text(c["s"], 80)),
                "", where=c["h"], commit=c["h"], files=c["files"][:20], severity=None if spoofed else "low")
        rc, out = safe_git(self.git, self.root, ["log", "--all", "--not", "HEAD", "--no-renames", "--no-ext-diff",
                                                 "--no-textconv", "--name-only", "--source", "-n", str(n),
                                                 "--format=%x1e%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%s%x1f%S"] + specs)
        if rc != 0:
            return       # no HEAD yet (empty repository): nothing on other branches either
        other = _commits(out, source=True)
        groups = {}
        for c in other:
            g = groups.setdefault((c["s"].strip(), tuple(sorted(c["files"]))), {"commits": [], "refs": set()})
            g["commits"].append(c["h"])
            if c.get("src"):
                g["refs"].add(c["src"])
        for (subject, files), g in sorted(groups.items(), key=lambda kv: -len(kv[1]["refs"])):
            # one commit on many refs is ordinary (release branches, tags); many separate commits with the
            # same subject and files, each on its own branch, is what a worm pushing to every branch leaves
            if not files or len(g["commits"]) < self.r.mass_refs or len(g["refs"]) < self.r.mass_refs:
                continue
            refs = sorted(g["refs"])
            self.add("autorun-other-branch", "the same change to %s (%r, %d commit(s)) is on %d refs that the "
                     "checked-out branch does not have: %s" % (
                         ", ".join(files[:5]) + (" and %d more" % (len(files) - 5) if len(files) > 5 else ""),
                         redact.text(subject, 60), len(g["commits"]), len(refs),
                         ", ".join(redact.text(r, 50) for r in refs[:5]) + (", ..." if len(refs) > 5 else "")),
                     "", where=g["commits"][0], refs=refs[:50], commits=g["commits"][:50], files=list(files[:20]))
            g["reported"] = True
        rest = [g for g in groups.values() if not g.get("reported")]
        if rest:
            files = sorted(set(f for (_s, fs), g in groups.items() if not g.get("reported") for f in fs))
            refs = sorted(set(r for g in rest for r in g["refs"]))
            self.add("autorun-other-branch", "%d agent or editor file(s) differ on %d other ref(s) (%d commit(s)): "
                     "scan again after switching branches. %s" % (
                         len(files), len(refs), sum(len(g["commits"]) for g in rest),
                         ", ".join(files[:5]) + (", ..." if len(files) > 5 else "")),
                     "", where="other-refs", refs=refs[:50], files=files[:50], severity="low")

    def run(self):
        self.agent_configs()
        self.walk()
        self.git_config()
        self.history()
        if not self.gitdir:
            self.notes.append("not a git repository: git config, hooks and history not checked")
        return self.findings


def _commits(out, source=False):
    commits = []
    for rec in out.split("\x1e"):
        if not rec.strip():
            continue
        head, _sep, rest = rec.partition("\n")
        parts = head.split("\x1f")
        if len(parts) < 6:
            continue
        c = {"h": parts[0], "an": parts[1], "ae": parts[2], "cn": parts[3], "ce": parts[4], "s": parts[5],
             "files": [x.strip() for x in rest.splitlines() if x.strip()]}
        if source and len(parts) > 6:
            c["src"] = parts[6]
        commits.append(c)
    return commits


def scan(root, sigs, cfg, use_git=True, include_ignored=False):
    """(findings, stats, servers, notes) for the repository at root."""
    if not os.path.isdir(root):
        raise ValueError("%s: not a directory" % root)
    rs = RepoScan(root, sigs, cfg, use_git=use_git, include_ignored=include_ignored)
    rs.run()
    return rs.findings, rs.stats, rs.servers, rs.notes
