# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""One finding: a check, where it was seen, and the risks it maps to.

Every string in a finding has passed the host redaction rules, and text taken
from tool descriptions has its invisible characters written as \\u{...}
escapes, so a report never carries a secret or a hidden instruction that a
terminal or a reviewer would not see.
"""

import hashlib
import unicodedata

from ..host import redact
from .config import SCORES

# category of each check: config (static config audit), tool (tool text), pin (lock),
# repo (files of a repository: 'mcp-audit repo')
TOOL_CHECKS = ("hidden-instructions", "sensitive-file-request", "exfil-url", "url-in-description",
               "invisible-unicode", "homoglyph", "long-description", "base64-blob", "tool-shadowing",
               "name-collision", "suspicious-parameter", "manifest-unreadable")
PIN_CHECKS = ("tool-changed", "tool-added", "tool-removed", "server-unpinned", "server-missing", "package-changed",
              "lock-tampered")
REPO_CHECKS = ("repo-hook", "agent-env-override", "project-plugins", "vscode-autorun-task", "editor-exec-setting",
               "instruction-hidden-text", "instruction-injection", "always-apply-rule", "git-config-exec",
               "git-hook-installed", "python-startup-file", "stdlib-shadow", "virtualenv-in-repo", "gyp-command",
               "npm-lifecycle-script", "devcontainer-command", "envrc", "symlink-outside", "autorun-commit",
               "autorun-other-branch")


def category(cid):
    if cid in TOOL_CHECKS:
        return "tool"
    if cid in PIN_CHECKS:
        return "pin"
    if cid in REPO_CHECKS:
        return "repo"
    return "config"


def visible(s, limit=200):
    """Text with format, control and private-use characters shown as \\u{XXXX}, then redacted and cut."""
    out = []
    for ch in str(s):
        cat = unicodedata.category(ch)
        if ch in "\n\t":
            out.append(" ")
        elif cat in ("Cf", "Cc", "Co", "Cs", "Zl", "Zp") or 0xFE00 <= ord(ch) <= 0xFE0F or \
                0xE0100 <= ord(ch) <= 0xE01EF:
            out.append("\\u{%04X}" % ord(ch))
        else:
            out.append(ch)
    return redact.text("".join(out), limit)


def make(sigs, cid, detail, file="", server="", tool="", where="", line=0, severity=None, **evidence):
    c = sigs.check(cid)
    sev = severity or c.severity
    f = {"check": cid, "category": category(cid), "title": c.title, "level": sev, "score": SCORES[sev],
         "file": file, "line": line or 0, "server": server, "tool": tool, "where": where,
         "detail": redact.text(detail, 400), "asi": list(c.asi), "llm": list(c.llm), "atlas": list(c.atlas),
         "evidence": evidence}
    key = "|".join([cid, file, server, tool, where])
    f["fingerprint"] = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]
    return f


def dedupe(findings):
    seen = set()
    out = []
    for f in findings:
        k = (f["fingerprint"], f["detail"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    rank = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda f: (rank[f["level"]], f["file"], f["server"], f["tool"], f["check"]))
    return out
