# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""auditd rules for host: honeytoken reads, agent config writes, executions.

The rules are text for /etc/audit/rules.d/. agentwall prints them, or writes
them to a file with --apply; it never loads them and never writes under
/etc/audit unless --allow-etc-audit is given. Loading stays with the admin:

    sudo install -m 0640 agentwall.rules /etc/audit/rules.d/50-agentwall.rules
    sudo augenrules --load
"""

import os

from ..events import iso
from .honey import KEY as HONEY_KEY

MARKER = "## agentwall host"
CFG_KEY = "agentwall_agentcfg"
EXEC_KEY = "agentwall_exec"
EXEC_SCOPES = ("none", "login", "all")


def build(honey_paths=(), config_paths=(), exec_scope="login", exec_uids=(), archs=("b64", "b32")):
    if exec_scope not in EXEC_SCOPES:
        raise ValueError("exec scope must be one of %s" % ", ".join(EXEC_SCOPES))
    lines = ["%s: auditd rules, generated %s" % (MARKER, iso()),
             "## Install: sudo install -m 0640 THIS_FILE /etc/audit/rules.d/50-agentwall.rules && sudo augenrules --load",
             "## Check:   sudo auditctl -l | grep agentwall",
             "## Remove:  delete the file and run sudo augenrules --load again", ""]
    skipped = []

    def watch(path, perm, key):
        if any(c.isspace() for c in path):
            skipped.append(path)
            return
        lines.append("-w %s -p %s -k %s" % (path, perm, key))

    if honey_paths:
        lines.append("# honeytokens: any read is an alert ('agentwall host honey check')")
        for p in honey_paths:
            watch(p, "r", HONEY_KEY)
        lines.append("")
    if config_paths:
        lines.append("# agent and MCP configs: writes and attribute changes ('agentwall host configs check')")
        for p in config_paths:
            watch(p, "wa", CFG_KEY)
        lines.append("")
    if exec_scope != "none" or exec_uids:
        lines.append("# executions, for 'agentwall host enum' and 'agentwall host agents'")
        for arch in archs:
            if exec_scope == "all":
                lines.append("-a always,exit -F arch=%s -S execve -k %s" % (arch, EXEC_KEY))
            elif exec_scope == "login":
                lines.append("-a always,exit -F arch=%s -S execve -F auid>=1000 -F auid!=unset -k %s"
                             % (arch, EXEC_KEY))
                lines.append("-a always,exit -F arch=%s -S execve -F auid=0 -k %s" % (arch, EXEC_KEY))
            for uid in exec_uids:
                lines.append("-a always,exit -F arch=%s -S execve -F uid=%s -k %s" % (arch, int(uid), EXEC_KEY))
        lines.append("")
    for p in skipped:
        lines.append("# skipped (whitespace in the path, auditctl -w cannot take it): %s" % p)
    return "\n".join(lines).rstrip("\n") + "\n"


def check_target(path, allow_etc_audit=False):
    """Refuse /etc/audit without the flag, and files that agentwall did not write."""
    real = os.path.realpath(os.path.abspath(path))
    if (real.replace("\\", "/").startswith("/etc/audit") or path.replace("\\", "/").startswith("/etc/audit")) \
            and not allow_etc_audit:
        raise ValueError("%s is under /etc/audit: write it elsewhere and install it yourself, or pass "
                         "--allow-etc-audit" % path)
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            first = f.readline()
        if not first.startswith(MARKER):
            raise ValueError("%s exists and was not written by agentwall; not overwritten" % path)
