# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH lockout guard: no firewall backend may drop the SSH port.

A ban that covers SSH can lock the owner out of the server (an office or a
mobile connection whose public address changes and lands in a banned range,
or a mistake in a rule). So, before anything starts, every backend whose
ban is a list of ports (nftables, ipset, fail2ban with ports set) is
checked against the SSH ports of this host:

    22, every Port (and ListenAddress host:port) in /etc/ssh/sshd_config and
    /etc/ssh/sshd_config.d/*.conf, and [respond] ssh_ports.

The check fails closed: a port list that includes an SSH port, or a backend
that drops every port, is a configuration error. The escape hatches are
explicit and per backend: allow_ssh_ban = yes (warned about loudly at
start) and allow_all_ports = yes (warned about, naming the SSH ports).
"""

import glob
import os
import re

SSHD_CONFIG = "/etc/ssh/sshd_config"
SSHD_CONFIG_DIR = "/etc/ssh/sshd_config.d"
PORT_BACKENDS = ("nftables", "ipset", "fail2ban")
PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?$")


def sshd_files(config=SSHD_CONFIG, config_dir=SSHD_CONFIG_DIR):
    files = [config] if config else []
    if config_dir:
        files += sorted(glob.glob(os.path.join(config_dir, "*.conf")))
    return files


def parse_sshd(text):
    """Ports from sshd_config text: Port lines and ListenAddress host:port."""
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace("=", " ", 1).split()
        if len(parts) < 2:
            continue
        key, value = parts[0].lower(), parts[1]
        if key == "port" and value.isdigit():
            out.add(int(value))
        elif key == "listenaddress":
            m = re.match(r"^(?:\[[^\]]+\]|[^:\[\]]+):(\d{1,5})$", value)
            if m:
                out.add(int(m.group(1)))
    return {p for p in out if 0 < p < 65536}


def sshd_ports(files=None):
    """Ports from the sshd configuration files; unreadable files are skipped."""
    out = set()
    for path in sshd_files() if files is None else files:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                out |= parse_sshd(f.read())
        except OSError:
            continue
    return out


def parse_ports(text, where):
    """'80, 443, 8000-8100' -> ['80', '443', '8000-8100']; 'all' (or empty) -> None."""
    t = (text or "").strip().lower()
    if t in ("all", "any", "*", ""):
        return None
    ports = [p for p in re.split(r"[\s,]+", t) if p]
    for p in ports:
        if not PORT_RE.match(p):
            raise ValueError("%s ports: bad port %r" % (where, p))
    return ports


def covers(ports, port):
    for p in ports:
        lo, _sep, hi = p.partition("-")
        if int(lo) <= port <= int(hi or lo):
            return True
    return False


def ssh_ports(cfg, files=None):
    ports = {22} | sshd_ports(files)
    for p in cfg.list("respond", "ssh_ports", ""):
        if not p.isdigit() or not 0 < int(p) < 65536:
            raise ValueError("[respond] ssh_ports: bad port %r" % p)
        ports.add(int(p))
    return ports


def check(cfg, files=None):
    """Raise ValueError when a backend could drop SSH; return warnings for the overrides in use."""
    enabled = [n for n in PORT_BACKENDS if n in cfg.backends]
    if not enabled:
        ssh_ports(cfg, [])          # still validate [respond] ssh_ports
        return []
    ssh = ssh_ports(cfg, files)
    names = ", ".join(str(p) for p in sorted(ssh))
    warnings, problems = [], []
    for name in enabled:
        sec = cfg.backends[name]
        where = "[%s]" % sec
        if name == "fail2ban" and not cfg.get(sec, "ports", "").strip():
            continue        # the jail's own port = line decides; see examples/fail2ban/
        # nftables and ipset drop 80 and 443 when ports is empty or missing.
        ports = parse_ports(cfg.get(sec, "ports", "") or "80, 443", where)
        if ports is None:
            if not cfg.bool(sec, "allow_all_ports", False):
                problems.append("%s bans every port, SSH (%s) included; list the web ports in 'ports', "
                                "or set allow_all_ports = yes if you really mean it" % (where, names))
            else:
                warnings.append("WARNING: %s drops every port of banned addresses, SSH (%s) included "
                                "(allow_all_ports = yes)" % (where, names))
            continue
        hit = sorted(p for p in ssh if covers(ports, p))
        if not hit:
            continue
        listed = ", ".join(str(p) for p in hit)
        if cfg.bool(sec, "allow_ssh_ban", False):
            warnings.append("WARNING: %s ports include the SSH port(s) %s (allow_ssh_ban = yes): a banned "
                            "address cannot reach SSH on this host. Make sure your own addresses are in "
                            "[safety] allowlist." % (where, listed))
        else:
            problems.append("%s ports %s include the SSH port(s) %s; a ban there could lock you out. "
                            "Remove them, or set allow_ssh_ban = yes in that section"
                            % (where, ", ".join(ports), listed))
    if problems:
        raise ValueError("SSH lockout guard: " + "; ".join(problems))
    return warnings
