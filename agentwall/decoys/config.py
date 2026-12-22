# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Configuration for 'agentwall decoys': one INI file, safe defaults.

Without a file the SSH, HTTP, MCP and SMB decoys listen on 127.0.0.1 on
unprivileged ports, Modbus is off, events go to stdout and alerts are off.
See examples/decoys.ini and docs/decoys.md.
"""

import ipaddress
import os

from ..dconfig import STATE_DIR, Config

DECOYS = ("ssh", "http", "mcp", "smb", "modbus")
DEFAULT_PORTS = {"ssh": 2222, "http": 8081, "mcp": 8765, "smb": 4445, "modbus": 5020}
DEFAULT_ENABLED = {"ssh": True, "http": True, "mcp": True, "smb": True, "modbus": False}
# A model call between two lines typed into the SSH text login can take a while.
DEFAULT_IDLE = {"ssh": 60}
COMMON = ("enabled", "host", "port", "max_seconds", "idle_timeout", "max_bytes")

KNOWN = {
    "decoys": ("listen", "secret_file", "catalogue", "allow_privileged_ports", "max_connections", "max_per_client",
               "max_bytes", "max_seconds", "idle_timeout", "log_per_minute", "log_global_per_minute",
               "ack_base", "ack_path", "variants", "notices"),
    "ssh": COMMON + ("version", "disconnect_notice", "text_login", "max_attempts", "issue"),
    "http": COMMON + ("panel", "panels", "server_header"),
    "mcp": COMMON + ("path", "sse_path", "server_name", "tools", "sse_seconds"),
    "smb": COMMON + ("server_name", "domain"),
    "modbus": COMMON + ("unit_ids", "registers", "vendor", "product_code", "revision", "vendor_url",
                        "product_name", "model_name", "application_name", "scan_units", "scan_registers",
                        "max_requests"),
    # where the canary values handed out by the MCP decoy point (the canary server, docs/canary.md)
    "canary": ("public_url", "zone", "db_host", "postgres_port", "mysql_port", "redis_port", "ssh_host", "ssh_port"),
    "events": ("file", "max_bytes", "backups", "client_ip"),
    "alerts": ("ntfy", "ntfy_token", "webhook", "mail_to", "mail_from", "smtp_host", "smtp_port", "smtp_user",
               "smtp_password_env", "smtp_starttls", "min_interval", "max_per_hour", "timeout"),
}


class Spec:
    """One decoy as configured: where it listens and its own caps."""

    def __init__(self, name, host, port, max_seconds, idle_timeout, max_bytes):
        self.name = name
        self.host = host
        self.port = port
        self.max_seconds = max_seconds
        self.idle_timeout = idle_timeout
        self.max_bytes = max_bytes

    def __repr__(self):
        return "Spec(%s %s:%d)" % (self.name, self.host, self.port)


class DecoyConfig(Config):
    known = KNOWN

    def secret_file(self, section="decoys"):
        return self.path_value("decoys", "secret_file", os.path.join(STATE_DIR, "secret"))

    def host(self, override=None):
        h = (override or self.get("decoys", "listen", "127.0.0.1")).strip()
        if h.startswith("[") and h.endswith("]"):
            h = h[1:-1]
        try:
            ipaddress.ip_address(h)
        except ValueError:
            raise ValueError("decoy listen address must be an IP address, not %r" % h)
        return h

    def enabled(self, name):
        return self.bool(name, "enabled", DEFAULT_ENABLED[name])

    def specs(self, listen=None, only=None):
        """The enabled decoys, in a fixed order. listen overrides every host."""
        out = []
        allow_low = self.bool("decoys", "allow_privileged_ports", False)
        base_host = self.host(listen)
        for name in DECOYS:
            if only is not None:
                if name not in only:
                    continue
            elif not self.enabled(name):
                continue
            port = self.int(name, "port", DEFAULT_PORTS[name])
            if port < 0 or port > 65535:
                raise ValueError("[%s] port %d out of range" % (name, port))
            if 0 < port < 1024 and not allow_low:
                raise ValueError("[%s] port %d is below 1024: set [decoys] allow_privileged_ports = yes and give "
                                 "the process the capability (or redirect the port, docs/decoys.md)" % (name, port))
            host = base_host if listen else self.host(self.get(name, "host", "") or None)
            out.append(Spec(name, host, port,
                            self.float(name, "max_seconds", self.float("decoys", "max_seconds", 120)),
                            self.float(name, "idle_timeout", self.float("decoys", "idle_timeout",
                                                                         DEFAULT_IDLE.get(name, 30))),
                            self.int(name, "max_bytes", self.int("decoys", "max_bytes", 65536))))
        ports = [(s.host, s.port) for s in out if s.port]
        if len(set(ports)) != len(ports):
            raise ValueError("two decoys are configured on the same address and port")
        return out
