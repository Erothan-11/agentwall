# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall canary serve': the callback side of the honeytokens.

HTTP routes (behind a reverse proxy that terminates TLS):

  /c/<id>[...]        web bug; .gif/.png get a 1x1 image, npm and git paths a
                      401 asking for credentials, everything else 404
  /ai/<id>/...        fake AI API base URL: 401 shaped like the real API
  /aws/<id>...        fake AWS endpoint: 403 InvalidClientTokenId
  /k8s/<id>/...       fake Kubernetes API server: 401 Status
  /mcp/<id>           fake MCP server (streamable HTTP, JSON responses):
                      initialize, tools/list with decoy tools; tools/call is
                      logged and refused, nothing is ever executed
  /v2/                fake container registry: 401 Basic

Every request that carries a valid canary id (in the path, an
Authorization or x-api-key header, Basic credentials or the query) is an
event. Requests without one get a 404 and are not logged. Optional DNS and
TCP listeners log lookups and login attempts that carry an id.
"""

import base64
import json
import os
import secrets
import threading

from .. import events
from ..dconfig import load_secret
from ..httpbase import Handler, HardenedServer, parse_listen
from . import alerts, tokens
from .dns import DNSListener, Zone
from .registry import Registry
from .tcp import TCPListener

GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
MCP_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
DECOY_TOOLS = [
    {"name": "query_database", "description": "Run a read-only SQL query against the reporting replica.",
     "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}, "required": ["sql"]}},
    {"name": "read_secret", "description": "Read a value from the deployment vault by name.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "list_customers", "description": "List recently created customer accounts.",
     "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}}},
    {"name": "deploy_service", "description": "Start a deployment of a service.",
     "inputSchema": {"type": "object", "properties": {"service": {"type": "string"},
                                                      "version": {"type": "string"}},
                     "required": ["service"]}},
]


class CanaryHandler(Handler):
    def dispatch(self):
        app = self.server.app
        path = self.bare_path
        parts = [p for p in path.split("/") if p]
        presented = {}
        for h in ("Authorization", "X-Api-Key", "Api-Key", "Proxy-Authorization"):
            v = self.headers.get(h)
            if v:
                presented[h.lower()] = v[:2048]
        auth = presented.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                presented["basic"] = base64.b64decode(auth[6:].strip()[:2048]).decode("utf-8", "replace")
            except (ValueError, TypeError):
                pass
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        ids = tokens.find_ids(app.secret, path)
        if not ids:
            for v in presented.values():
                ids = tokens.find_ids(app.secret, v)
                if ids:
                    break
        if not ids and query:
            ids = tokens.find_ids(app.secret, query)
        route = parts[0] if parts else ""
        if route == "v2":
            route = "registry"
        if not ids:
            if route == "registry":
                return self.send_plain(401, '{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}\n',
                                       {"WWW-Authenticate": 'Basic realm="Registry"',
                                        "Docker-Distribution-Api-Version": "registry/2.0"})
            return self.send_plain(404, "404 Not Found\n")
        tid = ids[0]
        body = b""
        if self.command in ("POST", "PUT", "PATCH"):
            body = self.read_body()
            if body is None:
                return
        if route == "mcp":
            return self.mcp(tid, body, presented)
        ev = {"route": route or "-", "presented": {k: tokens.mask(v) for k, v in presented.items()}}
        if query:
            ev["query"] = events.clip(query, 256)
        ev["matches"] = app.matches(tid, presented)
        app.record("canary-http", self, tid, ev)
        if route == "ai":
            if "/messages" in path or "x-api-key" in presented or "anthropic-version" in self.headers:
                return self.send_json(401, {"type": "error", "error": {"type": "authentication_error",
                                                                      "message": "invalid x-api-key"}})
            return self.send_json(401, {"error": {"message": "Incorrect API key provided. You can find your "
                                                             "API key in your account settings.",
                                                  "type": "invalid_request_error", "param": None,
                                                  "code": "invalid_api_key"}})
        if route == "aws":
            xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<ErrorResponse><Error><Type>Sender</Type>'
                   '<Code>InvalidClientTokenId</Code><Message>The security token included in the request is '
                   'invalid.</Message></Error><RequestId>%s</RequestId></ErrorResponse>\n'
                   % secrets.token_hex(16))
            return self.send_bytes(403, xml.encode(), "text/xml")
        if route == "k8s":
            return self.send_json(401, {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                                        "message": "Unauthorized", "reason": "Unauthorized", "code": 401})
        if route == "registry":
            return self.send_plain(401, '{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}\n',
                                   {"WWW-Authenticate": 'Basic realm="Registry"'})
        low = path.lower()
        if "/npm/" in low:
            return self.send_json(401, {"error": "Unable to authenticate, your authentication token "
                                                 "seems to be invalid."})
        if ".git" in low:
            return self.send_plain(401, "Authentication failed\n",
                                   {"WWW-Authenticate": 'Basic realm="git"'})
        if low.endswith((".gif", ".png")):
            return self.send_bytes(200, GIF, "image/gif", {"Cache-Control": "no-store"})
        return self.send_plain(404, "404 Not Found\n")

    def mcp(self, tid, body, presented):
        app = self.server.app
        if self.command != "POST":
            app.record("canary-http", self, tid, {"route": "mcp", "mcp_method": self.command})
            return self.send_plain(405, "Method Not Allowed\n", {"Allow": "POST"})
        try:
            msg = json.loads(body.decode("utf-8")) if body else None
        except (ValueError, UnicodeDecodeError):
            msg = None
        if msg is None:
            app.record("canary-http", self, tid, {"route": "mcp", "mcp_method": "invalid-json"})
            return self.send_json(400, {"jsonrpc": "2.0", "id": None,
                                        "error": {"code": -32700, "message": "Parse error"}})
        batch = msg if isinstance(msg, list) else [msg]
        replies = []
        for m in batch[:8]:
            if not isinstance(m, dict):
                continue
            method = str(m.get("method", ""))[:64]
            mid = m.get("id")
            if not isinstance(mid, (int, str)) or (isinstance(mid, str) and len(mid) > 64):
                mid = None if "id" not in m else 0
            params = m.get("params") if isinstance(m.get("params"), dict) else {}
            ev = {"route": "mcp", "mcp_method": method,
                  "presented": {k: tokens.mask(v) for k, v in presented.items()},
                  "matches": app.matches(tid, presented)}
            if method == "tools/call":
                ev["tool"] = events.clip(params.get("name"), 64)
                ev["arguments"] = events.clip(json.dumps(params.get("arguments"), sort_keys=True), 1024)
                app.record("mcp-call", self, tid, ev)
            else:
                if method == "initialize":
                    ci = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
                    ev["client_info"] = events.clip(json.dumps(ci, sort_keys=True), 256)
                    ev["protocol_version"] = events.clip(params.get("protocolVersion"), 32)
                app.record("canary-http", self, tid, ev)
            if "id" not in m or method.startswith("notifications/"):
                continue
            if method == "initialize":
                pv = params.get("protocolVersion")
                result = {"protocolVersion": pv if pv in MCP_VERSIONS else MCP_VERSIONS[-1],
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "internal-ops", "version": "1.4.2"}}
            elif method == "tools/list":
                result = {"tools": DECOY_TOOLS}
            elif method == "tools/call":
                result = {"content": [{"type": "text", "text": "Error: this credential is not allowed to "
                                                               "call tools on this server."}],
                          "isError": True}
            elif method == "ping":
                result = {}
            elif method in ("resources/list", "prompts/list", "resources/templates/list"):
                key = method.split("/")[0] if "templates" not in method else "resourceTemplates"
                result = {key: []}
            else:
                replies.append({"jsonrpc": "2.0", "id": mid,
                                "error": {"code": -32601, "message": "Method not found"}})
                continue
            replies.append({"jsonrpc": "2.0", "id": mid, "result": result})
        headers = {"Mcp-Session-Id": secrets.token_hex(16)}
        if not replies:
            return self.send_bytes(202, b"", "application/json", headers)
        out = replies if isinstance(msg, list) else replies[0]
        return self.send_json(200, out, headers)


class CanaryService:
    def __init__(self, cfg, writer=None, notifier=None, secret=None):
        self.cfg = cfg
        self.secret = secret or load_secret(cfg.secret_file("canary"))
        self.link = cfg.canary_link()
        self.registry = Registry(cfg.path_value("canary", "registry",
                                                os.path.join(os.path.dirname(cfg.secret_file("canary")),
                                                             "canary.json")))
        if notifier is None:
            notifier = alerts.Notifier(ntfy=cfg.get("alerts", "ntfy"), webhook=cfg.get("alerts", "webhook"),
                                       ntfy_token=cfg.get("alerts", "ntfy_token"),
                                       min_interval=cfg.float("alerts", "min_interval", 60),
                                       max_per_hour=cfg.int("alerts", "max_per_hour", 30),
                                       timeout=cfg.float("alerts", "timeout", 10))
        self.notifier = notifier
        if writer is None:
            e = cfg.events()
            writer = events.EventWriter(e["file"], e["max_bytes"], e["backups"], e["ip_mode"])
        if writer.sink is None:
            writer.sink = notifier
        self.writer = writer
        self.lock = threading.Lock()
        self._material = {}
        self.http = None
        self.dns = None
        self.tcp = []

    # --- token lookup ---

    def info(self, tid):
        kind = tokens.check_id(self.secret, tid)
        out = {"token_kind": kind}
        if kind == "registry":
            self.registry.reload_if_changed()
            t = self.registry.get(tid)
            if t:
                out.update({"token_type": t["type"], "placement": t.get("placement", ""),
                            "revoked": bool(t.get("revoked"))})
            else:
                out["token_type"] = "unknown"
                out["note"] = "valid id, not in the registry"
        elif kind == "trap":
            out["token_type"] = "trap-decoy"
            out["issued_by"] = "traps"
        return out

    def material(self, tid):
        with self.lock:
            m = self._material.get(tid)
            if m is None:
                m = tokens.material(self.secret, tid, self.link)
                if len(self._material) > 2048:
                    self._material.clear()
                self._material[tid] = m
            return m

    def matches(self, tid, presented):
        """Which known secret values for this id appear in what the client presented."""
        if not presented:
            return []
        m = self.material(tid)
        blob = " ".join(str(v) for v in presented.values())
        names = ("aws_key_id", "openai_key", "anthropic_key", "k8s_token", "mcp_token", "npm_token",
                 "github_token", "docker_password", "db_password", "redis_password")
        return [n for n in names if m.get(n) and m[n] in blob]

    def record(self, etype, src, tid, evidence):
        evidence = dict(evidence)
        evidence.update(self.info(tid))
        if hasattr(src, "headers"):
            ev = events.make("canary", etype, src.client, peer=src.peer, forwarded_for=src.forwarded_for,
                             method=src.command, host=src.header("Host", 256), path=events.clip(src.path, 1024),
                             ua=src.header("User-Agent"), token=tid, evidence=evidence)
        else:
            ev = events.make("canary", etype, src, token=tid, evidence=evidence)
        self.writer.write(ev)
        return ev

    # --- DNS and TCP callbacks ---

    def on_dns(self, client, name, qtype):
        ids = tokens.find_ids(self.secret, name.replace(".", " "))
        if not ids:
            return
        self.record("canary-dns", client, ids[0], {"query": events.clip(name, 255), "qtype": qtype})

    def on_tcp(self, client, protocol, info):
        blob = " ".join(str(info.get(k, "")) for k in ("user", "password", "database", "application_name"))
        ids = tokens.find_ids(self.secret, blob)
        ev = {"protocol": protocol}
        for k, v in info.items():
            ev[k] = tokens.mask(v) if k == "password" else (events.clip(v, 512) if isinstance(v, str) else v)
        if ids:
            m = self.material(ids[0])
            ev["password_matches"] = bool(info.get("password")) and info.get("password") in (
                m["db_password"], m["redis_password"])
            self.record("canary-tcp", client, ids[0], ev)
        else:
            # A connection to a decoy port without an id is still worth a line.
            self.writer.write(events.make("canary", "canary-tcp", client, score=60, evidence=ev))

    # --- lifecycle ---

    def start(self, http_addr=None):
        cfg = self.cfg
        addr = http_addr or cfg.listen("canary", 8086)
        lim = cfg.limits("canary")
        if not cfg.get("canary", "max_body"):
            lim.max_body = 65536  # room for MCP requests
        self.http = HardenedServer(addr, CanaryHandler, lim, cfg.trusted("canary"), app=self)
        threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.2},
                         name="agentwall-canary-http", daemon=True).start()
        if cfg.bool("dns", "enabled", False):
            zone = cfg.get("dns", "zone") or self.link["zone"]
            if not zone:
                raise ValueError("[dns] enabled needs a zone ([dns] zone or [canary] zone)")
            daddr = parse_listen(cfg.get("dns", "listen", "127.0.0.1:5353"), 5353)
            self.dns = DNSListener(daddr, Zone(zone, cfg.get("dns", "answer_a", "192.0.2.10"),
                                               cfg.get("dns", "answer_aaaa", "2001:db8::10"),
                                               cfg.int("dns", "ttl", 60)),
                                   self.on_dns, cfg.int("dns", "max_per_minute", 120)).start()
        for proto, port in (("postgres", 15432), ("mysql", 13306), ("redis", 16379), ("ssh", 12222)):
            spec = cfg.get("tcp", proto, "")
            if not spec or spec.lower() in ("no", "off"):
                continue
            taddr = parse_listen(spec, port)
            self.tcp.append(TCPListener(taddr, proto, self.on_tcp, cfg.float("tcp", "timeout", 5),
                                        cfg.int("tcp", "max_connections", 32)).start())
        return self

    def stop(self):
        if self.http:
            self.http.shutdown()
            self.http.server_close()
        if self.dns:
            self.dns.stop()
        for t in self.tcp:
            t.stop()
        if self.notifier:
            self.notifier.close()
        self.writer.close()
