# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generic webhook: one JSON POST per batch, for anything else.

    {"source": "agentwall-respond", "op": "ban" | "unban",
     "items": [{"target", "action", "ttl", "expires", "reason", "rule", "signals"}]}

Optional bearer token (token_env) and an HMAC-SHA256 of the body in
X-Agentwall-Signature: sha256=<hex> (secret_env), so the receiver can check
that the call came from respond. Any 2xx answer counts as success.
"""

import hashlib
import hmac
import json

from . import Backend, CommandError, all_failed, all_ok, env_secret, register


@register
class Webhook(Backend):
    name = "webhook"
    supports = ("ban", "limit", "challenge")
    self_expiring = False

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.url = section.get("url", "")
        if not self.url.startswith(("http://", "https://")):
            raise ValueError("[backend:webhook] url must be an http(s) URL")
        self.token_env = section.get("token_env", "")
        self.secret_env = section.get("secret_env", "")
        acts = section.list("actions", "ban limit challenge")
        self.supports = tuple(a for a in acts if a in ("ban", "limit", "challenge"))

    def _post(self, op, items):
        body = json.dumps({"source": "agentwall-respond", "op": op, "items": [it.as_dict() for it in items]},
                          separators=(",", ":"), sort_keys=True).encode("utf-8")
        hdr = {}
        tok = env_secret(self.token_env)
        if tok:
            hdr["Authorization"] = "Bearer " + tok
        sec = env_secret(self.secret_env)
        if sec:
            hdr["X-Agentwall-Signature"] = "sha256=" + hmac.new(sec.encode("utf-8"), body, hashlib.sha256).hexdigest()
        try:
            code, data = self.runner.http("POST", self.url, body, hdr, timeout=self.timeout,
                                          secret_headers=("X-Agentwall-Signature",))
        except CommandError as e:
            return all_failed(items, e)
        if 200 <= code < 300:
            return all_ok(items, "HTTP %d" % code)
        return all_failed(items, "HTTP %d" % code)

    def _apply(self, items):
        return self._post("ban", items)

    def _remove(self, items):
        return self._post("unban", items)
