# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Cloudflare IP Lists: add banned addresses to an account-level list.

Off unless configured. Create a list of kind 'ip' (Manage Account ->
Configurations -> Lists), reference it in a WAF custom rule such as
'(ip.src in $agentwall_respond)' with action Block, and give respond an API
token with 'Account Filter Lists: Edit' in the environment variable named by
token_env (default CLOUDFLARE_API_TOKEN):

    POST   /accounts/{account_id}/rules/lists/{list_id}/items   [{"ip": "...", "comment": "..."}]
    GET    /accounts/{account_id}/rules/lists/{list_id}/items?search=...
    DELETE /accounts/{account_id}/rules/lists/{list_id}/items   {"items": [{"id": "..."}]}

Lists have no per-item expiry, so respond deletes items when the TTL ends.
Cloudflare does not accept single IPv6 addresses in lists, only prefixes up
to /64, so an IPv6 ban is sent as its /64. challenge decisions go to
challenge_list_id when one is set (use it in a Managed Challenge rule).
"""

import ipaddress
import re
import urllib.parse

from . import Backend, CommandError, all_failed, all_ok, env_secret, register

ID_RE = re.compile(r"^[A-Za-z0-9]+$")


def cf_value(target):
    net = ipaddress.ip_network(target, strict=False)
    if net.version == 6 and net.prefixlen > 64:
        return str(ipaddress.ip_network("%s/64" % net.network_address, strict=False))
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


@register
class Cloudflare(Backend):
    name = "cloudflare"
    supports = ("ban", "challenge")
    self_expiring = False

    def __init__(self, section, runner, options=None):
        super().__init__(section, runner, options)
        self.account = section.get("account_id", "")
        self.list_id = section.get("list_id", "")
        self.challenge_list = section.get("challenge_list_id", "")
        for v, k in ((self.account, "account_id"), (self.list_id, "list_id")):
            if not v or not ID_RE.match(v):
                raise ValueError("[backend:cloudflare] %s is required (hex id)" % k)
        self.token_env = section.get("token_env", "CLOUDFLARE_API_TOKEN")
        self.api = section.get("api", "https://api.cloudflare.com/client/v4").rstrip("/")

    def refuse(self, item):
        why = super().refuse(item)
        if not why and item.action == "challenge" and not self.challenge_list:
            return "cloudflare: challenge needs challenge_list_id"
        return why

    def _url(self, list_id, q=""):
        return "%s/accounts/%s/rules/lists/%s/items%s" % (self.api, self.account, list_id, q)

    def _hdr(self):
        tok = env_secret(self.token_env)
        if not tok and not self.runner.dry_run:
            raise CommandError("no Cloudflare API token in $%s" % self.token_env)
        return {"Authorization": "Bearer " + (tok or "<token>")}

    def _list(self, it):
        return self.challenge_list if it.action == "challenge" else self.list_id

    def _apply(self, items):
        out = {}
        groups = {}
        for it in items:
            groups.setdefault(self._list(it), []).append(it)
        for lid, its in groups.items():
            body = [{"ip": cf_value(it.target), "comment": ("agentwall %s %s" % (it.rule, it.ban_id))[:100]}
                    for it in its]
            try:
                code, data = self.runner.http("POST", self._url(lid), body, self._hdr(), timeout=self.timeout)
                if code == 200 and data.get("success", True):
                    out.update(all_ok(its, "added to list"))
                else:
                    out.update(all_failed(its, "HTTP %d %s" % (code, str(data.get("errors", data))[:200])))
            except CommandError as e:
                out.update(all_failed(its, e))
        return out

    def _ids(self, lid, value):
        code, data = self.runner.http("GET", self._url(lid, "?" + urllib.parse.urlencode({"search": value})),
                                      None, self._hdr(), timeout=self.timeout, readonly=True)
        if code != 200:
            raise CommandError("GET list items: HTTP %d" % code)
        return [r["id"] for r in data.get("result", []) or [] if r.get("ip") == value and r.get("id")]

    def _remove(self, items):
        out = {}
        for it in items:
            lid = self._list(it)
            try:
                ids = self._ids(lid, cf_value(it.target)) if not self.runner.dry_run else ["<item id>"]
                if ids:
                    code, data = self.runner.http("DELETE", self._url(lid), {"items": [{"id": i} for i in ids]},
                                                  self._hdr(), timeout=self.timeout)
                    if code != 200:
                        out[it.ban_id] = ("failed", "DELETE list items: HTTP %d" % code)
                        continue
                out[it.ban_id] = ("applied", "removed %d item(s)" % len(ids))
            except CommandError as e:
                out[it.ban_id] = ("failed", str(e))
        return out

    def current(self):
        code, data = self.runner.http("GET", self._url(self.list_id), None, self._hdr(), timeout=self.timeout,
                                      readonly=True)
        if code != 200:
            return None
        return {r.get("ip") for r in data.get("result", []) or [] if r.get("ip")}

