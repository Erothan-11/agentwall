# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""--verify-own: ask the provider whether one of YOUR keys still works.

Checking a key against a provider uses that credential: the request is
logged by the provider under that key, and if the key is not yours, using
it is using someone else's credential. So keywatch verifies nothing by
default, and with --verify-own only keys whose digest is listed in [own]
keys of keywatch.ini. The request is the cheapest read-only one each
provider has (list models, whoami, key info), with a short timeout. The key
goes only into the request header; it is never logged, printed or put in an
error message (errors are reduced to the HTTP status or the exception class).
"""

import socket
import urllib.error
import urllib.request

# provider -> (method, url, header builder)
ENDPOINTS = {
    "openai": ("GET", "https://api.openai.com/v1/models", lambda k: {"Authorization": "Bearer " + k}),
    "openai-admin": ("GET", "https://api.openai.com/v1/organization/projects?limit=1",
                     lambda k: {"Authorization": "Bearer " + k}),
    "anthropic": ("GET", "https://api.anthropic.com/v1/models?limit=1",
                  lambda k: {"x-api-key": k, "anthropic-version": "2023-06-01"}),
    "anthropic-admin": ("GET", "https://api.anthropic.com/v1/organizations/workspaces?limit=1",
                        lambda k: {"x-api-key": k, "anthropic-version": "2023-06-01"}),
    "google": ("GET", "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1",
               lambda k: {"x-goog-api-key": k}),
    "mistral": ("GET", "https://api.mistral.ai/v1/models", lambda k: {"Authorization": "Bearer " + k}),
    "groq": ("GET", "https://api.groq.com/openai/v1/models", lambda k: {"Authorization": "Bearer " + k}),
    "xai": ("GET", "https://api.x.ai/v1/api-key", lambda k: {"Authorization": "Bearer " + k}),
    "deepseek": ("GET", "https://api.deepseek.com/models", lambda k: {"Authorization": "Bearer " + k}),
    "openrouter": ("GET", "https://openrouter.ai/api/v1/key", lambda k: {"Authorization": "Bearer " + k}),
    "huggingface": ("GET", "https://huggingface.co/api/whoami-v2", lambda k: {"Authorization": "Bearer " + k}),
    "replicate": ("GET", "https://api.replicate.com/v1/account", lambda k: {"Authorization": "Bearer " + k}),
    "together": ("GET", "https://api.together.xyz/v1/models", lambda k: {"Authorization": "Bearer " + k}),
    "cohere": ("GET", "https://api.cohere.com/v1/models?page_size=1", lambda k: {"Authorization": "Bearer " + k}),
}
AZURE_API_VERSION = "2024-10-21"


def target(rule, key, finding):
    """(method, url, headers) for this key, or None when the provider has no check here."""
    name = rule.verify
    if not name:
        return None
    if name == "openai" and key.startswith("sk-admin-"):
        name = "openai-admin"
    if name == "anthropic" and key.startswith("sk-ant-admin"):
        name = "anthropic-admin"
    if name == "azure":
        ep = finding.get("endpoint")
        if not ep:
            return None
        return ("GET", "https://%s/openai/models?api-version=%s" % (ep, AZURE_API_VERSION), {"api-key": key})
    if name not in ENDPOINTS:
        return None
    method, url, headers = ENDPOINTS[name]
    return method, url, headers(key)


def _default_opener(req, timeout):
    return urllib.request.urlopen(req, timeout=timeout)


class Verifier:
    """Callable used as the scan hook: verifies listed keys, once per digest."""

    def __init__(self, own_digests, timeout=8.0, opener=None):
        self.own = set(own_digests)
        self.timeout = timeout
        self.opener = opener or _default_opener
        self.done = {}
        self.requests = 0

    def __call__(self, rule, key, finding):
        d = finding["digest"]
        if d not in self.own or finding.get("demo"):
            return
        if d not in self.done:
            self.done[d] = self.check(rule, key, finding)
        finding["verified"] = self.done[d]

    def check(self, rule, key, finding):
        t = target(rule, key, finding)
        if t is None:
            return "unsupported"
        method, url, headers = t
        req = urllib.request.Request(url, method=method)
        for k, v in headers.items():
            req.add_header(k, v)
        req.add_header("User-Agent", "agentwall-keywatch")
        self.requests += 1
        try:
            r = self.opener(req, self.timeout)
            try:
                status = getattr(r, "status", None) or r.getcode()
                r.read(4096)
            finally:
                r.close()
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                e.close()
            except Exception:
                pass
        except (urllib.error.URLError, socket.timeout, OSError, ValueError) as e:
            return "error: %s" % type(e).__name__
        if 200 <= status < 300:
            return "valid"
        if status == 401:
            return "rejected"
        if status == 403:
            return "forbidden"
        if status == 429:
            return "valid (rate limited)"
        return "error: HTTP %d" % status
