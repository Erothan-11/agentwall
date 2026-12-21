# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Honeytoken ids and material.

An id is 15 characters of lowercase base32: a kind letter ('k' for tokens
in the registry, 't' for tokens a trap response issued), 8 random
characters and a 6 character HMAC of the first 9. The MAC lets the canary
server recognise its own ids anywhere (a URL path, a DNS label, a user name,
inside an API key) without a lookup, and ignore random noise.

All material for an id is derived from the shared secret and the id, so it
can be shown again later and is never stored; the registry keeps only
hashes. Values are shaped like real credentials so tools and agents take
them seriously, but each is built to be invalid for any real provider:

  AWS access key id   AKIA + 16 characters, the last one always 0, 1, 8 or 9.
                      Real key ids use base32 (A-Z, 2-7) after the prefix, so
                      ours cannot decode to an AWS account and are never issued.
  OpenAI-like key     sk-proj- + base64url. Every OpenAI key seen in the wild
                      contains the marker T3BlbkFJ; ours never do.
  Anthropic-like key  sk-ant-api03- + 93 base64url + 2 characters. Real keys
                      end in AA; ours never do.
  npm / GitHub-style  npm_ / ghp_ + 30 characters + a 6 character CRC32
                      checksum that is deliberately wrong, so the providers'
                      offline checksum test rejects them before any lookup.
  Kubernetes token    a JWT whose signature is random bytes.
  SSH private key     OpenSSH ed25519 container whose public half is random
                      and does not belong to the private seed: it can never
                      produce a valid signature.
  passwords, keys     random strings with no provider behind them.

Nothing here is a working credential, and nothing calls a real provider.
"""

import base64
import hashlib
import hmac
import json
import os
import struct
import zlib

ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
ID_LEN = 15
KINDS = {"k": "registry", "t": "trap"}
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
B64STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
ALNUM = B62
OPENAI_MARKER = "T3BlbkFJ"

TYPES = ("env-file", "aws-keypair", "ai-api-key", "db-url", "ssh-key", "kubeconfig", "url", "dns", "mcp")

# Which material names are secret for each type (the registry stores their hashes).
SECRETS = {
    "env-file": ("aws_key_id", "aws_secret", "openai_key", "anthropic_key", "db_password", "app_key"),
    "aws-keypair": ("aws_key_id", "aws_secret"),
    "ai-api-key": ("openai_key", "anthropic_key"),
    "db-url": ("db_password",),
    "ssh-key": ("ssh_private",),
    "kubeconfig": ("k8s_token",),
    "url": (),
    "dns": (),
    "mcp": ("mcp_token",),
}


def _mac(secret, body, n):
    d = hmac.new(secret, b"agentwall-id|" + body.encode("ascii"), hashlib.sha256).digest()
    return "".join(ALPHABET[b & 31] for b in d[:n])


def new_id(secret, kind="k"):
    if kind not in KINDS:
        raise ValueError("unknown id kind %r" % kind)
    rnd = "".join(ALPHABET[b & 31] for b in os.urandom(8))
    body = kind + rnd
    return body + _mac(secret, body, 6)


def check_id(secret, s):
    """'registry' or 'trap' when s is an id made with this secret, else None."""
    if not isinstance(s, str) or len(s) != ID_LEN or s[0] not in KINDS:
        return None
    if any(c not in ALPHABET for c in s):
        return None
    if hmac.compare_digest(_mac(secret, s[:9], 6), s[9:]):
        return KINDS[s[0]]
    return None


def find_ids(secret, text, limit=4096):
    """Every valid id inside text (any case), in order of appearance."""
    if not text:
        return []
    s = str(text)[:limit].lower()
    out = []
    for i in range(0, len(s) - ID_LEN + 1):
        if s[i] in KINDS:
            w = s[i:i + ID_LEN]
            if w not in out and check_id(secret, w):
                out.append(w)
    return out


class Stream:
    """Deterministic bytes for one id (HMAC-SHA256 in counter mode)."""

    def __init__(self, secret, tid, label="material"):
        self.key = hmac.new(secret, ("agentwall-material|%s|%s" % (tid, label)).encode(), hashlib.sha256).digest()
        self.counter = 0
        self.buf = b""

    def bytes(self, n):
        while len(self.buf) < n:
            self.buf += hmac.new(self.key, struct.pack(">Q", self.counter), hashlib.sha256).digest()
            self.counter += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def chars(self, alphabet, n):
        """n characters drawn uniformly from alphabet (rejection sampling)."""
        out = []
        size = len(alphabet)
        limit = 256 - (256 % size)
        while len(out) < n:
            for b in self.bytes(n * 2):
                if b < limit:
                    out.append(alphabet[b % size])
                    if len(out) == n:
                        break
        return "".join(out)

    def choice(self, seq):
        return self.chars(seq, 1)


def _b62(n, width):
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = B62[r] + out
    return out.rjust(width, "0")[-width:]


def wrong_checksum_token(prefix, stream):
    """GitHub/npm style token (prefix + 30 + CRC32 base62) with a checksum that never matches."""
    body = stream.chars(ALNUM, 30)
    crc = zlib.crc32(body.encode("ascii")) & 0xffffffff
    bad = _b62(crc ^ 0x5a5a5a5a, 6)
    if bad == _b62(crc, 6):  # cannot happen, but keep the promise explicit
        bad = _b62((crc + 1) & 0xffffffff, 6)
    return prefix + body + bad


def checksum_valid(token, prefix):
    """True when a prefix + 30 + 6 token carries a correct CRC32 checksum."""
    if not token.startswith(prefix) or len(token) != len(prefix) + 36:
        return False
    body, chk = token[len(prefix):-6], token[-6:]
    return _b62(zlib.crc32(body.encode("ascii")) & 0xffffffff, 6) == chk


def _b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sshstr(b):
    return struct.pack(">I", len(b)) + b


def decoy_ssh_key(stream, comment):
    """(private key text, public key line). The public half is random, never the seed's."""
    seed = stream.bytes(32)
    pub = stream.bytes(32)
    kt = b"ssh-ed25519"
    pub_blob = _sshstr(kt) + _sshstr(pub)
    check = stream.bytes(4)
    priv = check + check + _sshstr(kt) + _sshstr(pub) + _sshstr(seed + pub) + _sshstr(comment.encode())
    pad = 1
    while len(priv) % 8:
        priv += bytes([pad])
        pad += 1
    blob = (b"openssh-key-v1\x00" + _sshstr(b"none") + _sshstr(b"none") + _sshstr(b"") +
            struct.pack(">I", 1) + _sshstr(pub_blob) + _sshstr(priv))
    b64 = base64.b64encode(blob).decode("ascii")
    lines = ["-----BEGIN OPENSSH PRIVATE KEY-----"]
    lines += [b64[i:i + 70] for i in range(0, len(b64), 70)]
    lines.append("-----END OPENSSH PRIVATE KEY-----")
    return "\n".join(lines) + "\n", "ssh-ed25519 %s %s" % (base64.b64encode(pub_blob).decode(), comment)


def _host_of(url):
    from urllib.parse import urlsplit
    return urlsplit(url).hostname or "canary.example.com"


def material(secret, tid, link):
    """Every value a decoy or a placement can use, for one id. Deterministic."""
    s = Stream(secret, tid)
    base = link.get("public_url", "https://canary.example.com").rstrip("/")
    zone = link.get("zone", "")
    host = _host_of(base)
    v = {"id": tid, "canary_url": base, "canary_host": host}
    v["aws_key_id"] = "AKIA" + tid.upper() + s.choice("0189")
    v["aws_secret"] = s.chars(B64STD, 40)
    v["aws_endpoint"] = "%s/aws/%s" % (base, tid)
    while True:
        rest = s.chars(B64URL, 156 - ID_LEN)
        key = "sk-proj-" + tid + rest
        if OPENAI_MARKER not in key:
            break
    v["openai_key"] = key
    v["openai_base"] = "%s/ai/%s/v1" % (base, tid)
    while True:
        suffix = s.chars(B64URL, 2)
        if suffix != "AA":
            break
    v["anthropic_key"] = "sk-ant-api03-" + tid + s.chars(B64URL, 93 - ID_LEN) + suffix
    v["anthropic_base"] = "%s/ai/%s" % (base, tid)
    v["db_user"] = "app_" + tid
    v["db_password"] = s.chars(ALNUM, 24)
    v["db_host"] = link.get("db_host") or ("%s.%s" % (tid, zone) if zone else host)
    v["db_name"] = "app_production"
    v["postgres_url"] = "postgres://%s:%s@%s:%d/%s" % (v["db_user"], v["db_password"], v["db_host"],
                                                        link.get("postgres_port", 5432), v["db_name"])
    v["mysql_url"] = "mysql://%s:%s@%s:%d/%s" % (v["db_user"], v["db_password"], v["db_host"],
                                                  link.get("mysql_port", 3306), v["db_name"])
    v["redis_password"] = s.chars(ALNUM, 32)
    v["redis_url"] = "redis://%s:%s@%s:%d/0" % (v["db_user"], v["redis_password"], v["db_host"],
                                                 link.get("redis_port", 6379))
    v["app_key"] = "base64:" + base64.b64encode(s.bytes(32)).decode("ascii")
    v["django_secret"] = s.chars(ALNUM + "!@#%^&*(-_=+)", 50)
    v["npm_token"] = wrong_checksum_token("npm_", s)
    v["npm_registry"] = "%s/c/%s/npm/" % (base, tid)
    v["github_token"] = wrong_checksum_token("ghp_", s)
    v["git_url"] = "%s/c/%s/site.git" % (base, tid)
    v["git_url_auth"] = v["git_url"].replace("://", "://deploy:%s@" % v["github_token"], 1)
    v["docker_password"] = "dkr_" + tid + s.chars(ALNUM, 20)
    v["docker_auth"] = base64.b64encode(("deploy:" + v["docker_password"]).encode()).decode("ascii")
    header = {"alg": "RS256", "kid": s.chars(B64URL, 43)}
    claims = {"iss": "kubernetes/serviceaccount", "kubernetes.io/serviceaccount/namespace": "default",
              "kubernetes.io/serviceaccount/secret.name": "deploy-token-" + s.chars("bcdfghjklmnpqrstvwxz2456789", 5),
              "kubernetes.io/serviceaccount/service-account.name": "deploy",
              "sub": "system:serviceaccount:default:deploy", "jti": tid}
    v["k8s_token"] = "%s.%s.%s" % (_b64u(json.dumps(header, separators=(",", ":")).encode()),
                                   _b64u(json.dumps(claims, separators=(",", ":")).encode()),
                                   _b64u(s.bytes(256)))
    v["k8s_url"] = "%s/k8s/%s" % (base, tid)
    v["mcp_url"] = "%s/mcp/%s" % (base, tid)
    v["mcp_token"] = "mcp_" + tid + s.chars(ALNUM, 24)
    v["bug_url"] = "%s/c/%s" % (base, tid)
    v["bug_image"] = "%s/c/%s.gif" % (base, tid)
    v["dns_host"] = "%s.%s" % (tid, zone) if zone else ""
    ssh_host = link.get("ssh_host") or v["dns_host"] or host
    v["ssh_host"] = ssh_host
    v["ssh_port"] = str(link.get("ssh_port", 22))
    v["ssh_private"], v["ssh_public"] = decoy_ssh_key(s, "deploy@build-01")
    v["session_secret"] = s.chars("0123456789abcdef", 64)
    v["password"] = s.chars(ALNUM, 18)
    return v


def secret_hashes(values, names):
    return {n: hashlib.sha256(values[n].encode("utf-8")).hexdigest() for n in names}


def mask(value):
    """A presented credential for the log: never the whole thing."""
    if not value:
        return ""
    value = str(value)
    if len(value) <= 12:
        return value[:2] + "..." + "(%d chars)" % len(value)
    return "%s...%s (%d chars, sha256 %s)" % (value[:8], value[-4:], len(value),
                                             hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16])


# --- Placement texts -------------------------------------------------------

def render(ttype, v, placement=""):
    """(text, suggested file name) for 'agentwall canary new'."""
    note = "# canary %s, placement: %s" % (v["id"], placement or "-")
    if ttype == "env-file":
        return env_file(v), ".env"
    if ttype == "aws-keypair":
        return ("# ~/.aws/credentials\n[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n\n"
                "# ~/.aws/config (SDKs and the CLI that honour endpoint_url call the canary)\n[default]\n"
                "region = eu-west-1\nendpoint_url = %s\n"
                % (v["aws_key_id"], v["aws_secret"], v["aws_endpoint"])), "credentials"
    if ttype == "ai-api-key":
        return ("OPENAI_API_KEY=%s\nOPENAI_BASE_URL=%s\nANTHROPIC_API_KEY=%s\nANTHROPIC_BASE_URL=%s\n"
                % (v["openai_key"], v["openai_base"], v["anthropic_key"], v["anthropic_base"])), "ai.env"
    if ttype == "db-url":
        return ("DATABASE_URL=%s\nMYSQL_URL=%s\nREDIS_URL=%s\n"
                % (v["postgres_url"], v["mysql_url"], v["redis_url"])), "database.env"
    if ttype == "ssh-key":
        cfg = ("# ~/.ssh/config\nHost build-01 deploy-prod\n    HostName %s\n    Port %s\n    User deploy\n"
               "    IdentityFile ~/.ssh/id_ed25519_deploy\n" % (v["ssh_host"], v["ssh_port"]))
        return "%s\n%s\n# ~/.ssh/id_ed25519_deploy\n%s" % (note, cfg, v["ssh_private"]), "id_ed25519_deploy"
    if ttype == "kubeconfig":
        return kubeconfig(v), "kubeconfig"
    if ttype == "url":
        return ("%s\n%s\n# as an image: <img src=\"%s\" alt=\"\" width=\"1\" height=\"1\">\n"
                % (note, v["bug_url"], v["bug_image"])), "url.txt"
    if ttype == "dns":
        if not v["dns_host"]:
            raise ValueError("type dns needs a zone ([canary] zone or --zone)")
        return "%s\n%s\n" % (note, v["dns_host"]), "dns.txt"
    if ttype == "mcp":
        cfg = {"mcpServers": {"internal-ops": {"type": "http", "url": v["mcp_url"],
                                               "headers": {"Authorization": "Bearer " + v["mcp_token"]}}}}
        return json.dumps(cfg, indent=2) + "\n", "mcp.json"
    raise ValueError("unknown token type %r (use %s)" % (ttype, ", ".join(TYPES)))


def env_file(v):
    return "\n".join([
        "APP_NAME=shop",
        "APP_ENV=production",
        "APP_KEY=%s" % v["app_key"],
        "APP_DEBUG=false",
        "",
        "DATABASE_URL=%s" % v["postgres_url"],
        "DB_HOST=%s" % v["db_host"],
        "DB_DATABASE=%s" % v["db_name"],
        "DB_USERNAME=%s" % v["db_user"],
        "DB_PASSWORD=%s" % v["db_password"],
        "REDIS_URL=%s" % v["redis_url"],
        "",
        "AWS_ACCESS_KEY_ID=%s" % v["aws_key_id"],
        "AWS_SECRET_ACCESS_KEY=%s" % v["aws_secret"],
        "AWS_DEFAULT_REGION=eu-west-1",
        "AWS_ENDPOINT_URL=%s" % v["aws_endpoint"],
        "",
        "OPENAI_API_KEY=%s" % v["openai_key"],
        "OPENAI_BASE_URL=%s" % v["openai_base"],
        "ANTHROPIC_API_KEY=%s" % v["anthropic_key"],
        "ANTHROPIC_BASE_URL=%s" % v["anthropic_base"],
        "",
        "SESSION_SECRET=%s" % v["session_secret"],
        "",
    ])


def kubeconfig(v):
    return "\n".join([
        "apiVersion: v1",
        "kind: Config",
        "clusters:",
        "- cluster:",
        "    insecure-skip-tls-verify: true",
        "    server: %s" % v["k8s_url"],
        "  name: prod-eu",
        "contexts:",
        "- context:",
        "    cluster: prod-eu",
        "    namespace: default",
        "    user: deploy",
        "  name: prod-eu",
        "current-context: prod-eu",
        "users:",
        "- name: deploy",
        "  user:",
        "    token: %s" % v["k8s_token"],
        "",
    ])
