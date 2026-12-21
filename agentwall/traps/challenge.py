# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A small self-hosted proof-of-work challenge for the policy 'challenge' action.

The page runs a short SHA-256 search in the browser (difficulty in leading
zero bits, 14 by default: well under a second on a phone), posts the
answer, and gets an HMAC-signed cookie bound to the client address and
User-Agent, valid for cookie_ttl seconds. The proxy asks the trap server
whether a request carries a valid cookie (nginx auth_request, Traefik
forwardAuth) and shows the page when it does not.

This is deliberately light. It stops clients that do not run JavaScript
and makes bulk fetching cost CPU; it does not stop a real browser driven by
an agent. For heavier use, Anubis, go-away or ALTCHA are better tools:
point the policy's challenge routing at them instead (docs/traps.md).
"""

import hashlib
import hmac
import html
import json
import os
import time

PAGE_TTL = 600
JS_SHA256 = r"""
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function rotr(x,n){return (x>>>n)|(x<<(32-n));}
function sha256(s){
  var l=s.length,n=((l+8)>>6)*16+16,w=new Array(n),i,j,t1,t2;
  for(i=0;i<n;i++)w[i]=0;
  for(i=0;i<l;i++)w[i>>2]|=(s.charCodeAt(i)&255)<<(24-(i%4)*8);
  w[l>>2]|=0x80<<(24-(l%4)*8);
  w[n-1]=l*8;
  var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],W=new Array(64);
  for(j=0;j<n;j+=16){
    var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
    for(i=0;i<64;i++){
      if(i<16)W[i]=w[j+i]|0;
      else W[i]=(((rotr(W[i-2],17)^rotr(W[i-2],19)^(W[i-2]>>>10))+W[i-7]+(rotr(W[i-15],7)^rotr(W[i-15],18)^(W[i-15]>>>3))+W[i-16])|0);
      t1=(h+(rotr(e,6)^rotr(e,11)^rotr(e,25))+((e&f)^(~e&g))+K[i]+W[i])|0;
      t2=((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))|0;
      h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
    }
    H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;
    H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;
  }
  return H;
}
function zeros(H){var z=0;for(var i=0;i<8;i++){var v=H[i]>>>0;if(v===0){z+=32;continue;}
  while(!(v&0x80000000)){z++;v=(v<<1)>>>0;}return z;}return z;}
"""


def leading_zero_bits(digest):
    n = 0
    for b in digest:
        if b == 0:
            n += 8
            continue
        while not b & 0x80:
            n += 1
            b <<= 1
        break
    return n


def solve(challenge, difficulty, limit=10000000):
    """Reference solver (tests and docs): the first nonce that meets the difficulty."""
    for nonce in range(limit):
        if leading_zero_bits(hashlib.sha256(("%s:%d" % (challenge, nonce)).encode()).digest()) >= difficulty:
            return nonce
    return None


class Challenge:
    def __init__(self, secret, difficulty=14, ttl=86400, cookie_name="aw_pass", contact=""):
        if not 1 <= int(difficulty) <= 24:
            raise ValueError("[challenge] difficulty must be between 1 and 24 bits")
        self.secret = secret
        self.difficulty = int(difficulty)
        self.ttl = int(ttl)
        self.cookie_name = cookie_name
        self.contact = contact

    def _mac(self, *parts):
        msg = "|".join(str(p) for p in parts).encode("utf-8", "replace")
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:32]

    @staticmethod
    def _ua(ua):
        return hashlib.sha256((ua or "").encode("utf-8", "replace")).hexdigest()[:16]

    def issue(self, client, ua, now=None):
        exp = int((now or time.time()) + PAGE_TTL)
        rnd = os.urandom(8).hex()
        return "v1.%d.%s.%s" % (exp, rnd, self._mac("chal", exp, rnd, client, self._ua(ua), self.difficulty))

    def verify(self, challenge, nonce, client, ua, now=None):
        """Cookie value when the answer is right, else (None, reason)."""
        now = now or time.time()
        try:
            v, exp, rnd, mac = challenge.split(".")
            exp = int(exp)
            nonce = int(nonce)
        except (ValueError, AttributeError, TypeError):
            return None, "malformed"
        if v != "v1" or nonce < 0 or nonce > 10 ** 12:
            return None, "malformed"
        if not hmac.compare_digest(mac, self._mac("chal", exp, rnd, client, self._ua(ua), self.difficulty)):
            return None, "not issued to this client"
        if exp < now:
            return None, "expired"
        digest = hashlib.sha256(("%s:%d" % (challenge, nonce)).encode()).digest()
        if leading_zero_bits(digest) < self.difficulty:
            return None, "wrong answer"
        cexp = int(now + self.ttl)
        return "%d.%s" % (cexp, self._mac("pass", cexp, client, self._ua(ua))), "ok"

    def cookie_ok(self, cookie_header, client, ua, now=None):
        value = None
        for part in (cookie_header or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == self.cookie_name:
                value = v.strip()
        if not value:
            return False
        try:
            exp_s, mac = value.split(".", 1)
            exp = int(exp_s)
        except ValueError:
            return False
        if exp < (now or time.time()):
            return False
        return hmac.compare_digest(mac, self._mac("pass", exp, client, self._ua(ua)))

    def set_cookie(self, value, secure):
        return "%s=%s; Max-Age=%d; Path=/; HttpOnly; SameSite=Lax%s" % (
            self.cookie_name, value, self.ttl, "; Secure" if secure else "")

    def page(self, challenge, verify_url):
        contact = ""
        if self.contact:
            contact = " If you cannot run JavaScript, write to %s." % html.escape(self.contact)
        script = (JS_SHA256 + "var C=%s,D=%d,U=%s,n=0;\n" % (json.dumps(challenge), self.difficulty,
                                                            json.dumps(verify_url)) +
                  "function step(){var end=n+3000;for(;n<end;n++){if(zeros(sha256(C+':'+n))>=D){send(n);return;}}"
                  "setTimeout(step,0);}\n"
                  "function send(x){var r=new XMLHttpRequest();r.open('POST',U);"
                  "r.setRequestHeader('Content-Type','application/x-www-form-urlencoded');"
                  "r.onload=function(){if(r.status==200){location.reload();}else{"
                  "document.getElementById('s').textContent='The check failed. Reload the page to try again.';}};"
                  "r.send('c='+encodeURIComponent(C)+'&n='+x);}\n"
                  "step();\n")
        return "\n".join([
            "<!DOCTYPE html>",
            '<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex, nofollow">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            "<title>One moment</title>",
            "<style>body{font-family:system-ui,sans-serif;max-width:36em;margin:4em auto;padding:0 1em;"
            "line-height:1.5;color:#222}</style></head><body>",
            "<h1>One moment</h1>",
            '<p id="s" role="status">Checking your browser. This takes about a second and happens once a day.</p>',
            "<noscript><p>This page needs JavaScript for a short automatic check that keeps automated "
            "traffic away.%s</p></noscript>" % contact,
            "<script>%s</script>" % script,
            "</body></html>", ""])
