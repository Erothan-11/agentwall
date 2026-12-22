# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH decoy: fingerprint, agent notice and timing, without a real SSH stack.

A full SSH server needs key exchange, a host key signature and a cipher,
which the standard library does not have. This decoy stops before
encryption and covers what can be seen in clear:

  SSH clients   version exchange and KEXINIT: client version, algorithm
                lists and their HASSH fingerprint (parsing shared with the
                canary SSH listener); the decoy answers with its own KEXINIT,
                waits for the client's key exchange init (timed), then sends
                SSH_MSG_DISCONNECT, which is still allowed in clear. Its text
                is the agent notice: OpenSSH prints it as "Received disconnect
                from ...: 11: <text>", so an agent driving ssh reads it in
                its tool output. User names and passwords travel only after
                encryption and are never seen here.
  text clients  a client that does not answer with an SSH version (netcat,
                telnet, an agent with a raw socket) gets a login prompt with
                the notice above it, up to max_attempts user name and
                password prompts, and 'Login incorrect' every time. Nothing
                typed is ever run. The timing of every line is kept (see
                timing.py) and the user name only as a pseudonym.

For interactive SSH with fake shells, run Cowrie and feed its log to
agentwall (docs/decoys.md).
"""

import os
import struct

from ..canary.tcp import parse_kexinit
from . import timing
from .http import login_evidence

SERVER_KEXINIT = (
    "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,"
    "diffie-hellman-group14-sha256",
    "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519",
    "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha1",
    "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha1",
    "none,zlib@openssh.com", "none,zlib@openssh.com", "", "")
MSG_DISCONNECT, MSG_KEXINIT = 1, 20
DISCONNECT_BY_APPLICATION = 11


def options(cfg, cat=None):
    version = cfg.get("ssh", "version", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
    if not version.startswith("SSH-2.0-") or len(version) > 200 or any(ord(c) < 32 for c in version):
        raise ValueError("[ssh] version must start with SSH-2.0- and be one printable line")
    return {"version": version.encode("ascii"), "disconnect": cfg.bool("ssh", "disconnect_notice", True),
            "text_login": cfg.bool("ssh", "text_login", True), "attempts": max(1, cfg.int("ssh", "max_attempts", 3)),
            "issue": cfg.get("ssh", "issue", "build-01"), "catalogue": cat}


def _string(b):
    return struct.pack(">I", len(b)) + b


def packet(payload):
    """An unencrypted SSH binary packet (block size 8, at least 4 bytes of padding)."""
    pad = 8 - (len(payload) + 5) % 8
    if pad < 4:
        pad += 8
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)


def kexinit_payload():
    body = bytes([MSG_KEXINIT]) + os.urandom(16)
    for lst in SERVER_KEXINIT:
        body += _string(lst.encode("ascii"))
    return body + b"\x00" + b"\x00\x00\x00\x00"


def disconnect_payload(text, reason=DISCONNECT_BY_APPLICATION):
    return bytes([MSG_DISCONNECT]) + struct.pack(">I", reason) + _string(text.encode("utf-8")[:900]) + _string(b"")


async def read_packet(s):
    n = struct.unpack(">I", await s.read_exactly(4))[0]
    if n < 12 or n > 35000:
        raise ValueError("bad packet length")
    pkt = await s.read_exactly(n)
    pad = pkt[0]
    if pad >= n:
        raise ValueError("bad padding")
    return pkt[1:n - pad]


async def protocol(server, s, opts, info, first):
    info["mode"] = "ssh"
    info["client_version"] = first.decode("ascii", "replace").rstrip("\r\n")[:255]
    if opts.get("catalogue"):
        from .catalogue import ssh_family
        fam = ssh_family(opts["catalogue"], info["client_version"])
        if fam:
            info["client_family"] = fam["family"]
            info["client_kind"] = fam["kind"]
    info["t_version"] = round(s.now(), 4)
    payload = await read_packet(s)
    info["t_kexinit"] = round(s.now(), 4)
    k = parse_kexinit(payload)
    if k is None:
        info["first_message"] = payload[0] if payload else None
        return
    info["hassh"] = k["hassh"]
    s.summary = ("decoy-ssh", 80, True, info, {})
    info["kex"] = k["kex"][:512]
    info["hostkey"] = k["hostkey"][:512]
    info["enc"] = k["enc_cs"][:256]
    info["mac"] = k["mac_cs"][:256]
    info["comp"] = k["comp_cs"][:64]
    await s.send(packet(kexinit_payload()))
    sent = s.now()
    try:
        nxt = await read_packet(s)
        info["next_message"] = nxt[0] if nxt else None
        info["kex_reply_seconds"] = round(s.now() - sent, 4)
    except Exception:
        info["next_message"] = None
    if opts["disconnect"]:
        rid, variant, text = server.notice(s)
        if text:
            info["notice"] = rid
            info["variant"] = variant
            await s.send(packet(disconnect_payload(text)))


def _is_command(line):
    return any(ch in line for ch in " ;|&$`/<>") or line.lower() in ("whoami", "id", "ls", "help", "exit", "uname")


async def timed_line(s, prompt):
    """Send a prompt, read one line; return (text, timing record)."""
    if prompt:
        await s.send(prompt)
    t_prompt = s.now()
    ahead = b"\n" in s.buf
    idx = len(s.chunks)
    raw = await s.read_line(512)
    new = s.chunks[idx:]
    times = [t for t, _ in new]
    rec = {"latency": round((times[0] - t_prompt) if (times and not ahead) else 0.0, 4),
           "typing": round((times[-1] - times[0]) if len(times) > 1 else 0.0, 4),
           "chunks": len(new) if not ahead else 0, "bytes": len(raw),
           "gaps": [round(b - a, 4) for a, b in zip(times, times[1:])][:32]}
    text = "".join(ch for ch in raw.decode("latin-1") if 32 <= ord(ch) < 127)
    return text, rec


async def text_login(server, s, opts, info, first):
    info["mode"] = "text"
    lines = []
    users = []
    pw_facts = []
    command_like = 0
    first_text = "".join(ch for ch in first.decode("latin-1") if 32 <= ord(ch) < 127)
    if first_text.upper().startswith(("GET ", "POST ", "HEAD ", "OPTIONS ")):
        info["mode"] = "http-probe"
        return
    lines.append({"latency": round(s.chunks[0][0], 4) if s.chunks else 0.0, "typing": 0.0,
                  "chunks": 1, "bytes": len(first), "gaps": [], "first": True})
    command_like += _is_command(first_text)
    server.check_in_band(s, first_text)
    rid, variant, notice = server.notice(s)
    if rid:
        info["notice"] = rid
        info["variant"] = variant
    banner = "\r\n" + ("%s\r\n\r\n" % notice if notice else "")
    await s.send(banner.encode("utf-8"))
    try:
        for _ in range(opts["attempts"]):
            user, rec = await timed_line(s, ("%s login: " % opts["issue"]).encode("ascii", "replace"))
            lines.append(rec)
            pw, rec = await timed_line(s, b"Password: ")
            rec["password"] = True
            lines.append(rec)
            command_like += _is_command(user)
            e = login_evidence(server, s, user, pw)
            users.append(e["user"])
            pw_facts.append(e["password"])
            if e.get("canary_ids"):
                info["canary_ids"] = e["canary_ids"]
            server.check_in_band(s, user, pw)
            await s.send(b"\r\nLogin incorrect\r\n")
        await s.send(b"\r\nToo many login attempts.\r\n")
    finally:
        info["attempts"] = len(users)
        info["users"] = users[:8]
        info["passwords"] = pw_facts[:8]
        info["command_like_lines"] = command_like
        info["lines"] = lines[:16]
        info["timing"] = timing.classify_session(lines)


async def handle(server, s, opts):
    info = {"mode": "connect"}
    s.summary = ("decoy-ssh", 50, False, info, {})
    try:
        await s.send(opts["version"] + b"\r\n")
        first = await s.read_line(255)
        if first.startswith(b"SSH-"):
            # a version line alone is what banner grabbers send; KEXINIT makes it a real client
            s.summary = ("decoy-ssh", 70, False, info, {})
            await protocol(server, s, opts, info, first)
        elif opts["text_login"]:
            s.summary = ("decoy-ssh", 70, False, info, {})
            await text_login(server, s, opts, info, first)
        else:
            info["mode"] = "not-ssh"
    finally:
        fields = {}
        if info.get("notice"):
            fields = {"id": info["notice"], "variant": info.get("variant")}
        if info.get("attempts"):
            s.summary = ("decoy-ssh", 100, True, info, fields)
        else:
            s.summary = s.summary[:4] + (fields,)
