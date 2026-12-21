# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""respond alerts: per-ban, digest, always-on breaker and backend failures,
to local dummy receivers (HTTP for ntfy and webhook, a minimal SMTP server).
Nothing is sent anywhere else."""

import http.server
import json
import socket
import threading
import time
import unittest

import helpers  # noqa: F401

from agentwall.respond.alerts import RespondNotifier


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.server.got.append((self.path, dict(self.headers), self.rfile.read(n)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


class SMTP(threading.Thread):
    """Just enough SMTP for smtplib.send_message."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(2)
        self.port = self.sock.getsockname()[1]
        self.messages = []

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            f = c.makefile("rb")
            c.sendall(b"220 test ESMTP\r\n")
            data, in_data = [], False
            for line in f:
                if in_data:
                    if line in (b".\r\n", b".\n"):
                        in_data = False
                        self.messages.append(b"".join(data).decode("utf-8", "replace"))
                        c.sendall(b"250 queued\r\n")
                    else:
                        data.append(line)
                    continue
                cmd = line.strip().upper()
                if cmd.startswith(b"EHLO") or cmd.startswith(b"HELO"):
                    c.sendall(b"250 test\r\n")
                elif cmd.startswith(b"DATA"):
                    in_data = True
                    c.sendall(b"354 go\r\n")
                elif cmd.startswith(b"QUIT"):
                    c.sendall(b"221 bye\r\n")
                    break
                else:
                    c.sendall(b"250 ok\r\n")
            c.close()


def wait(cond, timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return True
        time.sleep(0.05)
    return False


class Alerts(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        self.srv.got = []
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_each_ntfy_webhook_and_mail(self):
        smtp = SMTP()
        smtp.start()
        n = RespondNotifier(ntfy=self.base + "/topic", webhook=self.base + "/hook", mail_to=["ops@example.com"],
                            smtp_host="127.0.0.1", smtp_port=smtp.port, min_interval=0)
        self.assertTrue(n("ban", "agentwall respond: banned 203.0.113.7", "banned 203.0.113.7 for 1h", {"x": 1}))
        self.assertTrue(wait(lambda: len(self.srv.got) >= 2 and smtp.messages))
        n.close()
        paths = sorted(p for p, _h, _b in self.srv.got)
        self.assertEqual(paths, ["/hook", "/topic"])
        ntfy = [g for g in self.srv.got if g[0] == "/topic"][0]
        self.assertEqual(ntfy[1].get("Title"), "agentwall respond: banned 203.0.113.7")
        hook = json.loads([g for g in self.srv.got if g[0] == "/hook"][0][2])
        self.assertEqual(hook["data"], {"x": 1})
        self.assertIn("banned 203.0.113.7 for 1h", smtp.messages[0])
        self.assertIn("Subject: agentwall respond: banned 203.0.113.7", smtp.messages[0])

    def test_digest_and_urgent(self):
        sent = []
        n = RespondNotifier(mode="digest", digest_minutes=1, sender=sent.append, min_interval=0)
        for i in range(3):
            n("ban", "t", "would ban 203.0.113.%d" % i)
        self.assertTrue(n("breaker", "agentwall respond: circuit breaker open", "stopped", force=True))
        self.assertTrue(wait(lambda: len(sent) == 1))
        self.assertEqual(sent[0]["priority"], "urgent")
        self.assertFalse(n.tick(time.time()))          # not due yet
        self.assertTrue(n.tick(time.time() + 61))
        self.assertTrue(wait(lambda: len(sent) == 2))
        self.assertIn("3 decision(s)", sent[1]["message"])
        n.close()

    def test_hourly_cap_spares_urgent_messages(self):
        sent = []
        n = RespondNotifier(sender=sent.append, min_interval=0, max_per_hour=2)
        for i in range(5):
            n("ban", "ban %d" % i, "b")
        n("backend-failure", "agentwall respond: backend nginx failed", "nginx -t failed")
        self.assertTrue(wait(lambda: len(sent) == 3))
        self.assertEqual(sent[-1]["title"], "agentwall respond: backend nginx failed")
        n.close()

    def test_off_and_filters(self):
        sent = []
        n = RespondNotifier(mode="off", sender=sent.append, on=["ban"])
        self.assertFalse(n("ban", "t", "b"))
        self.assertFalse(n("decision", "t", "b"))
        self.assertTrue(n("breaker", "t", "b"))
        n.close()
        self.assertFalse(RespondNotifier()("ban", "t", "b"))     # nothing configured: nothing sent


if __name__ == "__main__":
    unittest.main()
