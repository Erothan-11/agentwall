# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH lockout guard: firewall backends must never drop the SSH port."""

import contextlib
import io
import os
import shutil
import tempfile
import unittest

import helpers  # noqa: F401

from agentwall import cli
from agentwall.respond import sshguard
from agentwall.respond.config import Config


class SshGuard(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.none = [os.path.join(self.dir, "missing")]   # no sshd_config: only port 22

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def cfg(self, text, files=None):
        return Config(text=text, sshd_files=self.none if files is None else files)

    def test_default_web_ports_pass(self):
        c = self.cfg("[backend:nftables]\n[backend:ipset]\nports = 80, 443\n")
        self.assertEqual(c.warnings, [])
        self.cfg("[backend:nftables]\nports = 80 443 8000-8100\n")

    def test_port_22_rejected(self):
        for sec in ("nftables", "ipset", "fail2ban"):
            with self.assertRaises(ValueError) as e:
                self.cfg("[backend:%s]\nports = 80, 443, 22\n" % sec)
            self.assertIn("SSH port(s) 22", str(e.exception))
        with self.assertRaises(ValueError):
            self.cfg("[backend:nftables]\nports = 1-1024\n")          # a range covering 22

    def test_custom_ssh_ports_rejected(self):
        with self.assertRaises(ValueError) as e:
            self.cfg("[respond]\nssh_ports = 4422\n[backend:nftables]\nports = 80, 443, 4422\n")
        self.assertIn("4422", str(e.exception))
        with self.assertRaises(ValueError):
            self.cfg("[respond]\nssh_ports = 4422\n[backend:ipset]\nports = 4000-5000\n")
        with self.assertRaises(ValueError):
            self.cfg("[respond]\nssh_ports = ssh\n")

    def test_sshd_config_port_parsed(self):
        main = os.path.join(self.dir, "sshd_config")
        d = os.path.join(self.dir, "sshd_config.d")
        os.mkdir(d)
        with open(main, "w", encoding="utf-8") as f:
            f.write("# Port 2200 is a comment\nInclude /etc/ssh/sshd_config.d/*.conf\n  port 2222\n"
                    "ListenAddress 0.0.0.0:2223\nListenAddress [::]:2224\nListenAddress 192.0.2.1\n")
        with open(os.path.join(d, "10-extra.conf"), "w", encoding="utf-8") as f:
            f.write("Port=8022\n")
        files = sshguard.sshd_files(main, d)
        self.assertEqual(sshguard.sshd_ports(files), {2222, 2223, 2224, 8022})
        self.assertEqual(sshguard.sshd_ports([os.path.join(self.dir, "unreadable")]), set())
        with self.assertRaises(ValueError) as e:
            self.cfg("[backend:nftables]\nports = 80, 443, 8022\n", files)
        self.assertIn("8022", str(e.exception))
        self.cfg("[backend:nftables]\nports = 80, 443\n", files)

    def test_all_ports_needs_explicit_yes(self):
        with self.assertRaises(ValueError) as e:
            self.cfg("[backend:nftables]\nports = all\n")
        self.assertIn("allow_all_ports", str(e.exception))
        c = self.cfg("[respond]\nssh_ports = 4422\n[backend:nftables]\nports = all\nallow_all_ports = yes\n")
        self.assertEqual(len(c.warnings), 1)
        self.assertIn("SSH (22, 4422)", c.warnings[0])

    def test_allow_ssh_ban_override(self):
        c = self.cfg("[backend:nftables]\nports = 22, 80, 443\nallow_ssh_ban = yes\n")
        self.assertEqual(len(c.warnings), 1)
        self.assertIn("allow_ssh_ban = yes", c.warnings[0])
        # The override is per backend: another backend with SSH in its ports still fails.
        with self.assertRaises(ValueError):
            self.cfg("[backend:nftables]\nports = 22\nallow_ssh_ban = yes\n[backend:ipset]\nports = 22\n")

    def test_fail2ban_without_ports_is_left_to_the_jail(self):
        self.assertEqual(self.cfg("[backend:fail2ban]\njail = agentwall\n").warnings, [])

    def test_cli_refuses_to_start(self):
        ini = os.path.join(self.dir, "respond.ini")
        with open(ini, "w", encoding="utf-8") as f:
            f.write("[respond]\nssh_ports = 4422\nstate = %s\n[backend:nftables]\nports = 443, 4422\n"
                    % os.path.join(self.dir, "r.db").replace("\\", "/"))
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["respond", "status", "-c", ini])
        self.assertEqual(code, 2)
        self.assertIn("SSH lockout guard", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.dir, "r.db")))


if __name__ == "__main__":
    unittest.main()
