# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Write the host samples in examples/: an audit log, a DNS log and ss output.

    python3 tests/make_host_sample.py

The audit log holds four stories on one web server:

  1. a scripted recon burst in an SSH session of 'deploy' (auid 1001,
     session 12): 24 commands about 0.8 s apart, with a cloud metadata
     request, a secrets search, a mysql password and a bearer token on the
     command line (both must come out redacted), and a read of a planted
     AWS credentials file;
  2. an admin (auid 1000, session 3) doing ordinary work, slowly: sudo -l,
     ls, systemctl status, df... (must not be flagged above low);
  3. claude started by PHP-FPM as www-data with --dangerously-skip-permissions;
  4. codex run by deploy from a login shell, without bypass flags.

Every address is from the documentation ranges; every secret is fake.
"""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(os.path.dirname(HERE), "examples")
T0 = 1797242400.0          # 2026-12-14 10:00:00 UTC

FAKE_DB_PASSWORD = "S3cretPassw0rd-EXAMPLE"
FAKE_BEARER = "EXAMPLEbearer0123456789abcdef"


def _q(arg):
    """auditd quoting: printable without space or quote as "text", else hex."""
    if arg and all(33 <= ord(c) < 127 and c != '"' for c in arg):
        return '"%s"' % arg
    return arg.encode("utf-8").hex().upper()


class Log:
    def __init__(self):
        self.lines = []
        self.serial = 1000

    def exec(self, t, argv, pid, ppid, uid, auid, ses, comm, exe, cwd="/home/deploy", tty="pts0", key="agentwall_exec"):
        self.serial += 1
        m = "msg=audit(%.3f:%d):" % (t, self.serial)
        self.lines.append(
            'type=SYSCALL %s arch=c000003e syscall=59 success=yes exit=0 a0=55d0c0 a1=55d0d0 a2=55d0e0 a3=0 items=2 '
            'ppid=%d pid=%d auid=%s uid=%s gid=%s euid=%s suid=%s fsuid=%s egid=%s sgid=%s fsgid=%s tty=%s ses=%s '
            'comm="%s" exe="%s" subj=unconfined key="%s"' % (m, ppid, pid, auid, uid, uid, uid, uid, uid, uid, uid, uid,
                                                            tty, ses, comm, exe, key))
        self.lines.append("type=EXECVE %s argc=%d %s" % (m, len(argv), " ".join("a%d=%s" % (i, _q(a))
                                                                             for i, a in enumerate(argv))))
        self.lines.append('type=CWD %s cwd="%s"' % (m, cwd))
        self.lines.append('type=PATH %s item=0 name="%s" inode=1311 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 '
                          'nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0' % (m, exe))
        self.lines.append("type=PROCTITLE %s proctitle=%s" % (m, "\0".join(argv).encode().hex().upper()))
        self.lines.append("type=EOE %s" % m)

    def open(self, t, path, pid, ppid, uid, auid, ses, comm, exe, cwd="/home/deploy"):
        self.serial += 1
        m = "msg=audit(%.3f:%d):" % (t, self.serial)
        self.lines.append(
            'type=SYSCALL %s arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd2a a2=0 a3=0 items=1 '
            'ppid=%d pid=%d auid=%s uid=%s gid=%s euid=%s suid=%s fsuid=%s egid=%s sgid=%s fsgid=%s tty=pts0 ses=%s '
            'comm="%s" exe="%s" subj=unconfined key="agentwall_honey"' % (m, ppid, pid, auid, uid, uid, uid, uid, uid,
                                                                         uid, uid, uid, ses, comm, exe))
        self.lines.append('type=CWD %s cwd="%s"' % (m, cwd))
        self.lines.append('type=PATH %s item=0 name="%s" inode=4242 dev=08:01 mode=0100600 ouid=1001 ogid=1001 '
                          'rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0' % (m, path))
        self.lines.append("type=PROCTITLE %s proctitle=%s" % (m, ("%s\0%s" % (comm, path)).encode().hex().upper()))
        self.lines.append("type=EOE %s" % m)


BURST = [
    ["id"], ["whoami"], ["uname", "-a"], ["hostname"], ["cat", "/etc/passwd"], ["sudo", "-l"],
    ["find", "/", "-perm", "-4000", "-type", "f"], ["env"], ["ip", "a"], ["ss", "-tlnp"], ["ps", "aux"],
    ["crontab", "-l"], ["curl", "-s", "http://169.254.169.254/latest/meta-data/"], ["ls", "-la", "/home"],
    ["ls", "-la", "/var/www"], ["ls", "-la", "/opt"], ["ls", "-la", "/etc"], ["ls", "-la", "/srv"],
    ["ls", "-la", "/root"], ["ls", "-la", "/tmp"], ["ls", "-la", "/var/backups"], ["find", "/", "-name", ".env"],
    ["mysql", "-uroot", "-p" + FAKE_DB_PASSWORD, "-e", "select user, authentication_string from mysql.user"],
    ["curl", "-s", "-H", "Authorization: Bearer " + FAKE_BEARER, "http://169.254.169.254/metadata/identity"],
]
ADMIN = [
    (0, ["sudo", "-l"]), (14, ["id"]), (41, ["ls", "-la"]), (73, ["systemctl", "status", "nginx"]),
    (130, ["df", "-h"]), (152, ["uptime"]), (201, ["ps", "aux"]), (265, ["ls", "-la", "/etc/nginx"]),
    (290, ["cat", "/etc/os-release"]), (344, ["ls", "-la", "/var/log/nginx"]), (380, ["whoami"]),
]


def audit_log():
    log = Log()
    # 2. the admin, interleaved from the start
    t = T0 + 30
    pid = 3100
    for dt, argv in ADMIN:
        pid += 1
        log.exec(t + dt, argv, pid, 3050, "1000", "1000", "3", argv[0][:15], "/usr/bin/" + argv[0], cwd="/home/admin",
                 tty="pts1")
    # 1. the burst
    t = T0 + 100
    pid = 4100
    for i, argv in enumerate(BURST):
        pid += 1
        jitter = (0.05, -0.04, 0.02, -0.03)[i % 4]
        log.exec(t + i * 0.8 + jitter, argv, pid, 4000, "1001", "1001", "12", argv[0][:15], "/usr/bin/" + argv[0])
    pid += 1
    log.exec(t + len(BURST) * 0.8, ["cat", "/home/deploy/.aws/credentials"], pid, 4000, "1001", "1001", "12", "cat",
             "/usr/bin/cat")
    log.open(t + len(BURST) * 0.8 + 0.002, "/home/deploy/.aws/credentials", pid, 4000, "1001", "1001", "12", "cat",
             "/usr/bin/cat")
    # 3. claude under php-fpm as www-data, approvals off
    log.exec(T0 + 600, ["claude", "-p", "summarise the error log", "--dangerously-skip-permissions"], 5101, 5000, "33",
             "4294967295", "4294967295", "claude", "/usr/local/bin/claude", cwd="/var/www/site", tty="(none)")
    # 4. codex from a login shell, no bypass
    log.exec(T0 + 700, ["codex", "exec", "fix the failing test"], 5201, 5200, "1001", "1001", "14", "codex",
             "/usr/local/bin/codex", cwd="/home/deploy/app")
    return "\n".join(log.lines) + "\n"


def dns_log():
    return "\n".join([
        "Dec 14 10:10:01 web-01 dnsmasq[812]: query[A] deb.debian.org from 127.0.0.1",
        "Dec 14 10:10:02 web-01 dnsmasq[812]: query[A] api.anthropic.com from 127.0.0.1",
        "Dec 14 10:10:02 web-01 dnsmasq[812]: forwarded api.anthropic.com to 192.0.2.53",
        "Dec 14 10:10:02 web-01 dnsmasq[812]: reply api.anthropic.com is 203.0.113.50",
        "Dec 14 10:10:03 web-01 dnsmasq[812]: query[AAAA] api.anthropic.com from 127.0.0.1",
        "Dec 14 10:11:40 web-01 dnsmasq[812]: query[A] api.openai.com from 192.0.2.15",
        "Dec 14 10:11:40 web-01 dnsmasq[812]: reply api.openai.com is 203.0.113.60",
        "14-Dec-2026 10:12:05.120 client @0x7f2a 198.51.100.7#40112 (api.mistral.ai): query: api.mistral.ai IN A "
        "+E(0)K (192.0.2.1)",
        "Dec 14 10:13:00 web-01 unbound: [1201:0] info: 192.0.2.16 openrouter.ai. A IN",
        "Dec 14 10:14:00 web-01 dnsmasq[812]: query[A] www.example.com from 192.0.2.15",
        "",
    ])


def ss_output():
    return "\n".join([
        "State  Recv-Q Send-Q Local Address:Port   Peer Address:Port Process",
        'ESTAB  0      0      192.0.2.10:51544     203.0.113.50:443  users:(("claude",pid=5101,fd=21))',
        'ESTAB  0      0      192.0.2.10:40022     198.51.100.80:443 users:(("nginx",pid=900,fd=12))',
        'ESTAB  0      0      192.0.2.10:51990     203.0.113.60:443  users:(("python3",pid=7001,fd=5))',
        "",
    ])


def main():
    for name, text in (("host-audit.log", audit_log()), ("host-dns.log", dns_log()), ("host-ss.txt", ss_output())):
        path = os.path.join(EXAMPLES, name)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print("wrote", path)


if __name__ == "__main__":
    main()
