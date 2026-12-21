# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""backup end to end: baseline and verify of a clean and a compromised set,
manifest tampering and keys, privacy of every output, events and alerts,
and check-target (writability, attributes, mounts, retention)."""

import contextlib
import gzip
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

import helpers  # noqa: F401
import backup_fixtures as fx

from agentwall import cli, events
from agentwall.backup import manifest as mf, output, target
from agentwall.backup.analysis import Finding
from agentwall.backup.config import Config

KEY_HEX = "8f" * 32
CLEAR = ("siteowner", "owner@example.com", "wp_support", "support-desk@example.net", "editor@example.com",
         fx.FAKE_HASH, "fake-not-a-secret", "not-a-real-password")


def run(*argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    old = sys.stdin
    if stdin is not None:
        sys.stdin = type("In", (), {"buffer": io.BytesIO(stdin), "isatty": lambda self: False})()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
    finally:
        sys.stdin = old
    return code, out.getvalue(), err.getvalue()


class BackupCLITest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aw-backup-cli-")
        self.key = os.path.join(self.tmp, "keys", "backup.secret")
        os.makedirs(os.path.dirname(self.key))
        with open(self.key, "w") as f:
            f.write(KEY_HEX + "\n")
        self.sets = {}
        for day, comp in ((20, False), (21, True)):
            site = os.path.join(self.tmp, "site-2026-12-%02d.tar.gz" % day)
            with open(site, "wb") as f:
                f.write(fx.tar_bytes(fx.site_files(comp, webshell=False), prefix="site-2026-12-%02d/" % day))
            db = os.path.join(self.tmp, "db-2026-12-%02d.sql.gz" % day)
            with open(db, "wb") as f:
                f.write(gzip.compress(fx.wp_dump(comp).encode("utf-8")))
            self.sets[comp] = ["site=" + site, "db=" + db]
        self.manifest = os.path.join(self.tmp, "state", "site.json.gz")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def baseline(self, *extra):
        return run("backup", "baseline", "--key-file", self.key, "-m", self.manifest, *(extra + tuple(self.sets[False])))

    def verify(self, comp, *extra):
        return run("backup", "verify", "--key-file", self.key, "-m", self.manifest, *(extra + tuple(self.sets[comp])))

    def assertNoClear(self, text, what):
        for c in CLEAR:
            self.assertNotIn(c, text, "%s holds %r" % (what, c))

    def test_baseline_and_clean_verify(self):
        code, out, err = self.baseline()
        # the fake security plugin names shells: the baseline says so and exits 1
        self.assertEqual(code, 1, out + err)
        self.assertIn("known-shell", out)
        self.assertIn("manifest written", out)
        doc = mf.load(self.manifest)
        self.assertEqual(mf.check(doc, bytes.fromhex(KEY_HEX)), "valid")
        with open(self.manifest, "rb") as f:
            self.assertNoClear(gzip.decompress(f.read()).decode("ascii"), "manifest")
        self.assertEqual(len(doc["admins"]), 1)
        self.assertEqual(doc["sources"][0]["strip"], "site-2026-12-20")
        code, out, err = self.verify(False)
        self.assertEqual(code, 0, out + err)
        self.assertIn("signature valid", out)
        self.assertIn("pattern-accepted", out)
        self.assertNoClear(out, "verify text")

    def test_compromised_set(self):
        self.baseline()
        evfile = os.path.join(self.tmp, "events.jsonl")
        code, out, err = self.verify(True, "--json", "--events", evfile)
        self.assertEqual(code, 1, err)
        self.assertNoClear(out, "verify JSON")
        doc = json.loads(out)
        kinds = {(f["type"], f["kind"]) for f in doc["findings"]}
        for want in [("backup-changed", "core-modified"), ("backup-changed", "mu-plugin-added"),
                     ("backup-changed", "server-config"), ("backup-changed", "ssh-keys"),
                     ("backup-changed", "scheduled-task-file"), ("backup-changed", "executable-added"),
                     ("backup-changed", "mass-removal"), ("backup-changed", "table-shrunk"),
                     ("backup-content", "webshell-pattern"), ("backup-admin", "admin"),
                     ("backup-schedule", "cron"), ("backup-schedule", "wp-cron")]:
            self.assertIn(want, kinds)
        sev = {(f["kind"], f.get("path", "")): f["severity"] for f in doc["findings"]}
        self.assertEqual(sev[("cron", "var/spool/cron/crontabs/www-data")], "critical")
        self.assertEqual(sev[("webshell-pattern", "var/www/site/.htaccess")], "critical")
        new_admin = [f for f in doc["findings"] if f["kind"] == "admin" and f["severity"] == "high"]
        self.assertEqual(len(new_admin), 1)
        self.assertIn("new since the manifest", new_admin[0]["message"])
        self.assertIn("created 2 day(s) before the dump", new_admin[0]["message"])
        self.assertEqual(len(new_admin[0]["data"]["login"]), 24)
        # events: the shared format, pseudonyms only
        with open(evfile, encoding="utf-8") as f:
            raw = f.read()
        self.assertNoClear(raw, "events")
        evs = list(events.read([evfile]))
        self.assertTrue(evs)
        self.assertTrue(all(e["source"] == "backup" and e["client"] is None and e["score"] == 0 for e in evs))
        self.assertTrue({"backup-changed", "backup-admin", "backup-schedule", "backup-content"} <=
                        {e["type"] for e in evs})
        self.assertNotIn("info", {e["severity"] for e in evs})
        # clear identities only in the text report, only when asked
        code, out, _ = self.verify(True, "--show-identities", "--top", "80")
        self.assertIn("wp_support <support-desk@example.net>", out)
        self.assertNotIn(fx.FAKE_HASH, out)
        code, _, _ = self.verify(True, "--fail-on", "none")
        self.assertEqual(code, 0)

    def test_save_rolls_the_previous_manifest(self):
        self.baseline()
        nxt = os.path.join(self.tmp, "state", "next.json")
        self.verify(True, "--save", nxt)
        code, out, _ = run("backup", "verify", "--key-file", self.key, "-m", nxt, "--json", *self.sets[True])
        doc = json.loads(out)
        self.assertFalse([f for f in doc["findings"] if f["kind"] == "admin" and "new since" in f["message"]])
        self.assertFalse([f for f in doc["findings"] if f["type"] == "backup-changed" and f["severity"] != "info"])

    def test_manifest_tampering_and_keys(self):
        self.baseline()
        doc = mf.load(self.manifest)
        doc["admins"] = []                      # someone hides the new administrator
        mf.save(self.manifest, doc)
        code, out, _ = self.verify(False, "--json")
        self.assertEqual(code, 1)
        found = {f["kind"]: f["severity"] for f in json.loads(out)["findings"]}
        self.assertEqual(found["manifest-invalid"], "critical")
        code, out, _ = run("backup", "show", "--key-file", self.key, self.manifest)
        self.assertEqual(code, 1)
        self.assertIn("signature: invalid", out)
        # unsigned manifest: medium, so the default exit stays 0
        self.baseline("--no-sign")
        code, out, _ = self.verify(False, "--json")
        found = {f["kind"]: f["severity"] for f in json.loads(out)["findings"]}
        self.assertEqual(found["manifest-unsigned"], "medium")
        self.assertEqual(code, 0)
        # another key, or none: an error, not a silent pass
        other = os.path.join(self.tmp, "other.secret")
        with open(other, "w") as f:
            f.write("11" * 32)
        code, _, err = run("backup", "verify", "--key-file", other, "-m", self.manifest, *self.sets[False])
        self.assertEqual(code, 2)
        self.assertIn("made with key", err)
        code, _, err = run("backup", "verify", "--key-file", os.path.join(self.tmp, "missing"), "-m",
                           self.manifest, *self.sets[False])
        self.assertEqual(code, 2)

    def test_expected_admins_and_domains(self):
        ini = os.path.join(self.tmp, "backup.ini")
        with open(ini, "w") as f:
            f.write("[backup]\nsecret_file = %s\n[admins]\nexpected = siteowner\nallowed_domains = example.com\n"
                    % self.key.replace("\\", "/"))
        code, out, _ = run("backup", "inspect", "-c", ini, "--json", *self.sets[True])
        doc = json.loads(out)
        msgs = [f["message"] for f in doc["findings"] if f["kind"] == "admin" and f["severity"] == "high"]
        self.assertEqual(len(msgs), 1)
        self.assertIn("not in [admins] expected", msgs[0])
        self.assertIn("email domain not in allowed_domains", msgs[0])
        self.assertNoClear(out, "inspect JSON")

    def test_stdin_tar_with_a_webshell(self):
        data = fx.tar_bytes(fx.site_files(compromised=True))
        code, out, _ = run("backup", "inspect", "--key-file", self.key, "--json", "--format", "tar", "-", stdin=data)
        self.assertEqual(code, 1)
        doc = json.loads(out)
        hits = {f.get("path"): f for f in doc["findings"] if f["kind"] == "webshell-pattern"}
        self.assertEqual(hits["var/www/site/wp-content/uploads/2026/12/cache.php"]["severity"], "critical")
        exe = [f for f in doc["findings"] if f["kind"] == "executable-in-web-dir"]
        self.assertEqual(exe[0]["path"], "var/www/site/wp-content/uploads/2026/12/kworker")
        self.baseline()
        code, out, _ = run("backup", "verify", "--key-file", self.key, "-m", self.manifest, "--json", "--format",
                           "tar", "site=-", self.sets[True][1], stdin=fx.tar_bytes(
                               fx.site_files(compromised=True), prefix="site-2026-12-21/"))
        kinds = {f["kind"] for f in json.loads(out)["findings"]}
        self.assertIn("script-in-uploads", kinds)

    def test_source_errors(self):
        code, _, err = run("backup", "inspect", os.path.join(self.tmp, "nope.tar"))
        self.assertEqual(code, 2)
        code, _, err = run("backup", "inspect", "a=" + self.sets[False][0][5:], "a=" + self.sets[False][1][3:])
        self.assertEqual(code, 2)
        self.assertIn("share the label", err)
        code, _, err = run("backup", "inspect", "-")
        self.assertEqual(code, 2)

    def test_alerts_use_the_respond_notifier(self):
        sent = []
        cfg = Config(text="[alerts]\nwebhook = http://127.0.0.1:9/never\non = critical high\n")
        fs = [Finding("critical", "backup-content", "webshell-pattern", "content matches x", "site", "a.php"),
              Finding("low", "backup-schedule", "wp-cron", "unknown hook", "db")]
        n = output.send_alerts(cfg, "verify", fs, sender=sent.append)
        self.assertEqual(n, 1)
        self.assertEqual(len(sent), 1)
        self.assertIn("CRITICAL site webshell-pattern a.php", sent[0]["message"])
        self.assertEqual(output.send_alerts(Config(), "verify", fs), 0)

    def test_event_kinds_are_registered(self):
        for k in ("backup-changed", "backup-content", "backup-admin", "backup-schedule", "backup-manifest",
                  "backup-stale", "backup-target"):
            self.assertEqual(events.SCORES[k], 0)
            self.assertEqual(events.SIGNALS[k], "backup")


class CheckTargetTest(unittest.TestCase):
    DAY = 86400

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aw-backup-target-")
        self.now = fx.T_BASE + 10 * 3600
        self.cfg = Config()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, name, size, t=None):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(b"x" * size)
        if t is not None:
            os.utime(p, (t, t))
        return p

    def series(self, days, sizes, name="site-%s.tar.gz"):
        for d, s in zip(days, sizes):
            t = fx.T_BASE - d * self.DAY
            stamp = __import__("time").strftime("%Y-%m-%d", __import__("time").gmtime(t))
            self.put(name % stamp, s)

    def kinds(self, **kw):
        fs, rep = target.check(self.tmp, self.cfg, now=self.now, **kw)
        return {f.kind: f for f in fs}, rep

    def test_healthy_series(self):
        self.series(range(7), [1000] * 7)
        k, rep = self.kinds(lsattr=lambda paths: {p: {"i"} for p in paths}, access=lambda p, m: False)
        self.assertEqual(set(k) - {"snapshot-fs"}, set())
        self.assertEqual(rep["series"]["site.tar.gz"]["copies"], 7)
        self.assertEqual(rep["immutable"], 7)

    def test_stale_gap_drop_and_empty(self):
        self.series([3, 4, 5, 9, 10, 11, 12], [1000, 1000, 1000, 1000, 1000, 1000, 1000])
        self.put("db-2026-12-19.sql.gz", 100)
        self.put("db-2026-12-18.sql.gz", 5000)
        self.put("db-2026-12-17.sql.gz", 5000)
        self.put("db-2026-12-16.sql.gz", 0)
        k, rep = self.kinds(access=lambda p, m: False)
        self.assertIn("stale", k)                   # newest site copy 3 days old
        self.assertEqual(k["stale"].label, "site.tar.gz")
        self.assertIn("gap", k)                     # 4 -> 9 days
        self.assertIn("size-drop", k)               # db 100 bytes after 5000
        self.assertEqual(k["size-drop"].label, "db.sql.gz")
        self.assertIn("empty", k)
        self.assertNotIn("target-writable", k)

    def test_writable_and_attributes(self):
        self.series([0, 1], [10, 10])
        k, rep = self.kinds(lsattr=lambda paths: {}, access=lambda p, m: True)
        self.assertEqual(k["target-writable"].severity, "medium")
        self.assertEqual(k["files-writable"].count, 2)
        k, rep = self.kinds(lsattr=lambda paths: {p: {"a"} for p in paths}, access=lambda p, m: True)
        self.assertNotIn("target-writable", k)      # the directory is append-only
        self.assertNotIn("files-writable", k)
        self.assertEqual(rep["append_only"], 2)

    def test_read_only_mount_and_snapshots(self):
        self.series([0], [10])
        mounts = os.path.join(self.tmp, "mounts")
        root = os.path.abspath(self.tmp)
        with open(mounts, "w") as f:
            f.write("rootfs / ext4 rw,relatime 0 0\ntank/backups %s zfs ro,noatime 0 0\n" % root.replace(" ", "\\040"))
        k, rep = self.kinds(mounts_file=mounts, access=lambda p, m: True, lsattr=lambda p: None)
        self.assertNotIn("target-writable", k)
        self.assertIn("snapshot-fs", k)
        self.assertTrue(rep["mount"]["read_only"])

    def test_no_backups(self):
        k, _ = self.kinds()
        self.assertEqual(k["no-backups"].severity, "high")

    def test_lsattr_parsing(self):
        text = ("----i---------e------- /srv/backups/a.tar.gz\n-----a--------e------- /srv/backups/b file.tar.gz\n"
                "--------------e------- /srv/backups\nlsattr: Operation not supported While reading flags on x\n")
        got = target.parse_lsattr(text)
        self.assertEqual(got["/srv/backups/a.tar.gz"], {"i", "e"})
        self.assertEqual(got["/srv/backups/b file.tar.gz"], {"a", "e"})
        self.assertEqual(got["/srv/backups"], {"e"})
        self.assertEqual(len(got), 3)
        self.assertEqual(target.name_time("site-2026-12-20_0300.tar.gz"), fx.T_BASE + 3 * 3600)
        self.assertIsNone(target.name_time("site.tar.gz"))

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("lsattr"), "needs Linux with lsattr")
    def test_real_lsattr(self):
        self.series([0], [10])
        got = target.run_lsattr([self.tmp])
        if got is None or not got:
            self.skipTest("lsattr does not work on this file system")
        self.assertIn(self.tmp, got)

    def test_cli(self):
        self.series([0, 1, 2], [10, 10, 10])
        code, out, err = run("backup", "check-target", self.tmp, "--max-age", "100000d")
        self.assertIn(code, (0, 1))
        self.assertIn("series site.tar.gz: 3 copies", out)
        code, out, _ = run("backup", "check-target", self.tmp, "--json", "--max-age", "1s", "--fail-on", "high")
        self.assertEqual(code, 1)
        self.assertIn("stale", {f["kind"] for f in json.loads(out)["findings"]})


if __name__ == "__main__":
    unittest.main()
