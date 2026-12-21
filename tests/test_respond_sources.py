# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""respond sources: following files across both rotation styles, resume,
stdin, bounded queue, and the daemon loop end to end with a stub backend."""

import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

import helpers  # noqa: F401
from helpers import HERE

from agentwall import events
from agentwall.respond import backends as bk
from agentwall.respond.config import Config
from agentwall.respond.service import Service
from agentwall.respond.sources import EVENT, LOG, Follower, Sources, StreamSource
from agentwall.respond.state import State

LINE = '203.0.113.%d - - [14/Dec/2026:10:00:%02d +0000] "GET /p/%d HTTP/1.1" 200 10 "-" "curl/8.5.0"\n'


def lines(start, n):
    return "".join(LINE % (i % 250, i % 60, i) for i in range(start, start + n))


def paths(items):
    return [it.path for kind, it in items if kind == LOG]


class FollowerTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "access.log")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, text, mode="a", path=None):
        with open(path or self.path, mode, encoding="utf-8", newline="") as f:
            f.write(text)

    def test_starts_at_end_then_follows(self):
        self.write(lines(0, 5))
        f = Follower(self.path)
        self.assertEqual(f.items(), [])
        self.write(lines(5, 3))
        self.assertEqual(paths(f.items()), ["/p/5", "/p/6", "/p/7"])
        f.close()

    def test_from_start_and_partial_lines(self):
        self.write(lines(0, 2))
        f = Follower(self.path, from_start=True)
        self.assertEqual(len(f.items()), 2)
        full = lines(2, 1)
        self.write(full[:20])
        self.assertEqual(f.items(), [])        # incomplete line kept back
        self.write(full[20:])
        self.assertEqual(paths(f.items()), ["/p/2"])
        f.close()

    def test_copytruncate(self):
        self.write(lines(0, 10))
        f = Follower(self.path)
        self.assertEqual(f.items(), [])
        self.write(lines(10, 2))
        self.assertEqual(len(f.items()), 2)
        # logrotate copytruncate: the file is copied away and cut to zero in place.
        shutil.copy(self.path, self.path + ".1")
        with open(self.path, "r+", encoding="utf-8") as fh:
            fh.truncate(0)
        self.assertEqual(f.items(), [])
        self.write(lines(100, 2))
        self.assertEqual(paths(f.items()), ["/p/100", "/p/101"])
        self.assertEqual(f.truncations, 1)
        f.close()

    @unittest.skipIf(os.name == "nt", "Windows cannot rename a file another handle has open")
    def test_rename_rotation(self):
        self.write(lines(0, 3))
        f = Follower(self.path)
        self.assertEqual(f.items(), [])
        self.write(lines(3, 1))
        self.assertEqual(paths(f.items()), ["/p/3"])
        os.rename(self.path, self.path + ".1")
        # The server still writes to the old file until it reopens.
        self.write(lines(4, 2), path=self.path + ".1")
        self.write(lines(6, 2))                       # the new file
        got = paths(f.items()) + paths(f.items())    # old file to its end, then the new one
        self.assertEqual(got, ["/p/4", "/p/5", "/p/6", "/p/7"])
        self.assertEqual(f.rotations, 1)
        self.write(lines(8, 1))
        self.assertEqual(paths(f.items()), ["/p/8"])
        f.close()

    def test_file_created_later_is_read_from_the_top(self):
        f = Follower(self.path)
        self.assertEqual(f.items(), [])
        self.write(lines(0, 2))
        self.assertEqual(len(f.items()), 2)
        f.close()

    def test_resume_position(self):
        self.write(lines(0, 4))
        f = Follower(self.path, from_start=True)
        self.assertEqual(len(f.items()), 4)
        pos = f.position()
        f.close()
        self.write(lines(4, 2))     # written while respond was down
        g = Follower(self.path, resume=pos)
        self.assertEqual(paths(g.items()), ["/p/4", "/p/5"])
        g.close()
        # A different file at the same path (rotated meanwhile) is not resumed into.
        os.remove(self.path)
        self.write(lines(50, 1))
        h = Follower(self.path, resume={"dev": -1, "ino": -1, "offset": 3})
        self.assertEqual(h.items(), [])
        h.close()

    def test_event_files_and_junk(self):
        ev = events.make("traps", "trap", "203.0.113.50", path="/.env")
        self.write(json.dumps(ev) + "\nnot json\n")
        f = Follower(self.path, kind=EVENT, from_start=True)
        got = f.items()
        self.assertEqual([(k, it["client"]) for k, it in got], [(EVENT, "203.0.113.50")])
        self.assertEqual(f.junk, 1)
        f.close()


class Streams(unittest.TestCase):
    def test_stdin_mixes_logs_and_events(self):
        ev = events.make("canary", "canary-http", "203.0.113.141", token="tqv4hm2xk7adb5f")
        s = StreamSource(io.StringIO(lines(0, 2) + json.dumps(ev) + "\n\ngarbage\n"))
        src = Sources(streams=[s], queue_size=100)
        src.start()
        got = []
        deadline = time.time() + 5
        while len(got) < 3 and time.time() < deadline:
            got += src.get_batch(10, 0.2)
        src.stop()
        self.assertEqual([k for k, _ in got], [LOG, LOG, EVENT])
        self.assertTrue(s.done)
        self.assertEqual(s.junk, 1)

    def test_bounded_queue_loses_nothing(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "a.log")
            with open(p, "w", encoding="utf-8") as f:
                f.write(lines(0, 3000))
            src = Sources([Follower(p, from_start=True)], queue_size=100, poll_interval=0.05)
            src.start()
            got = 0
            deadline = time.time() + 20
            while got < 3000 and time.time() < deadline:
                self.assertLessEqual(src.q.qsize(), 100)
                got += len(src.get_batch(50, 0.2))
            src.stop()
            self.assertEqual(got, 3000)
        finally:
            shutil.rmtree(d, ignore_errors=True)


STUB = os.path.join(HERE, "stubs", "stub.py").replace("\\", "/")
PY = sys.executable.replace("\\", "/")


def stub_cmd(tool):
    return '"%s" "%s" %s' % (PY, STUB, tool)


class Daemon(unittest.TestCase):
    def test_run_loop_applies_and_records(self):
        d = tempfile.mkdtemp()
        try:
            log = os.path.join(d, "access.log")
            evf = os.path.join(d, "traps.jsonl")
            stublog = os.path.join(d, "stub.log")
            os.environ["AW_STUB_LOG"] = stublog
            os.environ["AW_STUB_STATE"] = os.path.join(d, "nft.json")
            for p in (log, evf):
                open(p, "w").close()
            ini = ("[respond]\nmode = enforce\nstate = {db}\nstatus_interval = 1s\n"
                   "[sources]\naccess_logs = {log}\nevents = {ev}\npoll_interval = 0.05\n"
                   "[engine]\ncache_dir = {cache}\n"
                   "[backend:nftables]\ncommand = {nft}\n").format(
                db=os.path.join(d, "r.db").replace("\\", "/"), log=log.replace("\\", "/"),
                ev=evf.replace("\\", "/"), cache=os.path.join(helpers.ROOT, "examples", "range-cache").replace("\\", "/"),
                nft=stub_cmd("nft"))
            cfg = Config(text=ini)
            from agentwall.respond import sources as srcmod
            sources = srcmod.build(cfg)
            state = State(cfg.state)
            svc = Service(cfg, state=state, runner=bk.Runner(out=io.StringIO()), notifier=_Quiet())
            stop = threading.Event()
            th = threading.Thread(target=svc.run, args=(sources, stop), daemon=True)
            th.start()
            time.sleep(0.5)
            with open(evf, "a", encoding="utf-8") as f:
                for i in range(6):
                    f.write(json.dumps(events.make("traps", "trap", "203.0.113.50", path="/.p%d" % i,
                                                   t=time.time() + i * 0.002)) + "\n")
            deadline = time.time() + 15
            ban = None
            while time.time() < deadline:
                act = state.active()
                if act and act[0].backends.get("nftables", {}).get("status") == "applied":
                    ban = act[0]
                    break
                time.sleep(0.2)
            stop.set()
            th.join(10)
            self.assertIsNotNone(ban, "ban was not applied by the daemon")
            self.assertEqual(ban.target, "203.0.113.50")
            with open(stublog, encoding="utf-8") as f:
                calls = [json.loads(x) for x in f]
            scripts = "".join(c["stdin"] for c in calls if c["tool"] == "nft")
            self.assertIn("add chain inet agentwall_respond respond_input", scripts)
            self.assertIn("add element inet agentwall_respond respond_v4 { 203.0.113.50 timeout 3600s", scripts)
            st = state.get_meta("status")
            self.assertEqual(st["mode"], "enforce")
            self.assertIn(log.replace("\\", "/"), [s["name"] for s in st["sources"]])
            state.close()
        finally:
            os.environ.pop("AW_STUB_LOG", None)
            os.environ.pop("AW_STUB_STATE", None)
            shutil.rmtree(d, ignore_errors=True)


class _Quiet:
    def __call__(self, *a, **k):
        return True

    def tick(self, now=None):
        return False

    def close(self):
        pass


if __name__ == "__main__":
    unittest.main()
