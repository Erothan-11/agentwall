# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-in for nft, ipset, iptables, fail2ban-client, nginx, wp and docker.

Usage: python stub.py TOOL ARGS...   (the tests put this in the backend's
'command' option). Every call is appended as one JSON line to $AW_STUB_LOG
with the argv and stdin. nft keeps set elements in $AW_STUB_STATE and
answers 'nft -j list set' from it, and fails on deleting a missing element
like the real one does. $AW_STUB_FAIL=TOOL makes that tool exit 1;
$AW_STUB_SLEEP=TOOL:SECONDS makes it hang.
"""

import json
import os
import re
import sys
import time


def log(tool, argv, stdin):
    path = os.environ.get("AW_STUB_LOG")
    if not path:
        return
    # Backends run in parallel: a lock file keeps lines from interleaving.
    lock = path + ".lock"
    deadline = time.time() + 10
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except OSError:
            if time.time() > deadline:
                fd = None
                break
            time.sleep(0.01)
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"tool": tool, "argv": argv, "stdin": stdin}) + "\n")
    finally:
        if fd is not None:
            os.close(fd)
            os.remove(lock)


def load_state():
    p = os.environ.get("AW_STUB_STATE")
    if not p or not os.path.exists(p):
        return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def save_state(st):
    p = os.environ.get("AW_STUB_STATE")
    if p:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(st, f)


ELEM_RE = re.compile(r"^(add|delete) element (\S+) (\S+) (\S+) \{ (.*) \}$")


def nft(argv, stdin):
    st = load_state()
    if argv[:2] == ["-f", "-"]:
        sets = st.setdefault("sets", {})
        for line in stdin.splitlines():
            m = ELEM_RE.match(line.strip())
            if m:
                verb, _fam, _table, name = m.group(1), m.group(2), m.group(3), m.group(4)
                if name not in sets:
                    sys.stderr.write("Error: Could not process rule: No such file or directory\n")
                    return 1
                for e in [x.strip() for x in m.group(5).split(",")]:
                    target = e.split()[0]
                    if verb == "add":
                        sets[name][target] = e
                    elif target not in sets[name]:
                        sys.stderr.write("Error: Could not process rule: No such file or directory\n")
                        return 1
                    else:
                        del sets[name][target]
            m2 = re.match(r"^add set \S+ \S+ (\S+) ", line.strip())
            if m2:
                sets.setdefault(m2.group(1), {})
        save_state(st)
        return 0
    if argv[:3] == ["-j", "list", "set"]:
        name = argv[5]
        sets = st.get("sets", {})
        if name not in sets:
            sys.stderr.write("Error: No such file or directory\n")
            return 1
        elems = []
        for t in sets[name]:
            if "/" in t:
                a, n = t.split("/")
                elems.append({"elem": {"val": {"prefix": {"addr": a, "len": int(n)}}, "timeout": 3600}})
            else:
                elems.append({"elem": {"val": t, "timeout": 3600}})
        sys.stdout.write(json.dumps({"nftables": [{"metainfo": {}}, {"set": {"name": name, "elem": elems}}]}))
        return 0
    return 0


def main():
    tool, argv = sys.argv[1], sys.argv[2:]
    stdin = "" if sys.stdin.isatty() else sys.stdin.read()
    log(tool, argv, stdin)
    sl = os.environ.get("AW_STUB_SLEEP", "")
    if sl.startswith(tool + ":"):
        time.sleep(float(sl.split(":", 1)[1]))
    if os.environ.get("AW_STUB_FAIL") == tool:
        sys.stderr.write("%s: simulated failure\n" % tool)
        return 1
    if tool == "nft":
        return nft(argv, stdin)
    if tool == "fail2ban-client" and argv[:1] == ["status"]:
        sys.stdout.write("Status for the jail: agentwall\n`- Actions\n   `- Banned IP list:\t203.0.113.9\n")
    if tool in ("wp", "docker") and "status" in argv:
        sys.stdout.write(json.dumps([{"ip": "203.0.113.9", "reason": "manual", "expires": "x"}]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
