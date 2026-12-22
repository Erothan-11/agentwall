# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The decoy catalogue (signatures/decoys.ini): login panels and SSH client families."""

import configparser
import os
import re

from ..signatures import DATA_DIR

DEFAULT_CATALOGUE = os.path.join(DATA_DIR, "decoys.ini")
PANEL_KEYS = ("title", "heading", "fields", "paths", "foot", "fail", "color", "json")
CLIENT_KEYS = ("match", "kind", "note")
KINDS = ("interactive", "library", "scanner")


def load(path=None):
    path = path or DEFAULT_CATALOGUE
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str.lower
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    panels, clients = {}, []
    for sec in cp.sections():
        kind, _, name = sec.partition(":")
        s = cp[sec]
        if kind == "panel" and name:
            bad = [k for k in s if k not in PANEL_KEYS]
            if bad:
                raise ValueError("%s [%s]: unknown key %s" % (path, sec, ", ".join(bad)))
            fields = []
            for part in s.get("fields", "").split("|"):
                bits = [b.strip() for b in part.split(":")]
                if len(bits) != 3 or bits[2] not in ("text", "password") or not re.match(r"^[A-Za-z_][\w\[\]-]*$", bits[0]):
                    raise ValueError("%s [%s]: fields must be name:Label:text|password" % (path, sec))
                fields.append(tuple(bits))
            color = s.get("color", "#335061").strip()
            if not re.match(r"^#[0-9a-fA-F]{3,6}$", color):
                raise ValueError("%s [%s]: color must be #rgb or #rrggbb" % (path, sec))
            paths = s.get("paths", "").split()
            if any(not p.startswith("/") for p in paths):
                raise ValueError("%s [%s]: paths must start with /" % (path, sec))
            panels[name] = {"title": s.get("title", name), "heading": s.get("heading", name), "fields": fields,
                            "paths": tuple(paths), "foot": s.get("foot", ""),
                            "fail": s.get("fail", "Invalid username or password"), "color": color,
                            "json": s.getboolean("json", False)}
        elif kind == "ssh-client" and name:
            bad = [k for k in s if k not in CLIENT_KEYS]
            if bad or s.get("kind", "") not in KINDS:
                raise ValueError("%s [%s]: needs match, kind (%s) and note" % (path, sec, ", ".join(KINDS)))
            clients.append((name, s["kind"], re.compile(s["match"]), s.get("note", "")))
        else:
            raise ValueError("%s: unknown section [%s]" % (path, sec))
    if not panels:
        raise ValueError("%s: no [panel:] section" % path)
    return {"panels": panels, "ssh_clients": clients}


def ssh_family(catalogue, version):
    for name, kind, rx, note in catalogue["ssh_clients"]:
        if rx.search(version or ""):
            return {"family": name, "kind": kind, "note": note}
    return None
