# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What the policy compilers need to know about the trap server ('policy build --traps')."""

import os

from ..dconfig import Config
from . import catalogue
from .server import DEFAULT_PREFIX
from .sinkhole import Sinkhole


class TrapRouting:
    def __init__(self, prefix, upstream, patterns, cookie_name="aw_pass", label="traps.ini", sinkhole=None):
        self.prefix = "/" + prefix.strip("/")
        self.sinkhole = sinkhole if sinkhole is not None else Sinkhole(enabled=False)
        self.upstream = upstream          # "127.0.0.1:8085" or "[::1]:8085"
        self.patterns = patterns          # catalogue path patterns
        self.cookie_name = cookie_name
        self.label = label

    @classmethod
    def from_config(cls, path):
        cfg = Config(path)
        host, port = cfg.listen("traps", 8085)
        upstream = ("[%s]:%d" % (host, port)) if ":" in host else ("%s:%d" % (host, port))
        if host in ("0.0.0.0", "::"):
            upstream = "127.0.0.1:%d" % port
        cat = catalogue.load(cfg.path_value("traps", "catalogue", catalogue.DEFAULT_CATALOGUE),
                             cfg.list("traps", "families") or None)
        prefix = cfg.get("traps", "prefix", DEFAULT_PREFIX).strip("/") or DEFAULT_PREFIX.strip("/")
        return cls(prefix, upstream, cat.patterns(), cfg.get("challenge", "cookie_name", "aw_pass"),
                   os.path.basename(path), Sinkhole.from_config(cfg))

    @property
    def url(self):
        return "http://" + self.upstream

    def regex(self):
        """One anchored regex (PCRE and Python) over the decoded path for every trap and sinkhole pattern."""
        rx = "^(?:%s)$" % "|".join(catalogue.pattern_regex(p) for p in self.patterns)
        sink = self.sinkhole.regex()
        return "%s|%s" % (rx, sink) if sink else rx

    def prefix_regex(self):
        from ..policy import escape
        return "^%s/" % escape(self.prefix)
