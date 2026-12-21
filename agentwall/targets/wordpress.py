# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""JSON export for WordPress plugins (wp-probe-guard). Schema in docs/policy.md."""

import hashlib
import json
import os

from .. import __version__

SCHEMA = "agentwall-policy/1"


def export(ctx):
    pol = ctx.policy
    bots = []
    for s in ctx.traffic:
        good, other = (None, None) if s.is_library else ctx.classes(s)
        bots.append({
            "name": s.name, "operator": s.operator, "purpose": s.purpose, "ai": s.ai,
            "ua_regex": s.ua_regex,
            "class_verified": "%s|%s" % good if good else None,
            "class_other": "%s|%s" % other if other else "scraper-library|none",
            "ranges": [str(n) for n in ctx.bot_nets(s)] if good else [],
        })
    data = {
        "schema": SCHEMA,
        "generator": "agentwall %s" % __version__,
        "policy": {"file": os.path.basename(pol.path), "name": pol.name,
                   "sha256": hashlib.sha256(pol.text.replace("\r\n", "\n").encode("utf-8")).hexdigest()},
        "key_format": "flag|category|verification|bot|METHOD|request_target",
        "content": pol.content,
        "defaults": {"limit_above": pol.limit_above, "deny_above": pol.deny_above},
        "bots": bots,
        "flags": [{"network": str(n), "flag": f, "reason": r} for n, f, r in ctx.flags.entries],
        "entries": [r.as_dict() for r in pol.table],
    }
    return json.dumps(data, indent=2, sort_keys=False) + "\n"


def build(ctx):
    return {"wordpress/agentwall-policy.json": export(ctx)}
