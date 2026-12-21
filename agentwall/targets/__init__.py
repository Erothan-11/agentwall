# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Policy compilers. Each one returns {relative output path: file text}."""

from . import apache, cloudflare, nftables, nginx, robots, traefik, wordpress

TARGETS = {
    "robots": robots.build,
    "nginx": nginx.build,
    "apache": apache.build,
    "traefik": traefik.build,
    "nftables": nftables.build,
    "cloudflare": cloudflare.build,
    "wordpress": wordpress.build,
}


def build(ctx, targets):
    files = {}
    for t in targets:
        files.update(TARGETS[t](ctx))
    return files
