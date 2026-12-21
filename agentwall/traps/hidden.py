# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Hidden links into the trap prefix, and the robots.txt lines that go with them.

The link is placed on real pages (a theme footer, for example). It is
hidden from sight (moved off screen), from screen readers (aria-hidden)
and from keyboard focus (tabindex=-1), and robots.txt disallows the target
so crawlers that honour robots.txt never follow it. A client that does was
reading raw HTML and ignoring robots.txt. See docs/traps.md for the
accessibility trade-offs.
"""

import html

STYLE = "position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden"


def snippet(prefix, text="Archive", path=""):
    href = prefix.rstrip("/") + "/" + path.lstrip("/")
    return ('<a href="%s" rel="nofollow" tabindex="-1" aria-hidden="true" style="%s">%s</a>'
            % (html.escape(href), STYLE, html.escape(text)))


def robots_lines(prefix):
    """Disallow lines for every robots.txt group (a specific group replaces '*')."""
    return ["Disallow: %s/" % prefix.rstrip("/")]
