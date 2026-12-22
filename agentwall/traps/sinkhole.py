# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bait paths answered by the trap server instead of the application.

A secret hunter asks for hundreds of paths that do not exist (/.env.local,
/backup.sql, /wp-config.php.bak ...). Each one that reaches WordPress boots
PHP and the database just to answer 404, and a few thousand of them in a
minute are enough to run a small server out of memory. The decoy catalogue
covers the paths worth answering with a decoy; the sinkhole covers the rest:
the proxy sends them to the trap server, which answers a plain 404 at almost
no cost and records a 'trap' event (trap = sinkhole), so respond sees the
client like any other trap hit.

Only paths that never exist on a site belong here. The bait list of the
behaviour config is wider on purpose (xmlrpc.php, wp-json/wp/v2/users): those
are real endpoints, scored as bait, never sinkholed.

The patterns are regular expressions over the decoded path, written in the
subset that Python, PCRE (nginx, Apache) and Go RE2 (Traefik v3) share: no
lookaround, no backreferences, no backticks.
"""

import re

DEFAULT_PATTERNS = (
    r"^/\.(env|git|svn|hg|bzr|aws|ssh|docker|npmrc|pypirc|netrc|htpasswd|DS_Store|vscode|idea)([./_~-].*)?$",
    r"^/wp-config\.php.+$",
    r"^/[^?]*\.(sql|sql\.gz|sql\.zip|bak|backup|old|orig|save|swp|swo)$",
    r"^/(backup|backups|db|dump|database|site|www|wwwroot|htdocs)\.(zip|rar|7z|tar|tar\.gz|tgz|gz)$",
    r"^/(phpinfo|php_info|info|i)\.php$",
    r"^/vendor/phpunit/.*$",
    r"^/actuator(/.*)?$",
    r"^/server-status/?$",
    r"^/(credentials|secrets)\.(json|ya?ml|txt)$",
)

_UNSAFE = re.compile(r"\(\?[=!<]|\\[1-9]|`")


class Sinkhole:
    def __init__(self, patterns=DEFAULT_PATTERNS, enabled=True):
        self.enabled = enabled
        self.patterns = list(patterns) if enabled else []
        for p in self.patterns:
            if not p.startswith("^") or not p.endswith("$"):
                raise ValueError("[sinkhole] pattern must be anchored with ^ and $: %r" % p)
            if _UNSAFE.search(p):
                raise ValueError("[sinkhole] pattern uses lookaround, a backreference or a backtick, "
                                 "which the proxies do not all support: %r" % p)
            try:
                re.compile(p)
            except re.error as e:
                raise ValueError("[sinkhole] bad pattern %r: %s" % (p, e))
        self._rx = re.compile("|".join("(?:%s)" % p for p in self.patterns)) if self.patterns else None

    @classmethod
    def from_config(cls, cfg):
        enabled = cfg.bool("sinkhole", "enabled", True)
        patterns = cfg.list_lines("sinkhole", "patterns") or list(DEFAULT_PATTERNS)
        patterns += cfg.list_lines("sinkhole", "extra")
        return cls(patterns, enabled)

    def match(self, path):
        return bool(self._rx is not None and self._rx.match(path))

    def regex(self):
        """One regex over the decoded path for every pattern, or '' when disabled."""
        return "|".join("(?:%s)" % p for p in self.patterns)
