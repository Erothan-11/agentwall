# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""egress: allowlist proxy, URL checks and firewall rules for AI agents (docs/egress.md).

For other code: policy.load(), Policy.decide(), Policy.check_addresses(),
policy.check_url() and proxy.EgressProxy.
"""

from .policy import Decision, Policy, check_url, load  # noqa: F401
