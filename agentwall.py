#!/usr/bin/env python3
# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Entry script: python3 agentwall.py detect /var/log/nginx/access.log"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agentwall.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
