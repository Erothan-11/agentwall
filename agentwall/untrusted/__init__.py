# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""untrusted: mark and sanitise untrusted content before a model reads it (docs/untrusted.md).

Library API, for the guardrails proxy (tool results) and in-house agents:

    mark(text, source="", mode="delimit", tool="", when=None, marker=None) -> str
    scan(text) -> [finding]
    sanitize(text, remove=REMOVABLE, images="exfil") -> (text, [finding])
    prepare(text, source="", tool="", mode="delimit", clean=True) -> (marked text, [finding])
    instructions(mode="delimit", marker=None) -> str   (for the system prompt)

All of them are pure functions: no network, no files, no state.
"""

from .spotlight import MODES, instructions, mark, mark_info  # noqa: F401
from .content import REMOVABLE, sanitize, scan, worst  # noqa: F401


def prepare(text, source="", tool="", mode="delimit", clean=True, when=None, marker=None, remove=REMOVABLE,
            notice=True):
    """Sanitise (unless clean=False), then mark. Returns (marked text, findings on the original text).

    The header of the marked block says how many findings there were and
    the worst level, so the model and a reviewer both see that the content
    was suspicious.
    """
    findings = []
    body = text
    if clean:
        body, findings = sanitize(text, remove=remove)
    else:
        findings = scan(text)
    extra = {}
    if findings:
        extra["findings"] = len(findings)
        extra["worst"] = worst(findings)
        removed = sum(1 for f in findings if f["evidence"].get("removed"))
        if removed:
            extra["removed"] = removed
    if body != text:
        import hashlib
        extra["original_sha256"] = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    info = mark_info(body, source, mode, tool, when, marker, notice=notice, extra=extra)
    return info["text"], findings
