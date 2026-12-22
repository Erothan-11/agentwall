# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall untrusted' subcommands: scan, strip, wrap, instructions."""

import io
import json
import sys

from . import spotlight as markmod
from . import content as scanmod
from . import prepare

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
MAX_INPUT = 32 * 1024 * 1024


def add_parser(sub):
    p = sub.add_parser("untrusted", help="find hidden instructions in untrusted content, strip and mark it for a model",
                       description="Scan web pages, files and tool results for hidden text, invisible Unicode, "
                                   "exfiltration images and injection patterns; remove what can be removed; wrap "
                                   "the rest with spotlighting markers and a provenance header. Reads files or "
                                   "stdin, sends nothing anywhere.")
    ps = p.add_subparsers(dest="untrusted_command", metavar="SUBCOMMAND")

    s = ps.add_parser("scan", help="report findings with offsets")
    s.add_argument("files", nargs="*", metavar="FILE", help="files, '-' or nothing for stdin")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", default="high", choices=("high", "medium", "low", "none"),
                   help="exit 1 when a finding is at this level or above (default: high)")

    st = ps.add_parser("strip", help="remove hidden text, invisible characters, exfiltration images, data: URIs")
    st.add_argument("file", nargs="?", default="-", metavar="FILE")
    st.add_argument("-o", "--output", metavar="FILE")
    st.add_argument("--json", action="store_true", help="the clean text and the findings as one JSON object")
    st.add_argument("--keep", default="", metavar="LIST",
                    help="actions to skip, from: %s" % ", ".join(scanmod.REMOVABLE))
    st.add_argument("--all-images", action="store_true", help="remove every external image, not only exfil ones")

    w = ps.add_parser("wrap", help="mark the content for a model (spotlighting) with a provenance header")
    w.add_argument("file", nargs="?", default="-", metavar="FILE")
    w.add_argument("--source", default="", help="URL, path or other origin (default: the file name)")
    w.add_argument("--tool", default="", help="tool that produced the content")
    w.add_argument("--mode", default="delimit", choices=markmod.MODES)
    w.add_argument("--marker", help="datamark character (default: one drawn at random)")
    w.add_argument("--sanitize", action="store_true", help="strip first (like 'strip'), note findings in the header")
    w.add_argument("--no-notice", action="store_true", help="no one-line notice before the block")
    w.add_argument("-o", "--output", metavar="FILE")
    w.add_argument("--json", action="store_true", help="text, id, marker, digest and the system prompt text")

    i = ps.add_parser("instructions", help="print the system prompt text that explains the marking")
    i.add_argument("--mode", default="delimit", choices=markmod.MODES)
    i.add_argument("--marker")
    return p


def _read(path):
    if path in ("-", None):
        data = sys.stdin.buffer.read(MAX_INPUT + 1) if hasattr(sys.stdin, "buffer") else \
            sys.stdin.read(MAX_INPUT + 1).encode("utf-8")
    else:
        with open(path, "rb") as f:
            data = f.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError("%s: larger than %d bytes" % (path, MAX_INPUT))
    return data.decode("utf-8-sig", "replace")


def _out(path):
    """The output stream: the file, or stdout as UTF-8 with no newline translation.

    The text is written as it is, so that the sha256 in a wrap header matches
    the bytes written: a text-mode stdout on Windows would turn CRLF into
    CR CR LF and replace characters outside the console code page with '?'.
    """
    if path:
        return io.open(path, "w", encoding="utf-8", newline="")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is None:
        return sys.stdout
    sys.stdout.flush()
    return io.TextIOWrapper(buf, encoding="utf-8", newline="", write_through=True)


def _done(out, path):
    if path:
        out.close()
    elif out is not sys.stdout:
        out.flush()
        out.detach()        # leave sys.stdout's buffer open


def _row(f):
    return "  %-6s %-22s %7d-%-7d %s\n      %s\n" % (f["level"], f["check"], f["start"], f["end"], f["detail"],
                                                   f["excerpt"])


def cmd_scan(args):
    files = args.files or ["-"]
    rank = {"high": 0, "medium": 1, "low": 2}
    report, alert = [], False
    for path in files:
        fs = scanmod.scan(_read(path))
        report.append({"file": path, "findings": fs, "worst": scanmod.worst(fs)})
        if args.fail_on != "none" and any(rank[f["level"]] <= rank[args.fail_on] for f in fs):
            alert = True
    if args.json:
        json.dump(report if len(report) > 1 else report[0], sys.stdout, indent=2, ensure_ascii=True)
        sys.stdout.write("\n")
    else:
        for r in report:
            sys.stdout.write("%s: %d finding(s)%s\n" % (r["file"], len(r["findings"]),
                                                       ", worst %s" % r["worst"] if r["worst"] else ""))
            for f in r["findings"]:
                sys.stdout.write(_row(f))
    return EXIT_ALERT if alert else EXIT_OK


def cmd_strip(args):
    keep = set(x for x in args.keep.replace(",", " ").split() if x)
    bad = keep - set(scanmod.REMOVABLE)
    if bad:
        raise ValueError("--keep: unknown %s" % ", ".join(sorted(bad)))
    text = _read(args.file)
    clean, fs = scanmod.sanitize(text, remove=[a for a in scanmod.REMOVABLE if a not in keep],
                                 images="all" if args.all_images else "exfil")
    out = _out(args.output)
    try:
        if args.json:
            json.dump({"text": clean, "findings": fs}, out, indent=2, ensure_ascii=True)
            out.write("\n")
        else:
            out.write(clean)
    finally:
        _done(out, args.output)
    removed = sum(1 for f in fs if f["evidence"].get("removed"))
    if not args.json:
        sys.stderr.write("agentwall untrusted: %d finding(s), %d removed%s\n" % (
            len(fs), removed, ", worst %s" % scanmod.worst(fs) if fs else ""))
    return EXIT_OK


def cmd_wrap(args):
    text = _read(args.file)
    source = args.source or ("" if args.file in ("-", None) else args.file)
    if args.sanitize:
        marked, fs = prepare(text, source, args.tool, args.mode, clean=True, marker=args.marker,
                             notice=not args.no_notice)
        info = {"text": marked, "findings": fs}
        info.update(_ids(marked))
    else:
        info = markmod.mark_info(text, source, args.mode, args.tool, marker=args.marker, notice=not args.no_notice)
        info["findings"] = []
    out = _out(args.output)
    try:
        if args.json:
            info["instructions"] = markmod.instructions(args.mode, info.get("marker"))
            json.dump(info, out, indent=2, ensure_ascii=True)
            out.write("\n")
        else:
            out.write(info["text"] + "\n")
    finally:
        _done(out, args.output)
    return EXIT_OK


def _ids(marked):
    """id and marker read back from a header we wrote."""
    import re
    m = re.search(r"%s id=([0-9a-f]{32})" % re.escape(markmod.BEGIN), marked)
    mk = re.search(r'marker="(.)"', marked)
    return {"id": m.group(1) if m else "", "marker": mk.group(1) if mk else None}


def cmd_instructions(args):
    sys.stdout.write(markmod.instructions(args.mode, args.marker) + "\n")
    return EXIT_OK


def run(args, parser):
    cmd = getattr(args, "untrusted_command", None)
    if cmd == "scan":
        return cmd_scan(args)
    if cmd == "strip":
        return cmd_strip(args)
    if cmd == "wrap":
        return cmd_wrap(args)
    if cmd == "instructions":
        return cmd_instructions(args)
    parser.print_help()
    return EXIT_ERROR
