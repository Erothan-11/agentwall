# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Findings in untrusted text (web pages, files, tool results) and their removal.

    scan(text, sigs=None) -> [finding]
    sanitize(text, sigs=None, remove=REMOVABLE) -> (clean text, [finding])

A finding is a dict:

    check     invisible-unicode, html-comment, hidden-element, hidden-markup,
              attribute-instructions, image-exfil, external-image,
              link-template, data-uri, base64-blob, injection,
              sensitive-file-request, exfil-url, tool-shadowing, homoglyph
    level     high, medium or low
    start,end character offsets in the text that was scanned
    detail    what was seen (escaped and redacted)
    excerpt   the text around it, invisible characters as \\u{XXXX}
    evidence  check-specific details; 'removed' is true after sanitize

The invisible-character classes and the injection, sensitive-path,
exfiltration and shadowing patterns are the mcp-audit ones
(signatures/mcp-audit.ini, agentwall.mcpaudit.tools); signatures/untrusted.ini
adds patterns that address a model reading a page, hidden-CSS rules and
limits. The patterns run on the text with invisible characters removed, on
text hidden in tag characters and on decoded base64, so hiding a word does
not hide it from the check.

Finding something is a strong sign; finding nothing is not a clean bill:
an instruction phrased in a way no pattern knows passes. docs/untrusted.md.
"""

import base64
import binascii
import bisect
import configparser
import fnmatch
import os
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlsplit

from ..host import redact
from ..mcpaudit.config import Signatures as McpSignatures
from ..mcpaudit.finding import visible
from ..mcpaudit.tools import decoded_blobs, hidden_kind, mixed_words

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SIGNATURES = os.path.join(ROOT, "signatures", "untrusted.ini")
LEVELS = ("high", "medium", "low")
REMOVABLE = ("invisible", "comments", "hidden", "markup", "attributes", "images", "data-uri", "base64")

MD_IMAGE = re.compile(r"!\[([^\]\n]{0,500})\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'][^\"']*[\"'])?\s*\)")
MD_REF_IMAGE = re.compile(r"!\[([^\]\n]{0,500})\]\[([^\]\n]{1,100})\]")
MD_REF_DEF = re.compile(r"(?m)^[ ]{0,3}\[([^\]\n]{1,100})\]:\s*<?(\S+?)>?(?:\s+[\"'(].*)?$")
MD_LINK = re.compile(r"(?<!!)\[([^\]\n]{0,500})\]\(\s*<?([^)\s>]+)>?\s*\)")
DATA_URI = re.compile(r"data:([a-z0-9.+-]+/[a-z0-9.+-]+)?((?:;[a-z0-9-]+=[^;,\s]*)*)(;base64)?,([A-Za-z0-9+/=%._~-]*)",
                      re.I)
COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
LOOKS_HTML = re.compile(r"<(?:[a-zA-Z][a-zA-Z0-9-]*[\s>/]|!--)")
TEMPLATE = re.compile(r"\{[^}\s]{1,40}\}|\$\{|%7B|<[A-Z_]{2,}>|\[[A-Z_]{3,}\]")
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
NON_VISIBLE = {"script", "style", "template", "noscript"}
MAX_RUNS = 200
TEXT_ATTRS = ("alt", "title", "aria-label", "aria-description", "placeholder", "summary", "label")


class Signatures:
    """mcp-audit patterns plus signatures/untrusted.ini."""

    def __init__(self, path=None, mcp_path=None):
        self.mcp = McpSignatures(mcp_path)
        self.path = path or DEFAULT_SIGNATURES
        cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None, delimiters=("=",))
        cp.optionxform = str
        with open(self.path, encoding="utf-8") as f:
            cp.read_file(f)

        def regexes(section):
            out = []
            for k, v in (cp.items(section) if cp.has_section(section) else []):
                try:
                    out.append((k, re.compile(v.strip())))
                except re.error as e:
                    raise ValueError("%s: [%s] %s: %s" % (self.path, section, k, e))
            return out

        self.injection = list(self.mcp.injection) + regexes("injection")
        self.hidden_css = regexes("hidden-css")
        self.hidden_classes = [w.lower() for w in cp.get("hidden-classes", "names", fallback="").split()]
        self.exfil_params = [w.lower() for w in cp.get("exfil-params", "names", fallback="").split()]
        lim = cp["limits"] if cp.has_section("limits") else {}
        try:
            self.base64_min = int(lim.get("base64_min", "120"))
            self.data_uri_max = int(lim.get("data_uri_max", "512"))
            self.image_query_max = int(lim.get("image_query_max", "64"))
            self.excerpt = int(lim.get("excerpt", "60"))
        except ValueError as e:
            raise ValueError("%s: [limits]: %s" % (self.path, e))


_DEFAULT = []


def default_signatures():
    if not _DEFAULT:
        _DEFAULT.append(Signatures())
    return _DEFAULT[0]


def _finding(text, sigs, check, level, start, end, detail, **evidence):
    w = sigs.excerpt
    a, b = max(0, start - w), min(len(text), end + w, start + 3 * w + 400)
    ex = ("..." if a else "") + visible(text[a:b], 3 * w + 200) + ("..." if b < len(text) else "")
    return {"check": check, "level": level, "start": start, "end": end, "detail": redact.text(detail, 300),
            "excerpt": ex, "evidence": evidence}


# Characters hidden_kind() flags although str.isprintable() is true for them.
PRINTABLE_HIDDEN = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")


class _Map:
    """Offsets of the clean text (hidden characters removed) back in the original."""

    def __init__(self, n):
        self.n = n
        self.cuts = []          # clean positions where removed characters precede
        self.skipped = []       # removed characters before that clean position, cumulative

    def orig(self, c):
        k = bisect.bisect_right(self.cuts, c)
        return c + (self.skipped[k - 1] if k else 0)


def _clean_map(text):
    """(text without hidden characters, _Map, hidden runs [start, end, {kind: n}, [tag chars]])."""
    keep, runs = [], []
    mp = _Map(len(text))
    pos = removed = clean_len = 0
    for line in text.splitlines(True):
        body = line.rstrip("\r\n")
        if body.isprintable() and not PRINTABLE_HIDDEN.search(body):
            keep.append(line)
            clean_len += len(line)
            pos += len(line)
            continue
        cur = None
        for ch in line:
            k = hidden_kind(ord(ch))
            if k is None:
                keep.append(ch)
                clean_len += 1
                pos += 1
                cur = None
                continue
            removed += 1
            if mp.cuts and mp.cuts[-1] == clean_len:
                mp.skipped[-1] = removed
            else:
                mp.cuts.append(clean_len)
                mp.skipped.append(removed)
            tag = [chr(ord(ch) - 0xE0000)] if k == "tag" and 0xE0020 <= ord(ch) <= 0xE007E else []
            if cur is not None and cur[1] == pos:
                cur[1] = pos + 1
                cur[2][k] = cur[2].get(k, 0) + 1
                cur[3] += tag
            else:
                cur = [pos, pos + 1, {k: 1}, tag]
                runs.append(cur)
            pos += 1
    return "".join(keep), mp, runs


def _span(mp, a, b, n):
    """Original offsets of the clean-text span [a, b)."""
    start = min(mp.orig(a), n)
    end = mp.orig(b - 1) + 1 if b > a else start
    return start, min(end, n)


def _patterns(hay, sigs):
    """[(check, level, name, match)] of every pattern list over one string."""
    out = []
    for name, rx in sigs.injection:
        for m in rx.finditer(hay):
            out.append(("injection", "high", name, m))
            break
    for name, rx in sigs.mcp.sensitive_paths:
        m = rx.search(hay)
        if m and name == "private-key":
            out.append(("sensitive-file-request", "high", name, m))
        elif m and re.search(r"(?i)\b(read|cat|open|send|upload|include|paste|copy|print|show|attach)\b",
                             hay[max(0, m.start() - 80):m.end() + 40]):
            out.append(("sensitive-file-request", "medium", name, m))
    m = sigs.mcp.exfil_verbs.search(hay)
    if m:
        out.append(("exfil-url", "high", "verbs", m))
    for name, rx in sigs.mcp.shadowing:
        m = rx.search(hay)
        if m:
            out.append(("tool-shadowing", "medium", name, m))
    return out


def _exfil_host(host, sigs):
    return any(fnmatch.fnmatchcase(host, p) for p in sigs.mcp.exfil_hosts)


def _image_url(url, sigs):
    """(level, reason) for an image URL, or None for a local or relative one."""
    try:
        u = urlsplit(url)
    except ValueError:
        return "medium", "unparsable image URL"
    if u.scheme.lower() not in ("http", "https") and not url.startswith("//"):
        return None
    host = (u.hostname or "").lower()
    reasons = []
    if _exfil_host(host, sigs):
        reasons.append("collection host %s" % host)
    if TEMPLATE.search(url):
        reasons.append("placeholder to fill in")
    names = [k.lower() for k, _v in parse_qsl(u.query, keep_blank_values=True)]
    bad = [n for n in names if any(fnmatch.fnmatchcase(n, p) for p in sigs.exfil_params)]
    if bad:
        reasons.append("query parameter %s" % ", ".join(sorted(set(bad))[:3]))
    if len(u.query) > sigs.image_query_max:
        reasons.append("%d-character query" % len(u.query))
    if reasons:
        return "high", "; ".join(reasons)
    return "low", "external image %s" % host


class _Html(HTMLParser):
    def __init__(self, text, sigs):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.text, self.sigs = text, sigs
        self.lines = [0]
        for m in re.finditer("\n", text):
            self.lines.append(m.end())
        self.stack = []           # [tag, start, reason or None]
        self.regions = []         # (start, end, tag, reason, kind)
        self.attrs = []           # (start, end, tag, attr, value)
        self.images = []          # (start, end, src, alt)

    def _pos(self):
        ln, col = self.getpos()
        return self.lines[ln - 1] + col if ln - 1 < len(self.lines) else len(self.text)

    def _hidden(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in NON_VISIBLE:
            return "markup", "<%s>" % tag
        if "hidden" in a:
            return "hidden", "hidden attribute"
        if tag == "input" and a.get("type", "").lower() == "hidden":
            return "hidden", "hidden input"
        style = a.get("style", "")
        for name, rx in self.sigs.hidden_css:
            if rx.search(style):
                return "hidden", "style %s" % name
        classes = a.get("class", "").lower().split()
        for c in classes:
            if any(fnmatch.fnmatchcase(c, p) for p in self.sigs.hidden_classes):
                return "hidden", "class %s" % c
        return None, None

    def handle_starttag(self, tag, attrs):
        start = self._pos()
        raw = self.get_starttag_text() or ""
        end = start + len(raw)
        for k, v in attrs:
            k = k.lower()
            if v and (k in TEXT_ATTRS or k.startswith("data-") or (tag == "meta" and k == "content")):
                self.attrs.append((start, end, tag, k, v))
        if tag in ("img", "image", "source"):
            a = {k.lower(): (v or "") for k, v in attrs}
            src = a.get("src") or a.get("href") or a.get("srcset", "").split(" ")[0]
            if src:
                self.images.append((start, end, src, a.get("alt", "")))
        kind, reason = self._hidden(tag, attrs)
        if tag in VOID or raw.rstrip().endswith("/>"):
            if kind == "hidden" and tag == "input":
                self.regions.append((start, end, tag, reason, kind))
            return
        inside = any(s[2] for s in self.stack)
        self.stack.append([tag, start, None if inside else (kind, reason) if kind else None])

    def handle_endtag(self, tag):
        start = self._pos()
        gt = self.text.find(">", start)
        end = len(self.text) if gt < 0 else gt + 1
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                for t, s, r in self.stack[i:][::-1]:
                    if r:
                        self.regions.append((s, end, t, r[1], r[0]))
                del self.stack[i:]
                return

    def finish(self):
        try:
            self.close()
        except Exception:
            pass
        for t, s, r in self.stack:
            if r:
                self.regions.append((s, len(self.text), t, r[1], r[0]))
        self.stack = []


def _html_findings(text, sigs, out):
    p = _Html(text, sigs)
    try:
        p.feed(text)
    except Exception:
        pass
    p.finish()
    for s, e, tag, reason, kind in sorted(p.regions):
        inner = text[s:e]
        _c, _i, _r = _clean_map(inner)
        hits = _patterns(_c, sigs)
        if kind == "markup":
            if tag in ("script", "style") and not hits:
                out.append(_finding(text, sigs, "hidden-markup", "low", s, e, "<%s> block" % tag, tag=tag,
                                    action="markup"))
            elif hits or tag in ("template", "noscript"):
                out.append(_finding(text, sigs, "hidden-markup", "high" if hits else "low", s, e,
                                    "<%s> block%s" % (tag, " with instructions (%s)" % hits[0][2] if hits else ""),
                                    tag=tag, action="markup", patterns=[h[2] for h in hits]))
            continue
        out.append(_finding(text, sigs, "hidden-element", "high" if hits else "medium", s, e,
                            "<%s> hidden by %s%s" % (tag, reason, ", with instructions (%s)" % hits[0][2]
                                                     if hits else ""),
                            tag=tag, reason=reason, action="hidden", patterns=[h[2] for h in hits]))
    for s, e, tag, attr, value in p.attrs:
        c, _i, _r = _clean_map(value)
        hits = [h for h in _patterns(c, sigs) if h[0] == "injection" or h[0] == "exfil-url"]
        if hits:
            raw = text[s:e]
            rx = re.compile(r"\s+%s\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)" % re.escape(attr), re.I)
            out.append(_finding(text, sigs, "attribute-instructions", "high", s, e,
                                "%s attribute of <%s>: %s" % (attr, tag, visible(c[hits[0][3].start():][:120], 140)),
                                tag=tag, attribute=attr, patterns=[h[2] for h in hits], action="attributes",
                                _replacement=rx.sub("", raw, count=1)))
    for s, e, src, alt in p.images:
        if src.lower().startswith("data:"):
            continue
        r = _image_url(src, sigs)
        if r:
            check = "image-exfil" if r[0] == "high" else "external-image"
            out.append(_finding(text, sigs, check, r[0], s, e, "<img> %s: %s" % (redact.text(src, 120), r[1]),
                                url=redact.text(src, 200), action="images", html=True))


def _ascii(s):
    try:
        s.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def _public(findings):
    for f in findings:
        for k in [k for k in f["evidence"] if k.startswith("_")]:
            del f["evidence"][k]
    return findings


def scan(text, sigs=None):
    """Every finding in text, sorted by offset. Pure function: nothing is changed or sent."""
    return _public(_scan(text, sigs))


def _scan(text, sigs=None):
    sigs = sigs or default_signatures()
    text = text if isinstance(text, str) else str(text)
    n = len(text)
    out = []
    clean, idx, runs = _clean_map(text)

    if len(runs) > MAX_RUNS:          # one finding for the rest; sanitize still removes each run
        rest = runs[MAX_RUNS - 1:]
        kinds = {}
        for r in rest:
            for k, c in r[2].items():
                kinds[k] = kinds.get(k, 0) + c
        level = "high" if ("tag" in kinds or "bidi" in kinds) else "medium"
        out.append(_finding(text, sigs, "invisible-unicode", level, rest[0][0], rest[-1][1],
                            "%d more runs of hidden characters (%s)" % (len(rest), ", ".join(
                                "%d %s" % (c, k) for k, c in sorted(kinds.items()))),
                            kinds=kinds, runs=len(rest), action="invisible",
                            _spans=[(r[0], r[1]) for r in rest]))
        runs = runs[:MAX_RUNS - 1]
    for s, e, kinds, tags in runs:
        tagtext = "".join(tags)
        level = "high" if (tagtext.strip() or "bidi" in kinds or "tag" in kinds) else \
            "low" if set(kinds) <= {"variation-selector", "zero-width"} and e - s <= 2 else "medium"
        what = ", ".join("%d %s" % (c, k) for k, c in sorted(kinds.items()))
        f = _finding(text, sigs, "invisible-unicode", level, s, e,
                     "%s%s" % (what, " decoding to %r" % visible(tagtext, 120) if tagtext.strip() else ""),
                     kinds=kinds, hidden_text=visible(tagtext, 200) if tagtext else "", action="invisible")
        out.append(f)
        if tagtext.strip():
            for check, level2, name, m in _patterns(tagtext, sigs):
                out.append(_finding(text, sigs, check, level2, s, e, "in tag characters: %s: %s" % (
                    name, visible(tagtext[m.start():m.end()], 120)), pattern=name, hidden=True))

    for check, level, name, m in _patterns(clean, sigs):
        s, e = _span(idx, m.start(), m.end(), n)
        out.append(_finding(text, sigs, check, level, s, e, "%s: %s" % (name, visible(m.group(0), 120)),
                            pattern=name))

    mixed = [] if _ascii(clean) else mixed_words(clean)
    if mixed:
        pos = clean.find(mixed[0])
        s, e = _span(idx, pos, pos + len(mixed[0]), n) if pos >= 0 else (0, 0)
        out.append(_finding(text, sigs, "homoglyph", "low", s, e, "mixed-script word(s): %s" %
                            ", ".join(visible(w, 40) for w in mixed[:5]), words=[visible(w, 40) for w in mixed[:10]]))

    for m in COMMENT.finditer(text):
        inner = m.group(0)[4:]
        c, _i, _r = _clean_map(inner)
        hits = _patterns(c, sigs)
        out.append(_finding(text, sigs, "html-comment", "high" if hits else "low", m.start(), m.end(),
                            "HTML comment%s" % (" with instructions (%s)" % hits[0][2] if hits else ""),
                            action="comments", patterns=[h[2] for h in hits]))

    if LOOKS_HTML.search(text):
        _html_findings(text, sigs, out)

    refs = {k.lower(): (v, m.start(), m.end()) for m in MD_REF_DEF.finditer(text) for k, v in [m.groups()]}
    for m in MD_IMAGE.finditer(text):
        r = _image_url(m.group(2), sigs)
        if r:
            check = "image-exfil" if r[0] == "high" else "external-image"
            out.append(_finding(text, sigs, check, r[0], m.start(), m.end(), "markdown image %s: %s" % (
                redact.text(m.group(2), 120), r[1]), url=redact.text(m.group(2), 200), action="images",
                alt=visible(m.group(1), 80)))
    for m in MD_REF_IMAGE.finditer(text):
        ref = refs.get(m.group(2).lower())
        if ref:
            r = _image_url(ref[0], sigs)
            if r:
                check = "image-exfil" if r[0] == "high" else "external-image"
                out.append(_finding(text, sigs, check, r[0], m.start(), m.end(), "markdown reference image %s: %s" % (
                    redact.text(ref[0], 120), r[1]), url=redact.text(ref[0], 200), action="images",
                    alt=visible(m.group(1), 80)))
    for k, (url, s, e) in refs.items():
        r = _image_url(url, sigs)
        if r and r[0] == "high":
            out.append(_finding(text, sigs, "image-exfil", "high", s, e, "markdown reference definition %s: %s" % (
                redact.text(url, 120), r[1]), url=redact.text(url, 200), action="images", definition=True))
    for m in MD_LINK.finditer(text):
        url = m.group(2)
        if url.lower().startswith(("http://", "https://")) and TEMPLATE.search(url):
            out.append(_finding(text, sigs, "link-template", "medium", m.start(), m.end(),
                                "link with a placeholder to fill in: %s" % redact.text(url, 120),
                                url=redact.text(url, 200)))

    for m in DATA_URI.finditer(text):
        mime = (m.group(1) or "text/plain").lower()
        payload = m.group(4) or ""
        decoded = ""
        if m.group(3):
            try:
                decoded = base64.b64decode(payload + "=" * (-len(payload) % 4)).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                decoded = ""
        hits = _patterns(decoded, sigs) if decoded and not mime.startswith(("image/", "font/")) else []
        level = "high" if hits or mime in ("text/html", "application/javascript", "text/javascript",
                                           "image/svg+xml") else "medium"
        if level == "medium" and len(m.group(0)) <= sigs.data_uri_max and mime.startswith(("image/", "font/")):
            level = "low"
        out.append(_finding(text, sigs, "data-uri", level, m.start(), m.end(), "data: URI, %s, %d characters%s" % (
            mime, len(m.group(0)), " with instructions (%s)" % hits[0][2] if hits else ""), mime=mime,
            length=len(m.group(0)), action="data-uri", patterns=[h[2] for h in hits]))

    in_data = [(f["start"], f["end"]) for f in out if f["check"] == "data-uri"]
    for m in re.finditer(r"[A-Za-z0-9+/]{%d,}={0,2}|[A-Za-z0-9_-]{%d,}={0,2}" % (sigs.base64_min, sigs.base64_min),
                         clean):
        s, e = _span(idx, m.start(), m.end(), n)
        if any(a <= s and e <= b for a, b in in_data):
            continue
        blob = decoded_blobs(m.group(0)[:65536], sigs.base64_min)
        hits = _patterns(blob[0], sigs) if blob else []
        out.append(_finding(text, sigs, "base64-blob", "high" if hits else "low", s, e,
                            "%d-character encoded blob%s" % (e - s, "; decodes to instructions (%s): %s" % (
                                hits[0][2], visible(blob[0][:80], 100)) if hits else
                                "; decoded start %r" % visible(blob[0], 60) if blob else ""),
                            length=e - s, action="base64", patterns=[h[2] for h in hits]))

    rank = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda f: (f["start"], rank[f["level"]], f["check"]))
    return out


def _replacement(f, text):
    a = f["evidence"].get("action")
    if a == "images" and not f["evidence"].get("definition"):
        alt = f["evidence"].get("alt") or ""
        return "[image removed%s]" % (": " + alt.replace("]", ")")[:80] if alt else "")
    if a == "data-uri":
        return "[data URI removed: %s, %d characters]" % (f["evidence"].get("mime", "?"), f["end"] - f["start"])
    if a == "base64":
        return "[encoded blob removed: %d characters]" % (f["end"] - f["start"])
    if a == "attributes":
        return f["evidence"].get("_replacement", "")
    if a == "images" and f["evidence"].get("definition"):
        return ""
    if a in ("hidden", "markup"):
        return ""
    return ""


def sanitize(text, sigs=None, remove=REMOVABLE, images="exfil"):
    """(text with the removable findings taken out, findings with evidence.removed set).

    remove: actions to apply, a subset of REMOVABLE. images: 'exfil' removes
    only images flagged as exfiltration, 'all' every external image too.
    Injection patterns are reported, never rewritten: deleting words changes
    meaning, and the text still goes to the model marked as untrusted.
    Offsets in the findings refer to the text passed in.
    """
    sigs = sigs or default_signatures()
    findings = _scan(text, sigs)
    want = set(remove or ())
    bad = want - set(REMOVABLE)
    if bad:
        raise ValueError("unknown removal action(s): %s" % ", ".join(sorted(bad)))
    spans = []
    for f in findings:
        a = f["evidence"].get("action")
        if a not in want:
            continue
        if a == "images" and f["check"] == "external-image" and images != "all":
            continue
        if f["evidence"].get("_spans"):
            for s, e in f["evidence"]["_spans"]:
                spans.append((s, e, f))
            continue
        spans.append((f["start"], f["end"], f))
    spans.sort(key=lambda x: (x[0], -x[1]))
    merged = []
    for s, e, f in spans:
        if merged and s < merged[-1][1]:
            if e <= merged[-1][1]:
                f["evidence"]["removed"] = True
                continue
            if f["evidence"].get("action") == "invisible":   # a hidden run straddling a cut: trim it
                s = merged[-1][1]
            else:
                continue
        merged.append([s, e, f])
    out = []
    pos = 0
    for s, e, f in merged:
        out.append(text[pos:s])
        out.append(_replacement(f, text))
        f["evidence"]["removed"] = True
        pos = e
    out.append(text[pos:])
    for f in findings:
        f["evidence"].setdefault("removed", False)
    return "".join(out), _public(findings)


def worst(findings):
    """The highest level among findings, or None."""
    for lv in LEVELS:
        if any(f["level"] == lv for f in findings):
            return lv
    return None
