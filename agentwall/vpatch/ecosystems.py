# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Version comparison per ecosystem, the way each package manager orders versions.

A wrong comparator gives wrong answers in both directions (a vulnerable
package reported fixed, a fixed one reported vulnerable), so only the
ecosystems below are compared. For any other ecosystem comparator() returns
None and the caller reports "cannot compare" instead of guessing; an exact
match against a record's explicit version list is still safe without one.

    dpkg      Debian, Ubuntu           epoch:upstream-revision, '~' sorts first
                                       (deb-version(7), dpkg's verrevcmp)
    rpm       Red Hat, AlmaLinux, Rocky Linux, openSUSE, SUSE, Mageia
                                       epoch:version-release, rpmvercmp with
                                       '~' (pre) and '^' (post)
    apk       Alpine, Wolfi, Chainguard  1.2.3a_rc1-r2 (apk-tools ordering)
    semver    npm, crates.io, Go, Hex, Pub, SwiftURL  SemVer 2.0 precedence;
                                       Go 'v' prefix and '+incompatible' read
    nuget     NuGet                    up to four numbers, case-insensitive
                                       pre-release labels
    pep440    PyPI                     PEP 440 (epochs, pre, post, dev, local)
    maven     Maven                    Maven 3 ComparableVersion
    gem       RubyGems                 Gem::Version
    php       Packagist, WordPress, generic apps
                                       PHP version_compare-like (versions.py)

Every comparator has parse(text) (None if unreadable) and compare(a, b)
(-1, 0, 1, or None if either side is unreadable).
"""

import re

from . import versions as _wp


class Comparator:
    name = ""

    def key(self, text):  # pragma: no cover - interface
        raise NotImplementedError

    def parse(self, text):
        if text is None:
            return None
        s = str(text).strip()
        if not s:
            return None
        try:
            return self.key(s)
        except (ValueError, TypeError, IndexError):
            return None

    def compare(self, a, b):
        ka, kb = self.parse(a), self.parse(b)
        if ka is None or kb is None:
            return None
        c = self.cmp_keys(ka, kb)
        return (c > 0) - (c < 0)

    def cmp_keys(self, ka, kb):
        return (ka > kb) - (ka < kb)

    def lowest_fix(self, installed, fixed_versions):
        good = [v for v in fixed_versions or [] if self.parse(v) is not None]
        if not good:
            return None
        if self.parse(installed) is not None:
            above = [v for v in good if self.compare(v, installed) > 0]
            good = above or good
        best = good[0]
        for v in good[1:]:
            if self.compare(v, best) < 0:
                best = v
        return best


# ------------------------------------------------------------------ dpkg

def _dpkg_order(c):
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a, b):
    """dpkg's verrevcmp for an upstream version or a revision."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


_DPKG_RE = re.compile(r"^(?:(\d+):)?([0-9][A-Za-z0-9.+~:-]*?)(?:-([A-Za-z0-9.+~]+))?$")


class Dpkg(Comparator):
    name = "dpkg"

    def key(self, s):
        m = _DPKG_RE.match(s)
        if not m:
            return None
        upstream = m.group(2)
        if ":" in upstream and not m.group(1):
            return None
        return (int(m.group(1) or 0), upstream, m.group(3) or "")

    def cmp_keys(self, ka, kb):
        if ka[0] != kb[0]:
            return ka[0] - kb[0]
        c = _verrevcmp(ka[1], kb[1])
        if c:
            return c
        return _verrevcmp(ka[2], kb[2])


# ------------------------------------------------------------------- rpm

def _rpmvercmp(a, b):
    """rpm's rpmvercmp (lib/rpmvercmp.c), including '~' and '^'."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        # '~' sorts before everything, even the end of the string.
        if (i < len(a) and a[i] == "~") or (j < len(b) and b[j] == "~"):
            if not (i < len(a) and a[i] == "~"):
                return 1
            if not (j < len(b) and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue
        # '^' sorts after the end of the string but before anything else.
        if (i < len(a) and a[i] == "^") or (j < len(b) and b[j] == "^"):
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if not (i < len(a) and j < len(b)):
            break
        si, sj = i, j
        if a[i].isdigit():
            while i < len(a) and a[i].isdigit():
                i += 1
            while j < len(b) and b[j].isdigit():
                j += 1
            isnum = True
        else:
            while i < len(a) and a[i].isalpha():
                i += 1
            while j < len(b) and b[j].isalpha():
                j += 1
            isnum = False
        x, y = a[si:i], b[sj:j]
        if not y:
            return 1 if isnum else -1
        if isnum:
            x, y = x.lstrip("0"), y.lstrip("0")
            if len(x) != len(y):
                return 1 if len(x) > len(y) else -1
        if x != y:
            return 1 if x > y else -1
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


class Rpm(Comparator):
    name = "rpm"

    def key(self, s):
        epoch = 0
        if ":" in s:
            e, s = s.split(":", 1)
            if not e.isdigit():
                return None
            epoch = int(e)
        if not s or not s[0].isalnum():
            return None
        ver, _, rel = s.rpartition("-") if "-" in s else (s, "", "")
        return (epoch, ver, rel)

    def cmp_keys(self, ka, kb):
        if ka[0] != kb[0]:
            return ka[0] - kb[0]
        c = _rpmvercmp(ka[1], kb[1])
        if c:
            return c
        # A missing release on one side (an advisory naming only the version)
        # compares equal on the release, like rpm's own rpmVersionCompare.
        if not ka[2] or not kb[2]:
            return 0
        return _rpmvercmp(ka[2], kb[2])


# ------------------------------------------------------------------- apk

_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
_APK_RE = re.compile(r"^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)"
                     r"(?:~([0-9a-f]+))?(?:-r(\d+))?$")


class Apk(Comparator):
    name = "apk"

    def key(self, s):
        m = _APK_RE.match(s)
        if not m:
            return None
        nums = m.group(1).split(".")
        sufs = [(_APK_SUFFIX[x.rstrip("0123456789")], int(x[len(x.rstrip("0123456789")):] or 0))
                for x in m.group(3).split("_") if x]
        return (nums, m.group(2), sufs, m.group(4) or "", int(m.group(5) or 0))

    @staticmethod
    def _digits(x, y, first):
        # apk-tools: after the first number, a part with a leading zero is
        # compared as a decimal fraction (as a string), otherwise as a number.
        if not first and (x.startswith("0") or y.startswith("0")):
            xs, ys = x.rstrip("0"), y.rstrip("0")
            return (xs > ys) - (xs < ys)
        return (int(x) > int(y)) - (int(x) < int(y))

    def cmp_keys(self, ka, kb):
        na, nb = ka[0], kb[0]
        for idx in range(min(len(na), len(nb))):
            c = self._digits(na[idx], nb[idx], idx == 0)
            if c:
                return c
        if len(na) != len(nb):
            return 1 if len(na) > len(nb) else -1
        if ka[1] != kb[1]:
            return 1 if ka[1] > kb[1] else -1
        sa, sb = ka[2], kb[2]
        for x, y in zip(sa, sb):
            if x != y:
                return 1 if x > y else -1
        if len(sa) != len(sb):
            longer = sa if len(sa) > len(sb) else sb
            nxt = longer[min(len(sa), len(sb))]
            sign = 1 if nxt[0] > 0 else -1     # a pre-release suffix makes it older
            return sign if len(sa) > len(sb) else -sign
        if ka[3] != kb[3]:
            return 1 if ka[3] > kb[3] else -1
        return ka[4] - kb[4]


# ----------------------------------------------------------------- semver

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")


def _pre_key(pre, fold=False):
    if pre is None:
        return None
    out = []
    for ident in pre.split("."):
        if ident == "":
            raise ValueError("empty pre-release identifier")
        if ident.isdigit():
            out.append((0, int(ident), ""))
        else:
            out.append((1, 0, ident.lower() if fold else ident))
    return out


def _cmp_pre(pa, pb):
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x != y:
            return 1 if x > y else -1
    return (len(pa) > len(pb)) - (len(pa) < len(pb))


class SemVer(Comparator):
    name = "semver"

    def key(self, s):
        m = _SEMVER_RE.match(s)
        if not m:
            return None
        return ((int(m.group(1)), int(m.group(2)), int(m.group(3))), _pre_key(m.group(4)))

    def cmp_keys(self, ka, kb):
        if ka[0] != kb[0]:
            return 1 if ka[0] > kb[0] else -1
        return _cmp_pre(ka[1], kb[1])


_NUGET_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


class NuGet(SemVer):
    name = "nuget"

    def key(self, s):
        m = _NUGET_RE.match(s)
        if not m:
            return None
        return (tuple(int(m.group(i) or 0) for i in range(1, 5)), _pre_key(m.group(5), fold=True))


# ----------------------------------------------------------------- PEP 440

_PEP440_RE = re.compile(r"""^v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    $""", re.X | re.I)

_NEG, _POS = (-1, ""), (1, "")       # sentinels below / above every real value


class Pep440(Comparator):
    name = "pep440"

    def key(self, s):
        m = _PEP440_RE.match(s.strip().lower())
        if not m:
            return None
        release = [int(x) for x in m.group("release").split(".")]
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        pre = post = dev = None
        if m.group("pre_l"):
            lab = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(m.group("pre_l"),
                                                                                         m.group("pre_l"))
            pre = (0, lab, int(m.group("pre_n") or 0))
        if m.group("post"):
            post = (0, int(m.group("post_n1") or m.group("post_n2") or 0))
        if m.group("dev"):
            dev = (0, int(m.group("dev_n") or 0))
        # packaging's _cmpkey: a dev release with no pre or post sorts before
        # every pre-release of the same version; a final sorts after them.
        if pre is None and post is None and dev is not None:
            pre_k = _NEG
        elif pre is None:
            pre_k = _POS
        else:
            pre_k = pre
        post_k = _NEG if post is None else post
        dev_k = _POS if dev is None else dev
        if m.group("local"):
            local = tuple((0, int(p), "") if p.isdigit() else (-1, 0, p) for p in re.split(r"[-_.]", m.group("local")))
            local_k = (0, local)
        else:
            local_k = (-1, ())
        return (int(m.group("epoch") or 0), tuple(release), pre_k, post_k, dev_k, local_k)

    def cmp_keys(self, ka, kb):
        if ka[0] != kb[0]:
            return ka[0] - kb[0]
        ra, rb = list(ka[1]), list(kb[1])
        n = max(len(ra), len(rb))
        ra += [0] * (n - len(ra))
        rb += [0] * (n - len(rb))
        if ra != rb:
            return 1 if ra > rb else -1
        for x, y in zip(ka[2:], kb[2:]):
            if x != y:
                return 1 if x > y else -1
        return 0


# ------------------------------------------------------------------ Maven

_MVN_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_MVN_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]


def _mvn_qual_key(q):
    if q in _MVN_QUALIFIERS:
        return "%d" % _MVN_QUALIFIERS.index(q)
    return "%d-%s" % (len(_MVN_QUALIFIERS), q)


class _Int:
    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v

    def is_null(self):
        return self.v == 0


class _Str:
    __slots__ = ("v",)

    def __init__(self, v, followed_by_digit):
        if followed_by_digit and len(v) == 1:
            v = {"a": "alpha", "b": "beta", "m": "milestone"}.get(v, v)
        self.v = _MVN_ALIASES.get(v, v)

    def is_null(self):
        return self.v == ""


class _List(list):
    def is_null(self):
        return len(self) == 0

    def normalize(self):
        i = len(self) - 1
        while i >= 0:
            last = self[i]
            if last.is_null():
                del self[i]
            elif not isinstance(last, _List):
                break
            i -= 1


def _mvn_cmp(a, b):
    """ComparableVersion item comparison; b may be None (padding)."""
    if isinstance(a, _Int):
        if b is None:
            return 0 if a.v == 0 else 1
        if isinstance(b, _Int):
            return (a.v > b.v) - (a.v < b.v)
        return 1                                      # int > string, int > list
    if isinstance(a, _Str):
        if b is None:
            ka, kb = _mvn_qual_key(a.v), _mvn_qual_key("")
            return (ka > kb) - (ka < kb)
        if isinstance(b, _Int) or isinstance(b, _List):
            return -1
        ka, kb = _mvn_qual_key(a.v), _mvn_qual_key(b.v)
        return (ka > kb) - (ka < kb)
    # list
    if b is None:
        return _mvn_cmp(a[0], None) if a else 0      # only the first item counts
    if isinstance(b, _Int):
        return -1
    if isinstance(b, _Str):
        return 1
    for idx in range(max(len(a), len(b))):
        x = a[idx] if idx < len(a) else None
        y = b[idx] if idx < len(b) else None
        if x is None:
            c = -_mvn_cmp(y, None) if y is not None else 0
        else:
            c = _mvn_cmp(x, y)
        if c:
            return c
    return 0


def _mvn_parse(version):
    version = version.lower()
    root = _List()
    lst = root
    stack = [root]
    is_digit = False
    start = 0

    def item(digit, text, followed):
        if digit:
            return _Int(int(text))
        return _Str(text, followed)

    i = 0
    while i < len(version):
        c = version[i]
        if c == ".":
            lst.append(_Int(0) if i == start else item(is_digit, version[start:i], False))
            start = i + 1
        elif c == "-":
            lst.append(_Int(0) if i == start else item(is_digit, version[start:i], False))
            start = i + 1
            new = _List()
            lst.append(new)
            lst = new
            stack.append(lst)
        elif c.isdigit():
            if not is_digit and i > start:
                lst.append(_Str(version[start:i], True))
                start = i
                new = _List()
                lst.append(new)
                lst = new
                stack.append(lst)
            is_digit = True
        else:
            if is_digit and i > start:
                lst.append(item(True, version[start:i], False))
                start = i
                new = _List()
                lst.append(new)
                lst = new
                stack.append(lst)
            is_digit = False
        i += 1
    if len(version) > start:
        lst.append(item(is_digit, version[start:], False))
    for l in reversed(stack):
        l.normalize()
    return root


class Maven(Comparator):
    name = "maven"

    def key(self, s):
        if not re.match(r"^[0-9A-Za-z][0-9A-Za-z._+-]*$", s):
            return None
        return _mvn_parse(s)

    def cmp_keys(self, ka, kb):
        return _mvn_cmp(ka, kb)


# --------------------------------------------------------------- RubyGems

_GEM_RE = re.compile(r"^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")


class Gem(Comparator):
    name = "gem"

    def key(self, s):
        s = s.strip()
        if not _GEM_RE.match(s):
            return None
        s = s.replace("-", ".pre.")
        segs = [int(x) if x.isdigit() else x for x in re.findall(r"[0-9]+|[a-zA-Z]+", s)]
        # Gem::Version#canonical_segments: drop trailing zeros of the release
        # part and of the pre-release part separately.
        idx = next((i for i, x in enumerate(segs) if isinstance(x, str)), len(segs))
        rel, pre = segs[:idx], segs[idx:]
        while len(rel) > 1 and rel[-1] == 0:
            rel.pop()
        while pre and pre[-1] == 0:
            pre.pop()
        return rel + pre

    def cmp_keys(self, ka, kb):
        n = max(len(ka), len(kb))
        for i in range(n):
            x = ka[i] if i < len(ka) else 0
            y = kb[i] if i < len(kb) else 0
            if x == y:
                continue
            if isinstance(x, str) and isinstance(y, int):
                return -1
            if isinstance(x, int) and isinstance(y, str):
                return 1
            return 1 if x > y else -1
        return 0


# --------------------------------------------------------------- PHP-like

class Php(Comparator):
    """agentwall/vpatch/versions.py: PHP version_compare-like, as Composer and
    WordPress plugin authors write versions."""
    name = "php"

    def key(self, s):
        return _wp.parse(s)

    def compare(self, a, b):
        return _wp.compare(a, b)


# --------------------------------------------------------------- registry

COMPARATORS = {c.name: c for c in (Dpkg(), Rpm(), Apk(), SemVer(), NuGet(), Pep440(), Maven(), Gem(), Php())}

# OSV ecosystem names (the part before ':') to comparators.
ECOSYSTEMS = {
    "Debian": "dpkg", "Ubuntu": "dpkg",
    "Red Hat": "rpm", "AlmaLinux": "rpm", "Rocky Linux": "rpm", "openSUSE": "rpm", "SUSE": "rpm", "Mageia": "rpm",
    "openEuler": "rpm", "Photon OS": "rpm",
    "Alpine": "apk", "Wolfi": "apk", "Chainguard": "apk",
    "npm": "semver", "crates.io": "semver", "Go": "semver", "Hex": "semver", "Pub": "semver", "SwiftURL": "semver",
    "NuGet": "nuget",
    "PyPI": "pep440",
    "Maven": "maven",
    "RubyGems": "gem",
    "Packagist": "php", "WordPress": "php", "app": "php",
}


def base_ecosystem(ecosystem):
    return (ecosystem or "").split(":", 1)[0]


def comparator(ecosystem):
    """The comparator for an OSV ecosystem name ('Debian:12' -> dpkg), or None."""
    name = ECOSYSTEMS.get(base_ecosystem(ecosystem))
    return COMPARATORS.get(name) if name else None


def go_version(v):
    """Go module versions: 'v1.2.3+incompatible' -> '1.2.3'."""
    v = (v or "").strip()
    if v.endswith("+incompatible"):
        v = v[:-len("+incompatible")]
    return v[1:] if v.startswith("v") else v
