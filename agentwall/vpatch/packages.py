# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Package inventory beyond WordPress: read-only, from files only.

Every source gives Component objects of type 'package' with an OSV
ecosystem name ('Debian:12', 'Alpine:v3.20', 'npm', 'PyPI', ...), the
package name the advisories use, the installed version, where it was read
and how sure that is. Nothing is executed and nothing is installed: an
image is read from a 'docker save' tarball, an rpm host from the output of
a query you run yourself, a project from its lock file. When a tool such as
syft or trivy already made an SBOM (CycloneDX or SPDX JSON), that is the
most complete source and the one to prefer.

    kind        file                                      ecosystem
    dpkg        var/lib/dpkg/status (and status.d/)       Debian:N, Ubuntu:N[:LTS]  (source package names)
    apk         lib/apk/db/installed                      Alpine:vX.Y               (origin package names)
    rpm         output of: rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n'
                                                          from /etc/os-release
    composer    composer.lock                             Packagist
    npm         package-lock.json, npm-shrinkwrap.json    npm
    yarn        yarn.lock (v1 and Berry)                  npm
    pnpm        pnpm-lock.yaml (v5 to v9)                 npm
    pip         requirements*.txt (pinned '==' lines)     PyPI
    poetry      poetry.lock                               PyPI
    pipenv      Pipfile.lock                              PyPI
    gomod       go.mod, or the output of 'go list -m all' Go
    gem         Gemfile.lock                              RubyGems
    sbom        CycloneDX JSON or SPDX JSON (purls)       from each purl
    image       docker save / podman save tarball         dpkg + apk inside, os-release inside

A spec is KIND:PATH or just PATH (the kind is then guessed from the file
name). The OS release for dpkg and apk is read from etc/os-release next to
the database (PATH/../../../etc/os-release for a root file system) or given
with os_release.
"""

import json
import os
import re
import tarfile

from .inventory import Component

KINDS = ("dpkg", "apk", "rpm", "composer", "npm", "yarn", "pnpm", "pip", "poetry", "pipenv", "gomod", "gem", "sbom",
         "image")
MAX_FILE = 256 * 1024 * 1024


def package(site, ecosystem, name, version, source, confidence="high", evidence=""):
    return Component(site, "package", name, version, "installed", "", source, confidence, evidence, ecosystem, name)


def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


# --------------------------------------------------------------- os-release

def parse_os_release(text):
    d = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"').strip("'")
    return d


def os_ecosystem(osr):
    """OSV ecosystem name for an os-release dict, or '' when unknown."""
    ids = [osr.get("ID", "").lower()] + osr.get("ID_LIKE", "").lower().split()
    vid = osr.get("VERSION_ID", "")
    first = ids[0]
    if first == "debian":
        return "Debian:%s" % vid.split(".")[0] if vid else "Debian"
    if first == "ubuntu":
        if not vid:
            return "Ubuntu"
        lts = "LTS" in osr.get("VERSION", "") or "LTS" in osr.get("PRETTY_NAME", "")
        return "Ubuntu:%s%s" % (vid, ":LTS" if lts else "")
    if first == "alpine":
        parts = vid.split(".")
        return "Alpine:v%s" % ".".join(parts[:2]) if len(parts) >= 2 else "Alpine"
    if first == "rocky":
        return "Rocky Linux:%s" % vid.split(".")[0] if vid else "Rocky Linux"
    if first == "almalinux":
        return "AlmaLinux:%s" % vid.split(".")[0] if vid else "AlmaLinux"
    if first in ("wolfi", "chainguard"):
        return first.capitalize() if first == "wolfi" else "Chainguard"
    if first in ("opensuse-leap", "opensuse-tumbleweed"):
        return "openSUSE"
    if first == "rhel":
        return "Red Hat"
    for i in ids[1:]:
        if i == "debian":
            return "Debian"
    return ""


def _read(path, limit=MAX_FILE):
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("%s: larger than %d bytes" % (path, limit))
    return data.decode("utf-8", "replace")


def _find_os_release(db_path, depth):
    root = os.path.abspath(db_path)
    for _ in range(depth):
        root = os.path.dirname(root)
    for rel in ("etc/os-release", "usr/lib/os-release"):
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            return _read(p, 65536)
    return ""


# ---------------------------------------------------------------- OS databases

def _paragraphs(text):
    block = {}
    last = None
    for line in text.splitlines():
        if not line.strip():
            if block:
                yield block
            block, last = {}, None
            continue
        if line[0] in " \t" and last:
            block[last] += "\n" + line.strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            last = k.strip()
            block[last] = v.strip()
    if block:
        yield block


def parse_dpkg(text, ecosystem, site, source="dpkg"):
    """Installed packages from a dpkg status file, under their source package
    name and source version (what Debian and Ubuntu advisories use)."""
    out, seen = [], {}
    for p in _paragraphs(text):
        if "Package" not in p or "Version" not in p:
            continue
        status = p.get("Status", "install ok installed").split()
        if status[-1:] != ["installed"]:
            continue
        name, version = p["Package"], p["Version"]
        src = p.get("Source", "")
        if src:
            m = re.match(r"^(\S+)(?:\s+\((\S+)\))?$", src)
            if m:
                name = m.group(1)
                version = m.group(2) or version
        key = (name, version)
        if key in seen:
            seen[key].evidence += ", " + p["Package"]
            continue
        c = package(site, ecosystem, name, version, source, evidence="binary " + p["Package"])
        seen[key] = c
        out.append(c)
    return out


def parse_apk(text, ecosystem, site, source="apk"):
    """Installed packages from an apk database, under their origin name."""
    out, seen = [], set()
    cur = {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur.get("P") and cur.get("V"):
                name = cur.get("o") or cur["P"]
                if (name, cur["V"]) not in seen:
                    seen.add((name, cur["V"]))
                    out.append(package(site, ecosystem, name, cur["V"], source, evidence="package " + cur["P"]))
            cur = {}
            continue
        if len(line) > 2 and line[1] == ":":
            cur[line[0]] = line[2:].strip()
    return out


def parse_rpm_list(text, ecosystem, site, source="rpm"):
    """Lines 'NAME<TAB>EPOCH:VERSION-RELEASE' from
    rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n'."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2 or not re.match(r"^(?:\d+:)?[0-9A-Za-z][^\s]*-[^\s-]+$", parts[1]):
            raise ValueError("rpm list line %d: expected NAME<TAB>EPOCH:VERSION-RELEASE (see docs/vpatch.md)" % n)
        out.append(package(site, ecosystem, parts[0], parts[1], source))
    return out


# ------------------------------------------------------------------ lock files

def parse_composer(text, site):
    doc = json.loads(text)
    out = []
    for key in ("packages", "packages-dev"):
        for p in doc.get(key) or []:
            if isinstance(p, dict) and p.get("name") and p.get("version"):
                v = str(p["version"])
                if v.startswith("dev-"):
                    continue
                out.append(package(site, "Packagist", p["name"].lower(), v[1:] if v[:1] in "vV" else v, "composer.lock",
                                   evidence="dev" if key == "packages-dev" else ""))
    return out


def parse_npm_lock(text, site):
    doc = json.loads(text)
    out, seen = [], set()

    def add(name, version, ev=""):
        if name and version and (name, version) not in seen and re.match(r"^\d", str(version)):
            seen.add((name, version))
            out.append(package(site, "npm", name, str(version), "package-lock.json", evidence=ev))

    pk = doc.get("packages")
    if isinstance(pk, dict):
        for path, info in sorted(pk.items()):
            if not path or not isinstance(info, dict) or info.get("link"):
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            add(name, info.get("version"), "dev" if info.get("dev") else "")
    else:
        def walk(deps):
            for name, info in sorted((deps or {}).items()):
                if isinstance(info, dict):
                    add(name, info.get("version"), "dev" if info.get("dev") else "")
                    walk(info.get("dependencies"))
        walk(doc.get("dependencies"))
    return out


def _spec_name(spec):
    spec = spec.strip().strip('"').strip("'")
    if spec.startswith("@"):
        at = spec.find("@", 1)
    else:
        at = spec.find("@")
    return spec[:at] if at > 0 else spec


def parse_yarn_lock(text, site):
    out, seen = [], set()
    names = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            if line.rstrip().endswith(":") and not line.startswith("__metadata"):
                names = {_spec_name(s) for s in line.rstrip()[:-1].split(",")}
            else:
                names = None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and names:
            for n in sorted(names):
                if (n, m.group(1)) not in seen and re.match(r"^\d", m.group(1)):
                    seen.add((n, m.group(1)))
                    out.append(package(site, "npm", n, m.group(1), "yarn.lock"))
            names = None
    return out


def parse_pnpm_lock(text, site):
    out, seen = [], set()
    inside = False
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            inside = line.rstrip() in ("packages:", "snapshots:")
            continue
        if not inside:
            continue
        m = re.match(r"^  (['\"]?)(/?)(.+?)\1:\s*$", line)
        if not m:
            continue
        key = re.sub(r"\(.*\)$", "", m.group(3))
        if m.group(2) and "@" not in key.lstrip("@"):        # v5: /name/1.2.3
            name, _, version = key.rpartition("/")
        else:
            at = key.rfind("@")
            name, version = key[:at], key[at + 1:]
        if name and re.match(r"^\d", version) and (name, version) not in seen:
            seen.add((name, version))
            out.append(package(site, "npm", name, version, "pnpm-lock.yaml"))
    return out


def parse_requirements(text, site):
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;,]*)", line)
        if m:
            out.append(package(site, "PyPI", pep503(m.group(1)), m.group(2), "requirements.txt"))
    return out


def parse_poetry_lock(text, site):
    out, cur = [], None
    for line in text.splitlines() + ["[[package]]"]:
        s = line.strip()
        if s.startswith("["):
            if cur and cur.get("name") and cur.get("version"):
                out.append(package(site, "PyPI", pep503(cur["name"]), cur["version"], "poetry.lock"))
            cur = {} if s == "[[package]]" else None
            continue
        if cur is not None:
            m = re.match(r'^(name|version)\s*=\s*"([^"]+)"', s)
            if m:
                cur[m.group(1)] = m.group(2)
    return out


def parse_pipfile_lock(text, site):
    doc = json.loads(text)
    out = []
    for sec in ("default", "develop"):
        for name, info in sorted((doc.get(sec) or {}).items()):
            v = info.get("version", "") if isinstance(info, dict) else ""
            if v.startswith("=="):
                out.append(package(site, "PyPI", pep503(name), v[2:], "Pipfile.lock",
                                   evidence="dev" if sec == "develop" else ""))
    return out


def parse_gomod(text, site):
    out, seen = [], set()
    block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not block and not re.match(r"^\S+\s+v\d", line):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v") and (parts[0], parts[1]) not in seen:
            seen.add((parts[0], parts[1]))
            out.append(package(site, "Go", parts[0], parts[1], "go.mod"))
    return out


def parse_gemfile_lock(text, site):
    out = []
    section = ""
    in_specs = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            section = line.strip()
            in_specs = False
            continue
        if line.strip() == "specs:":
            in_specs = section in ("GEM", "GIT", "PATH")
            continue
        m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$", line)
        if in_specs and m:
            version = m.group(2).split("-", 1)[0] if re.search(r"-(?:x86|arm|aarch|java|x64|universal|mingw)",
                                                               m.group(2)) else m.group(2)
            out.append(package(site, "RubyGems", m.group(1), version, "Gemfile.lock"))
    return out


# ------------------------------------------------------------------------ SBOM

PURL_TYPES = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io",
              "composer": "Packagist", "gem": "RubyGems", "nuget": "NuGet", "hex": "Hex", "pub": "Pub",
              "swift": "SwiftURL"}


def parse_purl(purl):
    """(type, namespace, name, version, qualifiers) of a package URL, or None."""
    from urllib.parse import unquote
    if not purl or not purl.startswith("pkg:"):
        return None
    rest = purl[4:].split("#", 1)[0]
    rest, _, q = rest.partition("?")
    quals = {}
    for kv in q.split("&") if q else []:
        k, _, v = kv.partition("=")
        quals[k.lower()] = unquote(v)
    rest, _, version = rest.rpartition("@") if "@" in rest.split("/")[-1] else (rest, "", "")
    parts = [unquote(p) for p in rest.strip("/").split("/")]
    if len(parts) < 2:
        return None
    return parts[0].lower(), "/".join(parts[1:-1]), parts[-1], unquote(version), quals


def purl_component(purl, site, source, os_eco=""):
    p = parse_purl(purl)
    if not p:
        return None
    ptype, ns, name, version, quals = p
    if not version:
        return None
    if ptype in PURL_TYPES:
        eco = PURL_TYPES[ptype]
        if eco == "Maven":
            full = "%s:%s" % (ns, name)
        elif eco in ("Go", "Packagist", "npm") and ns:
            full = "%s/%s" % (ns, name)
        else:
            full = name
        if eco == "PyPI":
            full = pep503(full)
        if eco == "Packagist":
            full = full.lower()
            version = version[1:] if version[:1] in "vV" else version
        return package(site, eco, full, version, source, "high", purl)
    if ptype in ("deb", "apk", "rpm"):
        distro = quals.get("distro", "")
        eco = os_eco
        dm = re.match(r"^([a-z]+)-?(\d[\w.]*)?", distro.lower()) if distro else None
        if dm:
            osr = {"ID": dm.group(1), "VERSION_ID": dm.group(2) or ""}
            if dm.group(1) == "ubuntu" and os_eco.endswith(":LTS"):
                osr["VERSION"] = "LTS"
            eco = os_ecosystem(osr) or eco
        elif ns:
            eco = eco or os_ecosystem({"ID": ns.lower()})
        src = quals.get("upstream", "")
        if ptype in ("deb", "apk") and src:
            sm = re.match(r"^([^@\s]+)(?:@(\S+))?$", src)
            if sm:
                name = sm.group(1)
                version = sm.group(2) or version
        if ptype == "rpm" and quals.get("epoch"):
            version = "%s:%s" % (quals["epoch"], version)
        return package(site, eco or ptype, name, version, source, "high" if eco else "low", purl)
    return None


def parse_sbom(text, site_default):
    doc = json.loads(text)
    out, purls = [], []
    if doc.get("bomFormat") == "CycloneDX":
        meta = (doc.get("metadata") or {}).get("component") or {}
        site = meta.get("name") or site_default

        def walk(cs):
            for c in cs or []:
                if isinstance(c, dict):
                    if c.get("purl"):
                        purls.append(c["purl"])
                    walk(c.get("components"))
        walk(doc.get("components"))
        source = "cyclonedx"
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        site = doc.get("name") or site_default
        for p in doc.get("packages") or []:
            for ref in p.get("externalRefs") or []:
                if ref.get("referenceType") == "purl" and ref.get("referenceLocator"):
                    purls.append(ref["referenceLocator"])
        source = "spdx"
    else:
        raise ValueError("not a CycloneDX or SPDX JSON document")
    os_eco = ""
    for c in (doc.get("components") or []) if source == "cyclonedx" else []:
        if isinstance(c, dict) and c.get("type") == "operating-system":
            os_eco = os_ecosystem({"ID": c.get("name", ""), "VERSION_ID": c.get("version", "")})
    seen = set()
    for pu in purls:
        c = purl_component(pu, site, source, os_eco)
        if c and (c.ecosystem, c.name, c.version) not in seen:
            seen.add((c.ecosystem, c.name, c.version))
            out.append(c)
    return out


# ----------------------------------------------------------------------- images

IMAGE_FILES = ("var/lib/dpkg/status", "lib/apk/db/installed", "etc/os-release", "usr/lib/os-release")
RPM_DBS = ("var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "usr/lib/sysimage/rpm/rpmdb.sqlite",
           "usr/lib/sysimage/rpm/Packages.db")


def _layer_files(tf, member, want, state, notes):
    f = tf.extractfile(member)
    if f is None:
        return
    try:
        # Streamed: a layer of several gigabytes is never held in memory.
        inner = tarfile.open(fileobj=f, mode="r|*")
    except tarfile.TarError:
        notes.append("layer %s is not a tar archive" % member.name)
        return
    with inner:
        for m in inner:
            name = m.name.lstrip("./")
            base = os.path.basename(name)
            d = os.path.dirname(name)
            if base == ".wh..wh..opq":
                for k in list(state):
                    if k.startswith(d + "/"):
                        del state[k]
                continue
            if base.startswith(".wh."):
                target = (d + "/" if d else "") + base[4:]
                for k in list(state):
                    if k == target or k.startswith(target + "/"):
                        del state[k]
                continue
            if name in RPM_DBS:
                state[name] = b""
                continue
            if m.isfile() and (name in want or name.startswith("var/lib/dpkg/status.d/")):
                if m.size > MAX_FILE:
                    notes.append("%s in a layer is too large, skipped" % name)
                    continue
                fh = inner.extractfile(m)
                state[name] = fh.read() if fh else b""


def parse_image(path):
    """(components, notes) from a 'docker save' tarball: the layers listed in
    manifest.json are applied in order, whiteouts included, then the package
    databases of the resulting file system are read."""
    try:
        return _parse_image(path)
    except tarfile.TarError as e:
        raise ValueError("%s: not a readable image archive (%s)" % (path, str(e).splitlines()[0]))


def _parse_image(path):
    notes, comps = [], []
    with tarfile.open(path, "r:*") as tf:
        try:
            manifest = json.load(tf.extractfile("manifest.json"))
        except (KeyError, ValueError, TypeError):
            raise ValueError("%s: no manifest.json (use 'docker save IMAGE -o FILE')" % path)
        if not isinstance(manifest, list) or not manifest:
            raise ValueError("%s: empty manifest.json" % path)
        for img in manifest:
            tags = img.get("RepoTags") or []
            site = "image:" + (tags[0] if tags else os.path.basename(path))
            state = {}
            for layer in img.get("Layers") or []:
                try:
                    member = tf.getmember(layer)
                except KeyError:
                    notes.append("%s: layer %s missing from the archive" % (site, layer))
                    continue
                _layer_files(tf, member, IMAGE_FILES, state, notes)
            osr = parse_os_release((state.get("etc/os-release") or state.get("usr/lib/os-release") or b"")
                                   .decode("utf-8", "replace"))
            eco = os_ecosystem(osr)
            if "var/lib/dpkg/status" in state:
                comps += parse_dpkg(state["var/lib/dpkg/status"].decode("utf-8", "replace"), eco or "Debian", site,
                                    "image dpkg")
            for k in sorted(k for k in state if k.startswith("var/lib/dpkg/status.d/")):
                comps += parse_dpkg(state[k].decode("utf-8", "replace"), eco or "Debian", site, "image dpkg")
            if "lib/apk/db/installed" in state:
                comps += parse_apk(state["lib/apk/db/installed"].decode("utf-8", "replace"), eco or "Alpine", site,
                                   "image apk")
            if any(k in state for k in RPM_DBS):
                notes.append("%s: rpm database found; it cannot be read without rpm: make an SBOM with "
                             "'syft %s -o cyclonedx-json' and use sbom:FILE" % (site, path))
            if not eco and comps:
                notes.append("%s: no os-release: the distribution release is unknown" % site)
    return comps, notes


# ------------------------------------------------------------------------ entry

def guess_kind(path):
    base = os.path.basename(path).lower()
    norm = path.replace("\\", "/")
    if norm.endswith("var/lib/dpkg/status") or base == "status":
        return "dpkg"
    if norm.endswith("apk/db/installed"):
        return "apk"
    table = {"composer.lock": "composer", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm",
             "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm", "poetry.lock": "poetry", "pipfile.lock": "pipenv",
             "go.mod": "gomod", "gemfile.lock": "gem"}
    if base in table:
        return table[base]
    if base.startswith("requirements") and base.endswith(".txt"):
        return "pip"
    if base.endswith((".tar", ".tar.gz", ".tgz")):
        return "image"
    if base.endswith(".json"):
        return "sbom"
    raise ValueError("%s: cannot tell what this file is; write KIND:PATH (%s)" % (path, ", ".join(KINDS)))


def split_spec(spec):
    kind, sep, rest = spec.partition(":")
    if sep and kind in KINDS:
        return kind, rest
    return guess_kind(spec), spec


_SITE_PREFIX = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)=(.+)$")


def load(spec, os_release="", site=""):
    """(components, notes) for one [SITE=][KIND:]PATH spec."""
    spec = spec.strip()
    m = _SITE_PREFIX.match(spec)
    if m:
        site, spec = m.group(1), m.group(2)
    kind, path = split_spec(spec)
    notes = []
    if kind == "image":
        comps, notes = parse_image(path)
        if site:
            for c in comps:
                c.site = site
        return comps, notes
    text = _read(path)
    label = site or (os.path.dirname(os.path.abspath(path)) if kind not in ("dpkg", "apk", "rpm") else "local")
    if kind in ("dpkg", "apk", "rpm"):
        # var/lib/dpkg/status and lib/apk/db/installed are both four levels
        # below the root of the file system they describe.
        osr_text = _read(os_release, 65536) if os_release else _find_os_release(path, 4)
        eco = os_ecosystem(parse_os_release(osr_text))
        if not eco:
            notes.append("%s: os-release not found next to the database (give os_release): the distribution "
                         "release is unknown, so these packages cannot be matched" % path)
        default = {"dpkg": "Debian", "apk": "Alpine", "rpm": "rpm"}[kind]
        fn = {"dpkg": parse_dpkg, "apk": parse_apk, "rpm": parse_rpm_list}[kind]
        return fn(text, eco or default, label), notes
    fn = {"composer": parse_composer, "npm": parse_npm_lock, "yarn": parse_yarn_lock, "pnpm": parse_pnpm_lock,
          "pip": parse_requirements, "poetry": parse_poetry_lock, "pipenv": parse_pipfile_lock, "gomod": parse_gomod,
          "gem": parse_gemfile_lock, "sbom": parse_sbom}[kind]
    try:
        return fn(text, label), notes
    except ValueError as e:
        raise ValueError("%s: %s" % (path, e))
