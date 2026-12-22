# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""vpatch beyond WordPress: version comparators per ecosystem (with the
ordering vectors of each package manager's own documentation and tests),
OSV range semantics, CVSS 3 scores, package inventories from lock files,
dpkg/apk databases, SBOMs and 'docker save' tarballs, the OSV feed in api
and zip mode against a local stub, KEV product rows for applications, and
the CLI end to end. OSV records are hand-written in the OSV schema; nothing
leaves the machine."""

import contextlib
import http.server
import io
import json
import os
import shutil
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile

import helpers  # noqa: F401

from agentwall import cli
from agentwall.vpatch import apps, ecosystems, feeds, inventory, match, osv, packages

E = ecosystems.COMPARATORS


def ordered(test, name, seq):
    c = E[name]
    for i, a in enumerate(seq):
        for j, b in enumerate(seq):
            test.assertEqual(c.compare(a, b), (i > j) - (i < j), "%s: %s vs %s" % (name, a, b))


class Comparators(unittest.TestCase):
    def test_dpkg(self):
        # deb-version(7): '~' before everything, letters before other symbols, epochs win.
        ordered(self, "dpkg", ["1.0~rc1", "1.0", "1.0-1", "1.0-1+deb12u1", "1.0-2", "1.0a", "1.0+dfsg", "1.1",
                               "1:0.1"])
        self.assertEqual(E["dpkg"].compare("1.0", "0:1.0"), 0)
        self.assertEqual(E["dpkg"].compare("3.0.11-1~deb12u2", "3.0.11-1"), -1)
        self.assertEqual(E["dpkg"].compare("2.36-9+deb12u4", "2.36-9+deb12u10"), -1)
        self.assertIsNone(E["dpkg"].parse("x"))

    def test_rpm(self):
        ordered(self, "rpm", ["1.0~rc1", "1.0", "1.0^git1", "1.0a", "1.0.1", "1.1-1.el9", "1.1-2.el9", "1:0.5"])
        self.assertEqual(E["rpm"].compare("1.0", "1.0-3.el9"), 0)          # no release on one side
        self.assertEqual(E["rpm"].compare("0:3.0.7-24.el9", "3.0.7-27.el9_4"), -1)
        self.assertEqual(E["rpm"].compare("1.010", "1.10"), 0)             # leading zeros ignored

    def test_apk(self):
        ordered(self, "apk", ["1.2_alpha1", "1.2_beta", "1.2_rc2", "1.2", "1.2-r1", "1.2_p1", "1.2a", "1.2.1", "1.10"])
        self.assertEqual(E["apk"].compare("3.1.4-r5", "3.1.4-r10"), -1)
        self.assertIsNone(E["apk"].parse("1.2-x"))

    def test_semver(self):
        # semver.org 11.4
        ordered(self, "semver", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                                 "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "v1.2.0", "2.0.0"])
        self.assertEqual(E["semver"].compare("1.0.0+build.1", "1.0.0"), 0)
        self.assertEqual(E["semver"].compare("v2.0.0+incompatible", "2.0.0"), 0)
        self.assertEqual(E["semver"].compare("v0.0.0-20210101000000-abcdef123456", "0.0.1"), -1)
        self.assertIsNone(E["semver"].parse("1.2"))      # not SemVer: never guessed

    def test_nuget(self):
        ordered(self, "nuget", ["1.0.0-Alpha", "1.0.0-beta", "1.0.0", "1.0.0.1", "1.0.1"])
        self.assertEqual(E["nuget"].compare("1.0", "1.0.0.0"), 0)
        self.assertEqual(E["nuget"].compare("1.0.0-BETA", "1.0.0-beta"), 0)

    def test_pep440(self):
        # The ordering example of PEP 440 ("Summary of permitted suffixes and relative ordering").
        ordered(self, "pep440", ["1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456",
                                 "1.0b2", "1.0b2.post345.dev456", "1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0",
                                 "1.0+abc.5", "1.0+abc.7", "1.0+5", "1.0.post456.dev34", "1.0.post456", "1.1.dev1",
                                 "1!0.1"])
        self.assertEqual(E["pep440"].compare("1.0", "1.0.0"), 0)
        self.assertEqual(E["pep440"].compare("1.0-1", "1.0.post1"), 0)
        self.assertEqual(E["pep440"].compare("1.0alpha1", "1.0a1"), 0)
        self.assertIsNone(E["pep440"].parse("foo"))

    def test_maven(self):
        # VERSIONS_QUALIFIER and VERSIONS_NUMBER of Maven's ComparableVersionTest.
        ordered(self, "maven", ["1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2",
                                "1-m11", "1-rc", "1-cr2", "1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123",
                                "1-abc", "1-def", "1-pom-1", "1-1-snapshot", "1-1", "1-2", "1-123"])
        ordered(self, "maven", ["2.0", "2-1", "2.0.a", "2.0.0.a", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b",
                                "2.1-c", "2.1-1", "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11",
                                "11.m2", "11.m11", "11", "11.a", "11b", "11c", "11m"])
        for a, b in (("1", "1.0.0"), ("1-ga", "1"), ("1.final", "1"), ("1-release", "1")):
            self.assertEqual(E["maven"].compare(a, b), 0, (a, b))
        self.assertEqual(E["maven"].compare("2.426.2", "2.426.3"), -1)

    def test_gem(self):
        ordered(self, "gem", ["1.0.a", "1.0.a.9", "1.0.a10", "1.0.b", "1.0.rc1", "1.0", "1.0.1", "1.1", "2"])
        self.assertEqual(E["gem"].compare("1.0", "1"), 0)
        self.assertEqual(E["gem"].compare("7.0.8.1", "7.0.8"), 1)

    def test_registry_refuses_unknown(self):
        self.assertEqual(ecosystems.comparator("Debian:12").name, "dpkg")
        self.assertEqual(ecosystems.comparator("Ubuntu:22.04:LTS").name, "dpkg")
        self.assertEqual(ecosystems.comparator("Alpine:v3.20").name, "apk")
        self.assertEqual(ecosystems.comparator("Rocky Linux:9").name, "rpm")
        self.assertEqual(ecosystems.comparator("Go").name, "semver")
        self.assertIsNone(ecosystems.comparator("Hackage"))
        self.assertIsNone(ecosystems.comparator("GitHub Actions"))


# ---------------------------------------------------------------- OSV records

def rec(rid, eco, name, events=None, versions=(), aliases=(), vector="", severity="", summary="test advisory"):
    v = {"schema_version": "1.6.0", "id": rid, "modified": "2026-12-01T00:00:00Z",
         "published": "2026-11-01T00:00:00Z", "aliases": list(aliases), "summary": summary,
         "affected": [{"package": {"ecosystem": eco, "name": name},
                       "ranges": [{"type": "SEMVER" if eco in ("npm", "Go", "crates.io") else "ECOSYSTEM",
                                   "events": events}] if events else [],
                       "versions": list(versions)}],
         "references": [{"type": "ADVISORY", "url": "https://example.com/advisory/%s" % rid}]}
    if vector:
        v["severity"] = [{"type": "CVSS_V3", "score": vector}]
    if severity:
        v["database_specific"] = {"severity": severity}
    return v


RECORDS = [
    rec("GHSA-aaaa-bbbb-cccc", "npm", "example-lib", [{"introduced": "0"}, {"fixed": "1.4.2"}],
        aliases=["CVE-2026-90101"], vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    rec("GHSA-dddd-eeee-ffff", "npm", "example-lib", [{"introduced": "2.0.0"}, {"last_affected": "2.1.0"}],
        aliases=["CVE-2026-90102"], severity="MODERATE"),
    rec("DSA-9001-1", "Debian:12", "examplessl", [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}],
        aliases=["CVE-2026-90103"]),
    rec("PYSEC-2026-1", "PyPI", "Example_Pkg", [{"introduced": "1.0"}, {"fixed": "1.2.post1"}],
        aliases=["CVE-2026-90104"], vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    rec("HSEC-2026-1", "Hackage", "example-hs", [{"introduced": "0"}, {"fixed": "2.0"}], versions=["1.0"]),
    rec("DRUPAL-CORE-2026-001", "Packagist", "drupal/core", [{"introduced": "10.0.0"}, {"fixed": "10.2.5"}],
        aliases=["CVE-2026-90105"]),
    rec("GO-2026-1", "Go", "github.com/example/mod", [{"introduced": "0"}, {"fixed": "1.5.0"}]),
    rec("GHSA-gggg-hhhh-iiii", "Maven", "org.example:core", [{"introduced": "0"}, {"limit": "2.0"}]),
]


class OSVMatching(unittest.TestCase):
    def rows(self):
        out = []
        for r in RECORDS:
            out.extend(osv.normalise(r))
        return out

    def test_cvss3(self):
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)
        self.assertEqual(osv.cvss3_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)
        self.assertIsNone(osv.cvss3_score("AV:N/AC:L/Au:N/C:P/I:P/A:P"))

    def test_range_semantics(self):
        rows = {r["id"]: r for r in self.rows()}
        sv = E["semver"]
        lib = rows["GHSA-aaaa-bbbb-cccc"]
        self.assertEqual(osv.affected("1.4.1", lib, sv), (True, "range"))
        self.assertEqual(osv.affected("1.4.2", lib, sv)[0], False)
        self.assertEqual(osv.affected("0.0.1", lib, sv)[0], True)
        la = rows["GHSA-dddd-eeee-ffff"]
        self.assertTrue(osv.affected("2.1.0", la, sv)[0])           # last_affected is inclusive
        self.assertFalse(osv.affected("2.1.1", la, sv)[0])
        self.assertFalse(osv.affected("1.9.9", la, sv)[0])
        mvn = rows["GHSA-gggg-hhhh-iiii"]
        self.assertTrue(osv.affected("1.9", mvn, E["maven"])[0])
        self.assertFalse(osv.affected("2.0", mvn, E["maven"])[0])  # limit is exclusive
        deb = rows["DSA-9001-1"]
        self.assertTrue(osv.affected("3.0.11-1~deb12u1", deb, E["dpkg"])[0])
        self.assertFalse(osv.affected("3.0.11-1~deb12u2", deb, E["dpkg"])[0])
        go = rows["GO-2026-1"]
        self.assertTrue(osv.affected("v1.4.9", go, E["semver"])[0])
        self.assertFalse(osv.affected("v1.5.0+incompatible", go, E["semver"])[0])
        self.assertEqual(osv.affected("", lib, sv)[0], None)
        self.assertEqual(osv.affected("not.a.version", lib, sv)[0], None)

    def test_no_comparator_is_not_a_guess(self):
        hs = [r for r in self.rows() if r["ecosystem"] == "Hackage"][0]
        self.assertEqual(osv.affected("1.0", hs, None), (True, "versions"))     # exact listed version: safe
        res, why = osv.affected("1.5", hs, None)
        self.assertIsNone(res)
        self.assertIn("no comparator", why)

    def test_find_joins_kev_and_counts_unknown(self):
        comps = [packages.package("app1", "npm", "example-lib", "1.4.1", "package-lock.json"),
                 packages.package("app1", "npm", "example-lib", "2.0.5", "package-lock.json"),
                 packages.package("host", "Debian:12", "examplessl", "3.0.11-1~deb12u1", "dpkg"),
                 packages.package("host", "Debian:11", "examplessl", "3.0.11-1~deb11u1", "dpkg"),
                 packages.package("py", "PyPI", "example-pkg", "1.2", "poetry.lock"),
                 packages.package("hs", "Hackage", "example-hs", "1.5", "sbom")]
        kev = {"CVE-2026-90103": {"date_added": "2026-12-01", "vendor": "Example", "product": "ExampleSSL",
                                  "ransomware": False}}
        ms, stats = match.find(comps, self.rows(), kev, {}, 0.1)
        got = {(m.comp.name, m.comp.version, m.rec["id"]): m for m in ms}
        self.assertIn(("example-lib", "1.4.1", "GHSA-aaaa-bbbb-cccc"), got)
        self.assertIn(("example-lib", "2.0.5", "GHSA-dddd-eeee-ffff"), got)
        self.assertNotIn(("example-lib", "1.4.1", "GHSA-dddd-eeee-ffff"), got)
        deb = got[("examplessl", "3.0.11-1~deb12u1", "DSA-9001-1")]
        self.assertEqual(deb.priority, "critical")
        self.assertEqual(deb.fixed_in, "3.0.11-1~deb12u2")
        self.assertNotIn(("examplessl", "3.0.11-1~deb11u1", "DSA-9001-1"), got)     # other release
        self.assertEqual(got[("example-lib", "1.4.1", "GHSA-aaaa-bbbb-cccc")].priority, "high")   # CVSS 9.8
        self.assertEqual(got[("example-lib", "2.0.5", "GHSA-dddd-eeee-ffff")].priority, "low")    # MODERATE
        self.assertIn(("example-pkg", "1.2", "PYSEC-2026-1"), got)                    # name normalised (PEP 503)
        self.assertEqual(stats["cannot_compare"], 1)
        self.assertEqual(stats["cannot_compare_ecosystems"], ["Hackage"])
        self.assertNotIn("example-hs", {m.comp.name for m in ms})

    def test_attribution_names_upstreams(self):
        line = osv.attribution({"GitHub Advisory Database", "Debian Security Tracker (converted by OSV)"})
        self.assertIn("GitHub Advisory Database (CC-BY 4.0)", line)
        self.assertIn("OSV.dev", line)


# ------------------------------------------------------------- inventories

DPKG = """Package: libexamplessl3
Status: install ok installed
Version: 3.0.11-1~deb12u1
Source: examplessl

Package: examplessl
Status: install ok installed
Version: 3.0.11-1~deb12u1

Package: zlib1g
Status: install ok installed
Version: 1:1.2.13.dfsg-1
Source: zlib (1:1.2.13.dfsg-1)

Package: removed-thing
Status: deinstall ok config-files
Version: 1.0
"""
APK = "P:libexample\nV:1.2.3-r0\no:example\n\nP:musl\nV:1.2.4-r2\no:musl\n"
OSR_DEBIAN = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'
OSR_ALPINE = 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.20.3\n'


class Inventories(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, rel, text):
        p = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return p

    def test_os_release_names(self):
        f = packages.os_ecosystem
        self.assertEqual(f({"ID": "debian", "VERSION_ID": "12"}), "Debian:12")
        self.assertEqual(f({"ID": "ubuntu", "VERSION_ID": "22.04", "VERSION": "22.04.4 LTS (Jammy Jellyfish)"}),
                         "Ubuntu:22.04:LTS")
        self.assertEqual(f({"ID": "ubuntu", "VERSION_ID": "24.10", "VERSION": "24.10 (Oracular Oriole)"}),
                         "Ubuntu:24.10")
        self.assertEqual(f({"ID": "alpine", "VERSION_ID": "3.20.3"}), "Alpine:v3.20")
        self.assertEqual(f({"ID": "rocky", "VERSION_ID": "9.4"}), "Rocky Linux:9")
        self.assertEqual(f({"ID": "almalinux", "VERSION_ID": "9.4"}), "AlmaLinux:9")

    def test_dpkg_root_and_source_names(self):
        self.write("root/etc/os-release", OSR_DEBIAN)
        p = self.write("root/var/lib/dpkg/status", DPKG)
        cs, notes = packages.load("dpkg:" + p)
        self.assertEqual(notes, [])
        got = {(c.ecosystem, c.name, c.version) for c in cs}
        self.assertEqual(got, {("Debian:12", "examplessl", "3.0.11-1~deb12u1"),
                               ("Debian:12", "zlib", "1:1.2.13.dfsg-1")})
        ssl = [c for c in cs if c.name == "examplessl"][0]
        self.assertIn("libexamplessl3", ssl.evidence)
        # Without os-release the release is unknown and the note says so.
        # (Deep enough that four levels up is still inside the test directory: on Linux a
        # shallow temp path would reach the host's own /etc/os-release.)
        p2 = self.write("bare/a/b/c/status", DPKG)
        cs, notes = packages.load("dpkg:" + p2)
        self.assertTrue(notes and "release is unknown" in notes[0])

    def test_apk_and_rpm(self):
        self.write("r/etc/os-release", OSR_ALPINE)
        p = self.write("r/lib/apk/db/installed", APK)
        cs, _n = packages.load(p)
        self.assertEqual({(c.ecosystem, c.name, c.version) for c in cs},
                         {("Alpine:v3.20", "example", "1.2.3-r0"), ("Alpine:v3.20", "musl", "1.2.4-r2")})
        osr = self.write("rpm/os-release", 'ID="rocky"\nVERSION_ID="9.4"\n')
        p = self.write("rpm/list.txt", "openssl\t1:3.0.7-27.el9\nbash\t0:5.1.8-9.el9\n")
        cs, _n = packages.load("rpm:" + p, os_release=osr)
        self.assertEqual({(c.ecosystem, c.name, c.version) for c in cs},
                         {("Rocky Linux:9", "openssl", "1:3.0.7-27.el9"), ("Rocky Linux:9", "bash", "0:5.1.8-9.el9")})
        bad = self.write("rpm/bad.txt", "openssl-3.0.7-27.el9.x86_64\n")
        with self.assertRaises(ValueError):
            packages.load("rpm:" + bad, os_release=osr)

    def test_lock_files(self):
        cases = {
            "composer.lock": (json.dumps({"packages": [{"name": "Drupal/Core", "version": "10.2.4"},
                                                       {"name": "x/dev", "version": "dev-main"}],
                                          "packages-dev": [{"name": "phpunit/phpunit", "version": "v9.6.0"}]}),
                              {("Packagist", "drupal/core", "10.2.4"), ("Packagist", "phpunit/phpunit", "9.6.0")}),
            "package-lock.json": (json.dumps({"lockfileVersion": 3, "packages": {
                "": {"name": "shop", "version": "1.0.0"},
                "node_modules/example-lib": {"version": "1.4.1"},
                "node_modules/a/node_modules/@scope/b": {"version": "2.0.0", "dev": True},
                "node_modules/linked": {"link": True}}}),
                {("npm", "example-lib", "1.4.1"), ("npm", "@scope/b", "2.0.0")}),
            "yarn.lock": ('# yarn lockfile v1\n\n"example-lib@^1.4.0", example-lib@^1.4.1:\n  version "1.4.1"\n'
                          '  resolved "https://registry.example.com/x"\n\n"@scope/b@npm:^2.0.0":\n  version: 2.0.0\n',
                          {("npm", "example-lib", "1.4.1"), ("npm", "@scope/b", "2.0.0")}),
            "pnpm-lock.yaml": ("lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies: {}\n\npackages:\n\n"
                               "  example-lib@1.4.1:\n    resolution: {integrity: sha512-x}\n\n"
                               "  '@scope/b@2.0.0(peer@1.0.0)':\n    resolution: {integrity: sha512-y}\n",
                               {("npm", "example-lib", "1.4.1"), ("npm", "@scope/b", "2.0.0")}),
            "requirements.txt": ("Example_Pkg==1.2  # pinned\nflask>=2.0\nrequests[socks]==2.31.0\n",
                                 {("PyPI", "example-pkg", "1.2"), ("PyPI", "requests", "2.31.0")}),
            "poetry.lock": ('[[package]]\nname = "Example.Pkg"\nversion = "1.2"\n\n[package.dependencies]\nx = "*"\n\n'
                            '[[package]]\nname = "idna"\nversion = "3.6"\n',
                            {("PyPI", "example-pkg", "1.2"), ("PyPI", "idna", "3.6")}),
            "Pipfile.lock": (json.dumps({"default": {"idna": {"version": "==3.6"}}, "develop": {"x": {}}}),
                             {("PyPI", "idna", "3.6")}),
            "go.mod": ("module example.com/shop\n\ngo 1.22\n\nrequire (\n\tgithub.com/example/mod v1.4.9\n"
                       "\tgolang.org/x/net v0.20.0 // indirect\n)\nrequire github.com/other/x v2.0.0+incompatible\n",
                       {("Go", "github.com/example/mod", "v1.4.9"), ("Go", "golang.org/x/net", "v0.20.0"),
                        ("Go", "github.com/other/x", "v2.0.0+incompatible")}),
            "Gemfile.lock": ("GEM\n  remote: https://rubygems.example.com/\n  specs:\n    rack (2.2.8)\n"
                             "    nokogiri (1.16.0-x86_64-linux)\n      racc (~> 1.4)\n\nPLATFORMS\n  ruby\n",
                             {("RubyGems", "rack", "2.2.8"), ("RubyGems", "nokogiri", "1.16.0")}),
        }
        for name, (text, want) in cases.items():
            p = self.write("proj/" + name, text)
            cs, _n = packages.load(p)
            self.assertEqual({(c.ecosystem, c.name, c.version) for c in cs}, want, name)
            self.assertTrue(all(c.type == "package" for c in cs))

    def test_sbom_cyclonedx_and_spdx(self):
        cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "shop:latest"}},
               "components": [
                   {"type": "operating-system", "name": "debian", "version": "12"},
                   {"type": "library", "name": "libexamplessl3", "version": "3.0.11-1~deb12u1",
                    "purl": "pkg:deb/debian/libexamplessl3@3.0.11-1~deb12u1?arch=amd64&upstream=examplessl&distro=debian-12"},
                   {"type": "library", "name": "core", "purl": "pkg:maven/org.example/core@1.9",
                    "components": [{"type": "library", "purl": "pkg:npm/%40scope/b@2.0.0"}]},
                   {"type": "library", "purl": "pkg:pypi/Example_Pkg@1.2"},
                   {"type": "library", "purl": "pkg:golang/github.com/example/mod@v1.4.9"},
                   {"type": "library", "purl": "pkg:apk/alpine/example@1.2.3-r0?distro=alpine-3.20.3"},
                   {"type": "library", "purl": "pkg:generic/thing@1.0"}]}
        p = self.write("sbom/bom.json", json.dumps(cdx))
        cs, _n = packages.load(p)
        got = {(c.ecosystem, c.name, c.version) for c in cs}
        self.assertEqual(got, {("Debian:12", "examplessl", "3.0.11-1~deb12u1"), ("Maven", "org.example:core", "1.9"),
                               ("npm", "@scope/b", "2.0.0"), ("PyPI", "example-pkg", "1.2"),
                               ("Go", "github.com/example/mod", "v1.4.9"), ("Alpine:v3.20", "example", "1.2.3-r0")})
        self.assertEqual({c.site for c in cs}, {"shop:latest"})
        spdx = {"spdxVersion": "SPDX-2.3", "name": "shop", "packages": [
            {"name": "example-lib", "versionInfo": "1.4.1",
             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                               "referenceLocator": "pkg:npm/example-lib@1.4.1"}]}]}
        p = self.write("sbom/spdx.json", json.dumps(spdx))
        cs, _n = packages.load("sbom:" + p)
        self.assertEqual([(c.ecosystem, c.name, c.version) for c in cs], [("npm", "example-lib", "1.4.1")])

    def test_docker_save_tarball_with_whiteouts(self):
        def layer(files):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                for name, data in files.items():
                    b = data.encode()
                    ti = tarfile.TarInfo(name)
                    ti.size = len(b)
                    t.addfile(ti, io.BytesIO(b))
            return buf.getvalue()
        l1 = layer({"etc/os-release": OSR_DEBIAN, "var/lib/dpkg/status": DPKG, "lib/apk/db/installed": APK})
        l2 = layer({"lib/apk/db/.wh.installed": "", "var/lib/dpkg/status.d/extra": "Package: extra\nVersion: 2.0-1\n"})
        p = os.path.join(self.dir, "image.tar")
        with tarfile.open(p, "w") as t:
            for name, data in (("blobs/sha256/aa", l1), ("blobs/sha256/bb", l2),
                               ("manifest.json", json.dumps([{"Config": "blobs/sha256/cc", "RepoTags": ["shop:1.0"],
                                                              "Layers": ["blobs/sha256/aa", "blobs/sha256/bb"]}]).encode())):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
        cs, notes = packages.load(p)
        got = {(c.site, c.ecosystem, c.name, c.version) for c in cs}
        self.assertIn(("image:shop:1.0", "Debian:12", "examplessl", "3.0.11-1~deb12u1"), got)
        self.assertIn(("image:shop:1.0", "Debian:12", "extra", "2.0-1"), got)
        self.assertFalse(any(c.ecosystem.startswith("Alpine") for c in cs))     # removed by the whiteout
        with self.assertRaises(ValueError):
            packages.load("image:" + self.write("x.tar", "not a tar"))

    def test_guess_kind_refuses_unknown(self):
        with self.assertRaises(ValueError):
            packages.split_spec("/srv/app/weird.cfg")
        self.assertEqual(packages.split_spec("C:/x/composer.lock")[0], "composer")


# ------------------------------------------------------------ apps and KEV

class Apps(unittest.TestCase):
    def test_catalogue_loads(self):
        cat = apps.load()
        for name in ("drupal", "joomla", "confluence", "jenkins", "grafana", "ivanti-connect-secure", "netscaler"):
            self.assertIn(name, cat)
        self.assertEqual(cat["jenkins"].osv, ("Maven", "org.jenkins-ci.main:jenkins-core"))
        self.assertEqual(cat["netscaler"].kind, "appliance")
        self.assertTrue(all(a.probes for a in cat.values()))

    def test_app_component_maps_osv(self):
        c = inventory.app_component("ci.example.com", "jenkins", "2.426.2", "passive", "high")
        self.assertEqual((c.type, c.slug, c.ecosystem, c.name), ("app", "jenkins", "Maven",
                                                                  "org.jenkins-ci.main:jenkins-core"))

    def test_kev_product_rows(self):
        now = time.mktime(time.strptime("2026-12-21", "%Y-%m-%d"))
        kev = {"CVE-2026-90201": {"date_added": "2026-10-01", "vendor": "Atlassian",
                                  "product": "Confluence Data Center and Server", "ransomware": True},
               "CVE-2021-90202": {"date_added": "2021-11-03", "vendor": "Atlassian",
                                  "product": "Confluence Server", "ransomware": False},
               "CVE-2026-90203": {"date_added": "2026-10-01", "vendor": "Atlassian", "product": "Jira Server"},
               "CVE-2026-90204": {"date_added": "2026-10-01", "vendor": "Ivanti", "product": "Connect Secure"}}
        comps = [inventory.app_component("wiki.example.com", "confluence", "8.5.1", "passive", "high"),
                 inventory.app_component("vpn.example.com", "ivanti-connect-secure", "", "passive", "low"),
                 inventory.app_component("ci.example.com", "jenkins", "2.426.2", "passive", "high")]
        rows = match.kev_products(comps, kev, [], apps.load(), now=now)
        by = {m.comp.slug: m for m in rows}
        self.assertEqual(set(by), {"confluence", "ivanti-connect-secure"})   # jenkins: version + OSV package
        cf = by["confluence"]
        self.assertEqual(cf.priority, "high")
        self.assertEqual(cf.cves, ["CVE-2026-90201", "CVE-2021-90202"])
        self.assertIn("ransomware", cf.rec["title"])
        self.assertIn("check version 8.5.1", cf.action())
        self.assertIn("vendor-only", by["ivanti-connect-secure"].action())
        self.assertEqual(cf.exploited, "product in KEV")
        old = match.kev_products(comps[:1], {"CVE-2021-90202": kev["CVE-2021-90202"]}, [], apps.load(), now=now)
        self.assertEqual(old[0].priority, "medium")


# ------------------------------------------------------------ OSV feed + CLI

class OSVStub(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, doc, status=200):
        b = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        doc = json.loads(self.rfile.read(n))
        self.server.batches.append(doc)
        results = []
        for q in doc["queries"]:
            pkg = q["package"]
            ids = [r["id"] for r in RECORDS for a in r["affected"]
                   if a["package"]["name"].lower() == pkg["name"].lower() and a["package"]["ecosystem"] == pkg["ecosystem"]]
            if q.get("page_token"):
                results.append({"vulns": [{"id": i, "modified": "2026-12-01T00:00:00Z"} for i in ids[1:]]})
            elif len(ids) > 1:
                results.append({"vulns": [{"id": ids[0], "modified": "2026-12-01T00:00:00Z"}],
                                "next_page_token": "page2"})
            else:
                results.append({"vulns": [{"id": i, "modified": "2026-12-01T00:00:00Z"} for i in ids]})
        self._json({"results": results})

    def do_GET(self):
        self.server.gets.append(self.path)
        if self.path.startswith("/v1/vulns/"):
            from urllib.parse import unquote
            vid = unquote(self.path[len("/v1/vulns/"):])
            for r in RECORDS:
                if r["id"] == vid:
                    return self._json(r)
            return self._json({"code": 5, "message": "Bug not found."}, 404)
        if self.path.endswith("/all.zip"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for r in RECORDS:
                    z.writestr(r["id"] + ".json", json.dumps(r))
            b = buf.getvalue()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        if self.path.startswith("/kev.json"):
            return self._json({"vulnerabilities": [
                {"cveID": "CVE-2026-90103", "vendorProject": "Example", "product": "ExampleSSL",
                 "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Unknown"},
                {"cveID": "CVE-2026-90201", "vendorProject": "Atlassian", "product": "Confluence Data Center",
                 "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Known"}]})
        self._json({}, 404)


class OSVFeed(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OSVStub)
        self.srv.batches, self.srv.gets = [], []
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.dir = tempfile.mkdtemp()
        self.store = feeds.FeedStore(self.dir)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def comps(self):
        return [packages.package("app1", "npm", "example-lib", "1.4.1", "lock"),
                packages.package("host", "Debian:12", "examplessl", "3.0.11-1~deb12u1", "dpkg"),
                packages.package("hs", "Hackage", "example-hs", "1.5", "sbom")]

    def test_api_mode_pages_and_cache(self):
        o = osv.OSV("api", self.base)
        n = o.update(self.store, self.comps())
        self.assertLess(self.store.age_days("osv"), 1)
        self.assertGreaterEqual(n, 4)
        self.assertEqual(len(self.srv.batches), 2)                 # second call follows next_page_token
        self.assertEqual(self.srv.batches[1]["queries"][0]["page_token"], "page2")
        fetched = list(self.srv.gets)
        o.update(self.store, self.comps())                          # same modified dates: nothing fetched again
        self.assertEqual(self.srv.gets, fetched)
        rows = list(o.records(self.store))
        ms, stats = match.find(self.comps(), rows, {}, {}, 0.1)
        hs = [m for m in ms if m.comp.name == "example-hs"]
        self.assertEqual(len(hs), 1)                                 # OSV.dev said so; no local comparator
        self.assertEqual(hs[0].how, "osv.dev")
        self.assertIn("matched by OSV.dev", hs[0].action())
        self.assertEqual(hs[0].fixed_in, "2.0")
        self.assertIn("app1", {m.comp.site for m in ms})
        q = self.srv.batches[0]["queries"]
        self.assertEqual({x["package"]["name"] for x in q}, {"example-lib", "examplessl", "example-hs"})

    def test_zip_mode_sends_nothing_about_the_inventory(self):
        o = osv.OSV("zip", zip_base=self.base)
        n = o.update(self.store, self.comps())
        self.assertGreater(n, 0)
        self.assertEqual(self.srv.batches, [])
        self.assertTrue(all(p.endswith("/all.zip") for p in self.srv.gets))
        self.assertIn("/Debian%3A12/all.zip", self.srv.gets)
        ms, stats = match.find(self.comps(), o.records(self.store), {}, {}, 0.1)
        self.assertEqual({m.comp.name for m in ms}, {"example-lib", "examplessl"})
        self.assertEqual(stats["cannot_compare"], 1)

    def test_cli_end_to_end(self):
        d = self.dir
        with open(os.path.join(d, "os-release"), "w") as f:
            f.write(OSR_DEBIAN)
        status = os.path.join(d, "status")
        with open(status, "w") as f:
            f.write(DPKG)
        lock = os.path.join(d, "package-lock.json")
        with open(lock, "w") as f:
            json.dump({"lockfileVersion": 3, "packages": {"node_modules/example-lib": {"version": "1.4.1"}}}, f)
        cfg = os.path.join(d, "vpatch.ini")
        with open(cfg, "w") as f:
            f.write("[vpatch]\ncache_dir = %s\nstate = %s\n[inventory]\npackages = dpkg:%s app1=%s\nos_release = %s\n"
                    "apps = confluence=8.5.1\n[feed:kev]\nurl = %s/kev.json\n[feed:osv]\nurl = %s\n"
                    "[feed:epss]\nenabled = no\n[feed:wordfence]\nenabled = no\n"
                    % (d.replace("\\", "/"), os.path.join(d, "s.json").replace("\\", "/"), status.replace("\\", "/"),
                       lock.replace("\\", "/"), os.path.join(d, "os-release").replace("\\", "/"), self.base, self.base))
        def run(*a):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["vpatch"] + list(a) + ["--config", cfg, "--no-color"])
            return code, out.getvalue(), err.getvalue()
        code, out, err = run("update")
        self.assertEqual(code, 0, out + err)
        self.assertIn("[OK]   osv", out)
        code, out, err = run("check")
        self.assertEqual(code, 1, err)
        self.assertNotIn("not in the cache", err)
        self.assertIn("examplessl (Debian:12)", out)
        self.assertIn("example-lib (npm)", out)
        self.assertIn("  app1  ", out)                              # SITE= prefix names the lock file's site
        self.assertIn("confluence (app)", out)
        self.assertIn("product in KEV", out)
        self.assertIn("virtual patch: confluence-setup", out)        # 8.5.1 is in the curated range
        self.assertIn("OSV.dev", out)
        code, out, err = run("check", "--json")
        doc = json.loads(out)
        deb = [m for m in doc["matches"] if m.get("name") == "examplessl"][0]
        self.assertEqual((deb["priority"], deb["ecosystem"], deb["matched_by"]), ("critical", "Debian:12", "range"))
        code, out, err = run("inventory")
        self.assertEqual(code, 0, err)
        inv = json.loads(out)
        back = inventory.components(inv)
        self.assertIn(("package", "Debian:12", "examplessl"), {(c.type, c.ecosystem, c.name) for c in back})
        self.assertIn(("app", "confluence"), {(c.type, c.slug) for c in back})


if __name__ == "__main__":
    unittest.main()
