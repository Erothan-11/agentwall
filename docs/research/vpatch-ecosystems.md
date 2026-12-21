<!-- Copyright (c) 2026 Fran Rudes (@Erothan-11) -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Vulnerability data and virtual patching beyond WordPress

Research notes for extending `agentwall vpatch` past WordPress plugins. All facts
were checked in 2026-12 (most on 2026-12-21) against the URL given next to them.
Where a fact could not be confirmed from a primary source it is marked
**unconfirmed**. Examples use `example.com` and documentation addresses only.

Scope reminder: vpatch inventories installed software read-only, matches versions
against free vulnerability data, and writes temporary deny rules for specific
vulnerable endpoints. It does not replace patching. For appliances whose code we
cannot see or front, the only honest action is "alert and restrict exposure".

## 1. OSV.dev (aggregator, recommended primary source)

### (a) Source

- Site and API: https://osv.dev, API docs https://google.github.io/osv.dev/api/
- Ecosystem list (checked 2026-12-21):
  https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt lists
  AlmaLinux, Alpaquita, Alpine, Android, Azure Linux, BellSoft Hardened Containers,
  Bitnami, CRAN, Chainguard, CleanStart, Debian, Docker Hardened Images, Echo, GHC,
  GIT, GSD, GitHub Actions, Go, Hackage, Hex, Julia, Linux, Mageia, Maven, MinimOS,
  NuGet, OSS-Fuzz, Packagist, Pub, PyPI, Red Hat, Red Hat Lightwell, Rocky Linux,
  Root, RubyGems, SUSE, SwiftURL, TuxCare, UVI, Ubuntu, VSCode, Wolfi, WordPress,
  crates.io, npm, opam, openEuler, openSUSE (plus an `[EMPTY]` placeholder for
  withdrawn or ecosystem-less records).

### (b) Access

API (https://google.github.io/osv.dev/api/):

- `POST https://api.osv.dev/v1/query` takes `package` (`name` + `ecosystem`, or
  `purl`), `version` or `commit`, and `page_token`. Version may be given in the
  `version` field or inside a versioned purl, not both (400 otherwise). Results are
  paginated above 1,000 vulnerabilities or when the query runs past 20 seconds.
  https://google.github.io/osv.dev/post-v1-query/
- `POST https://api.osv.dev/v1/querybatch` returns, per query, only `id` and
  `modified` for each vulnerability ("Returns vulnerability ids and modified field
  only"); full records need `GET /v1/vulns/{id}`. Output order matches input order.
  Pagination triggers when one query exceeds 1,000 vulns or the whole set exceeds
  3,000; only the queries that returned `next_page_token` should be resent with
  `page_token`. https://google.github.io/osv.dev/post-v1-querybatch/
- Maximum queries per batch: the official page does not state it. Several client
  libraries and integrators use 1,000 (for example Gradle Develocity docs,
  https://docs.gradle.com/develocity/provenance-governor/1.6/app-config-external-apis/index.md).
  Treat 1,000 as a practical ceiling; **official limit unconfirmed**.
- `GET https://api.osv.dev/v1/vulns/{id}` returns one full OSV record.
- Authentication: none. Rate limits: "Currently there are no limits on the API"
  (https://google.github.io/osv.dev/api/, same statement in
  https://google.github.io/osv.dev/faq/). Response size limit 32 MiB on HTTP/1.1,
  none on HTTP/2 (FAQ).

Bulk data (https://google.github.io/osv.dev/data/):

- Per ecosystem: `gs://osv-vulnerabilities/<ECOSYSTEM>/all.zip`, HTTPS form
  `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip`
  (documented example: `.../PyPI/all.zip`). Single records:
  `.../<ECOSYSTEM>/<ID>.json`. Everything: `gs://osv-vulnerabilities/all.zip`.
- Incremental sync: `modified_id.csv` at the top level and per ecosystem, format
  `<iso modified date>,<ecosystem_dir>/<id>` (per-ecosystem files omit the
  directory), sorted newest first so a reader can stop at the last seen timestamp.
- Versioned ecosystem names such as `Alpine:v3.17` are exported under the base
  directory (`Alpine`).
- Sizes seen with HTTP HEAD on 2026-12-21: Debian 94 MB, Ubuntu 972 MB,
  WordPress 31 MB, Packagist 12 MB, Alpine 10 MB (zip). Ubuntu is too large for a
  small box to fetch often; prefer the API for Ubuntu hosts.

### Schema range semantics (https://ossf.github.io/osv-schema/)

- Range types: `SEMVER` (SemVer 2.0.0, no leading `v`), `ECOSYSTEM` (opaque,
  ecosystem-specific ordering; an explicit `versions` list is recommended), `GIT`
  (commit hashes, needs `repo`, cannot be evaluated without the repository).
- Events: each event has exactly one of `introduced`, `fixed`, `last_affected`,
  `limit`; at least one `introduced` is required; `introduced: "0"` sorts before
  every version; with no `limit` an implicit `limit: "*"` applies. A range may
  use `fixed` or `last_affected` events "but not both".
- A version is affected if it is in any range or in the `versions` list.
- Practical consequence: vpatch must implement ecosystem version comparison
  (dpkg, rpm, apk, Composer, Maven) or rely on the API's server-side matching.
  Querying the API with an exact version is the cheapest way to avoid writing
  five comparators.

### Ecosystem name formats (same schema page)

| Ecosystem | Format | Example |
|---|---|---|
| Debian | `Debian:<numeric release>` or codename for non-numeric | `Debian:12`, `Debian:sid`; name is the **source** package |
| Ubuntu | `Ubuntu:<YY.MM>` + mandatory `:LTS` for LTS, `Ubuntu:Pro:` prefix for Pro | `Ubuntu:22.04:LTS`, `Ubuntu:Pro:18.04:LTS` |
| Alpine | `Alpine:v<release>` (the `v` is required) | `Alpine:v3.20` |
| Red Hat | `Red Hat:<CPE without cpe:/[oa]:redhat: prefix>` | `Red Hat:rhel_aus:8.4::appstream` |
| Rocky Linux | `Rocky Linux` or `Rocky Linux:<release>` | `Rocky Linux:9` |
| AlmaLinux | `AlmaLinux` or `AlmaLinux:<release>` | `AlmaLinux:9` |
| Packagist | `Packagist` (default repo packagist.org) | name `drupal/core` |
| Maven | `Maven`, name `groupId:artifactId` | `org.jenkins-ci.main:jenkins-core` |
| WordPress | `WordPress` with optional `:Core`, `:Plugin`, `:Theme`; name is the slug | `WordPress:Plugin` / `wp-automatic` |

Debian uses the source package name, so a dpkg inventory must map binary
packages to `Source:` (the `Source:` field in `/var/lib/dpkg/status`, falling back
to `Package:` when absent).

### (c) Licences

OSV.dev itself publishes no separate terms on its API/FAQ pages; licences come
from each upstream (https://google.github.io/osv.dev/data/):

| Upstream | Licence |
|---|---|
| GitHub Advisory Database | CC-BY 4.0 |
| PyPI Advisory Database (PyPA) | CC-BY 4.0 |
| Go Vulnerability Database | CC-BY 4.0 |
| RustSec | CC0 1.0 |
| Drupal Advisory Database | MIT |
| Rocky Linux | BSD |
| AlmaLinux | MIT |
| Ubuntu | CC-BY-SA 4.0 |
| Red Hat Security Data | CC-BY 4.0 |
| SUSE / openSUSE | CC-BY 4.0 |
| Bitnami | Apache 2.0 |
| Chainguard / Wolfi | CC-BY-NC-ND 4.0 (feeds), separate licence for commercial scanners |
| Debian (converted by OSV team) | CC-BY 4.0 |
| Alpine SecDB (converted by OSV team) | CC-BY-SA 4.0 |
| NVD / CVEListV5 conversions for open source | CC-BY 4.0 |

Not listed on that page and not separately checked: RubySec, FriendsOfPHP (see
section 6; it is public domain/Unlicense at its source). Packagist records in OSV
come mainly from GHSA (`GHSA-` ids) and the Drupal Advisory Database
(`DRUPAL-CORE-` ids), per https://raw.githubusercontent.com/google/osv.dev/master/source.yaml
and the API results below.

The `WordPress` ecosystem: the record for CVE-2024-27956 returned by
`GET /v1/vulns/CVE-2024-27956` on 2026-12-21 has
`osv_generated_from: .../CVEProject/cvelistV5/...` and
`source: https://storage.googleapis.com/cve-osv-conversion/osv-output/CVE-2024-27956.json`,
i.e. it is OSV's own conversion of CVE List records (CC-BY 4.0 per the table
above), with `WordPress:Plugin` / `wp-automatic`, `introduced 0`, `fixed 3.92.1`.
Coverage is therefore limited to plugin bugs that received a CVE with usable
version data; it is a useful cross-check for the existing WordPress feeds, not a
replacement.

Attribution duty: CC-BY and CC-BY-SA require attribution; CC-BY-SA also requires
share-alike for redistributed derivatives. vpatch should store the upstream id and
source URL with each cached record and print an attribution line in reports. Do
not redistribute Chainguard data (NC-ND).

### (d) Inventory

See section 5 for OS packages and containers. For PHP apps, `composer.lock`
(`packages[].name`, `packages[].version`) maps directly to `Packagist`.

### (e) Virtual patching

OSV gives "package X version Y is affected by Z, fixed in W". It does not give
endpoints. vpatch should treat OSV as the detector and keep its own curated
endpoint-rule table keyed by advisory id/CVE (appendix). For OS packages there is
usually no HTTP endpoint to deny; the action is alert plus a patch command hint.

### (f) Value: high

Free, no key, no documented rate limit, one schema for distros and app
ecosystems, incremental sync file.

### Coverage check for self-hosted apps (OSV querybatch, 2026-12-21)

A `querybatch` with no version (all known vulns for the package) returned:

| Ecosystem / name | Records |
|---|---|
| Packagist `drupal/core` | 207 (`DRUPAL-CORE-*` ids) |
| Packagist `drupal/drupal` | 81 |
| Packagist `joomla/joomla-cms` | 8 (CVE-2023-23752 **not** among results for 4.2.7) |
| Packagist `magento/community-edition` | 362 |
| Packagist `prestashop/prestashop` | 31 |
| Packagist `moodle/moodle` | 437 |
| Packagist `phpmyadmin/phpmyadmin` | 107 |
| Packagist `craftcms/cms` | 127 |
| Packagist `roundcube/roundcubemail` | 10 |
| Packagist `shopware/core` | 65 |
| Packagist `opencart/opencart` | 17 |
| Maven `org.jenkins-ci.main:jenkins-core` | 259 |
| Go `github.com/grafana/grafana` | 113 |
| WordPress `wp-automatic` | 5 |
| WordPress `really-simple-ssl` | 8 |
| Packagist `nextcloud/server`, `magento/magento2-base`; Maven `com.atlassian.confluence:confluence`; Go `gitlab.com/gitlab-org/gitlab`; RubyGems `gitlab` | 0 |

Conclusion: Drupal, Magento, PrestaShop, Moodle, phpMyAdmin, Jenkins core and
Grafana are well covered by OSV. Joomla coverage is thin (the KEV-listed
CVE-2023-23752 is missing under `joomla/joomla-cms`). Nextcloud, Atlassian and
GitLab are not covered under those names and need vendor sources (section 7).

## 2. GitHub Security Advisories (GHSA)

- (a) REST: `GET https://api.github.com/advisories` (global advisories), filters
  `ecosystem` (rubygems, npm, pip, maven, nuget, composer, go, rust, erlang,
  actions, pub, other, swift), `affects` (`package` or `package@version`, up to
  1,000 packages), `cve_id`, `type` (default reviewed, non-malware), `per_page`
  max 100, cursor pagination via `before`/`after` from the `Link` header.
  https://docs.github.com/en/rest/security-advisories/global-advisories
  Bulk: the Git repository https://github.com/github/advisory-database (OSV format).
- (b) Rate limits: unauthenticated 60 requests/hour per IP; personal access token
  5,000/hour (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api).
  Whether the global advisories endpoint accepts unauthenticated calls was not
  stated on the page fetched: **unconfirmed** (test before relying on it).
  GraphQL (`securityVulnerabilities`) always needs a token.
- (c) Licence: CC-BY 4.0 (repository README).
- (d)/(e) Same as OSV: package-level detection, no endpoint data.
- (f) Value: medium. Everything reviewed in GHSA already reaches OSV; use GHSA
  directly only if OSV is down. The 60/h unauthenticated limit makes it unfit for
  per-package polling.

## 3. NVD CVE API 2.0

- (a) `https://services.nvd.nist.gov/rest/json/cves/2.0`. `cpeName` matches an
  exact CPE against the CVE's CPE match criteria; `virtualMatchString` is a
  broader match and can be combined with `versionStart*`/`versionEnd*` (a
  request with `versionStart` cannot carry a version inside the match string).
  https://nvd.nist.gov/developers/vulnerabilities (page is script-rendered; the
  parameter wording was confirmed through search snippets of that page and
  https://nvd.nist.gov/general/news/api-20-announcements). Maximum
  `resultsPerPage` for the CVE API: 2,000 per third-party clients,
  **unconfirmed** officially; NVD advises keeping the default.
- (b) Rate limits: 5 requests per rolling 30 seconds without a key, 50 with a key;
  NVD suggests sleeping about 6 seconds between requests
  (https://nvd.nist.gov/developers/start-here). Key request form:
  https://nvd.nist.gov/developers/request-an-api-key (free, emailed). Limits are
  counted per key across all instances of an application.
- (c) Terms: https://nvd.nist.gov/developers/terms-of-use. Products using the API
  are asked to display: "This product uses data from the NVD API but is not
  endorsed or certified by the NVD." (wording as reproduced by nvdlib,
  https://github.com/Vehemont/nvdlib, and referenced on the NVD pages). NVD data
  is a US government work.
- (d) Requires a CPE for each product. CPE naming for self-hosted apps is
  inconsistent (vendor/product strings vary), so mapping inventory to CPE is the
  hard part.
- (e) No endpoint data.
- (f) Value: low as a primary source (slow, key needed for useful throughput, CPE
  mapping burden). Useful as an optional enrichment for CVSS/CWE when a CVE id is
  already known. OSV already imports CVE List data.

## 4. Distribution feeds

### Debian Security Tracker

- (a) JSON: `https://security-tracker.debian.org/tracker/data/json`. HEAD on
  2026-12-21 reported `Content-Length: 102953200` (about 103 MB). Structure keyed
  by source package, then CVE, with per-release `status`, `fixed_version`,
  `urgency` (example in https://lists.debian.org/debian-project/2023/12/msg00003.html);
  `fixed_version` `"0"` means not affected, per the same thread. Schema not
  formally documented: **verify on a sample**.
- (b) No key. No published rate limit found. Fetch at most daily.
- (c) Licence: not stated on https://security-team.debian.org/security_tracker.html;
  OSV redistributes converted Debian data under CC-BY 4.0
  (https://google.github.io/osv.dev/data/). Prefer the OSV `Debian` export.
- (f) Value: medium (OSV `Debian:<n>` is easier).

### Ubuntu

- (a) USN OVAL: `https://security-metadata.canonical.com/oval/com.ubuntu.<codename>.usn.oval.xml.bz2`,
  cloud images `oci.com.ubuntu.<codename>.usn.oval.xml.bz2`
  (https://ubuntu.com/security/oval). OSV/USN/VEX JSON:
  https://github.com/canonical/ubuntu-security-notices (directories `osv`, `usn`,
  `lsn`, `vex`).
- (c) CC-BY-SA 4.0 (repository README).
- (f) Value: high through OSV `Ubuntu:<YY.MM>[:LTS]`; the OVAL route needs an OVAL
  evaluator and is not worth it here.

### Alpine secdb

- (a) `https://secdb.alpinelinux.org/v<release>/main.json` and `community.json`
  (also `.yaml`), plus `edge/`. Seen: `v3.20/main.json` 79 KB,
  `community.json` 129 KB (https://secdb.alpinelinux.org/v3.20/).
- (c) CC-BY-SA 4.0 (https://secdb.alpinelinux.org/license.txt).
- (f) Value: high for containers; small files, easy to cache. OSV `Alpine:v3.x`
  carries the same data.

### Red Hat (and rebuilds)

- (a) CSAF advisories `https://security.access.redhat.com/data/csaf/v2/advisories/`,
  per-CVE VEX `https://security.access.redhat.com/data/csaf/v2/vex/`, OVAL v2
  `https://security.access.redhat.com/data/oval/v2/`, OSV
  `https://security.access.redhat.com/data/osv/all.json` (Red Hat says to consume
  OSV via OSV.dev). OVAL v2 is "in maintenance mode and will be deprecated".
  https://access.redhat.com/security/data
- (c) CC-BY 4.0, attribution and link required (same page).
- Rocky (BSD) and AlmaLinux (MIT) publish to OSV directly.
- (f) Value: medium. OSV `Red Hat:<cpe>` naming is CPE-based and awkward to derive
  from an rpm inventory; for Rocky/Alma use `Rocky Linux:<n>` / `AlmaLinux:<n>`.

## 5. Containers and hosts: read-only inventory

### `docker save` tarball layout

- Legacy layout: root `manifest.json` (array of `{Config, RepoTags, Layers}`),
  `repositories`, per-layer `<id>/layer.tar`.
- Since Docker Engine 25 the archive is an OCI image layout (`oci-layout`,
  `index.json`, `blobs/sha256/...`) that also keeps a Docker `manifest.json`;
  `Layers` then point into `blobs/sha256/`
  (https://www.github.com/google/go-containerregistry/issues/1879). A reader
  should follow `manifest.json` `Layers` in order, whatever the paths look like,
  and fall back to `index.json` when `manifest.json` is absent.
- `docker save` supports `--platform` (API 1.48+) to keep the archive to one
  architecture (https://docs.docker.com/reference/cli/docker/image/save/).
- Layers may be gzip or uncompressed tar; detect by magic bytes.

### Whiteouts (https://github.com/opencontainers/image-spec/blob/main/layer.md)

- `.wh.<name>` deletes `<name>` from lower layers; `.wh..wh..opq` in a directory
  hides all lower-layer children of that directory. Whiteouts apply only to lower
  layers. To read a package DB correctly, walk layers bottom to top and keep the
  last surviving copy of each DB path, honouring whiteouts.
- Read files in memory from the tar stream; never extract layers to disk (path
  traversal and device-file risk).

### Package database locations

| Distro family | Path | Notes |
|---|---|---|
| Debian/Ubuntu | `/var/lib/dpkg/status` | RFC822-style stanzas; use `Status: install ok installed`, `Package`, `Source`, `Version` |
| Distroless (Google) | `/var/lib/dpkg/status.d/*` | one file per package, same stanza format (https://trivy.dev/docs/dev/coverage/os/google-distroless/, https://pkg.go.dev/github.com/quay/claircore/dpkg) |
| Alpine | `/lib/apk/db/installed` | `P:` name, `V:` version, `o:` origin (source) |
| Fedora 33+, RHEL 9 | `/var/lib/rpm/rpmdb.sqlite` | SQLite backend (https://fedoraproject.org/wiki/Changes/Sqlite_Rpmdb, https://bugzilla.redhat.com/show_bug.cgi?id=1938928); a Fedora change proposal moves it under `/usr/lib/sysimage/rpm` (https://fedoraproject.org/wiki/Changes/RelocateRPMToUsr; which release shipped it was not checked), so probe both paths |
| RHEL 8 and older, CentOS 7 | `/var/lib/rpm/Packages` | Berkeley DB; parsing needs a BDB hash reader |
| openSUSE/SLE (newer) | `/var/lib/rpm/Packages.db` | ndb backend (https://rpm.org/wiki/Releases/4.16.0) |

The rpm header blobs inside all three backends use the same binary header format;
SQLite is the only one readable with the Python standard library. Recommendation:
support dpkg, apk and rpm-sqlite natively; for BDB/ndb defer to an SBOM tool.

On a live host, read-only commands are acceptable alternatives: `dpkg-query -W`,
`apk info -v`, `rpm -qa --qf ...`, `composer show --locked --format=json`.

### SBOM input

- CycloneDX JSON: `components[].purl`, `components[].version`
  (https://cyclonedx.org/docs/1.6/json/).
- SPDX: external references with category `PACKAGE-MANAGER` (JSON
  `externalRefs[].referenceCategory` `PACKAGE-MANAGER`/`PACKAGE_MANAGER`,
  `referenceType` `purl`, `referenceLocator`). The category list is in
  https://spdx.github.io/spdx-spec/v2.3.1/package-information/; the JSON spelling
  and the `purl` type in Annex F were **not confirmed** this session, so accept
  both spellings.
- purl: `pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie`,
  `pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&distro=fedora-25`
  (https://github.com/package-url/purl-spec). OSV `/v1/query` accepts a purl
  directly, so an SBOM can be fed to OSV with little mapping.
- Optional producers: Syft (Apache-2.0, CycloneDX/SPDX/Syft JSON output,
  https://github.com/anchore/syft) and Trivy (Apache-2.0,
  https://github.com/aquasecurity/trivy). Both handle distroless. vpatch should
  consume their output, not bundle them.

Value: high. Small shops run a handful of containers; image package scanning is
the most common missing check.

## 6. PHP / Composer

- Packagist: `GET https://packagist.org/api/security-advisories/` with
  `packages[]=vendor/name` (purl `pkg:composer/vendor/name` also accepted) or
  `updatedSince=<timestamp>`. Anonymous. Returns `advisories` keyed by package with
  `advisoryId`, `packageName`, `title`, `link`, `cve`, `affectedVersions` (Composer
  constraint), `sources`, `reportedAt`, `composerRepository`, `severity`. No numeric
  limit stated; API best practices ask for a User-Agent with a contact
  (`mailto=...`), at most 10 concurrent requests, avoiding XX:00 scheduling.
  No licence stated for the data. https://packagist.org/apidoc
- FriendsOfPHP security-advisories: public domain (Unlicense); YAML per package
  with `title`, `link`, `cve`, `reference: composer://vendor/name`, `branches` with
  `time` and `versions` constraints; self-described as not authoritative.
  https://github.com/FriendsOfPHP/security-advisories
- Inventory: `composer.lock` / `vendor/composer/installed.json`.
- Value: high for Magento, PrestaShop, Drupal, Moodle sites installed via
  Composer; OSV `Packagist` already includes GHSA, so Packagist's API is mainly
  useful for Composer constraint strings and for sources OSV lacks.
- Note on User-Agent: the contact requirement conflicts with a privacy-first tool.
  Use a generic project contact, never the operator's address.

## 7. Self-hosted applications

Each entry: data source; machine-readable access; licence; inventory; virtual
patch feasibility; value. Inventory file paths (for example a version constant in
a core file) come from the products' public source layouts and were not
re-verified for every release this session; confirm against the installed tree.

### Drupal
- Advisories RSS: core `https://www.drupal.org/security/rss.xml`, contrib
  `https://www.drupal.org/security/contrib/rss.xml`, PSA
  `https://www.drupal.org/security/psa/rss.xml` (https://www.drupal.org/security).
  OSV-format database (MIT), generated from the drupal.org REST API:
  https://github.com/DrupalSecurityTeam/drupal-advisory-database; in OSV as
  Packagist `drupal/core` and contrib `drupal/<project>`.
- Inventory: `composer.lock` (`drupal/core`), or `core/lib/Drupal.php`
  `const VERSION`.
- Virtual patch: sometimes vendor-documented (SA-CORE-2019-003 tells you to block
  requests to REST resources; see appendix). Value: high.

### Joomla
- Security Centre RSS: `https://developer.joomla.org/security-centre.feed?type=rss`
  (https://developer.joomla.org/security-centre.html). Vulnerable Extensions List:
  https://extensions.joomla.org/vulnerable-extensions/vulnerable/ (no feed or API
  found). OSV coverage thin (section 1).
- Inventory: `administrator/manifests/files/joomla.xml` `<version>`.
- Virtual patch: CVE-2023-23752 maps to a single API path (appendix). Value:
  medium; needs a small curated list parsed from the RSS.

### Magento / Adobe Commerce
- Adobe APSB bulletins (HTML, no API found): https://helpx.adobe.com/security.html.
  OSV Packagist `magento/community-edition` has 362 records.
- Inventory: `composer.lock` (`magento/product-community-edition` /
  `magento/magento2-base`). Note OSV returned nothing for `magento2-base`; query
  `magento/community-edition` with the same version.
- Virtual patch: KEV bugs (CVE-2022-24086, CVE-2024-34102, CVE-2025-54236) hit
  generic REST/checkout paths; no single safe deny path. Alert only. Value: high
  (popular with small shops, frequently attacked).

### PrestaShop
- Friends-of-Presta advisories, MIT: https://github.com/friends-of-presta/security-advisories
  (Markdown with YAML front matter in `_posts/`, categories `modules|core|dependancies`;
  site https://security.friendsofpresta.org). Core also in OSV Packagist
  `prestashop/prestashop` (31).
- Inventory: `app/AppKernel.php` `VERSION` constant or `composer.lock`; modules
  under `modules/<name>/config.xml`.
- Virtual patch: module advisories often name a single front controller; worth a
  curated rule table like WordPress. Value: high for Spanish small shops.

### Moodle
- OSV Packagist `moodle/moodle` (437). Vendor page https://moodle.org/security/
  (not checked for a feed). Inventory: `version.php` `$release`. Value: medium.

### Nextcloud
- Authoritative advisories as GitHub Security Advisories on
  https://github.com/nextcloud/security-advisories (older ones as JSON in `old/`).
  Not found in OSV under Packagist `nextcloud/server`. Licence not stated on the
  page. Inventory: `version.php` / `occ status`. Value: medium.

### phpMyAdmin
- PMASA advisories, RSS `https://www.phpmyadmin.net/security/feed/`
  (https://www.phpmyadmin.net/security/); OSV Packagist `phpmyadmin/phpmyadmin`
  (107). KEV: CVE-2009-1151. Virtual patch: the best rule is "deny the whole
  phpMyAdmin path from the internet". Value: high.

### Grafana
- OSV Go `github.com/grafana/grafana` (113, from GHSA). Inventory: `/api/health`
  on localhost returns `version`, or the binary/package version. KEV includes
  CVE-2021-39226, CVE-2021-43798, CVE-2025-4123. Vendor-documented path
  mitigations exist (appendix). Value: medium.

### Jenkins
- Advisories: https://www.jenkins.io/security/advisories/. Machine-readable:
  security warnings are shipped in update-center metadata
  (`update-center.actual.json`), defined in `resources/warnings.json` of
  https://github.com/jenkins-infra/update-center2. Fields per warning: `type`,
  `id`, `component` (`core` or plugin artifactId), `message`, `url`,
  `versionRanges` (https://javadoc.jenkins-ci.org/hudson/model/UpdateSite.Warning.html).
  Jenkins says reading internals is not meant as a public contract
  (https://community.jenkins.io/t/jenkins-plugins-security-warnings/2266).
  OSV Maven `org.jenkins-ci.main:jenkins-core` (259) plus `org.jenkins-ci.plugins:*`.
- Inventory: `X-Jenkins` header on localhost, or `jenkins.war` manifest; plugins
  from `$JENKINS_HOME/plugins/*.jpi` manifests.
- Value: medium-high (many CI boxes are exposed).

### GitLab
- GitLab Advisory Database: full database terms forbid third-party tools; the
  open edition https://gitlab.com/gitlab-org/advisories-community is MIT and
  delayed 30 days (https://docs.gitlab.com/user/application_security/gitlab_advisory_database/).
  That database covers dependencies, not GitLab itself. GitLab's own CVEs:
  https://gitlab.com/gitlab-org/cves and release posts. Not in OSV under the
  names tried.
- Inventory: `/opt/gitlab/version-manifest.txt` or `gitlab-rake gitlab:env:info`
  (read-only). Value: medium.

### Atlassian Confluence / Jira
- Atlassian Security Vulnerability API, public, no auth:
  `GET https://api.atlassian.com/vuln-transparency/v1/products` and `/v1/cves`
  with `products`, `cve_ids`, `version` filters
  (https://developer.atlassian.com/platform/security-vulnerability-api/). Data comes
  from the public Jira; Atlassian acknowledged at least one missing CVE in 2024
  (https://community.atlassian.com/t5/Trust-Security-questions/Feedback-about-Security-Vulnerability-API/qaq-p/2574069).
  Licence: **not stated** on the pages seen; treat as vendor terms of use.
- Inventory: Confluence `confluence/WEB-INF/lib/confluence-<ver>.jar`, or the
  version in the footer/`ajs-version-number` meta tag on localhost.
- Virtual patch: several vendor-documented path blocks (appendix). Value: medium
  (Server is end-of-life; remaining installs are exactly the unpatched ones).

### Edge appliances (Exchange, Ivanti Connect Secure, FortiOS SSL-VPN, NetScaler, GlobalProtect)
- Patching and mitigation are vendor-only (vendor XML mitigations, firmware,
  responder policies on the appliance itself). vpatch cannot sit in front of them
  in a typical deployment. Action: inventory, match against KEV, alert, and advise
  restricting management/VPN portals by source address.
- Passive version visibility is publicly documented for some: Exchange exposes a
  partial build in the `/owa/auth/<build>/` asset path and sometimes an
  `X-OWA-Version` header (Metasploit Exchange helper,
  https://docs.metasploit.com/api/Msf/Exploit/Remote/HTTP/Exchange.html);
  NetScaler login pages carry a per-build hash in `/vpn/index.html` that
  researchers mapped to versions
  (https://blog.fox-it.com/2022/12/28/cve-2022-27510-cve-2022-27518-measuring-citrix-adc-gateway-version-adoption-on-the-internet/);
  Bishop Fox described FortiGate SSL-VPN version fingerprinting
  (https://bishopfox.com/blog/cve-2023-27997-exploitable-fortigate-vulnerable,
  method not read in full). GlobalProtect: **not researched**. vpatch should only
  ever look at appliances the operator owns, from the operator's side, and prefer
  asking the operator for the version over fingerprinting.
- Value: high for alerts, low for virtual patching.

## 8. CISA KEV

- Feeds: JSON `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`,
  CSV `https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv`,
  schema `.../feeds/known_exploited_vulnerabilities_schema.json`
  (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- Licence: CC0 1.0 (https://www.cisa.gov/sites/default/files/licenses/kev/license.txt).
- Fields seen on 2026-12-18 catalog version (1,861 entries): `cveID`,
  `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`,
  `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`
  (`Known`/`Unknown`), `forensicTriage`, `notes`, `cwes`. `forensicTriage` is
  newer than most third-party schema descriptions; parse unknown fields leniently.
- Product names are free text and drift. Atlassian Confluence appears as
  "Confluence Server and Data Center", "Confluence Server and Data Server"
  (CVE-2019-3396), "Confluence Server", "Confluence Server/Data Center",
  "Confluence", "Confluence Data Center and Server" and "Multiple Products".
  Drupal appears as "Drupal Core", "Drupal core" and "Core"; Grafana under both
  "Grafana" and "Grafana Labs"; WordPress plugins under vendor "WordPress" with
  product "File Manager Plugin" etc. Match KEV by CVE id only, never by product
  string.
- Value: high as a priority signal: "installed + vulnerable + in KEV" should be
  the loudest alert vpatch emits.

## 9. Recommendations (priority order)

1. **OSV.dev as the single detector.** Use `querybatch` (chunks of at most 1,000)
   then `GET /v1/vulns/{id}` for new ids, cached on disk keyed by `modified`. For
   offline or air-gapped hosts, per-ecosystem `all.zip` plus `modified_id.csv`.
   Store upstream id, source URL and licence per record; print attribution.
2. **CISA KEV (CC0) as the priority overlay**, matched by CVE id and OSV aliases.
3. **Inventory adapters in this order:** composer.lock; dpkg (including
   `status.d`); apk; rpm-sqlite; CycloneDX/SPDX SBOM import (covers BDB/ndb rpm,
   language packages, anything Syft/Trivy can see); `docker save` reader that
   honours whiteouts.
4. **App detectors with read-only version probes** for Drupal, Magento,
   PrestaShop, Joomla, Moodle, phpMyAdmin, Jenkins, Grafana, Nextcloud,
   Confluence/Jira, GitLab, mapped to OSV names where they exist and to vendor
   sources (Atlassian API, Joomla RSS, Nextcloud GHSA repo, Jenkins warnings)
   where they do not.
5. **Curated endpoint-rule table** only for bugs with a vendor-documented, narrow
   path or parameter (appendix). Everything else: alert with fix version.
6. **Do not use** NVD as a primary source (key, 50 req/30 s, CPE mapping), the
   full GitLab Advisory Database (terms forbid it), or Chainguard feeds (NC-ND).
7. **Edge appliances:** KEV-driven alerts and exposure advice only.

## 10. Summary table

| Source | Access | Key | Limits | Data licence | Inventory match | Virtual patch | Value |
|---|---|---|---|---|---|---|---|
| OSV.dev | REST + GCS bulk | No | None documented; ~1,000/batch practical | Per upstream (CC-BY 4.0, CC-BY-SA 4.0, CC0, MIT...) | purl or name+ecosystem+version | Detector only | High |
| GHSA | REST/GraphQL + Git repo | REST optional, GraphQL yes | 60/h anon, 5,000/h token | CC-BY 4.0 | Package@version | Detector only | Medium |
| NVD API 2.0 | REST | Optional (needed in practice) | 5/30 s, 50/30 s with key | US gov; notice text required | CPE | No | Low |
| Debian tracker | JSON ~103 MB | No | Not published | Not stated (OSV copy CC-BY 4.0) | dpkg source pkg | No | Medium |
| Ubuntu | OVAL, OSV JSON (Git) | No | Not published | CC-BY-SA 4.0 | dpkg | No | High via OSV |
| Alpine secdb | JSON per release | No | Not published | CC-BY-SA 4.0 | apk | No | High |
| Red Hat | CSAF/VEX, OVAL v2, OSV | No | Not published | CC-BY 4.0 | rpm | No | Medium |
| Packagist API | REST | No | 10 concurrent, UA with contact | Not stated | composer.lock | Detector only | High (PHP) |
| FriendsOfPHP | Git YAML | No | n/a | Public domain | composer.lock | Detector only | Medium |
| Friends-of-Presta | Git Markdown | No | n/a | MIT | modules dir | Curated rules | High (PrestaShop) |
| Drupal DB | Git OSV, RSS | No | n/a | MIT | composer.lock | Some vendor mitigations | High |
| Joomla | RSS | No | n/a | Not stated | manifest XML | One known rule | Medium |
| Jenkins warnings | update-center JSON | No | n/a | Not stated | X-Jenkins / plugins | CLI rule | Medium |
| Atlassian API | REST JSON | No | Not stated | Not stated | jar/footer version | Several vendor path blocks | Medium |
| GitLab advisories-community | Git | No | n/a | MIT, 30-day delay | Dependencies only | No | Low |
| CISA KEV | JSON/CSV | No | n/a | CC0 1.0 | CVE id | Priority signal | High |

## Appendix: candidate endpoint rules

Facts verified 2026-12-21. "KEV" is the `dateAdded` from the KEV JSON of
2026-12-18. A rule is only a stop-gap and must expire when the fixed version is
detected.

| # | CVE | KEV | Affected / first fixed (vendor wording) | Deny (vendor- or advisory-documented) | Reference |
|---|---|---|---|---|---|
| 1 | CVE-2023-22515 Confluence DC/Server | Yes, 2023-10-05 | 8.0.0 to 8.5.1 (vendor list: 8.0.0-8.0.4, 8.1.0, 8.1.1, 8.1.3, 8.1.4, 8.2.0-8.2.3, 8.3.0-8.3.2, 8.4.0-8.4.2, 8.5.0, 8.5.1); <8.0.0 not affected. Fixed 8.3.3, 8.4.3, 8.5.2 (LTS) | All methods to `/setup/*` | https://confluence.atlassian.com/security/data-center-and-server-1295682276.html |
| 2 | CVE-2023-22518 Confluence DC/Server | Yes, 2023-11-07 | All versions. Fixed 7.19.16, 8.3.4, 8.4.4, 8.5.3, 8.6.1 | `/json/setup-restore.action`, `/json/setup-restore-local.action`, `/json/setup-restore-progress.action` | https://confluence.atlassian.com/security/cve-2023-22518-improper-authorization-vulnerability-in-confluence-data-center-and-server-1311473907.html |
| 3 | CVE-2022-26134 Confluence | Yes, 2022-06-02 | From 1.3.0. Fixed 7.4.17, 7.13.7, 7.14.3, 7.15.2, 7.16.4, 7.17.4, 7.18.1 | No vendor path rule (URL-filter advice was withdrawn on 2022-06-03). Alert only; a `${` in URI deny is a heuristic, not vendor guidance | https://confluence.atlassian.com/doc/confluence-security-advisory-2022-06-02-1130377146.html |
| 4 | CVE-2018-7600 Drupal | Yes, 2021-11-03 | <7.58; 8.x <8.3.9; 8.4.x <8.4.6; 8.5.x <8.5.1. Fixed 7.58, 8.3.9, 8.4.6, 8.5.1 | Vendor gives patches, no request pattern. Parameter-based rule (`#`-prefixed keys / `element_parents`) is third-party analysis: **unconfirmed by vendor** | https://www.drupal.org/sa-core-2018-002 |
| 5 | CVE-2023-23752 Joomla | Yes, 2024-01-08 | 4.0.0 through 4.2.7. Fixed 4.2.8 | Vendor names only "webservice endpoints". `/api/index.php/v1/config/application` with `public=true` comes from public exploit write-ups: **path unconfirmed by vendor**; safer rule: deny `/api/` from the internet if unused | https://developer.joomla.org/security-centre/894-20230201-core-improper-access-check-in-webservice-endpoints.html |
| 6 | CVE-2024-23897 Jenkins | Yes, 2024-08-19 | Weekly <=2.441, LTS <=2.426.2. Fixed 2.442, LTS 2.426.3, LTS 2.440.1 | Vendor workaround: disable CLI (remove CLI HTTP endpoint, disable SSHD port). Path `/cli` not named by vendor; deny `/cli` and `/cli/*` is reasonable but **unconfirmed** as complete (vendor warns other routes may exist) | https://www.jenkins.io/security/advisory/2024-01-24/, https://github.com/jenkinsci-cert/SECURITY-3314-3315/ |
| 7 | CVE-2023-46805 + CVE-2024-21887 Ivanti ICS/IPS | Yes, both 2024-01-10 | 9.x and 22.x. First patches include 9.1R14.4, 9.1R17.2, 9.1R18.3, 22.4R2.2, 22.5R1.1 (secondary sources; vendor KB not readable) | Vendor-only (XML mitigation import). Exploit paths start `/api/v1/totp/user-backup-code/../../` (Rapid7). Alert only | https://www.rapid7.com/blog/post/ra-cve-2023-46805-analysis/ |
| 8 | CVE-2019-19781 Citrix ADC/Gateway | Yes, 2021-11-03 | 10.5, 11.1, 12.0, 12.1, 13.0. Fixed 11.1.63.15, 12.0.63.13, 12.1.55.18, 13.0.47.24; 10.5 build **unconfirmed** | Vendor responder policy on the appliance: 403 for `/vpns/` without VPN session and for `/../`. Vendor-only | https://support.citrix.com/s/article/CTX267679-mitigation-steps-for-cve201919781 |
| 9 | CVE-2022-41040 (+41082) Exchange | Yes, both 2022-09-30 | Exchange 2013/2016/2019. Fixed November 2022 SU | IIS URL Rewrite `.*autodiscover\.json.*Powershell.*` on `{UrlDecode:{REQUEST_URI}}`; Microsoft no longer recommends it, it was bypassed. Vendor-only | https://kb.cert.org/vuls/id/915563 |
| 10 | CVE-2021-22205 GitLab CE/EE | Yes, 2021-11-03 | >=11.9 <13.8.8, >=13.9 <13.9.6, >=13.10 <13.10.3 | No vendor endpoint rule (image upload to ExifTool). Alert only | https://cveawg.mitre.org/api/cve/CVE-2021-22205 |

| # | CVE | KEV | Affected / first fixed | Deny | Reference |
|---|---|---|---|---|---|
| 11 | CVE-2024-27956 WP Automatic | No | <=3.92.0 (CNA); fixed 3.92.1, file removed | POST `/wp-content/plugins/wp-automatic/inc/csv.php` (params `q`, `auth`, `integ`) | https://patchstack.com/articles/critical-vulnerabilities-patched-in-wordpress-automatic-plugin/ |
| 12 | CVE-2024-11972 Hunk Companion | No | <1.9.0; fixed 1.9.0 | POST REST `/wp-json/hc/v1/themehunk-import` (and `?rest_route=/hc/v1/themehunk-import`) | https://wpscan.com/vulnerability/4963560b-e4ae-451d-8f94-482779c415e4/ |
| 13 | CVE-2024-10924 Really Simple Security (Free/Pro/Pro Multisite) | No | 9.0.0 to 9.1.1.1; fixed 9.1.2 | POST REST `/wp-json/reallysimplessl/v1/two_fa/skip_onboarding` (route from SonicWall write-up; vendor CNA names the two-factor REST actions) | https://www.wordfence.com/threat-intel/vulnerabilities/id/7d5d05ad-1a7a-43d2-bbbf-597e975446be |
| 14 | CVE-2023-6875 Post SMTP | No | <=2.8.7; fixed 2.8.8 | REST `/wp-json/post-smtp/v1/connect-app` (CNA: "connect-app REST endpoint"; full path from exploit templates) | https://cveawg.mitre.org/api/cve/CVE-2023-6875 |
| 15 | CVE-2023-5360 Royal Elementor Addons | No | <1.3.79 (also mis-numbered 1.4.78); fixed 1.3.79 | POST `/wp-admin/admin-ajax.php` with `action=wpr_addons_upload_file` from unauthenticated clients; action name from Exploit-DB 52127, **not named by vendor/WPScan** | https://wpscan.com/blog/unauthenticated-file-upload-vulnerability-addressed-in-royal-elementor-addons-and-templates-1-3-79/ |
| 16 | CVE-2023-32243 Essential Addons for Elementor | No | 5.4.0 to 5.7.1; fixed 5.7.2 | Any POST (handled on `init`, not a named AJAX action) carrying `eael-resetpassword-submit` together with `rp_login` from an unauthenticated client | https://patchstack.com/articles/critical-privilege-escalation-in-essential-addons-for-elementor-plugin-affecting-1-million-sites/ |
| 17 | CVE-2025-3102 OttoKit/SureTriggers | No | <=1.0.78; fixed 1.0.79 (1.0.83+ also fixes CVE-2025-27007) | POST REST `/wp-json/sure-triggers/v1/automation/action` (and `rest_route=` form); exploit marker: empty `St-Authorization` header | https://www.wordfence.com/blog/2025/04/100000-wordpress-sites-affected-by-administrative-user-creation-vulnerability-in-suretriggers-wordpress-plugin/ |

Existing rules, KEV status (2026-12-18): CVE-2020-25213 wp-file-manager yes
(2021-11-03); CVE-2019-9978 social-warfare yes (2021-11-03); CVE-2023-6553
backup-migration no; CVE-2024-25600 bricks no; CVE-2021-24284 kaswara no.

Additional KEV-listed bugs with a vendor-documented narrow deny:

| CVE | KEV | Affected / fixed | Deny | Reference |
|---|---|---|---|---|
| CVE-2021-39226 Grafana | Yes, 2022-08-25 | 2.0.1 to 8.1.5; fixed 7.5.11, 8.1.6 | `/api/snapshots/:key`, `/api/snapshots-delete/:deleteKey`, `/dashboard/snapshot/:key` ("no normal function") | https://grafana.com/blog/grafana-7-5-11-and-8-1-6-released-with-critical-security-fix/ |
| CVE-2021-43798 Grafana | Yes, 2025-10-09 | 8.0.0-beta1 to 8.3.0; fixed 8.0.7, 8.1.8, 8.2.7, 8.3.1 | Normalise the path in a reverse proxy; deny `/public/plugins/<id>/` requests containing `..` or encoded traversal | https://osv.dev/vulnerability/GHSA-8pjx-jj86-j47p |
| CVE-2019-11581 Jira Server/DC | Yes, 2022-03-07 | 4.4.0 to <7.6.14, 7.7.0 to <7.13.5, 8.0.0 to <8.0.3, 8.1.0 to <8.1.2, 8.2.0 to <8.2.3; fixed 7.6.14, 7.13.5, 8.0.3, 8.1.2, 8.2.3 | `/secure/ContactAdministrators*`, `/secure/admin/SendBulkMail!default.jspa`, `/admin/SendBulkMail!default.jspa`, `/SendBulkMail!default.jspa` | https://confluence.atlassian.com/jira/jira-security-advisory-2019-07-10-973486595.html |
| CVE-2019-6340 Drupal 8 REST | Yes, 2022-03-25 | 8.5.x <8.5.11, 8.6.x <8.6.10; fixed 8.5.11, 8.6.10 | Vendor: disable web services modules or block GET, PUT, PATCH and POST to web services resources; the exact path set depends on which REST resources are enabled, so vpatch needs the site's REST config (no single path) | https://www.drupal.org/sa-core-2019-003 |
| CVE-2020-11738 Duplicator | Yes, 2021-11-03 | <1.3.28 (Pro <3.8.7.1); fixed 1.3.28 | `admin-ajax.php` with `action=duplicator_download` or `action=duplicator_init` where `file` contains `..` | https://cveawg.mitre.org/api/cve/CVE-2020-11738 |
