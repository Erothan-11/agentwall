<!-- Copyright (c) 2026 Fran Rudes (@Erothan-11) -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# vpatch

`agentwall vpatch` answers one question every morning: is anything installed on my servers known to be vulnerable, and is it being exploited? It started with WordPress (core, plugins, themes) and now also reads OS packages (Debian, Ubuntu, Alpine, RPM distributions), language dependencies from lock files, SBOMs, container images, and self-hosted applications such as Drupal, Magento, Jenkins, Grafana or Confluence. When the answer is yes and the vulnerable request is known, it writes a temporary deny rule for that request (nginx, Apache, Traefik, ModSecurity/Coraza, Cloudflare, or a WordPress mu-plugin), alerts, and removes the rule once the component is updated.

```
inventory  ──►  feeds (KEV, EPSS, Wordfence, OSV)  ──►  matches by priority  ──►  curated endpoint rules
WP-CLI / file / exposure                              check, alerts               apply ─ test ─ reload
lock files / SBOM / dpkg / apk / image / apps                                     expire when fixed or TTL ends
```

```
python3 -m agentwall vpatch inventory [--config FILE] [-o FILE] [--packages [SITE=][KIND:]FILE]...
python3 -m agentwall vpatch update    [--config FILE] [--inventory FILE] [--packages ...]
python3 -m agentwall vpatch check     [--config FILE] [--inventory FILE] [--exposure REPORT] [--packages ...] [--json] [--fail-on LEVEL] [--all] [--update] [--no-alerts]
python3 -m agentwall vpatch rules     [--config FILE] [--inventory FILE] [--target LIST|all] [-o DIR]
python3 -m agentwall vpatch apply     [--config FILE] [--inventory FILE] [--write]
python3 -m agentwall vpatch status    [--config FILE] [--json]
python3 -m agentwall vpatch expire    [--config FILE] [--inventory FILE] [--write] [--ttl-only]
```

`--packages` is accepted by every command that reads the inventory. `--config` falls back to `$AGENTWALL_VPATCH_CONFIG`. [examples/vpatch.ini](../examples/vpatch.ini) documents every key with its default; unknown sections and keys are errors. Only `update` goes online. `apply` and `expire` show a diff and write nothing without `--write` (or `[apply] dry_run = no`).

## Setup, end to end

1. **Inventory.** On the server, WP-CLI is the reliable source. vpatch runs exactly three read-only commands per install and nothing else through the configured prefix:

   ```
   wp core version
   wp plugin list --format=json --fields=name,status,version,update_version
   wp theme list  --format=json --fields=name,status,version,update_version
   ```

   ```ini
   [inventory]
   source = wp-cli
   command = wp
   extra_args = --allow-root --skip-plugins --skip-themes
   # one install per container: docker exec [-u USER] CONTAINER wp ...
   containers = shop1_wp shop2_wp
   docker = sudo -n docker
   ```

   `--skip-plugins --skip-themes` keeps WP-CLI from loading the very code you are worried about. To work on a laptop, run `vpatch inventory -o inventory.json` on the server (or the three commands by hand) and copy the file; [examples/inventory-sample.json](../examples/inventory-sample.json) shows the format. `--exposure REPORT` adds versions seen from outside by `agentwall exposure` (generator tag, plugin `readme.txt` Stable tag, theme `style.css`), marked `[passive]` and lower confidence.

2. **Feeds.** Get a free Wordfence Intelligence API key (wordfence.com account, Integrations), put it in the environment or a file, and download:

   ```
   $ export AGENTWALL_WORDFENCE_KEY=...        # or [feed:wordfence] api_key_file = /etc/agentwall/wordfence.key
   $ python3 -m agentwall vpatch update --config /etc/agentwall/vpatch.ini
   Updating feeds into /var/cache/agentwall/feeds
     [OK]   kev        3 record(s)
     [OK]   wordfence  9 record(s)
     [OK]   epss       4 record(s)
   ```

   (That run used the hand-written fixtures of the test suite served from 127.0.0.1; the real catalogues hold thousands of records.) EPSS is fetched only for the CVEs that matched your inventory. Without a key the Wordfence feed is skipped with a note; KEV and EPSS still work, and the curated rules below still apply because they carry their own version ranges.

3. **Check.** Run it daily (cron or a systemd timer) after `update`. It exits 1 when a match is at `--fail-on` (default `high`) or above and sends one alert per new match at the `[alerts] on` levels (default `critical high`) through the respond notifier (ntfy, webhook, mail). The same match is never alerted twice.

4. **Patch.** `vpatch apply` shows which virtual patches would be added and the diff of the rule files; `apply --write` writes them, runs every `test_commands` line, puts the previous files back if one fails, and runs `reload_command` once if all pass. Include the files once:

   ```nginx
   http {
       include /etc/agentwall/vpatch/vpatch-http.conf;
       server {
           include /etc/agentwall/vpatch/vpatch-server.conf;
           ...
       }
   }
   ```

   Apache: `Include /etc/agentwall/vpatch/vpatch-apache.conf` in each `<VirtualHost>`. Traefik: point the file provider at the directory (or copy `vpatch-traefik-v3.yml`). ModSecurity/Coraza: `Include` `vpatch-modsecurity.conf` after the CRS setup. Cloudflare: `vpatch-cloudflare.json` holds custom rules to add yourself; no API call is made.

5. **Update and expire.** Update the component (by hand, or with [wp-safe-update](https://github.com/Erothan-11/wp-safe-update) if `[update] update = yes`), then `vpatch expire --write`. Rules whose component is now at or past the fixed version, or no longer installed, are removed; so are rules whose TTL ended (`[vpatch] ttl`, default 14 days, renewed by `apply` while the component is still vulnerable). Put `apply --write` and `expire --write` in the same daily job.

## Beyond WordPress: packages, images and applications

The research behind this part (which sources, their access, keys, limits and licences) is in [docs/research/vpatch-ecosystems.md](research/vpatch-ecosystems.md). In short: [OSV.dev](https://osv.dev) is the one detector for packages, because it already aggregates the GitHub Advisory Database, the language databases (PyPA, Go, RustSec, Packagist through GHSA), Debian, Ubuntu, Alpine, Red Hat, AlmaLinux, Rocky, SUSE and others in one schema, with no key. CISA KEV stays the priority overlay. NVD is not used (it needs a key in practice, is rate limited and matches by CPE, which does not map to installed packages), nor are feeds whose terms forbid redistribution or commercial use.

### Package sources

`[inventory] packages` (or `--packages`, repeatable) takes one `[SITE=][KIND:]PATH` per word. The kind is guessed from the file name when left out; `SITE=` names the site in reports (default: `local` for OS databases, the directory for lock files, `image:<tag>` for images).

| Kind | File | Ecosystem in OSV | Notes |
|---|---|---|---|
| `dpkg` | `/var/lib/dpkg/status` (and `status.d/` in distroless images) | `Debian:12`, `Ubuntu:24.04:LTS`, ... from `os-release` | source package names and versions, as the Debian and Ubuntu advisories use them; packages not installed are skipped |
| `apk` | `/lib/apk/db/installed` | `Alpine:v3.20`, `Wolfi`, `Chainguard` | origin (source) package names |
| `rpm` | a list from `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'` | `Red Hat`, `AlmaLinux:9`, `Rocky Linux:9`, `openSUSE`, ... | the rpm database itself is binary (SQLite, BDB, ndb); export the list, or use an SBOM |
| `composer` | `composer.lock` | `Packagist` | `packages` and `packages-dev` |
| `npm`, `yarn`, `pnpm` | `package-lock.json` (v1 to v3), `yarn.lock`, `pnpm-lock.yaml` | `npm` | |
| `pip`, `poetry`, `pipenv` | `requirements*.txt` (pinned `==` only), `poetry.lock`, `Pipfile.lock` | `PyPI` | names normalised as in PEP 503 |
| `gomod` | `go.mod` | `Go` | |
| `gem` | `Gemfile.lock` | `RubyGems` | |
| `sbom` | CycloneDX or SPDX JSON (from Syft, Trivy, `docker sbom`, ...) | from each component's purl | the easiest way to cover rpm databases and anything else a scanner can see |
| `image` | a `docker save IMAGE -o FILE` tarball | from the image's `os-release` | layers applied in `manifest.json` order, whiteouts honoured, layers streamed (not unpacked to disk), then the dpkg and apk databases read; an rpm database is reported with a pointer to an SBOM |

`os_release` points at the `os-release` file that names the distribution for `dpkg` and `apk` (default: `etc/os-release` or `usr/lib/os-release` in the root file system the database belongs to, so `/var/lib/dpkg/status` reads `/etc/os-release`). Nothing is executed: every source is a file that vpatch reads.

### Applications

`[inventory] apps = jenkins=2.426.2 confluence=8.5.1` declares self-hosted applications; `exposure` also recognises them from outside (see [docs/exposure.md](exposure.md#what-is-checked)) and `--exposure REPORT` adds what it found. [signatures/apps.ini](../signatures/apps.ini) maps each application to its OSV package where one exists (Drupal, Joomla, Magento, PrestaShop, Moodle and phpMyAdmin on Packagist, Grafana on Go, Jenkins on Maven) and to its CISA KEV vendor and product names. Three things can match an application:

- an OSV record for its package, compared with that ecosystem's rules;
- a curated rule of type `app` whose version range includes it (the ranges come from the vendor advisories): it is listed as its own match, with the rule as virtual patch;
- CISA KEV entries for the product that nothing above covered. KEV has no version ranges, so this row says "check version X against the vendor advisories for CVE-..." at `high` when an entry was added in the last `[vpatch] kev_product_days` (365), `medium` otherwise. Edge appliances (Exchange, Ivanti, FortiGate, NetScaler, GlobalProtect) only get this row: only the vendor can patch them.

### OSV feed

```ini
[feed:osv]
# api: one querybatch per 500 package versions; only records that changed are fetched again.
# zip: download <ecosystem>/all.zip for each ecosystem in the inventory: nothing about the
#      inventory leaves the host, at the cost of a larger download.
mode = api
# ecosystems = Debian:12 npm      (zip mode; default: the ecosystems of the inventory)
```

In `api` mode the names and versions of your packages are sent to api.osv.dev (that is how the batch query works); use `zip` mode where that matters. Each record is cached under `feeds/osv/` and fetched again only when its `modified` date changes. `check` warns when a package version was not in the last query. Every report that used OSV ends with an attribution line naming the upstream databases and their licences (most are CC-BY 4.0, Ubuntu and Alpine CC-BY-SA 4.0, RustSec CC0); records keep their link to osv.dev. Records from databases that forbid redistribution (Chainguard: CC-BY-NC-ND) are flagged in that line. Withdrawn records are ignored.

A run of the test suite's end-to-end case (a Debian 12 dpkg status, an npm lock file named `app1` and `confluence=8.5.1`, against a local OSV and KEV stub with fictional `CVE-2026-9xxxx` records):

```
$ python3 -m agentwall vpatch check --config vpatch.ini
agentwall vpatch 0.1.0
  4 component(s) on 2 site(s), 3 feed record(s) read
  matches: critical 1, high 4, medium 0, low 0

Matches (highest priority first)
  priority  site   component               installed         fixed in          CVE             KEV      EPSS  CVSS  exploited       action
  critical  local  examplessl (Debian:12)  3.0.11-1~deb12u1  3.0.11-1~deb12u2  CVE-2026-90103  yes      -     -     yes (KEV)       update to 3.0.11-1~deb12u2 or later
  high      app1   example-lib (npm)       1.4.1             1.4.2             CVE-2026-90101  no       -     9.8   -               update to 1.4.2 or later
  high      local  confluence (app)        8.5.1             none              CVE-2026-90201  product  -     -     product in KEV  check version 8.5.1 against the vendor advisories for CVE-2026-90201; update to the vendor's latest fixed release
  high      local  confluence (app)        8.5.1             none              CVE-2023-22515  no       -     -     yes (reported)  update to the fixed release of your branch (see the advisory); virtual patch: confluence-setup
  high      local  confluence (app)        8.5.1             none              CVE-2023-22518  no       -     -     yes (reported)  update to the fixed release of your branch (see the advisory); virtual patch: confluence-setup-restore
...
Vulnerability data: OSV.dev, https://osv.dev - records from Debian Security Tracker (converted by OSV) (CC-BY 4.0); GitHub Advisory Database (CC-BY 4.0); each record links to its OSV page.
```

(With the real KEV, CVE-2023-22515 and CVE-2023-22518 are in the catalogue, so those two rows are critical.)

## A run

From the test suite: the sample inventory (two fictional sites on example.com and example.org) against the hand-written fixtures of the three feeds, served from 127.0.0.1.

```
$ python3 -m agentwall vpatch check --config vpatch.ini
agentwall vpatch 0.1.0
  11 component(s) on 2 site(s), 9 feed record(s) read
  matches: critical 2, high 4, medium 1, low 2

Matches (highest priority first)
  priority  site              component        installed  fixed in  CVE             KEV  EPSS       CVSS  exploited              action
  critical  www.example.com   wp-file-manager  6.0        6.9       CVE-2020-25213  yes  0.974 p99  10.0  yes (KEV)              update to 8.0.1 (available); virtual patch: wp-file-manager-connector
  critical  www.example.com   example-forms    2.4.0      2.4.1     CVE-2026-90001  yes  0.912 p99  9.8   yes (KEV, ransomware)  update to 2.4.1 (available)
  high      shop.example.org  example-gallery  1.2.0      none      CVE-2026-90002  no   0.420 p97  6.4   -                      no fixed version: remove or deactivate
  high      www.example.com   example-gallery  1.2        none      CVE-2026-90002  no   0.420 p97  6.4   -                      no fixed version: remove or deactivate
  high      www.example.com   bricks (theme)   1.9.6      1.9.6.1   CVE-2024-25600  no   -          10.0  yes (reported)         update to 1.9.6.1 (available); virtual patch: bricks-render-element
  high      www.example.com   kaswara          3.0.1      none      CVE-2021-24284  no   -          10.0  yes (reported)         no fixed version: remove or deactivate; virtual patch: kaswara-upload-font-icon
  medium    www.example.com   wordpress        6.4.2      6.4.3     CVE-2026-90004  no   -          7.5   -                      update to 6.4.3 or later
  (+2 low; --all to list them)

Details
  critical wp-file-manager@6.0: File Manager 6.0 - 6.8 - Unauthenticated Remote Code Execution
      https://www.wordfence.com/threat-intel/vulnerabilities/id/0b7f2a10-0004-4c1e-9a00-000000000004?source=api-prod
  ...

Vulnerability data: Wordfence Intelligence (Defiant Inc.), https://www.wordfence.com/threat-intel/ - each record links to its source page.
```

The `example-*` components and the `CVE-2026-9000x` ids are fictional fixtures. `1.2` matched `1.0 - 1.2.0` (missing parts count as zero) and `3.0.0-beta2` matched `< 3.0.0` (a pre-release is below its release; that one is low and hidden without `--all`).

```
$ python3 -m agentwall vpatch apply --config vpatch.ini --write
add     bricks-render-element: www.example.com: bricks@1.9.6, CVE-2024-25600, until 2026-12-28T16:37:03Z
add     kaswara-upload-font-icon: www.example.com: kaswara@3.0.1, CVE-2021-24284, until 2026-12-28T16:37:03Z
add     wp-file-manager-connector: www.example.com: wp-file-manager@6.0, CVE-2020-25213, until 2026-12-28T16:37:03Z
note    example-forms@2.4.0 on www.example.com (CVE-2026-90001): no endpoint rule known; update to 2.4.1 (available)
note    example-gallery@1.2.0 on shop.example.org (CVE-2026-90002): no endpoint rule known; no fixed version: remove or deactivate
note    example-gallery@1.2 on www.example.com (CVE-2026-90002): no endpoint rule known; no fixed version: remove or deactivate
wrote /etc/agentwall/vpatch/vpatch-http.conf, /etc/agentwall/vpatch/vpatch-modsecurity.conf, /etc/agentwall/vpatch/vpatch-server.conf

$ python3 -m agentwall vpatch status --config vpatch.ini
agentwall vpatch status: 3 active rule(s), state /var/lib/agentwall/vpatch-state.json
  rule                       kind     covers                                CVE             fixed    expires               left
  bricks-render-element      curated  www.example.com: bricks@1.9.6         CVE-2024-25600  1.9.6.1  2026-12-28T16:37:03Z  7.0d
  kaswara-upload-font-icon   curated  www.example.com: kaswara@3.0.1        CVE-2021-24284  -        2026-12-28T16:37:03Z  7.0d
  wp-file-manager-connector  curated  www.example.com: wp-file-manager@6.0  CVE-2020-25213  6.9      2026-12-28T16:37:03Z  7.0d
```

The nginx file it wrote (two long lines abridged with `...`: every character of a parameter name and value is matched literally or as its `%XX` escape, see [Encodings](#encodings)):

```nginx
map "$request_method:$uri?$args" $aw_vpatch {
    default "";
    # bricks-render-element | covers www.example.com: bricks@1.9.6 | CVE-2024-25600 unauthenticated remote code execution through the render_element REST route | expires 2026-12-28T16:37:03Z
    "~*^[A-Z]+:/wp-json/bricks/v1/render_element\\?" "bricks-render-element";
    "~*^[A-Z]+:[^?]*\\?(?=(?:.*&)?(?:r|%72)(?:e|%65)(?:s|%73)(?:t|%74)(?:_|%5F|\\.|%2E|\\+|%20|\\[|%5B)(?:r|%72)...(?:&|$))" "bricks-render-element";
    # kaswara-upload-font-icon | ... | expires 2026-12-28T16:37:03Z
    # body parameters (action) are not visible here: only the query string form is denied; use the ModSecurity/Coraza rule or the WordPress bridge for the body
    "~*^(?:POST):/wp-admin/admin-ajax\\.php\\?(?=(?:.*&)?(?:a|%61)(?:c|%63)(?:t|%74)(?:i|%69)(?:o|%6F)(?:n|%6E)=(?:u|%75)(?:p|%70)...(?:&|$))" "kaswara-upload-font-icon";
    # wp-file-manager-connector | covers www.example.com: wp-file-manager@6.0 | ... | expires 2026-12-28T16:37:03Z
    "~*^[A-Z]+:/wp-content/plugins/wp-file-manager/lib/php/connector\\.minimal\\.php\\?" "wp-file-manager-connector";
}
```

## Priority

| Level | When |
|---|---|
| critical | the CVE is in CISA KEV: exploited in the wild |
| high | EPSS at least `epss_high` (default 0.1), CVSS 9.0 or more, or a curated rule says exploitation has been reported |
| medium | CVSS 7.0 or more, or EPSS percentile 0.9 or more |
| low | the rest, and records the feed marks informational |

OSV records without a CVSS v3 vector use their GitHub severity rating (critical counts as CVSS 9.0 or more, high as 7.0 or more). An application whose product is in KEV but whose version cannot be checked is `high` (an entry added within `kev_product_days`) or `medium`, and its KEV column says `product`.

Inside a level, KEV first, then EPSS, then CVSS. The `exploited` column says `yes (KEV)` (with `ransomware` when CISA lists known ransomware use) or `yes (reported)` for curated rules marked `exploited = yes`. The action column names the lowest fixed version above the installed one, says when WP-CLI already offers it, and names the virtual patch if there is one.

A component whose version cannot be read (empty, `trunk`) only matches records that affect every version or are in KEV, and the row says "check the installed version"; the other records are counted, not listed.

## Version matching

[agentwall/vpatch/versions.py](../agentwall/vpatch/versions.py) compares versions the way plugin authors write them: numeric parts as numbers, missing parts as zero (`1.2` = `1.2.0`), `v` prefixes and `+build` ignored, and pre-releases below their release (`dev < alpha < beta < RC < release < p1`). Ranges accept `*`, `<= 1.4.2`, `< 2.0`, `>= 1.0, < 1.5`, `1.0 - 1.4.2`, `* - 1.4.2`, `= 1.3.0` and several ranges joined with `|`. Wordfence ranges come with explicit inclusive flags and are used as they are. The tests cover these cases, including unreadable versions, which never match or fail to match silently.

Packages are compared with the rules of their own ecosystem ([agentwall/vpatch/ecosystems.py](../agentwall/vpatch/ecosystems.py)), each checked against the reference implementation's own test vectors:

| Comparator | Ecosystems | Rules |
|---|---|---|
| dpkg | Debian, Ubuntu | epoch, upstream, revision; `~` sorts before anything, letters before other characters (dpkg `verrevcmp`) |
| rpm | Red Hat, AlmaLinux, Rocky Linux, openSUSE, SUSE, Mageia, openEuler, Photon OS | `rpmvercmp` with epoch, `~` (pre-release) and `^` (post-release) |
| apk | Alpine, Wolfi, Chainguard | digits, letter, `_alpha`/`_beta`/`_pre`/`_rc` below the release, `_p` above, `-rN` |
| semver | npm, crates.io, Go (with or without `v`), Hex, Pub, SwiftURL | SemVer 2.0 precedence, build metadata ignored |
| nuget | NuGet | SemVer with a fourth number, case-insensitive pre-release |
| pep440 | PyPI | epochs, pre, post and dev releases, local versions (the `packaging` sort key) |
| maven | Maven | Maven 3 `ComparableVersion`: qualifiers `alpha < beta < milestone < rc < snapshot < release < sp`, `ga` and `final` equal to the release |
| gem | RubyGems | `Gem::Version`: segments, letters make a pre-release |
| php | Packagist, WordPress, applications | the comparison described above |

OSV ranges are read the way the schema defines them: `introduced`, `fixed`, `last_affected` and `limit` events in order, `introduced: 0` meaning every earlier version, plus the explicit `versions` list. `GIT` ranges are ignored. A package in an ecosystem without a comparator (Hackage, CRAN, Bioconductor, ...) is never guessed: it matches only when its exact version is listed, or when OSV.dev itself answered that version in `api` mode (the row then says "matched by OSV.dev"); otherwise the summary counts it under "cannot compare".

## Virtual patches

Feeds say which versions are vulnerable, rarely which request triggers the bug. [signatures/vpatch-rules.ini](../signatures/vpatch-rules.ini) maps a component and version range to the request to deny: paths, methods, query parameters, request parameters (query or body, like `$_REQUEST`) and WordPress REST routes. A REST route is denied both as `/wp-json/<route>` and as `?rest_route=<route>` on any path, with `/` also accepted as `%2F`, because WordPress serves both. The built-in set covers seventeen well-known bugs, taken from their public advisories (sources in each section's `reference` and in the appendix of [docs/research/vpatch-ecosystems.md](research/vpatch-ecosystems.md)):

| Rule | Component | Denies |
|---|---|---|
| `wp-file-manager-connector` | wp-file-manager 6.0 - 6.8 (CVE-2020-25213) | the elFinder example connector `connector.minimal.php` |
| `social-warfare-swp-debug` | social-warfare < 3.5.3 (CVE-2019-9978) | `swp_debug=load_options` on any path |
| `backup-migration-heart` | backup-backup <= 1.3.7 (CVE-2023-6553) | direct requests to `includes/backup-heart.php` |
| `bricks-render-element` | bricks theme <= 1.9.6 (CVE-2024-25600) | the `bricks/v1/render_element` REST route |
| `kaswara-upload-font-icon` | kaswara, every version (CVE-2021-24284, no fix) | POST with `action=uploadFontIcon` to `admin-ajax.php` |
| `wp-automatic-csv` | wp-automatic <= 3.92.0 (CVE-2024-27956) | direct requests to `inc/csv.php` |
| `hunk-companion-import` | hunk-companion < 1.9.0 (CVE-2024-11972) | POST to the `hc/v1/themehunk-import` route |
| `really-simple-security-2fa` | really-simple-ssl 9.0.0 - 9.1.1.1 (CVE-2024-10924) | POST to the `reallysimplessl/v1/two_fa/skip_onboarding` route |
| `post-smtp-connect-app` | post-smtp <= 2.8.7 (CVE-2023-6875) | the `post-smtp/v1/connect-app` route |
| `suretriggers-automation-action` | suretriggers <= 1.0.78 (CVE-2025-3102) | POST to the `sure-triggers/v1/automation/action` route |
| `duplicator-download`, `duplicator-init` | duplicator < 1.3.28 (CVE-2020-11738) | `action=duplicator_download` or `duplicator_init` with `..` in `file` |
| `confluence-setup` | Confluence 8.0 - 8.5.1 by branch (CVE-2023-22515) | `/setup/*`, as Atlassian's own mitigation |
| `confluence-setup-restore` | Confluence before 7.19.16, 8.3.4, 8.4.4, 8.5.3, 8.6.1 (CVE-2023-22518) | the `/json/setup-restore*.action` endpoints |
| `jira-contact-administrators` | Jira 4.4 - 8.2.2 by branch (CVE-2019-11581) | the Contact Administrators form and `SendBulkMail` |
| `jenkins-cli` | Jenkins before 2.426.3 / 2.440.1, and 2.441 (CVE-2024-23897) | `/cli` (the vendor workaround: disable the CLI) |
| `grafana-snapshots` | Grafana 2.0.1 - 7.5.10, 8.0.0 - 8.1.5 (CVE-2021-39226) | the snapshot API and pages |

It is a starting set, not a database: check the advisory before you rely on a rule, and add your own in `[rules] file`, which overrides built-in sections of the same name. Denying an endpoint usually disables the feature behind it too (the Bricks builder cannot render elements while the rule is on); that is the trade-off of a virtual patch. For critical and high matches without a curated rule, `[rules] fallback = plugin-php` denies direct requests to PHP files under the plugin's directory. It is off by default because plugins that serve their own PHP entry points break under it.

Every rule carries its expiry and the `site: slug@version` entries it covers, in a comment (nginx, Apache, Traefik), a `tag` (ModSecurity) or the description (Cloudflare). ModSecurity rule ids are 9524001 to 9524999.

| Target | Files | Sees the body | Notes |
|---|---|---|---|
| nginx | `vpatch-http.conf` (map), `vpatch-server.conf` (403) | no | one `map` over `$request_method:$uri?$args`; `$uri` is decoded and normalised, the query string is raw |
| Apache | `vpatch-apache.conf` | no | mod_rewrite, `[F]` |
| Traefik | `vpatch-traefik-v3.yml`, `vpatch-traefik-v2.yml` | no | routers with priority above 200000 to `noop@internal` behind an `ipAllowList` that admits nobody; v2 matches paths and values case-sensitively |
| ModSecurity / Coraza | `vpatch-modsecurity.conf` | yes (phase 2, `ARGS`) | `REQUEST_FILENAME` with `t:urlDecodeUni,t:normalizePath` |
| Cloudflare | `vpatch-cloudflare.json` | no | WAF custom rule expressions; rules that need the body are listed as `partial` |
| WordPress (`wordpress`) | `vpatch-wordpress.json`, read by [contrib/vpatch-wp/agentwall-vpatch.php](../contrib/vpatch-wp/agentwall-vpatch.php) | yes | a mu-plugin that runs before any plugin: the rules as data (paths as regexes, methods, query and request parameters with globs, REST routes); see below |

Where a target cannot read the request body, a request-parameter rule is written for the query string only and the file says so; use the ModSecurity/Coraza rule or the WordPress bridge for those.

### Encodings

PHP decodes the query string before a plugin sees it, and it also turns `.`, space and `[` in parameter names into `_` (so `swp.debug=...` arrives as `swp_debug`). nginx `$args`, Apache `%{QUERY_STRING}` and Cloudflare's raw query string do not decode anything, so a rule that only matched `swp_debug=load_options` could be passed with `swp%5Fdebug=load%5Foptions` or `swp.debug=load_options`. Query rules for nginx, Apache and Traefik therefore match every character either literally or as its `%XX` escape, `_` in a name also as `.`, `+`, `%20` or `[`, and `/` in a route also as `%2F`; the method and path are matched on the decoded, normalised path the server gives. ModSecurity rules select arguments by a name regex (`ARGS_GET:/^swp[_.\x20\[]debug$/`) because it decodes names but does not apply PHP's rewriting. Double encoding (`%255F`) is not decoded by PHP either, so it does not reach the vulnerable code and is not matched.

### WordPress bridge

For sites without ModSecurity, `[apply] targets = nginx wordpress` (or `--target wordpress`) also writes `vpatch-wordpress.json`. Copy [contrib/vpatch-wp/agentwall-vpatch.php](../contrib/vpatch-wp/agentwall-vpatch.php) to `wp-content/mu-plugins/` and point it at the file with `define('AGENTWALL_VPATCH_RULES', '/etc/agentwall/vpatch/vpatch-wordpress.json');` in `wp-config.php` (default: `wp-content/agentwall/vpatch-wordpress.json`). It runs before any regular plugin loads, reads the decoded `$_GET`, `$_POST` and JSON bodies, matches REST routes both as `/wp-json/...` and `?rest_route=`, checks again in `rest_pre_dispatch` with the route WordPress parsed, skips rules past their expiry, and answers 403 with an `X-Agentwall-Vpatch` header naming the rule. It needs no database access and does nothing when the file is missing or unreadable. The mu-plugin has not been run against a live WordPress in this repository's tests (no PHP in the test environment); review it before you install it.

## Writing safely

- Files are written only into `[apply] directory`, under fixed names; a symbolic link there is refused.
- Each file is written to a temporary file and renamed.
- Every `test_commands` line must succeed (for example `nginx -t`, `apachectl -t`); if one fails, every file is put back as it was, the state is not saved and nothing is reloaded.
- `reload_command` is the only service command ever run, once per apply, after the tests passed and a file changed. Without it, vpatch reloads nothing.
- An `apply` that would change nothing writes nothing, and a renewal only happens past half of the TTL, so a frequent job does not reload every time.
- The state file (`[vpatch] state`, mode 600) holds the active rules and which matches were alerted; the rule files are rendered from it, so a hand edit in a rule file never survives.

### wp-safe-update

With `[update] update = print`, `apply` prints a [wp-safe-update](https://github.com/Erothan-11/wp-safe-update) command for each critical or high match that has a fixed version; with `update = yes`, `apply --write` runs it. Each command updates one plugin or theme: vpatch writes an exclude file with every other installed slug of that site next to the state file and passes it with `--exclude-file`. The target comes from `[inventory] containers` (`--container NAME`), from `[update] target` (`{site}` is replaced) or from `[inventory] path`. The default is `update = no`: nothing is generated and nothing runs.

## Feeds: access, limits and licences

| Feed | Implemented | Access | Terms |
|---|---|---|---|
| CISA KEV | yes, `[feed:kev]` | public JSON, no key | Published by CISA under CC0 1.0 (`www.cisa.gov/sites/default/files/licenses/kev/license.txt`). vpatch matches it by CVE id (also through OSV aliases) and, for applications, by vendor and product name. |
| FIRST EPSS | yes, `[feed:epss]` | public API `api.first.org/data/v1/epss`, no key; vpatch batches the matched CVEs (query under 2000 characters). `mode = csv` downloads the daily bulk file instead. | Free of charge from FIRST. Credit EPSS and FIRST when you publish scores; check first.org/epss for current usage guidance. |
| Wordfence Intelligence | yes, `[feed:wordfence]` | v3 production feed, `Authorization: Bearer <key>`; the key is free with a wordfence.com account (Integrations). Requested too often, the API answers 429: one update a day is plenty. Versions 1 and 2 of the feed API were announced as retired in March 2026. | Each record carries a `copyrights` block: Defiant's notice and licence URL, and MITRE's for CVE text. The data may be used and redistributed provided each record keeps a link to its Wordfence page and credits Wordfence; read the licence at the URL in the records (`www.wordfence.com/wordfence-intelligence-terms-and-conditions/`). The API key is personal: keep it confidential. vpatch keeps each record's link, stores the notices in the cache index and prints an attribution line under every report that used the feed. |
| WPScan | no | token; the free tier allows 25 API requests a day and is for non-commercial use only, commercial use needs a paid licence. The API is per slug, so a 30-plugin site exhausts the free tier in one run. | |
| Patchstack | no | the vulnerability database API is a paid upgrade (Developer and Business plans, on request, 500 requests a day); the threat intelligence APIs are priced on request. | |
| local | yes, `[feed:local]` | a JSON array or JSON lines file you maintain | yours |
| OSV.dev | yes, `[feed:osv]` | `api.osv.dev/v1/querybatch` and `/v1/vulns/{id}`, no key and no published rate limit; or the per-ecosystem `all.zip` bulk files from `osv-vulnerabilities.storage.googleapis.com` | OSV's own content is CC-BY 4.0; each record keeps the licence of its upstream database (GitHub Advisory Database, PyPA, Go, Debian, Red Hat, SUSE: CC-BY 4.0; Ubuntu, Alpine: CC-BY-SA 4.0; RustSec: CC0; Drupal, AlmaLinux: MIT; Chainguard: CC-BY-NC-ND, not for redistribution). vpatch keeps each record's link and names the databases and licences under every report that used them. |
| GitHub Advisory Database | through OSV | its records are in OSV with the same ids (`GHSA-...`); the REST API allows 60 requests an hour without a token | CC-BY 4.0 |
| NVD CVE API 2.0 | no | 5 requests per 30 seconds without a key, 50 with one; CPE names do not map to installed packages | the NVD notice must be shown; not needed while OSV and KEV carry CVE ids and CVSS vectors |
| Distribution trackers (Debian, Ubuntu, Alpine, Red Hat) | through OSV | each publishes its own JSON, OVAL or CSAF files; OSV converts them | as listed for OSV |

WordPress sources sit behind one interface (`WordPressFeed` in [agentwall/vpatch/feeds.py](../agentwall/vpatch/feeds.py): `update()` writes a compact index, `records()` yields normalised records), so WPScan or Patchstack can be added for someone with access. A local record looks like:

```json
{"slug": "example-forms", "type": "plugin", "title": "own advisory", "cves": ["CVE-2026-90001"],
 "ranges": ["<= 2.4.0"], "fixed": ["2.4.1"], "cvss": 9.8}
```

The Wordfence production feed is one JSON object of tens of megabytes. It is streamed to disk and read one record at a time into a compact JSON lines index (one line per affected component), so a small VPS does not need hundreds of megabytes of memory to parse it; the raw download is deleted afterwards. `check` warns when a cached feed is older than `max_age` days (default 2) and when matched CVEs have no EPSS score yet.

## Checked against real servers

The rule files generated from all five curated rules, plus `exposure --emit-rules` files, were loaded by nginx 1.24, Apache 2.4.58 and Traefik 3.8.3 and 2.11.67 on 127.0.0.1 (`nginx -t`, `apache2 -t`, every Traefik router enabled), and 27 requests were sent to each:

- denied (403): the File Manager connector, also with a query string, as POST, upper case and with `%2e` in the name; the Bricks route as `/wp-json/...` (GET and POST), `?rest_route=/...` and `/index.php?rest_route=%2F...`; `swp_debug=load_options` first or later in the query string; `backup-heart.php`; POST `admin-ajax.php?action=uploadFontIcon`; `/.env`, `/.git/config`, `/wp-content/uploads/`;
- passed: other plugin files, other REST routes, `swp_debug=other`, `xswp_debug=load_options`, GET with `action=uploadFontIcon`, `/.env.example`, files inside uploads, the home page.

nginx, Apache and Traefik v3 gave the expected answer for all 27; Traefik v2 for 26 (it matches paths case-sensitively, so `/WP-CONTENT/...` passed). The body form of the Kaswara AJAX action passed on all four, as documented: only ModSecurity/Coraza sees it.

`vpatch apply --write` then ran against a live nginx with `nginx -t` as the test command and `nginx -s reload` as the reload command: the connector went from 200 to 403; with a broken `nginx.conf`, the next apply failed its test, the include came back byte for byte (same checksum) and nginx kept serving the old rules; after the fix the new rule was applied; after the inventory showed File Manager 8.0.1, `expire --write` removed its rule and the connector answered 200 again.

The second batch (twelve more rules and the encoded forms) was checked the same way with [contrib/vpatch-validate/run.sh](../contrib/vpatch-validate/run.sh), which loads `vpatch rules --target all` output into a throwaway nginx and Apache on 127.0.0.1 and replays [contrib/vpatch-validate/cases.txt](../contrib/vpatch-validate/cases.txt) with `curl --path-as-is`. nginx 1.24 and Apache 2.4.58: 76 requests (38 cases on each), 0 mismatches. Denied: `%73wp%5Fdebug=lo%61d_options`, `swp.debug=`, `swp+debug=`, `%61ction=uploadFontIcon`, `rest%5Froute=` and `rest.route=` with `%2F` routes, every new REST route in both forms, `csv.php` with `%2e`, the Duplicator reads with `../`, `%2E%2E%2F` and `..%2f` (also with the parameters in the other order), `/setup/setupadministrator.action` and `/SETUP/...`, the restore endpoint, Jira's `ContactAdministrators!default.jspa`, `/cli?remoting=false`, the snapshot API. Passed: `swp-debug=` (PHP keeps `-`), `xswp_debug=`, GET `uploadFontIcon` (the rule is POST only), a Duplicator download without `..`, `/server-info.action`, Jenkins `/client/`, `/api/dashboards/...`, other REST routes, the home page.

ModSecurity and Coraza were not available offline, so `vpatch-modsecurity.conf` is checked only by golden files and follows CRS syntax; the Cloudflare JSON is checked for structure only, and the WordPress bridge by its JSON. The tests run the whole pipeline against stub validators and local HTTP servers.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `check` | no match at `--fail-on` or above | a match at `--fail-on` or above | error (no inventory, bad config) |
| `update` | every enabled feed updated (or skipped) | some feeds failed (cached copies kept) | every feed failed |
| `apply`, `expire` | done (or dry run) | written but the reload failed | a test command failed and the files were restored, or an error |
| `inventory` | every install answered | some installs failed | none answered |
| `rules`, `status` | done | | error |

## Limitations

- Packages are only as good as the inventory: a vendored library copied into a plugin or a binary built from source is not in any lock file or package database. An SBOM from a scanner that inspects files (Syft, Trivy) covers more.
- OS packages are matched by source package and the distribution's own advisories, which is what counts for backports; a package from a third-party repository with the same name as a distribution package is compared as if it were the distribution's.
- The rpm database is not read directly (it is binary); export a list or an SBOM.
- `api` mode sends package names and versions to OSV.dev; `zip` mode does not, but downloads whole ecosystems (tens to hundreds of megabytes for the large ones).
- Applications without an OSV package (Confluence, Jira, GitLab, Nextcloud, the appliances) are only matched by curated ranges and KEV product names; a vulnerability that is in neither is not seen.
- The curated rule set is small. Most matches get a "no endpoint rule known" note and the answer is to update, deactivate or use the opt-in fallback. A wrong rule can block a legitimate feature: rules are written for you to read before you include them.
- nginx, Apache, Traefik and Cloudflare do not see request bodies. Query strings are matched in their encoded forms (see [Encodings](#encodings)), but a POST body only reaches ModSecurity/Coraza and the WordPress bridge. Cloudflare rules use its decoded `http.request.uri.args` map, which does not apply PHP's rewriting of `.`, space and `[` in names.
- Passive versions from `exposure` can be wrong in both directions (a readme not updated, a generator tag removed).
- A version fixed by a backport (some vendors patch several branches) shows as vulnerable unless the feed's affected ranges leave it out.
- The EPSS bulk CSV URL is configurable because it has moved before; the API mode is the default.
