<!-- Copyright (c) 2026 Fran Rudes (@Erothan-11) -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# exposure

`agentwall exposure` checks your own sites from the outside for what automated clients ask for first: `.env` files, `.git` directories, database dumps and site archives, editor leftovers, debug pages, database admin tools, version leaks, directory listings and the WordPress endpoints that give away login names or invite password guessing. It also summarises missing security headers and how long the TLS certificate has left.

It is a check of hosts you control, not a scanner for other people's sites. It refuses any host that has not proven ownership, it only sends plain GET requests to a fixed list of paths, and it never prints or stores the content of a secret it finds.

```
python3 -m agentwall exposure init   HOST [--token-file FILE] [--new]
python3 -m agentwall exposure verify URL... [--target-file FILE] [--method file|dns] [--dns-server IP] [--i-own-this]
python3 -m agentwall exposure scan   URL... [--config FILE] [--target-file FILE] [--rate N] [--concurrency N]
                                     [--max-requests N] [--checks LIST] [--wordpress auto|yes|no] [--traps]
                                     [--json] [-o FILE] [--fail-on LEVEL] [--events FILE]
                                     [--emit-rules DIR] [--emit-targets nginx,apache,traefik]
python3 -m agentwall exposure list
```

[examples/exposure.ini](../examples/exposure.ini) lists every configuration key; options given on the command line win.

## From zero to a first report

1. Make a token for the host:

   ```
   $ python3 -m agentwall exposure init www.example.com
   New token for www.example.com, saved in /home/ops/.local/share/agentwall/exposure-tokens.json

   Prove that you control www.example.com with one of these, then run 'agentwall exposure scan www.example.com':

     file  serve https://www.example.com/.well-known/agentwall-3f5c0d0e9b8a47e1a6c2d4f8b1e3a5c7.txt with this content:
               3f5c0d0e9b8a47e1a6c2d4f8b1e3a5c7
     dns   add a TXT record on www.example.com (or _agentwall.www.example.com):
               agentwall-verify=3f5c0d0e9b8a47e1a6c2d4f8b1e3a5c7

   The proof is checked again before every scan. Remove it when you stop scanning.
   ```

2. Put the proof in place. For WordPress the file can go in the document root under `.well-known/`; with nginx in front, a `location = /.well-known/agentwall-<token>.txt { return 200 "<token>\n"; }` works too. Check it:

   ```
   $ python3 -m agentwall exposure verify https://www.example.com
   [OK]      https://www.example.com: file /.well-known/agentwall-3f5c0d0e9b8a47e1a6c2d4f8b1e3a5c7.txt
   ```

3. Scan, read the report, fix, scan again:

   ```
   python3 -m agentwall exposure scan https://www.example.com
   ```

4. For cron, write JSON and events and alert on exit 1:

   ```
   python3 -m agentwall exposure scan --config /etc/agentwall/exposure.ini --json -o /var/tmp/agentwall-exposure.json \
     || curl -s -d "agentwall: something of www.example.com is public" https://ntfy.sh/your-topic
   ```

If you also run `respond`, a scan from your own address looks exactly like what respond bans: dozens of requests for bait paths. Run it from an address in respond's `allowlist`, or expect a ban of your own scanner. With traps routed on the same site, add `--traps`: findings on trap paths are then marked as probable decoys (the trap server answers them with fake files) and lowered to `info`.

## Ownership

Every host has to prove control before the first request of a scan:

| Method | What the operator does | What is checked |
|---|---|---|
| `file` | serves `/.well-known/agentwall-<token>.txt` containing the token | one GET to that path, on the same address the scan will use; over HTTPS the certificate must be valid (except for lab addresses) |
| `dns` | adds a TXT record `agentwall-verify=<token>` on the host or on `_agentwall.<host>` | a UDP DNS query to `--dns-server`, `[exposure] dns_server` or the first `nameserver` of `/etc/resolv.conf` |
| `lab` / `--i-own-this` | nothing | only accepted when every address of the host is loopback, private (RFC 1918, CGNAT, ULA) or link-local |

The token is 32 random hex characters made by `exposure init` and kept in the token file (mode 600). A target file can name the method and token per host, so the scan runs where the token file is not:

```
# /etc/agentwall/exposure-targets.txt
https://www.example.com    verified-by file:3f5c0d0e9b8a47e1a6c2d4f8b1e3a5c7
https://shop.example.org   verified-by dns:9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d
http://192.168.10.20:8080  verified-by lab
```

`--i-own-this` on a public address is refused before any connection is made:

```
$ python3 -m agentwall exposure scan https://www.example.com --i-own-this
agentwall exposure 0.1.0
  [REFUSED] https://www.example.com: --i-own-this and 'verified-by lab' only work for loopback and private addresses; www.example.com resolves to 203.0.113.10
```

The host name is resolved once. The proof and every request of the scan go to that address, with the real `Host` header and TLS server name, so a DNS change between the proof and the scan cannot point the scan somewhere else. Only the site root is checked: a path in the URL is ignored.

The DNS client is a few dozen lines of standard library code. It asks one resolver over UDP and reads TXT answers; it does not follow truncation to TCP, so very large TXT sets may not be seen. When no resolver is known (Windows without `--dns-server`), use the file method.

## Politeness and safety

- GET only. No POST, no parameter guessing, no forms, no logins. The only query strings sent are the fixed `?author=1` and `?rest_route=/wp/v2/users` checks.
- At most `--rate` requests per second (default 2) shared by `--concurrency` workers (default 2), and a hard cap of `--max-requests` per host (default 300). When the cap is reached, the checks not run are skipped and the report says so. Rates above 100/s and concurrency above 8 are refused.
- Every request carries `User-Agent: agentwall-exposure/0.1.0 (+https://github.com/Erothan-11/agentwall)`, `Connection: close` and `Accept-Encoding: identity`. No cookies are kept.
- Redirects are never followed.
- At most `--max-body` bytes (default 64 KB) of each answer are read; the size of the rest comes from `Content-Length`.
- A full scan of a WordPress site is about 120 requests: 4 for the soft-404 baseline, about 105 fixed paths, and one readme per plugin or theme the home page references (at most 25 plugins and 5 themes).

## Soft 404

Many sites answer every path with the home page or a friendly "not found" page and status 200. Before the checks, exposure requests four random paths shaped like the checks (`/aw-<random>-missing`, the same with `.php`, a dotfile and a directory). An answer that matches the baseline of its shape, or the home page, by status and body (identical after removing the requested path, or the same length within 5 % and more than 90 % similar text) is not a finding. Detectors also have to recognise the content itself (`KEY=value` lines for `.env`, `[core]` for `.git/config`, `ref: refs/` for `HEAD`, dump headers or `INSERT INTO` for SQL, archive magic numbers, and so on) and most refuse HTML. On the test site that answers 200 to everything, no path finding is reported; with real files planted on the same site, they are still found.

## What is checked

The catalogue is [signatures/exposure.ini](../signatures/exposure.ini). Paths of secret files come from the trap catalogue (`@traps:env` expands to the paths of the `env` trap in `signatures/traps.ini`) and a test checks that every secret and repository path is also bait for `detect` and `respond`, so the three modules agree on what an automated client looks for.

| Group | Checks | Severity |
|---|---|---|
| secrets | `.env` and variants, `wp-config.php` backups and swap files, cloud and registry credentials, SSH keys, AI agent and MCP configs, CI files | critical (CI: medium, agent configs: high) |
| vcs | `.git/HEAD`, `.git/config`, `.svn`, `.hg` | critical / high |
| backups | SQL dumps, site archives (zip, tar, gzip by magic number), editor leftovers of PHP files | critical / high |
| debug | `phpinfo()`, Apache `server-status`, Spring actuator, application logs (`wp-content/debug.log`, Laravel, Rails), Symfony profiler | high / medium |
| admin | phpMyAdmin, Adminer | high |
| versions | `Server` and `X-Powered-By` with versions, WordPress and WooCommerce generator tags, `readme.html`, plugin `readme.txt` Stable tag, theme `style.css` Version | low / info |
| listing | auto-generated indexes under `wp-content/uploads/`, `wp-content/plugins/` and other usual directories | medium |
| wordpress | `xmlrpc.php` enabled, REST user listing, `?author=1` redirect, `wp-cron.php` open to anyone | medium / low |
| headers | missing HSTS (HTTPS only), `X-Content-Type-Options`, `X-Frame-Options` or CSP `frame-ancestors`, `Referrer-Policy`, `Content-Security-Policy` | low / info |
| tls | certificate not valid, or expiring: under 21 days medium, 7 days high, expired critical | info to critical |

WordPress checks run when the home page looks like WordPress (`--wordpress auto`), always (`yes`) or never (`no`). Each finding comes with a fix hint: an nginx line, an Apache line, a WordPress setting or a plain instruction (rotate the secrets, move backups out of the document root).

## Privacy: no secret values, ever

A finding holds only:

- the path, status, size and content type;
- a fingerprint that describes the shape of the content without its values: key names of a `.env` (`4 key(s): APP_NAME, DB_PASSWORD, APP_KEY, AWS_ACCESS_KEY_ID; values not shown`), section names of an INI file with quoted names masked (`[core] [remote "***"]`), the first line of a dump with every value replaced by `***`, the format of a binary file (`zip archive`, `vim swap file`), a line count for logs, a user count for the REST listing, `/author/***/` for author redirects;
- an evidence hash: the first 16 hex characters of the SHA-256 of what was read, to tell whether the file changed between two scans.

The body is never written to the report, the JSON, the events or the terminal. The test suite plants an `.env` with a database password and an AWS key id, a `.git/config` with a token in the remote URL, a dump with a password hash, a swap file with a password and a REST listing with a login name, and asserts that none of those values appear anywhere in the output, the JSON or the events.

A short hash of a short file can be used to confirm a guess of its exact content. If that matters for a finding, rotate the secret anyway: it was public.

## Output

A real run against the test site of the suite (a stub on 127.0.0.1 with planted files), trimmed:

```
agentwall exposure 0.1.0

http://127.0.0.1:9666 (127.0.0.1), WordPress
  119 requests, verified by file /.well-known/agentwall-0123456789abcdef0123456789abcdef.txt
  critical /backup.sql 200 93B  database dump is public
           first line: -- MySQL dump ***  Distrib *** (2 lines read)
           evidence sha256:fbe4ea6404c4aea1, application/octet-stream
           fix (nginx): location ~* \.(sql|sql\.gz|bak|old|orig|save|swp|tar|tar\.gz|tgz|zip)$|~$ { deny all; return 404; }
           fix (apache): <FilesMatch "\.(sql|gz|bak|old|orig|save|swp|tar|tgz|zip)$|~$"> Require all denied </FilesMatch>
           fix (other): keep backups outside the document root; change the database password if a dump or wp-config copy was public
  critical /.env 200 114B  environment file with configuration and secrets is public
           4 key(s): APP_NAME, DB_PASSWORD, APP_KEY, AWS_ACCESS_KEY_ID; values not shown
           evidence sha256:e986c160a3e0beea, text/plain
           fix (nginx): location ~ /\.(?!well-known/) { deny all; return 404; }
           ...
  critical /wp-config.php.swp 200 53B  backup copy of wp-config.php (database password, keys) is public
           vim swap file
  critical /.git/config 200 127B  .git/config is public (remote URLs, sometimes with credentials)
           sections: [core] [remote "***"]; values not shown
  critical /.git/HEAD 200 30B  .git directory is public (the whole source and history can be downloaded)
           first line: ref: *** (1 lines read)
  medium   /wp-content/uploads/ 200 201B  directory listing is on
           auto index with about 2 entries (names not shown)
  medium   /wp-json/wp/v2/users 200 49B  REST API lists user accounts (login names for password guessing)
           1 user(s) listed with their login slugs (names not shown)
  medium   /xmlrpc.php 405 42B  xmlrpc.php is enabled (password guessing, pingback abuse)
           answers GET with 'XML-RPC server accepts POST requests only'
  low      / 200 449B  security headers missing on the home page
           missing: X-Content-Type-Options, X-Frame-Options (or CSP frame-ancestors), Referrer-Policy, Content-Security-Policy
  low      / 200 449B  WordPress version in the generator meta tag
           generator: WordPress 6.4.2
  low      / 200 449B  response headers give software versions
           server: nginx/1.24.0 ; x-powered-by: PHP/8.1.2
  low      /?author=1 301 0B  ?author=N redirects to the author page (login names)
           redirects to /author/***/ (name not shown)
  low      /wp-cron.php 200 0B  wp-cron.php can be triggered by anyone (load amplification)
           answers 200 with an empty body
  info     /wp-content/plugins/example-forms/readme.txt 200 40B  plugin and theme versions readable from readme.txt and style.css
           plugin example-forms: Stable tag 2.4.0 (as published in the file; may lag behind the code)
  info     /wp-content/themes/example-theme/style.css 200 41B  plugin and theme versions readable from readme.txt and style.css
           theme example-theme: Version 1.0.3 (as published in the file; may lag behind the code)
  info     / 200 449B  WordPress version in the generator meta tag
           generator: WooCommerce 8.5.1

1 target(s), 0 refused: critical 5, high 0, medium 3, low 5, info 4
```

`--json` gives the same findings with `check`, `group`, `severity`, `title`, `path`, `url`, `status`, `size`, `content_type`, `fingerprint`, `evidence`, `fix` and, for versions, a `component` object (`{"type": "plugin", "slug": "example-forms", "version": "2.4.0", "source": "readme.txt"}`) that `vpatch check --exposure REPORT` reads as a passive, lower-confidence inventory.

`--events FILE` appends one `exposure-finding` event per finding in the shared event format (source `exposure`, no client, score 0, the finding without fix hints as evidence), so a later report can show them next to trap and canary events. Respond ignores events without a client.

## Deny rules for what was found

`--emit-rules DIR` writes deny rules for findings of the secrets, vcs, backups, debug, admin and listing groups, through the same compiler that `vpatch` uses ([agentwall/targets/deny.py](../agentwall/targets/deny.py)):

| File | Use |
|---|---|
| `exposure-http.conf`, `exposure-server.conf` | nginx: a `map` on `$request_method:$uri?$args` in `http { }` and a 403 in each `server { }` |
| `exposure-apache.conf` | Apache: mod_rewrite conditions ending in `[F]` |
| `exposure-traefik-v3.yml`, `exposure-traefik-v2.yml` | Traefik file provider: routers above the application's, answering 403 |

Listing rules deny only the directory index (`/wp-content/uploads/` itself), not the files inside it. These rules are a stopgap: the real fix is to remove the file and rotate what it held. The same nginx, Apache 2.4.58 and Traefik 3.8.3/2.11.67 binaries used for `vpatch` (see [docs/vpatch.md](vpatch.md#checked-against-real-servers)) loaded these files and answered 403 for `/.env`, `/.git/config` and `/wp-content/uploads/`, and passed `/.env.example` and `/wp-content/uploads/2026/a.jpg`.

## Exit codes

| Code | `scan` | `verify` |
|---|---|---|
| 0 | every host verified, no finding at `--fail-on` (default high) or above | every host verified |
| 1 | a finding at `--fail-on` or above | |
| 2 | a host refused (no proof, failed proof, public address with `--i-own-this`), or a bad configuration | a host refused |

## Limitations

- It sees what a visitor sees. A file that exists but is denied (403) or hidden behind a WAF is not reported, which is the point, but a WAF that blocks the scanner's address can hide real exposures. Scan from an address the WAF lets through.
- The path list is fixed. It finds the usual names, not a backup called `shop-old-2024.zip`. Pair it with log review (`detect`) and with traps, which tell you which names agents are trying this month.
- Plugin and theme versions from `readme.txt` and `style.css` are what the author published in the file, not necessarily the code that runs. `vpatch` marks them as lower confidence; WP-CLI is the reliable inventory.
- Only plugins and themes referenced by the home page are looked at. Plugins that load nothing on the front end stay invisible from outside.
- `xmlrpc.php` is reported enabled when it answers the GET with its usual message; whether system.multicall is available would need a POST, which exposure never sends.
- The DNS proof uses UDP only and one resolver. Over HTTPS the file proof needs a valid certificate on public addresses.
- Security headers are only checked on the home page, and only for presence, not for their values.
