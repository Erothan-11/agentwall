# Roadmap

Each phase ships something usable on its own. A phase is done when it has run in report-only mode against real traffic for at least a week and the false positives are understood.

## Phase 1 - detect (see)

Goal: know how much of the traffic is AI-driven, who it is, and whether it is who it claims to be.

- Parse nginx/Apache combined logs and Traefik JSON/CLF access logs, plain and gzip, rotated files included.
- Signature database (`signatures/bots.ini`, plain INI): User-Agent patterns for AI crawlers, AI search fetchers, user-triggered agent fetchers, common scraping libraries, with operator, purpose (training, search, user-action, unknown) and verification method.
- Verification:
  - published IP range lists fetched and cached locally (operators that publish JSON ranges);
  - forward-confirmed reverse DNS for operators that document it;
  - result per client: verified, spoofed (claims a bot identity from an unrelated IP), unverifiable.
- Behavioural score for clients without a bot label: request rate and burstiness, ratio of HTML to assets, no CSS/JS/image fetches, sequential or exhaustive URL walking, header anomalies, error ratio, hits on paths no human visits.
- Output: terminal report, JSON, CSV; top operators, bandwidth and request share, spoofers, high-score unknowns, timeline.
- Offline by default; range lists refreshed with an explicit command.

## Phase 2 - policy (decide)

Goal: one file says what each kind of client may do, and every enforcement point is generated from it after a dry run on real logs. Reference: [docs/policy.md](docs/policy.md).

- INI policy file: `[defaults]` (humans, verified bots, unknown automation, spoofed bots, score thresholds), `[content]` usage preferences, ordered `[match:]` rules by category, bot, operator, purpose, verification, paths and methods. First match wins. Presets: `shop-strict`, `blog-open`, `lockdown`. Done.
- Actions: allow, deny, limit, log-only; `challenge` and `tarpit` answer 429 unless built with `--traps` (phase 3). Done.
- `policy check`: lint with line numbers (unknown keys, shadowed rules, rules hurting search engines or people, spoofed bots left unblocked). Done.
- `policy simulate`: phase 1 classification plus policy decision and nginx-style rate limit replay; outcomes, bytes, per-rule hits, never-hit rules and estimated false positives, with a CI-friendly exit code. Done.
- Compilers: `robots.txt` with Content-Usage (IETF aipref drafts) and Content-Signal lines, `ai.txt`, `llms.txt` skeleton; nginx (`map`, `geo` from verified ranges, `limit_req`); Apache (mod_rewrite, ap_expr); Traefik v2 and v3 file provider; nftables sets with timeouts; Cloudflare WAF and rate limiting rules; JSON export for wp-probe-guard. Done, validated against nginx, Apache, Traefik and nft binaries.
- `policy diff` and `build --diff` against the current output. Done.
- Still open: a week of report-only use on real traffic, rate limiting for Apache (mod_qos or phase 4), checking the Cloudflare output against the API, reading the WordPress export from wp-probe-guard.

## Phase 3 - traps and canary (deceive)

Goal: make automated clients reveal themselves with signals that humans and search engines never produce.

- Bait paths that only an automated client would request: `robots.txt`-disallowed decoys, hidden links, fake backups and configuration files. Done: 30 decoys in 7 families (`signatures/traps.ini`), real zip/gzip/tar.gz archives, a hidden link snippet and `Disallow` lines added by `policy build --traps`.
- Capped-cost link maze and tarpit, served only to clients that are not verified search engines. Done: per client and global page, byte and client caps, optional slow drip with its own limits; verified search engines get 404.
- Agent shibboleths: instructions invisible to people, placed only on trap responses, plus response timing, to separate humans, scripts and LLM-driven agents. Done: four notice phrasings with unique acknowledgement URLs, classifier with confidence and evidence, `traps report` (text and JSON, `--fail-on` for cron).
- Self-hosted honeytokens with HTTP and DNS callbacks: fake `.env`, cloud keys, database URLs, AI API keys, SSH keys, kubeconfig, MCP endpoints; unique per placement. Done: `canary new/list/show/revoke/export/serve` for nine types; registry with hashes only; HTTP, fake OpenAI/Anthropic API, AWS, Kubernetes, registry and MCP routes; DNS over UDP; Postgres, MySQL, Redis and SSH login listeners; ntfy and webhook alerts with deduplication. Every value is invalid by construction for real providers (docs/canary.md).
- Turns the `challenge` and `tarpit` placeholders of phase 2 into real responses. Done for nginx (`auth_request`), Traefik (`forwardAuth`, `replacePath`) and Apache (cookie presence only); validated live on nginx 1.24, Apache 2.4.58 and Traefik 3.8.3/2.11.67.
- Every trap hit and token callback is a high-confidence event for phase 4. Done as JSON lines events, already read by `detect --events` and `policy simulate --events`.
- Still open: TCP-level decoys beyond the four login listeners (phase 9), a WordPress hook to place the hidden link and decoys from the plugin, longer field data on which notice phrasings agents follow.

## Phase 4 - respond (block)

Goal: turn detect scores, policy decisions, trap hits, shibboleth classifications and canary callbacks into reversible bans on real enforcement points, with safety rails strong enough to run unattended. Reference: [docs/respond.md](docs/respond.md).

- Long-running daemon (`respond run`) following access logs and event files like `tail -F` (rename and copytruncate rotation, saved positions, stdin), with bounded queues and memory. Done; 15,000 to 24,000 lines per second on a laptop.
- Incremental sliding windows per client and per /24 or /48 network, scored with the phase 1 code, verified identities cached, optional background reverse DNS, phase 2 policy per request, instant signals from traps, shibboleths and canaries. Done.
- Rules in `respond.ini` (ban, limit, challenge, alert; client or network scope; TTL) with escalation 1h, 6h, 1d, 1w for repeat offenders. Done.
- Safety rails, all on by default: report-only mode, allowlist plus private ranges and own addresses, verified bots and published ranges never banned, minimum evidence, no networks wider than /24 or /48, pardon after a manual unban, circuit breaker until `respond resume`, TTL bounds, SSH lockout guard (port lists of firewall backends must not include 22, the sshd_config ports or `ssh_ports`), dry run for every backend. Done.
- sqlite state with bans, decisions and evidence; expiry; `respond sync` after a reboot or flush, also run at daemon start. Done.
- Backends: nftables sets with timeouts (Docker forward mode), ipset with iptables and DOCKER-USER, fail2ban, CrowdSec LAPI, nginx deny include with `nginx -t` and coalesced reloads, wp-probe-guard bridge, Cloudflare IP Lists, signed webhook. Done; nftables, ipset/iptables and nginx validated against real binaries, the others against stubs and mock APIs.
- Alerts per ban or as a digest through ntfy, webhook and mail; breaker trips and backend failures always sent. Done.
- CLI: run, status, bans, ban, unban, explain, replay (with the estimated effect on human-likely clients), sync, resume. Done.
- Deployment: hardened systemd unit, fail2ban jail, logrotate and Docker notes. Done.
- Still open: a week of report-only and then enforce use on real traffic, live checks against fail2ban, CrowdSec, Cloudflare and wp-probe-guard, a Traefik backend (dynamic config or plugin) instead of relying on nftables or CrowdSec in front of it, and per-account signals that come with phase 6.

## Phase 5 - exposure and vpatch

Goal: close the gap between a public exploit and the patch, starting with what agents probe first and with WordPress. References: [docs/exposure.md](docs/exposure.md), [docs/vpatch.md](docs/vpatch.md).

- `exposure`: outside-in scan of your own sites for `.env`, `.git`, backups, debug endpoints, admin panels, version leaks, directory listings. Done: 31 checks in `signatures/exposure.ini`, secret paths taken from the trap catalogue (a test keeps them in step with the bait list), WordPress checks (xmlrpc, REST users, author redirects, wp-cron, generator, plugin readme and theme versions), security headers summary, TLS expiry.
- Only hosts you control. Done: `exposure init` token, proof by `/.well-known/agentwall-<token>.txt` or DNS TXT (stdlib client: UDP with TCP fallback, several resolvers in order, Windows resolvers from `ipconfig`, public resolvers only with `--dns-public`) checked before every scan on the same address the scan uses, target files with `verified-by`, `--i-own-this` only for loopback and private addresses; exit 2 with a stderr summary when any host is refused; each report names the scan's source address and the respond allowlist line (or says the scan runs from the site itself, which respond never bans).
- Polite and private. Done: GET only, no redirects, 2 requests per second and 2 workers by default, request and body caps, honest User-Agent, soft-404 baseline; findings keep status, size, type, a redacted fingerprint and a hash, never a secret value (asserted by the tests); JSON, `exposure-finding` events, fix hints, `--emit-rules` for nginx, Apache and Traefik.
- `vpatch`: inventory of installed software (WordPress through WP-CLI first), matched against CISA KEV, EPSS and CMS vulnerability feeds; temporary deny rules for vulnerable endpoints in nginx, Traefik or OWASP CRS/Coraza within minutes, alert, optional safe update; rules expire when fixed. Done: read-only WP-CLI inventory (local, docker exec, sudo prefixes), JSON file and passive inventories; KEV, EPSS (API or bulk CSV) and Wordfence Intelligence v3 (streamed, compact index) behind a pluggable feed interface, plus local advisories; version ranges with pre-releases and missing parts; KEV > EPSS > CVSS priority; curated rules (`signatures/vpatch-rules.ini`, REST routes denied in both forms) compiled to nginx, Apache, Traefik v2/v3, ModSecurity/Coraza and Cloudflare with expiry and coverage; `apply` with dry run by default, fixed output directory, test commands, rollback and one reload; `expire` on fix, removal or TTL; alerts through the respond notifier; opt-in wp-safe-update hook. nginx, Apache and Traefik output checked against the real servers.
- Beyond WordPress. Done: research on sources, access and licences ([docs/research/vpatch-ecosystems.md](docs/research/vpatch-ecosystems.md)); inventory from dpkg and apk databases, an rpm list, Composer, npm, yarn, pnpm, pip, Poetry, Pipenv, Go and Bundler lock files, CycloneDX/SPDX SBOMs and `docker save` tarballs (layers and whiteouts applied); OSV.dev feed in API mode (querybatch, cache by `modified`) or bulk zip mode (nothing about the inventory sent), with upstream attribution; version comparators for dpkg, rpm, apk, SemVer, NuGet, PEP 440, Maven, RubyGems and PHP, never guessing for other ecosystems; application fingerprints in `exposure` (`signatures/apps.ini`: 12 applications, 5 edge appliances) mapped to OSV packages and CISA KEV products; 12 more curated rules (7 WordPress plugins, Confluence, Jira, Jenkins, Grafana), with applications in a rule's range listed as their own matches.
- Coverage of encodings and bodies. Done: query rules match percent-encoded names and values and PHP's `.`/space/`[` to `_` name rewriting; ModSecurity name selectors; a WordPress mu-plugin bridge (`contrib/vpatch-wp/`) that applies the rules to decoded bodies and REST routes; `contrib/vpatch-validate/run.sh` replays cases against real nginx and Apache (76 requests, 0 mismatches).
- Still open: WPScan and Patchstack sources for those with access, reading the rpm database directly, vendor feeds for applications OSV does not cover (Atlassian, Joomla, Jenkins warnings), encoded forms in the Cloudflare expressions, a live check of the ModSecurity/Coraza output and of the WordPress bridge, and a month of daily use on real sites.

## Phase 6 - guard

Reference: [docs/guard.md](docs/guard.md).

- Session scoring on login, signup, password reset and checkout: failure ratios per account and network, sign-in-only sessions, pacing under rate limits, card testing patterns. Done: entities per address, /24 or /48, account, session, mail domain and site; stuffing, spraying, brute force, account attack, XML-RPC stuffing, card testing, coupon guessing, signup abuse and bursts, reset floods, takeover risk (new device plus new network plus a sensitive change); staff and POS exempt through authenticated requests and staff logins; single-account findings never actionable.
- Privacy: keyed HMAC pseudonyms of normalised identifiers (mailbox `+tags` and Gmail dots folded), no card data, no query strings, state with retention and purge. Done; the tests check every output for clear identifiers and PHP against Python hashes.
- Log-based scorer plus a WordPress/WooCommerce bridge that can require a second factor, delay or block. Done: `guard analyse/watch/explain/status/purge/hash`, decision file, `guard`/`guard-net` signals in respond (opt-in high confidence); plugin with log-only and enforce modes, local counters, signed form challenge, 2FA plugin or email code, Store API and XML-RPC hooks, WP-CLI and an unblock page. Checked on a live WordPress with WooCommerce (block checkout, Store API, coupons, login, reset, signup).
- Still open: a live check of the classic checkout and add-payment-method pages, weeks of log-only use on real shops, bridges for other platforms (the event format is generic), and geolocation for impossible travel as an optional input.

## Phase 7 - host

Reference: [docs/host.md](docs/host.md).

- Honeytokens on servers with auditd or inotify watches. Done: `host honey plant/remove/check/watch` with seven decoys (AWS credentials, .env, SSH key, wp-config backup, kubeconfig, git credentials, agent MCP config), placeholder values marked `agentwall-honeytoken-<id>` or canary tokens with the registry; plan by default, `--apply` to create, O_EXCL and no symlinks or paths outside the named directories, backdated times, a manifest so removal deletes only unchanged files; reads from the audit log (key or PATH records, with exe, uid, auid, session), inotify through ctypes, or access times; `host rules` prints the auditd rules and writes them only with `--apply`, never under /etc/audit without a flag.
- Detection of fast automated enumeration on a shell. Done: `host enum` from auditd EXECVE, timestamped bash/zsh history and acct v3 process accounting; sessions by audit session or by parent; recon categories, machine-speed and regular timing, sensitive commands and directory sweeps over a sliding window, thresholds in host.ini; wrappers and pipelines counted once; evidence redacted (passwords, tokens, bearer headers, URL credentials, key shapes), asserted by the tests.
- Agent-on-host detection: AI API egress from servers, AI CLIs started with permission bypass flags or by unexpected parents, changes to agent configs and MCP manifests. Done: 12 agents and runtimes with their bypass flags in `signatures/host.ini`, found in /proc (including under node or python) and audit EXECVE, scored up for service users and web server, PHP-FPM, cron or container init parents; 32 AI API host patterns matched in dnsmasq, BIND, Unbound and systemd-resolved logs, /proc/net/tcp(6) with socket owners and `ss -tnp` output, with allowlists; `host configs baseline/check` over 32 config locations (JSON with comments, TOML, YAML) keeping only MCP, command, permission and env keys with secrets as digests, reporting new and changed MCP servers, new commands, disabled approvals and broad allow entries; `host-*` events, `--fail-on`, alerts through the respond notifier, `host scan` for cron.
- Still open: a live run with auditd and inotify on a real server (the tests use a sample audit log, fake /proc trees and the polling path), weeks of report-only use to tune the recon thresholds against real admins and configuration management, eBPF or fanotify for the actor of an inotify read, environment-based bypasses (GOOSE_MODE and the like) without reading process environments, and DoH or proxy egress.
- Backup integrity: known-good hashes, offline or immutable copy, alerts on unexpected admin users or scheduled tasks inside backups. Reference: [docs/backup.md](docs/backup.md). Done: `backup baseline/verify/inspect/check-target/show`; streaming SHA-256 of directories, tar (gzip, xz, bzip2), zip and SQL dumps (also on stdin), never extracted, with unsafe names, links, duplicates and archive bombs reported and every read bounded; manifests signed with HMAC under a per-install key; path rules (`signatures/backup.ini`) for scripts in upload directories, core files, server and application configuration, must-use plugins and drop-ins, cron and timer files, SSH keys, account files, executables, set-id bits, links and mass removal; webshell content patterns, accepted once in a baseline; administrators of WordPress (any prefix, multisite), Drupal, Joomla, Magento, PrestaShop, Moodle and Nextcloud from mysqldump and pg_dump text with a quote-aware statement reader, flagged when new, unexpected, recent or on another mail domain, stored only as HMACs; WordPress cron events through a PHP serialize reader that never builds objects, and system crontabs, cron scripts, anacron, systemd timers and services and at jobs, with secrets in commands masked; read-only destination checks (writability, `lsattr` immutable and append-only, read-only and snapshotting mounts) and retention (age, gaps, size drops, empty copies); `backup-*` events, `--fail-on` and alerts through the respond notifier.
  Still open: a run on large real backups (timing and memory on multi-gigabyte sites), core file checks against official checksum lists for those who allow one download, WordPress custom roles with `manage_options`, Magento ACL roles and Action Scheduler queues, zstd and pg_dump custom format without an external tool, and live checks of Object Lock, borg/restic append-only and snapshot policies from the hosts that hold them.

## Phase 8 - mcp-audit and keywatch

Reference: [docs/mcp-audit.md](docs/mcp-audit.md).

- Offline MCP and agent configuration auditor: never executes servers, sends nothing; pins tool description hashes, flags injection patterns, dangerous flags, broad access and secrets; maps findings to OWASP Agentic Top 10 and MITRE ATLAS. Done: `mcp-audit scan/pin/verify/locations/checks`; discovery over the `host` config locations plus macOS and Windows paths (Claude Desktop, VS Code, Cline, Roo Code, Zed, managed settings), project files and explicit paths, with injectable homes and root; servers read from JSON with comments, TOML and YAML in every agent's shape (command strings, lists and Zed objects, Continue lists, goose extensions); 20 config checks (unpinned npm, PyPI and image versions, install at start, piped scripts, privileged containers, host network, sensitive mounts, broad filesystem roots, shell servers with `cmd /c` and `sh -c` wrappers unwrapped, plain HTTP, every-interface binds, inline secrets in env, headers, arguments and URLs as digests only, broad scopes and classic GitHub tokens, auto-approve and trust, approval bypasses, broad allows, project servers enabled without asking, typosquats by edit distance and scope, hooks that call the network); 11 checks on exported `tools/list` responses and server.json (hidden instructions, sensitive file requests, exfiltration URLs and collection hosts, zero-width, bidi, tag and variation-selector characters with tag text decoded, mixed scripts, base64 blobs, long descriptions, shadowing of other servers' tools, name collisions, suspicious parameters), run on text with hidden characters removed and on decoded payloads; SHA-256 pins of name, description and schema in a reviewable lock, signed with the backup HMAC helper under its own domain, refusing to pin high findings without `--force`; OWASP Agentic 2026, OWASP LLM 2025 and MITRE ATLAS ids per check, checked against the published lists and the ATLAS data on 2026-12-22; text, JSON, SARIF 2.1.0 with fingerprints and lines, `mcp-*` events, `--fail-on`. The tests assert that no fake secret reaches any output, that audited files keep their hashes and that no process or socket is opened.
- Still open: a run over the real configs of each client on macOS and Windows (the fixtures follow the documented formats), more well-known packages and a publisher check for those who allow one registry lookup, an exporter that runs a server only inside a sandbox the user provides, prompt and resource descriptions (`prompts/list`, `resources/list`) next to tools, and a review of the pattern lists against a corpus of real tool descriptions to measure false positives.
- keywatch: usage and spend alarms for AI provider keys, detection of leaked keys.

## Phase 9 - decoys

- Decoy services (SSH with injected prompts and timing analysis, HTTP admin panels, SMB, fake MCP server, Modbus for OT labs) that log and alert; integration with Cowrie and OpenCanary.
- Internal scan detection from firewall or flow logs.

## Phase 10 - guardrails

- For AI agents you operate: tool allowlists, argument validation, egress allowlist, untrusted content marking, audit log of every tool call.

## Alongside - playbooks

- Help desk identity verification without voice or video, call-back procedures, phishing-resistant MFA rollout, payment change approval, deepfake drills, incident plan for an agent-driven intrusion.
