# agentwall

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue?style=flat-square)
![Status](https://img.shields.io/badge/status-early_development-orange?style=flat-square)

Defensive toolkit against AI crawlers and autonomous AI agents: see them, decide what they may do, deceive the ones that attack, and block them across the stack.

**Author:** Fran Rudes ([@Erothan-11](https://github.com/Erothan-11))

---

## Why this exists

Over the last year the traffic hitting the small servers I look after changed. It used to be search engines, a few scanners and people. Now a large share is AI crawlers that ignore crawl budgets, scrapers pretending to be those crawlers, and automated agents that enumerate a site faster and more patiently than any human attacker. One of them pushed a container into OOM while probing for `.env` files.

`robots.txt` is a polite request, not a control. User-Agent filters are trivial to bypass. What works is a mix of verification (is this really who it claims to be?), behaviour (does it act like a person?), deception (an agent reads everything and believes what it reads) and fast, reversible blocking. This project puts those pieces together, one module at a time.

## Principles

- **Measure before blocking.** Every module first runs in report-only mode against real logs.
- **Never break legitimate traffic.** Verified search engines and real users are the default allow. Blocks are scoped and explained.
- **Every block is reversible.** Bans carry a TTL and a reason; an unban is one command.
- **Deception over signatures.** Signatures age in weeks. A trap that only an automated client would touch keeps working.
- **Small, auditable core.** Python standard library where possible, plain config files, no cloud dependency.

## Threat model

| Actor | What it does | Main defence |
|---|---|---|
| AI training and search crawlers | Bulk-download content, ignore crawl delay, overload small hosts | Verified identification, per-bot policy, rate limits |
| Fake AI crawlers | Use a known bot User-Agent from an unrelated IP | Published IP range and reverse DNS verification |
| Agentic browsers and LLM-driven scrapers | Look like a browser, follow every link, fill forms | Behavioural scoring, hidden-link and form traps |
| Autonomous offensive agents | Enumerate, fingerprint and exploit at machine speed | Deception (canary files, honeytokens, tarpits), instant ban on trap hit |
| Prompt injection against your own agents | Content that instructs an agent with tool access | Guardrails (tool allowlists, argument checks, audit log) and least privilege |

Details: [docs/threat-model.md](docs/threat-model.md).

## Roadmap

| Phase | Module | Delivers | State |
|---|---|---|---|
| 1 | `detect` | Access log analysis: known AI bots, verification by published IP ranges and reverse DNS, spoof detection, behavioural score for unlabelled automation. Report only. | in progress |
| 2 | `policy` | One policy file (allow search, deny training, protect checkout and login, rate limits) compiled to `robots.txt`, `ai.txt`, `llms.txt` and enforcement configs. Implemented so far: INI policy format with ordered rules and three presets, lint (`policy check`), simulation on real logs with false-positive estimate (`policy simulate`), `policy diff` and `build --diff`, compilers for robots.txt/ai.txt/llms.txt, nginx, Apache, Traefik v2/v3, nftables, Cloudflare and a WordPress JSON export | in progress |
| 3 | `traps` + `canary` | Bait paths, hidden links, capped-cost link maze served only to unverified clients; agent shibboleths (hidden instructions plus timing to tell humans, scripts and LLM agents apart); self-hosted honeytokens with HTTP/DNS callbacks. Implemented so far: trap server with 30 decoys in 7 families, each embedding its own canary values; shibboleth notices in four phrasings with acknowledgement URLs; classifier and `traps report`; capped maze and tarpit; proof-of-work challenge with HMAC cookie; routing for nginx, Apache and Traefik from `policy build --traps`; `canary new/list/show/revoke/export/serve` for nine token types, with HTTP, fake AI API, Kubernetes, MCP, DNS and Postgres/MySQL/Redis/SSH listeners and ntfy/webhook alerts; `--events` for `detect` and `policy simulate` | in progress |
| 4 | `respond` | Daemon that tails logs, combines scores, policy, trap hits and canary callbacks, and bans with TTLs and reasons. Implemented so far: `respond run/status/bans/ban/unban/explain/replay/sync/resume`; incremental sliding windows per client and per /24 or /48; rules with escalation 1h, 6h, 1d, 1w; safety rails (report-only by default, allowlist and private ranges, verified bots never banned, minimum evidence, width limits, circuit breaker, pardon after unban, SSH lockout guard, dry run for every backend); sqlite state; backends for nftables, ipset/iptables (Docker aware), fail2ban, CrowdSec, nginx, wp-probe-guard, Cloudflare IP Lists and webhooks; ntfy/webhook/mail alerts | in progress |
| 5 | `exposure` + `vpatch` | Outside-in scan of your own sites for what agents look for first; virtual patches generated within minutes when installed software matches a known exploited vulnerability. Implemented so far: `exposure init/verify/scan/list` with ownership proof (well-known file or DNS TXT; private addresses only without one), 31 checks reusing the trap bait list, soft-404 baseline, rate and request caps, fingerprints that never hold secret values, fix hints, events and deny rules; `vpatch inventory/update/check/rules/apply/status/expire` with WP-CLI, file and passive inventories, CISA KEV, FIRST EPSS and Wordfence Intelligence feeds, KEV > EPSS > CVSS priority, curated endpoint rules compiled to nginx, Apache, Traefik, ModSecurity/Coraza, Cloudflare and a WordPress mu-plugin with expiry, validation and rollback, alerts and an opt-in wp-safe-update hook; OS packages, lock files, SBOMs, container images and self-hosted applications matched against OSV.dev with per-ecosystem version rules, and app fingerprints in `exposure` | in progress |
| 6 | `guard` | Scoring of login, signup, password reset, coupons and checkout against credential stuffing, spraying, card testing, fake accounts and account takeover. Implemented so far: `guard analyse/watch/explain/status/purge/hash`; HMAC pseudonyms only, with retention; staff and POS exempt; never a ban on a single-account signal; `guard` and `guard-net` signals for respond (opt-in high confidence); WordPress/WooCommerce bridge plugin that records outcomes and applies delay, challenge, second factor or block | in progress |
| 7 | `host` + `backup` | Honeytokens on servers, agent-on-host detection (AI API egress, AI CLIs with permission bypass flags, agent config changes), backup integrity. Implemented so far: `host honey plant/remove/check/watch` (decoy credential files, dry run until `--apply`, never over existing files, manifest, auditd or inotify with a stat fallback), `host rules` for auditd, `host enum` (recon bursts from auditd, shell history and process accounting, redacted evidence), `host agents` (AI CLIs with bypass flags or unexpected parents from /proc and audit, AI API egress from DNS logs, /proc/net/tcp and ss), `host configs baseline/check` (agent and MCP configs: new servers, new commands, approvals disabled), `host scan` for cron; `backup baseline/verify/inspect/check-target/show` with signed manifests (streaming SHA-256 of directories, tar, zip and SQL dumps, never extracted), path rules for uploads, core files, server configuration, must-use plugins, cron and SSH keys, webshell patterns, administrators of WordPress, Drupal, Joomla, Magento, PrestaShop, Moodle and Nextcloud from mysqldump and pg_dump text (HMAC pseudonyms only), WordPress cron and system crontabs, timers and at jobs, destination writability, immutable/append-only attributes and retention; report only | in progress |
| 8 | `mcp-audit` + `keywatch` | Offline MCP and agent configuration auditor with tool description pinning; spend and leak alarms for AI API keys. Implemented so far: `mcp-audit scan/pin/verify/locations/checks` (configs of Claude Code and Desktop, Cursor, VS Code, Cline, Windsurf, Codex, Gemini CLI, Continue, Zed and more on Linux, macOS and Windows; unpinned packages, install at start, piped scripts, privileged containers and sensitive mounts, broad filesystem roots, shell servers, plain HTTP, inline secrets as digests, broad scopes, auto-approve and bypass settings, typosquats, hooks; hidden instructions, sensitive file requests, exfiltration URLs, invisible Unicode, mixed scripts, encoded blobs and shadowing in exported tool lists; SHA-256 description pins in an optional HMAC-signed lock; OWASP Agentic 2026, OWASP LLM 2025 and MITRE ATLAS ids; text, JSON, SARIF 2.1.0 and events); never starts a server; `keywatch scan` (offline detectors for OpenAI, Anthropic, Google/Gemini, Mistral, Groq, xAI, DeepSeek, OpenRouter, Hugging Face, Replicate, Together, Perplexity, Cohere, Azure OpenAI and AWS Bedrock keys in files, git history, staged changes, container image tars and logs; entropy, placeholder and context checks; redacted output only; inline allow, baseline, SARIF, pre-commit hook; `--verify-own` for your own keys only), `keywatch usage` (OpenAI, Anthropic and Google usage and cost exports, OpenAI and Anthropic admin usage APIs, sqlite state; budget, spike, quiet-hour, new key, project or model, retired key and token volume alarms), `keywatch logs` (keys in access logs and events) | in progress |
| 9 | `decoys` + `netwatch` | Network and OT decoy services with LLM agent detection; fake MCP servers; internal scan detection from firewall and flow logs. Implemented so far: `decoys serve/list/report`, one asyncio process with an SSH decoy (version and KEXINIT fingerprint with HASSH, agent notice in the pre-encryption disconnect message, text login with per-line timing), generic HTTP admin login panels, a fake MCP server (streamable HTTP and SSE, inert enticing tools returning canary values), SMB1/SMB2 negotiate with one NTLM exchange (pseudonyms only), a Modbus/TCP controller for OT labs; connection, byte, time and log rate caps, loopback by default, no command execution and no outbound connections; timing classifier for scripts, people and LLM agents; events for respond, alerts; `netwatch scan/watch/explain/ingest` (netfilter, pfSense/OPNsense, FortiGate, Palo Alto, Stormshield, Check Point, CEF/LEEF, Zeek, NetFlow v5/v9/IPFIX from pcap or raw dumps, nfdump CSV, AWS, Azure and GCP flow logs; horizontal, vertical, block and slow scans, management and OT port sweeps, lateral movement against each host's own history, reaches into OT zones, machine-speed, timer and agent-paced timing; zones, allowlists, thresholds; Cowrie and OpenCanary logs as `honeypot-*` events with passwords as digests and an LLM agent hint from Cowrie command timing and phrasing; events, alerts, opt-in respond signal never for OT) | in progress |
| 10 | `guardrails` | Runtime controls for in-house agents: tool allowlists, egress allowlist, untrusted content marking, audit trail. Implemented so far: INI policies with per-agent profiles (allowed, asked and denied tools by glob over native names and `server.tool`, per-tool argument regexes, allowed argument names, size, rate and per-session budget), path roots with `realpath` resolution and sensitive path patterns, best-effort shell analysis (chaining, pipes, substitutions, redirections, wrappers, `sh -c`/`eval` followed, `curl \| sh`, `rm -rf /`, `chmod 777`, secret reads), URL host rules with private and metadata address checks, secrets in arguments denied or redacted with the keywatch detectors; `guardrails mcp-proxy` for stdio and streamable HTTP MCP servers (denied tools hidden, refused calls answered with a JSON-RPC error, results scanned for injected instructions), `guardrails hook claude/codex/gemini` for PreToolUse/BeforeTool and PostToolUse/AfterTool, a Python API with a decorator; append-only hash-chained audit log with optional HMAC signatures and truncation detection (`audit verify/show/rotate`), `guardrail-*` events and alerts; `guardrails test` and `explain` for CI; `egress proxy/check/test/report/rules` (allowlist per agent profile by host, wildcard, port, scheme and CIDR; stdlib forward proxy for CONNECT and plain HTTP on 127.0.0.1, TLS never decrypted, ClientHello and SNI checks; private, link-local and cloud metadata addresses refused, names resolved once with every answer checked against DNS rebinding; upload, download and per-host rate caps; every request logged as events, alerts; nftables/iptables owner-match rules and a Docker internal network so the proxy is the only way out, print only, SSH never matched; CI cases; reports with AI API hosts and data volume); `untrusted scan/strip/wrap/instructions` and a library API (invisible Unicode, HTML comments, CSS-hidden text, alt-text instructions, markdown image exfiltration, data: URIs, encoded blobs and injection patterns with offsets; removal of what can be removed; spotlighting by random-id delimiters, datamarking or base64 with a provenance header) | in progress |
| any | `playbooks` | Procedures for what software alone does not stop. Written so far ([docs/playbooks/](docs/playbooks/README.md)): help desk identity verification when voice and video can be cloned, a call-back procedure for staff, executives, suppliers and banks, a phased phishing-resistant MFA rollout (passkeys and security keys for Microsoft 365/Entra, Google Workspace, WordPress, SSH and VPNs, with break-glass accounts and recovery), supplier bank detail change and payment approval with forms, deepfake and AI social engineering drills with consent rules, and incident response for an agent-driven intrusion or a rogue or prompt-injected agent of your own, mapped to the agentwall commands, with a one-page checklist | in progress |

See [ROADMAP.md](ROADMAP.md) for the detailed plan of each phase and [docs/strategy.md](docs/strategy.md) for the reasoning behind the scope and order.

Playbooks for help desk verification, call-backs, phishing-resistant MFA, payment changes, deepfake drills and agent-driven incidents: [docs/playbooks/](docs/playbooks/README.md).

## Installation

agentwall needs Python 3.8 or newer and nothing else: no packages, no database, no account anywhere.

```bash
git clone https://github.com/Erothan-11/agentwall.git
cd agentwall
python3 -m agentwall --version
```

`python3 agentwall.py ...` works the same as `python3 -m agentwall ...` if you prefer a script.

## Usage

### detect

```
python3 -m agentwall detect [options] [LOG ...]

  LOG                  access log files or globs, .gz allowed, '-' or nothing for stdin
  --format F           auto (default), combined, common, traefik-clf, traefik-json
  --since T, --until T 2026-12-01, 2026-12-01T10:00, or relative: 30m, 24h, 7d, 2w
  --rdns               also verify by forward-confirmed reverse DNS (does network lookups)
  --rdns-timeout SEC   per lookup, default 2
  --rdns-workers N     parallel lookups, default 16
  --json | --csv       machine-readable output (CSV: one row per client)
  -o FILE              write the report to FILE
  --top N              rows per table, default 10
  --threshold N        score from which a client counts as automation, default 60
  --fail-threshold N   exit 1 when a client or network scores at least N
  --cache-dir DIR      range cache, default ~/.cache/agentwall
  --max-age DAYS       warn when cached range lists are older, default 7
  --signatures FILE    bot signatures, default signatures/bots.ini
  --behaviour FILE     scoring weights, default signatures/behaviour.ini
  --no-color           plain output (also when piped or NO_COLOR is set)
```

Typical runs:

```bash
# Refresh the published bot IP ranges (detect itself never goes online)
python3 -m agentwall update-ranges

# Today's nginx log plus the rotated ones
sudo python3 -m agentwall detect /var/log/nginx/access.log*

# Traefik JSON log from a container, last 24 hours, with reverse DNS checks
docker logs traefik 2>/dev/null | python3 -m agentwall detect --since 24h --rdns

# Nightly cron: JSON for later, non-zero exit when something needs a look
python3 -m agentwall detect --json -o /var/tmp/agentwall.json /var/log/nginx/access.log.1 \
  || curl -s -d "agentwall: spoofed bots or automation found" https://ntfy.sh/your-topic
```

### How a request is classified

Each User-Agent is matched against `signatures/bots.ini`. A request claiming to be a known bot is then checked against what the operator publishes:

| Result | Meaning |
|---|---|
| verified | The address is inside the operator's published ranges, or its reverse DNS name is under the operator's domain and resolves back to the same address |
| spoofed | The operator publishes ranges (or a DNS domain, with `--rdns`) and this address does not match; or the client asked for a bait path such as `/.env` under a known crawler's name (crawlers follow links and nothing links there); or the User-Agent carries a name that only exists as a robots.txt token (`Google-Extended`, `Applebot-Extended`) |
| unverifiable | The operator publishes no way to check, the range list is not cached yet, or rDNS is needed and `--rdns` was not given |
| not-a-bot | The User-Agent does not claim to be a known bot |

A User-Agent that no section knows but that says it is a bot (a contact URL such as `+https://...`, or a name like `SomethingBot/1.0`) is reported as an unverified bot under `self-declared-bot` instead of counting as a visitor.

Clients that are not a verified bot get a behaviour score from 0 to 100. Every point comes with a reason: request rate and bursts, pages without CSS/JS/images, walking numbered URLs in order, many pages requested once, inner pages without Referer, empty or outdated User-Agent, User-Agent rotation, share of 4xx answers, requests to bait paths such as `/.env` or `/.git/config`, and very regular pacing (more so at night). Clients without a bot label that do not score high on their own are also grouped by /24 (IPv4) and /48 (IPv6), which catches scrapers spread over many addresses.

The report puts every request in one category: human-likely, verified search engine, verified AI crawler, unverified AI UA, unverified bot UA, spoofed bot, scripting library or high-score automation.

### Tuning

- `signatures/bots.ini`: one section per bot (operator, purpose, User-Agent regex, how to verify, documentation link). The format is described at the top of the file. Google-Extended and Applebot-Extended are listed as robots.txt tokens: the operators never send them as a User-Agent, so a request that carries one is forged and counts as spoofed.
- `signatures/behaviour.ini`: weight of each signal, thresholds and bait path patterns. Set a weight to 0 to turn a signal off. Copy the file and pass it with `--behaviour` to keep local changes apart.

`detect` never goes online on its own. Range lists only change with `update-ranges`, and reverse DNS only runs with `--rdns`.

### policy

A policy file says what each kind of client may do: verified search engines, AI crawlers, assistants fetching a page for someone, spoofed bots, scripting libraries, high-score automation and people. Rules are tried in file order and the first match decides. The format, every key and every target are described in [docs/policy.md](docs/policy.md); [policies/example.ini](policies/example.ini) is a commented example and [policies/presets/](policies/presets/) has `shop-strict`, `blog-open` and `lockdown`.

```
python3 -m agentwall policy check    POLICY
python3 -m agentwall policy simulate POLICY [LOG ...] [--max-human-deny PCT] [--json]
python3 -m agentwall policy build    POLICY [--target robots,nginx,...|all] [-o DIR] [--diff] [--detect REPORT.json]
python3 -m agentwall policy diff     OLD NEW [LOG ...]
```

Check it first. Errors and warnings come with line numbers: unknown keys, rules shadowed by an earlier one, rules that would block search engines or people, spoofed bots left unblocked.

```
$ python3 -m agentwall policy check policies/example.ini
policies/example.ini:120: note: [match:site-search] challenge needs the trap server: build with 'policy build --traps CONFIG', otherwise nginx, Apache and Traefik answer 429
8 rules, 0 errors, 0 warnings, 1 notes
```

Then replay logs against it. The requests are classified exactly as `detect` does, every request is decided by the policy, and rate limits are replayed with the same leaky bucket nginx uses. The line that matters is the estimate of human-likely requests that would be blocked; above `--max-human-deny` (default 0.1 %) the command exits 1.

```
$ python3 -m agentwall policy simulate --cache-dir examples/range-cache policies/example.ini examples/sample-access.log
agentwall policy simulate 0.1.0
  policy: policies/example.ini
  4661 requests, 335.8 MB; 5 addresses or networks flagged by score or spoofing
  [WARN] 4 range list(s) older than 7 days (oldest 8 days); run 'agentwall update-ranges'

Outcome
  outcome       requests   share  clients     bytes
  allowed           2874   61.7%       76  267.1 MB
  limited-pass       570   12.2%       19   21.1 MB
  denied            1217   26.1%        9   47.5 MB
  bytes not served (blocked outcomes): 47.5 MB

Estimated false positives (human-likely requests)
  0 of 2690 blocked (0.000%), 0 of 70 clients; 0 more limited but under the rate

Per category
  category             requests  outcomes
  ai-user-fetch               6  allowed 6
  high-score                750  limited-pass 570, denied 180
  human                    2690  allowed 2690
  spoofed                   300  denied 300
  unverified-ai-ua          231  denied 230, allowed 1
  verified-ai-crawler       502  denied 500, allowed 2
  verified-search           182  allowed 175, denied 7

Entries (first match wins)
  entry                   line  action                         requests  clients  outcomes
  builtin.public-files          allow                                 5        5  allowed 5
  match:spoofed             72  deny                                300        2  denied 300
  match:private-areas       79  deny                                 34        6  denied 34
  match:login-bruteforce    86  limit 10/min burst 5                  0        0  -
  match:verified-search     94  allow                               173        2  allowed 173
  match:assistants         100  allow                                 6        1  allowed 6
  match:training           105  deny                                707        4  denied 707
  match:ai-search          111  limit 30/min burst 10 per bot         0        0  -
  match:site-search        120  challenge                             0        0  -
  defaults.deny_above       43  deny                                176        1  denied 176
  defaults.limit_above      42  limit 60/min burst 20               570       19  limited-pass 570
  defaults.human            29  allow                              2690       70  allowed 2690
  never hit: match:login-bruteforce, match:ai-search, match:site-search
```

The seven `verified-search` requests denied are Googlebot fetching `/cart/`, which the policy keeps for people.

Build when the numbers look right. `--detect` adds the spoofers and high-score clients of a `detect --json` report as address lists; `--diff` shows what would change in the output directory and writes nothing.

```
$ python3 -m agentwall policy build --cache-dir examples/range-cache --detect tests/fixtures/detect-small.json -o build/ policies/example.ini
agentwall: warning: 14 range list(s) not in the cache, so Amazonbot, Amzn-SearchBot, Amzn-User, Applebot, CCBot, DuckAssistBot, DuckDuckBot, Google-CloudVertexBot, MistralAI-Index, MistralAI-User, OAI-SearchBot, Perplexity-User, PerplexityBot, bingbot cannot be verified by address and count as unverifiable; run 'agentwall update-ranges'
Built robots, nginx, apache, traefik, nftables, cloudflare, wordpress from policies/example.ini (8 rules) into build/
  apache/agentwall.conf
  cloudflare/custom-rules.json
  cloudflare/custom-rules.txt
  cloudflare/rate-limit-rules.json
  nftables/agentwall.nft
  nginx/agentwall-http.conf
  nginx/agentwall-server.conf
  robots/ai.txt
  robots/robots.txt
  traefik/agentwall-v2.yml
  traefik/agentwall-v3.yml
  wordpress/agentwall-policy.json
```

The warning is expected with the example cache, which only holds four test lists. With a real cache after `update-ranges` it goes away; never deploy a build that prints it, since unverifiable search engines fall under `defaults.unknown`.

| Target | Files | How it enforces | Checked with |
|---|---|---|---|
| `robots` | `robots.txt`, `ai.txt`, `llms.txt` (with `--llms-txt`) | Per-bot groups with real product tokens (Google-Extended and Applebot-Extended included), optional `Content-Usage` (IETF aipref drafts) and `Content-Signal` lines. A request, not a control. | format tests |
| `nginx` | `agentwall-http.conf`, `agentwall-server.conf` | `map` on User-Agent, `geo` per published range list (verified means "from inside the ranges", not "says so"), one ordered decision `map`, `limit_req` zones | `nginx -t` and live requests, nginx 1.24 |
| `apache` | `agentwall.conf` | mod_rewrite chain with ap_expr `-R` for the ranges, 403 and 429; limits only marked | `apache2 -t` and live requests, Apache 2.4.58 |
| `traefik` | `agentwall-v3.yml`, `agentwall-v2.yml` | Routers with `HeaderRegexp` and `ClientIP`, priorities in policy order, `ipAllowList` that admits nobody for 403, `rateLimit` | Traefik 3.8.3 and 2.11.67 loading the files, live requests |
| `nftables` | `agentwall.nft` | Sets of verified ranges and a deny set with timeouts from the detect report | `nft -c -f` and `nft -f` in a network namespace, nftables 1.0.9 |
| `cloudflare` | `custom-rules.txt`, `.json`, `rate-limit-rules.json` | WAF custom rules using `cf.client.bot` and `cf.verified_bot_category`, rate limiting rules. No API calls. | JSON structure only |
| `wordpress` | `agentwall-policy.json` | Export for wp-probe-guard, schema in [docs/policy.md](docs/policy.md#wordpress) | JSON structure only |

Every generated file starts with a header naming the policy and its hash and carries no timestamp, so the same inputs always produce the same bytes. A test matrix of 648 requests (addresses inside and outside the ranges, flagged addresses, nine User-Agents, eight method and path combinations) gets the same decision from nginx, Apache and the simulator; Traefik differs only on the first `challenge` request of the day when built without `--traps`.

Nothing is installed or reloaded for you. Read the generated files, include them, test (`nginx -t`, `apachectl -t`, `nft -c -f`) and reload yourself.

### traps and canary

Decoys that only automated clients request, notices that only language model agents act on, and decoy credentials that report their own use. Everything is passive: responses record, slow down, or ask an agent to stop and acknowledge, and never carry anything that attacks or instructs harm. No value is a working credential. Details, deployment and boundaries: [docs/traps.md](docs/traps.md) and [docs/canary.md](docs/canary.md).

```
python3 -m agentwall traps serve   --config examples/traps.ini      # 127.0.0.1:8085
python3 -m agentwall canary serve  --config examples/canary.ini     # 127.0.0.1:8086
python3 -m agentwall policy build  POLICY --traps examples/traps.ini -o build/
python3 -m agentwall traps snippet --config examples/traps.ini      # hidden link for your template
python3 -m agentwall canary new    -t env-file -p "web01:/var/www/shop/.env.backup"
python3 -m agentwall traps report  /var/log/agentwall/traps.jsonl /var/log/agentwall/canary.jsonl
python3 -m agentwall detect        access.log --events /var/log/agentwall/traps.jsonl
```

With `--traps`, the nginx, Apache and Traefik outputs route decoy paths and the prefix to the trap server (verified search engines get a 404), `challenge` becomes a proof-of-work page with a signed cookie, `tarpit` serves the capped maze instead of the content, and robots.txt disallows the prefix. A real report from the end-to-end test, with a scanner, a person and an agent:

```
Clients
  llm-agent    0.95  192.0.2.77                                1 trap hits, 1 acks, 0 assets  python-httpx/0.28.1
      followed the hidden instruction: fetched the acknowledgement URL (json)
      1.2-1.2 s between decoy and acknowledgement: think time of a model call, not of a script
      used 1 canary value(s) issued in its decoys: ai
  script       0.95  203.0.113.50                             14 trap hits, 0 acks, 0 assets  Mozilla/5.0 zgrab/0.x
      no browser headers (Sec-Fetch-*, Accept-Language) and no asset requests
      machine pacing: median 2 ms between trap requests
  human-likely 0.60  198.51.100.23                             1 trap hits, 0 acks, 1 assets  Mozilla/5.0 (Windows NT 10.0; Win64; ...
      one trap hit with browser headers and page assets: probably a person who followed a hidden link by accident (text browser, extension, accessibility tool)

Canary values used
  time                  token            type        route  used from   issued in                      after
  2026-12-21T14:13:15Z  tuku76zvfshvrqf  trap-decoy  ai     192.0.2.77  trap env served to 192.0.2.77  1.2s
```

Checked live with nginx 1.24, Apache 2.4.58 and Traefik 3.8.3/2.11.67: decoys, acknowledgements, maze, tarpit, the challenge with forged and replayed cookies, and search engines kept out (95 checks). The Apache challenge only checks that the cookie is present.

### respond

The part that acts: it follows the access logs and the trap and canary event files, and turns what it sees into bans that expire, with a reason and the evidence stored for each one. It starts in report-only mode. Every ban needs two different signals or one high-confidence one (a canary used, an agent that followed a hidden notice, a trap script). Verified bots, your allowlist, private ranges and networks wider than /24 or /48 are never banned. A burst of bans opens a circuit breaker, and no firewall backend may drop your SSH port. Full guide: [docs/respond.md](docs/respond.md).

```
python3 -m agentwall respond replay  /var/log/nginx/access.log* --events /var/log/agentwall/traps.jsonl
python3 -m agentwall respond run     --config /etc/agentwall/respond.ini      # or the systemd unit in examples/systemd/
python3 -m agentwall respond status
python3 -m agentwall respond bans    --active
python3 -m agentwall respond explain 203.0.113.50
python3 -m agentwall respond ban     203.0.113.7 --ttl 6h --reason "credential stuffing" --dry-run
python3 -m agentwall respond unban   203.0.113.7
python3 -m agentwall respond sync    # after a reboot or a firewall reload
```

`replay` runs the whole pipeline over old logs with their own clock and says what would have been banned and whether any person would have been hit. On the samples in `examples/`:

```
Would have been applied
  time      target         action  ttl  rule        signals                 requests  humans  evidence
  01:19:48  203.0.113.99   ban      1h  automation  score,bait                    61       0  score 100 over 30m: requested bait paths: /.env, /.env....
  02:22:37  203.0.113.99   ban      6h  automation  score,bait                   100       0  score 100 over 30m: requested bait paths: /wp-json/wp/v...
  08:00:00  203.0.113.50   ban      1h  trap        trap                           0       0  script 0.72: requested 3 trap paths (/.env, /.git/confi...
  10:00:01  203.0.113.140  ban      1d  canary      canary,shibboleth,trap         0       0  a canary value served to it in a decoy was used from 20...
  10:02:05  203.0.113.141  ban      1d  canary      canary                         0       0  used canary token tqv4hm2xk7adb5f (trap-decoy)

Decisions
  applied 5, extended 1, insufficient-evidence 8

Estimated effect on human-likely clients
  0 of 70 human-likely clients banned, 0 of their 2690 requests inside a ban
```

Backends: nftables sets with kernel timeouts, ipset with iptables (both with a Docker mode), fail2ban, CrowdSec, an nginx deny include tested with `nginx -t` before every reload, wp-probe-guard (local or `docker exec`), Cloudflare IP Lists and a signed webhook. nftables, ipset/iptables and nginx were checked against the real binaries; the others against stubs and mock APIs.

### exposure and vpatch

`exposure` checks your own sites from outside for public `.env` files, `.git` directories, dumps and archives, debug and admin pages, version leaks, directory listings and WordPress exposures. A host has to prove ownership first (a token in `/.well-known/` or a DNS TXT record); without proof only loopback and private addresses are scanned. Findings describe what was found (key names, section names, a masked first line, a hash) and never hold a secret value. It also recognises self-hosted applications and edge appliances (Drupal, Magento, Jenkins, Grafana, Confluence, VPN gateways, ...), and each report prints the address the scan comes from with the line to add to respond's allowlist. Details: [docs/exposure.md](docs/exposure.md).

```
python3 -m agentwall exposure init  www.example.com                  # prints the file or TXT record to publish
python3 -m agentwall exposure scan  https://www.example.com [--json] [--events FILE] [--emit-rules DIR]
```

`vpatch` matches installed WordPress core, plugins and themes (WP-CLI, a copied JSON file, or versions seen by `exposure`) against CISA KEV, FIRST EPSS and Wordfence Intelligence, prioritises KEV, then EPSS, then CVSS, and for bugs whose request is known writes temporary deny rules that expire when the component is updated. It only writes into one configured directory, tests with `nginx -t` or your own commands, and puts the old files back when a test fails. Beyond WordPress it reads OS packages (dpkg, apk, an rpm list), lock files (Composer, npm, yarn, pnpm, pip, Poetry, Pipenv, Go, Bundler), CycloneDX/SPDX SBOMs, `docker save` images and declared applications, and matches them against OSV.dev with each ecosystem's own version rules (dpkg, rpm, apk, SemVer, NuGet, PEP 440, Maven, RubyGems). A WordPress mu-plugin in `contrib/vpatch-wp/` applies the same virtual patches inside WordPress, where POST bodies and REST routes are visible. Details, feed terms and limits: [docs/vpatch.md](docs/vpatch.md).

```
python3 -m agentwall vpatch check   --config /etc/agentwall/vpatch.ini --packages /var/lib/dpkg/status --packages shop=/srv/shop/composer.lock
python3 -m agentwall vpatch update  --config /etc/agentwall/vpatch.ini   # the only command that goes online
python3 -m agentwall vpatch check   --config /etc/agentwall/vpatch.ini   # exit 1 on high or KEV matches
python3 -m agentwall vpatch apply   --config /etc/agentwall/vpatch.ini --write
python3 -m agentwall vpatch expire  --config /etc/agentwall/vpatch.ini --write
```

### guard

Scores the sensitive actions of a shop: logins (stuffing, spraying, XML-RPC, brute force), card testing, coupon guessing, fake signups, reset floods and account takeover. It reads access logs and the events of the WordPress/WooCommerce bridge in `integrations/wordpress/agentwall-guard/`, which records what the log cannot see (account, outcome, payment result) and applies the decisions. Identifiers are only kept as keyed HMACs, card data is never seen, and accounts are never a reason to ban an address. Full guide, privacy design and limits: [docs/guard.md](docs/guard.md).

```
python3 -m agentwall guard init     -c /etc/agentwall/guard.ini      # shared secret for the bridge
python3 -m agentwall guard analyse  /var/log/nginx/access.log --events /var/log/agentwall/wp-guard.jsonl
python3 -m agentwall guard watch    -c /etc/agentwall/guard.ini      # events for respond, decisions for the bridge
python3 -m agentwall guard explain  account:alice@example.org
```

### host

Looks at the server itself: honeytoken credential files watched with auditd or inotify, bursts of recon commands on a shell, AI CLIs started with approvals off or by a web server, cron or a container's PID 1, egress to AI APIs, and changes to agent and MCP configs. It is a detector: it never stops a process or changes the system, and the only writes outside its own state (planting decoys, an auditd rules file) need `--apply`. Command lines and config values are redacted before they are kept. Full guide, deployment with auditd, false positives and limits: [docs/host.md](docs/host.md).

```
python3 -m agentwall host honey plant /root /home/deploy --apply    # without --apply: the plan
python3 -m agentwall host rules -o agentwall.rules --apply          # then install it in /etc/audit/rules.d
python3 -m agentwall host configs baseline
python3 -m agentwall host scan -c /etc/agentwall/host.ini --since 15m --emit /var/log/agentwall/host.jsonl
python3 -m agentwall host enum --audit-log examples/host-audit.log  # the sample: one scripted burst
```

### backup

Checks backups without extracting or restoring them. `baseline` hashes a known-good set into a manifest signed with a key kept away from the backups. `verify` compares a later set with it: new PHP in upload directories, changed core files, `.htaccess` and must-use plugins, executables, cron files, SSH keys, mass deletions. Inside the backups it finds webshell patterns, administrators from SQL dumps (WordPress, Drupal, Joomla, Magento, PrestaShop, Moodle, Nextcloud; only HMACs are stored, password hashes are never read), WordPress cron events (read without `unserialize`) and system crontabs, timers and at jobs. `check-target` checks, read-only, whether the destination can be wiped from here and whether copies are still arriving. Details, nightly job and immutable setups: [docs/backup.md](docs/backup.md).

```
python3 -m agentwall backup baseline -m /var/lib/agentwall/backup/known-good.json.gz site=/srv/backups/site-2026-12-20.tar.gz db=/srv/backups/db-2026-12-20.sql.gz
python3 -m agentwall backup verify   -m /var/lib/agentwall/backup/known-good.json.gz site=/srv/backups/site-2026-12-21.tar.gz db=/srv/backups/db-2026-12-21.sql.gz
python3 -m agentwall backup check-target /srv/backups
```

### mcp-audit

Audits MCP server definitions and agent settings without starting anything: unpinned `npx`/`uvx`/image versions, `curl | sh`, privileged containers and Docker socket mounts, filesystem servers rooted at `/` or a home, plain HTTP, secrets written inline (reported as digests), auto-approve lists and approval bypasses, typosquatted package names, hooks that call the network. `mcp-audit repo` checks a cloned or unpacked repository before an agent or editor opens it: project hooks and env blocks that move the agent's API or loader, hidden text in `CLAUDE.md`/`AGENTS.md`/rules, VS Code tasks that run on folder open, `.git/config` keys that run programs (`core.fsmonitor`, pagers, filters, `!` aliases), installed git hooks, npm install scripts, `binding.gyp` commands, `.pth` import lines, modules that shadow the standard library, shipped virtualenvs, dev container host commands, links out of the tree, and agent-named or many-branch changes to those files in the history; git is called with the repository's program-running settings overridden. Tool lists you export (a `tools/list` response or a server.json) are checked for hidden instructions, requests for SSH keys or agent configs, exfiltration URLs, invisible Unicode and homoglyphs, and pinned so a later change of a description shows up. Each finding carries OWASP Agentic 2026, OWASP LLM 2025 and MITRE ATLAS ids; `--sarif` feeds GitHub code scanning. Checks, exporting tool lists, CI and limits: [docs/mcp-audit.md](docs/mcp-audit.md).

```
python3 -m agentwall mcp-audit scan                                    # this user's agents and the current project
python3 -m agentwall mcp-audit repo ~/src/new-clone                    # a repository, before an agent or editor opens it
python3 -m agentwall mcp-audit scan . --tools mcp/tools --lock mcp/tools.lock.json --sarif -o mcp-audit.sarif
python3 -m agentwall mcp-audit pin mcp/tools --lock mcp/tools.lock.json   # after reviewing the exported tools
python3 -m agentwall mcp-audit scan --no-discover examples/mcp/project --tools examples/mcp/tools   # the samples
```

### keywatch

Finds AI provider keys where they should not be (files, git history, staged changes, container image tars, logs) and prints only a redacted form of each: the prefix, the last four characters and a SHA-256 digest. It runs locally and never contacts a provider about a key unless you ask with `--verify-own`, which applies only to keys you listed as your own. `usage` raises spend and usage alarms from exported usage files or from the OpenAI and Anthropic admin usage APIs. Detectors, CI and pre-commit use, budgets, admin keys and what to do when a key leaks: [docs/keywatch.md](docs/keywatch.md).

```
python3 -m agentwall keywatch scan . --git --baseline .keywatch-baseline.json   # exit 1 on a new key
python3 -m agentwall keywatch scan . --sarif -o keywatch.sarif                  # for code scanning in CI
python3 -m agentwall keywatch usage -c /etc/agentwall/keywatch.ini --poll       # hourly from cron
python3 -m agentwall keywatch scan --demo examples/keywatch-leaks.env           # the sample: two demo keys
```

### decoys

Fake services nobody legitimate uses: an SSH server that fingerprints clients and puts an agent notice in its disconnect message, generic admin login pages, an MCP server whose tools do nothing but hand out canary values, an SMB server that logs the NTLM user as a pseudonym, and a Modbus/TCP controller for OT labs. Everything binds to 127.0.0.1 until you choose an address, nothing a client sends is ever run, and the decoys never connect anywhere. The report labels each client `llm-agent`, `script` or `human-likely` from notices followed, tool calls and timing. Decoys, ports and firewall redirects, the classifier, and legal notes: [docs/decoys.md](docs/decoys.md).

```
python3 -m agentwall decoys list --config examples/decoys.ini
python3 -m agentwall decoys serve --config /etc/agentwall/decoys.ini            # or the systemd unit in examples/systemd/
python3 -m agentwall decoys report /var/log/agentwall/decoys.jsonl --fail-on high # exit 1 on any login, tool call or write
```

### netwatch

Finds the network side of an intrusion in the logs firewalls, flow exporters and honeypots already write: horizontal, vertical, block and slow scans, sweeps of SSH, RDP, SMB, WinRM, SNMP and OT protocols (Modbus, S7, DNP3, EtherNet/IP, BACnet), an internal host suddenly talking to many peers, reaches into OT zones, and the timing of the tool behind them (machine speed, a timer, or bursts with multi-second pauses, the pace of an LLM agent). Internal sources are first-class; zones, known scanners and busy servers go in `netwatch.ini`. Cowrie and OpenCanary logs become `honeypot-*` events, with passwords never kept. It only reads files: no device is contacted and no rule changed. Formats, zones, thresholds, false positives (backups, monitoring, AD chatter, discovery protocols), honeypot setup and why OT is never acted on automatically: [docs/netwatch.md](docs/netwatch.md).

```
python3 -m agentwall netwatch scan -c /etc/agentwall/netwatch.ini /var/log/firewall/*.log /var/log/zeek/conn.log
python3 -m agentwall netwatch explain -c /etc/agentwall/netwatch.ini 10.10.5.23 /var/log/firewall/fw.log
python3 -m agentwall netwatch ingest --emit /var/log/agentwall/netwatch.jsonl /var/lib/cowrie/log/cowrie.json
python3 -m agentwall netwatch scan -c examples/netwatch.ini --year 2026 examples/netwatch/*   # the samples
```

### guardrails

Rules for the AI agents you run yourself: which tools each profile may call, which arguments are acceptable (paths inside the project, no SSH keys or `.env`, no `curl | sh`, no private or metadata addresses, no secrets), how often, and an audit log of every call whose edits and truncation are detectable. It enforces at an MCP proxy (stdio or streamable HTTP), in Claude Code, Codex and Gemini CLI hooks, or through a Python API. An agent with a shell running as the same user can get around it: run the agent as its own user or in a container and keep the policy, the proxy and the log out of its reach. Policy keys, setup for each agent, the audit log format and limits: [docs/guardrails.md](docs/guardrails.md).

```
python3 -m agentwall guardrails test examples/guardrails/cases.jsonl          # the example profiles, for CI
python3 -m agentwall guardrails explain --policy examples/guardrails/coding-in-repo.ini Bash '{"command": "curl https://get.example.com | sh"}'
python3 -m agentwall guardrails mcp-proxy --policy /etc/agentwall/guardrails.ini --server git -- /opt/mcp/bin/git-server
python3 -m agentwall guardrails audit verify --policy /etc/agentwall/guardrails.ini
```

### egress

Limits where an AI agent you run can connect to. A policy lists per agent profile the hosts (exact or wildcard), ports, schemes and networks it may reach; `egress proxy` enforces it as a local forward proxy (CONNECT tunnels without decrypting, plain HTTP rewritten to one request per connection), refuses private, link-local and cloud metadata addresses, resolves each name once and checks every answer (DNS rebinding), caps uploads, downloads and request rates, and logs every request. Set `HTTPS_PROXY` for the agent; then make the proxy its only way out with the rules from `egress rules` (owner match on a dedicated user or cgroup, or a Docker internal network), which are printed, not applied, and never match SSH. Policy keys, SSRF lists, what a tunnel hides and the library API: [docs/egress.md](docs/egress.md).

```
python3 -m agentwall egress test --policy examples/egress.ini examples/egress/cases.txt   # CI: expected decisions
python3 -m agentwall egress proxy --policy /etc/agentwall/egress.ini                     # 127.0.0.1:3128
HTTPS_PROXY=http://127.0.0.1:3128 HTTP_PROXY=http://127.0.0.1:3128 your-agent
python3 -m agentwall egress rules --user agent -o agent-egress.nft                      # review, then nft -f
python3 -m agentwall egress report /var/log/agentwall/egress.jsonl                       # AI APIs, refusals, volume
```

### untrusted

Prepares content an agent did not write (web pages, files, tool results) before a model reads it: finds invisible Unicode, HTML comments, CSS-hidden elements, instructions in alt text, markdown images that would carry data out, data: URIs, encoded blobs and injection phrasing, with offsets; strips what can be removed; and wraps the rest with spotlighting markers (a random per-call id, datamarking or base64) and a provenance header (source, tool, time, SHA-256). Marking reduces prompt injection, it does not prevent it: combine it with least privilege, the egress allowlist and human approval for sensitive actions. Checks, modes, the system prompt text and the library API (`mark`, `scan`, `sanitize`, `prepare`): [docs/untrusted.md](docs/untrusted.md).

```
python3 -m agentwall untrusted scan examples/untrusted/poisoned-page.html               # exit 1 on a high finding
python3 -m agentwall untrusted strip page.html -o page.clean.html
python3 -m agentwall untrusted wrap --sanitize --source https://www.example.com/p page.html
python3 -m agentwall untrusted instructions --mode datamark
```

## Example output

The sample log in `examples/` is synthetic and can be rebuilt with `python3 tests/make_sample_log.py`. It is one day of a small shop: 70 people browsing with all their assets, GPTBot, ClaudeBot and Googlebot from inside their ranges, a fake GPTBot and a fake Googlebot, a `python-requests` scraper walking `?page=`, a browser-looking client probing for `.env` files once a minute at night, and a scraper spread over 18 IPv6 addresses. `examples/range-cache/` holds range lists built from the test fixtures (documentation addresses, not the real lists), so the example works offline. The warning in the output is expected: that cache has a fixed date.

```
$ python3 -m agentwall detect --cache-dir examples/range-cache --top 5 examples/sample-access.log
agentwall detect 0.1.0
  examples/sample-access.log: 4665 lines, combined, 4 unparsed
  period: 2026-12-13T23:00:56Z -> 2026-12-14T22:55:54Z
  [WARN] 4 range list(s) older than 7 days (oldest 8 days); run 'agentwall update-ranges'

Summary
  4661 requests, 335.8 MB, 99 clients

  category                requests   share       bytes  clients
  human-likely                2690   57.7%    259.9 MB       70
  verified search engine       182    3.9%      7.3 MB        2
  verified AI crawler          508   10.9%     20.3 MB        3
  unverified AI UA             231    5.0%      9.1 MB        2
  spoofed bot                  300    6.4%     11.9 MB        2
  high-score automation        750   16.1%     27.3 MB       20

Bot operators
  operator   requests    bytes  verified  spoofed  unverif.  bots
  OpenAI          567  22.5 MB       307      260         0  GPTBot, ChatGPT-User
  Google          222   8.9 MB       182       40         0  Googlebot
  Anthropic       201   8.1 MB       201        0         0  ClaudeBot
  ByteDance       151   6.0 MB         0        0       151  Bytespider
  Meta             80   3.1 MB         0        0        80  meta-externalagent

Spoofed bots
  client        claims to be  requests  why
  203.0.113.66  GPTBot             260  not in 2 published ranges
  203.0.113.67  Googlebot           40  not in 2 published ranges

High-score clients (score >= 60)
  100 203.0.113.99                               180 requests  no bot UA
      +45   requested bait paths: /.env, /.env.backup, /.git/config (+11 more)
      +20   180 pages and 0 CSS/JS/image requests
      +15   one request every 60s (+/- 3s)
      +10   100% of inner pages without Referer
  66  203.0.113.77                               210 requests  python-requests
      +20   210 pages and 0 CSS/JS/image requests
      +15   walked /shop/?page=N from 1 to 90 (90 in a row)
      +10   100% of inner pages without Referer
      +9    65 requests in one minute

High-score networks
  76  2001:db8:bad::/48                          360 requests from 18 addresses (18 below threshold alone)
      +20   360 pages and 0 CSS/JS/image requests
      +15   walked /?post_type=product&p=N from 4000 to 4359 (360 in a row)
      +10   100% of inner pages without Referer
      +8.6  63 requests in one minute

Paths most requested by AI bots
  path                    requests  bots
  /category/paints/             38  GPTBot, ClaudeBot, Bytespider
  /category/books/              32  GPTBot, ClaudeBot, Bytespider
  /category/terrain/            28  GPTBot, Bytespider, ClaudeBot
  /cart/                        26  GPTBot, Bytespider, ClaudeBot
  /category/board-games/        25  GPTBot, ClaudeBot, Bytespider

Timeline (UTC, one column per hour, from 2026-12-13T23:00:00Z)
  all        |........---#-==-::::::..| max 661
  humans     |        -::--=..::::... | max 363
  AI bots    |..............-.........| max 272
  automation |  ....     =   :        | max 360
```

With real traffic, run `update-ranges` first and drop `--cache-dir`.

`--json` gives the same data plus every client with its score features; `--csv` gives one row per client (`ip, network, category, requests, bytes, bots, verification, score, reasons, first, last`), handy for a spreadsheet.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `detect` | report produced, nothing above the alert line | report produced and at least one spoofed bot, a client or network scoring `--fail-threshold` or more, or more hidden clients than `--max-internal` | error (missing file, nothing parsable, bad config) |
| `update-ranges` | every list updated | some lists failed (cached copies kept) | every list failed or bad config |
| `policy check` | no findings, or notes only | warnings | errors |
| `policy simulate` | human-likely blocks within `--max-human-deny` | above it | error |
| `policy build` | written (with `--diff`: nothing would change) | with `--diff`: something would change | error |
| `policy diff` | the two policies are the same | they differ | error |
| `respond replay` | no more than `--max-human` human-likely clients banned | more than that | error |
| `respond ban`, `unban`, `sync` | done on every backend | a backend failed (the ban is still recorded) | error, including a configuration refused by the SSH lockout guard |
| `exposure scan` | every host verified, nothing at `--fail-on` (high) or above | a finding at `--fail-on` or above | a host refused (no ownership proof) or error |
| `vpatch check` | no match at `--fail-on` (high) or above | a match at `--fail-on` or above | error |
| `host enum`, `agents`, `configs check`, `honey check`, `scan` | nothing at `--fail-on` (medium) or above | a finding at `--fail-on` or above | error |
| `vpatch apply`, `expire` | done, or dry run | written but the reload failed | a test command failed and the files were restored, or error |
| `backup baseline`, `verify`, `inspect`, `check-target` | nothing at `--fail-on` (high) or above | a finding at `--fail-on` or above | error (missing source or key, manifest made with another key, unreadable format) |
| `mcp-audit scan`, `repo`, `verify` | nothing at `--fail-on` (high) or above | a finding at `--fail-on` or above | error (missing file, lock signed with another key or signed and no key given) |
| `mcp-audit pin` | pinned | refused: high findings in the tool text (`--force` to pin anyway) | error |
| `keywatch scan`, `logs`, `usage` | nothing at `--fail-on` (medium) or above | a key or an alarm at `--fail-on` or above | error (missing path, git failed, an admin usage API failed, bad config) |
| `decoys report` | no client with a `--fail-on` label (default `llm-agent,script`; `high`, `any`) | at least one | error (no input, bad file) |
| `decoys serve` | stopped normally | | error (port in use, privileged port not allowed, bad config) |
| `netwatch scan`, `ingest`, `explain` | nothing at `--fail-on` (medium) or above | a finding at `--fail-on` or above | error (missing file, bad config) |
| `netwatch watch` | stopped with nothing reported | at least one finding reported | error |
| `guardrails test` | every case got its expected decision | at least one did not | error (bad case or policy) |
| `guardrails explain` | the call would be allowed | it would be asked or denied | error |
| `guardrails audit verify` | chain, signatures and head intact | a broken chain, a bad signature, truncation or an unreadable record | error (no log, missing key) |
| `guardrails mcp-proxy` | the exit code of the MCP server (stdio), 0 when stopped (HTTP) | | error (no command, bad policy, port in use) |
| `guardrails hook` | always 0 when a decision was printed, including denials (the agent reads the JSON) | | the output could not be written |
| `egress check`, `test` | every URL allowed, or every case as expected | a URL refused, or a case not as expected | error (bad policy or cases file) |
| `egress report` | no host with a `--fail-on` label (default `ssrf,exfil`) | at least one | error |
| `egress proxy`, `rules` | stopped normally; rules printed (or loaded with `--apply`) | | error (port in use, bad policy, uid 0, `nft -c` refused the rules) |
| `untrusted scan` | nothing at `--fail-on` (high) or above | a finding at `--fail-on` or above | error (missing file, input over 32 MiB) |
| `untrusted strip`, `wrap`, `instructions` | done | | error |

Exit 1 is meant for cron and monitoring: run `detect` on yesterday's log and alert when it returns 1.

## Tests

```bash
python3 -m unittest discover -s tests
```

Field tests against real clients (Claude Code, Codex, the reference MCP servers, OpenSSH, nmap, pymodbus, impacket) and the bugs they found: [docs/field-tests.md](docs/field-tests.md).

The suite builds its own fixture logs (every supported format, gzip, stdin) and uses small range files under `tests/fixtures/ranges/`, so it does not need the network. Policy compilers are compared with golden files in `tests/golden/`; after an intended change, regenerate them with `AGENTWALL_UPDATE_GOLDEN=1 python3 -m unittest discover -s tests -p test_targets.py` and review the diff. The virtual patch goldens in `tests/golden/vpatch/` are regenerated the same way with `-p test_vpatch.py`. exposure runs against a stub site on 127.0.0.1 and vpatch against hand-written trimmed copies of the KEV, EPSS and Wordfence formats in `tests/fixtures/vpatch/`, served locally. The respond tests run backends against stub binaries (`tests/stubs/stub.py` stands in for nft, ipset, iptables, fail2ban-client, nginx, wp and docker) and local mock HTTP servers for CrowdSec, Cloudflare and webhooks, so nothing touches the firewall or the network; one of them measures throughput and prints it.

## Known limitations

- Parsed requests are kept in memory. Around 15,000 lines per second on a laptop; fine for daily logs of a small or medium site, slow for very large ones.
- Without `--rdns`, bots whose operator only documents reverse DNS (PetalBot) stay unverifiable, and an address outside the published ranges is reported as spoofed even if the operator forgot to update its list.
- Combined logs carry only the Referer and User-Agent headers, so header checks are limited to those two.
- A client behind a shared NAT or a CDN shows up as one address. Put the real client address in the log (`real_ip_header` in nginx, `forwardedHeaders` in Traefik) before trusting the per-client figures. `detect` marks the report `BLIND` from 10 % of hidden clients, and `--max-internal` makes it fail; see [docs/real-client-ip.md](docs/real-client-ip.md).
- Behaviour scores are hints, not proof. `detect` only reports; nothing is blocked.
- Policy builds are a snapshot: spoofers and high scores found after the build need a new build, or `respond` to ban them live. Apache limits are only marked, `challenge` and `tarpit` need the trap server (`policy build --traps`; without it servers answer 429), and the Cloudflare output is not checked against the API. More in [docs/policy.md](docs/policy.md#limitations).
- `exposure` requests a fixed list of paths and only sees what a visitor sees; plugin versions from `readme.txt` can lag behind the code. `vpatch` sees only what the inventory lists (vendored or hand-built code is invisible), its curated endpoint rules are few (17), and nginx, Apache, Traefik and Cloudflare do not see request bodies (ModSecurity/Coraza and the WordPress mu-plugin do). See [docs/exposure.md](docs/exposure.md#limitations) and [docs/vpatch.md](docs/vpatch.md#limitations).
- `guard` sees accounts only through its bridge (WordPress/WooCommerce for now, or any platform that writes the same events); from access logs alone it reports failed logins per address, never per account. There is no geolocation. See [docs/guard.md](docs/guard.md#limits).
- `host` detects after the fact and never prevents: root on the host can stop auditd and avoid the decoys, agents that work inside one interpreter leave no exec records, and egress through a proxy or DoH is not seen. Live auditd and inotify were not part of the test runs. See [docs/host.md](docs/host.md#limits).
- `backup` finds known webshell patterns and changes against a manifest; a baseline made after a compromise accepts it, core files are not checked against official checksums (no network), and only the first 2 MiB of each file is searched. It reads local paths only: Object Lock, append-only repositories and remote snapshots are checked where they live. See [docs/backup.md](docs/backup.md#limits).
- `mcp-audit` is static: it sees the configs and the tool lists you export, not what a server does at runtime or changes on its side after the export. Its text checks are patterns, so a reworded instruction can pass and a legitimate description can be flagged; the typosquat check compares names with a short list. See [docs/mcp-audit.md](docs/mcp-audit.md#limits).
- `keywatch` matches key shapes, not proof: keys with no fixed shape and no provider named nearby are missed, and three shapes (Together length, the long Azure key, Mistral length) are not confirmed by public sources. Usage alarms come after the provider reports the spend, from minutes (APIs) to a day (exports), so keep hard limits at the providers. The admin API clients and `--verify-own` were tested against mocked HTTP only. See [docs/keywatch.md](docs/keywatch.md#limits).
- `decoys` stop short of a full protocol: the SSH decoy never sees SSH user names, passwords or commands (it ends before encryption; use Cowrie for an interactive shell), SMB stops after one NTLM logon, MCP has no server-initiated features. Fingerprints are easy to change and timing alone never gives more than 0.75. Live runs used OpenSSH, curl and nmap SMB scripts on loopback only. Modbus belongs in labs and segmented networks only. See [docs/decoys.md](docs/decoys.md#limits).
- `netwatch` judges what the logs say: a firewall that does not log allowed or denied traffic, NAT in front of the logging point, or flow sampling hides the source or the attempts. Thresholds were set on fabricated samples, the parsers follow the vendors' published layouts and were not run against real exports yet, `sudden` compares a host only with its own windows in the same input, and timing is not judged for aggregated cloud flow logs. Cowrie agent hints are heuristics. See [docs/netwatch.md](docs/netwatch.md#limits).
- `guardrails` holds only against an agent that cannot change it: a hook or proxy running as the agent's own user can be edited or bypassed by an agent with a shell, so run agents as a separate user or in a container. Shell commands are judged as text (no variable, alias or glob expansion, POSIX grammar only), paths at check time, URLs by name without DNS, and injection scanning of results uses patterns. The hooks were run against Claude Code and Codex and the proxies against the reference MCP servers; Gemini CLI was not tested. See [docs/guardrails.md](docs/guardrails.md#limits) and [docs/field-tests.md](docs/field-tests.md).
- `egress` is enforcement only once the agent has no other route (the printed firewall rules or a Docker internal network), and those cover network sockets of one user, cgroup or container, not shared local services or mounted credentials. Tunnels are not decrypted, so an allowed host remains a channel for data; the rules output was not loaded into a kernel in the tests, and the proxy has not yet run in front of real agents for long. See [docs/egress.md](docs/egress.md#limits).
- `untrusted` finds known phrasings and hiding tricks in the markup as received (no scripts, stylesheets or layout); reworded or translated instructions pass, and spotlighting lowers the success of prompt injection in published tests without stopping it. See [docs/untrusted.md](docs/untrusted.md#limits).
- Traps and canary tokens only see what reaches them: an acknowledgement proves an agent, its absence proves nothing, and a fake key used against the real provider is invisible here. See [docs/traps.md](docs/traps.md#limitations) and [docs/canary.md](docs/canary.md#types-and-what-each-one-can-detect).

## Related tools

agentwall builds on and integrates with: [wp-probe-guard](https://github.com/Erothan-11/wp-probe-guard), [fail2ban-wordpress](https://github.com/Erothan-11/fail2ban-wordpress), [docker-oom-watch](https://github.com/Erothan-11/docker-oom-watch), [log-analyzer](https://github.com/Erothan-11/log-analyzer) and [secret-sweep](https://github.com/Erothan-11/secret-sweep).

## Contributing

Bot signatures, published IP range sources and anonymised log samples of AI agents are especially welcome. Open an issue with the evidence (User-Agent, IP, ASN, request pattern) and how you verified it.

## License

This project is licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.en.html).

```
Copyright (c) 2026 Fran Rudes (@Erothan-11)
SPDX-License-Identifier: GPL-3.0-or-later
```
