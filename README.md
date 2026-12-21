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
| Prompt injection against your own agents | Content that instructs an agent with tool access | Guardrails and least privilege (later phase) |

Details: [docs/threat-model.md](docs/threat-model.md).

## Roadmap

| Phase | Module | Delivers | State |
|---|---|---|---|
| 1 | `detect` | Access log analysis: known AI bots, verification by published IP ranges and reverse DNS, spoof detection, behavioural score for unlabelled automation. Report only. | in progress |
| 2 | `policy` | One policy file (allow search, deny training, protect checkout and login, rate limits) compiled to `robots.txt`, `ai.txt`, `llms.txt` and enforcement configs for nginx, Traefik and nftables | planned |
| 3 | `traps` | Bait paths, canary `.env` and backup files, hidden links, honeytoken credentials, tarpit and link maze, counter-prompt text aimed at LLM agents | planned |
| 4 | `respond` | Daemon that tails logs, scores clients and bans through nftables sets, fail2ban, Traefik or a WordPress plugin, with TTLs and ntfy/webhook alerts | planned |
| 5 | `host` | Honeytokens on Linux servers (fake SSH keys, credentials, history entries), auditd watches, detection of fast automated enumeration | planned |
| 6 | `network` | Lightweight decoy services (SSH, RDP, SMB, admin panels) and scan detection for internal and OT networks | planned |
| 7 | `guardrails` | Controls for your own AI agents: tool allowlists, prompt injection screening, audit trail | planned |

See [ROADMAP.md](ROADMAP.md) for the detailed plan of each phase.

## Installation

Phase 1 needs Python 3.8 or newer and nothing else: no packages, no database, no account anywhere.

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
# Refresh the published bot IP ranges (the only command that goes online by itself)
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
| spoofed | The operator publishes ranges (or a DNS domain, with `--rdns`) and this address does not match |
| unverifiable | The operator publishes no way to check, the range list is not cached yet, or rDNS is needed and `--rdns` was not given |
| not-a-bot | The User-Agent does not claim to be a known bot |

Clients that are not a verified bot get a behaviour score from 0 to 100. Every point comes with a reason: request rate and bursts, pages without CSS/JS/images, walking numbered URLs in order, many pages requested once, inner pages without Referer, empty or outdated User-Agent, User-Agent rotation, share of 4xx answers, requests to bait paths such as `/.env` or `/.git/config`, and very regular pacing (more so at night). Clients without a bot label that do not score high on their own are also grouped by /24 (IPv4) and /48 (IPv6), which catches scrapers spread over many addresses.

The report puts every request in one category: human-likely, verified search engine, verified AI crawler, unverified AI UA, unverified bot UA, spoofed bot, scripting library or high-score automation.

### Tuning

- `signatures/bots.ini`: one section per bot (operator, purpose, User-Agent regex, how to verify, documentation link). The format is described at the top of the file. Google-Extended and Applebot-Extended are listed as robots.txt tokens: they never show up as a User-Agent, so they are never matched.
- `signatures/behaviour.ini`: weight of each signal, thresholds and bait path patterns. Set a weight to 0 to turn a signal off. Copy the file and pass it with `--behaviour` to keep local changes apart.

`detect` never goes online on its own. Range lists only change with `update-ranges`, and reverse DNS only runs with `--rdns`.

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
| `detect` | report produced, nothing above the alert line | report produced and at least one spoofed bot, or a client or network scoring `--fail-threshold` or more | error (missing file, nothing parsable, bad config) |
| `update-ranges` | every list updated | some lists failed (cached copies kept) | every list failed or bad config |

Exit 1 is meant for cron and monitoring: run `detect` on yesterday's log and alert when it returns 1.

## Tests

```bash
python3 -m unittest discover -s tests
```

The suite builds its own fixture logs (every supported format, gzip, stdin) and uses small range files under `tests/fixtures/ranges/`, so it does not need the network.

## Known limitations

- Parsed requests are kept in memory. Around 15,000 lines per second on a laptop; fine for daily logs of a small or medium site, slow for very large ones.
- Without `--rdns`, bots whose operator only documents reverse DNS (PetalBot) stay unverifiable, and an address outside the published ranges is reported as spoofed even if the operator forgot to update its list.
- Combined logs carry only the Referer and User-Agent headers, so header checks are limited to those two.
- A client behind a shared NAT or a CDN shows up as one address. Put the real client address in the log (`real_ip_header` in nginx, `forwardedHeaders` in Traefik) before trusting the per-client figures.
- Behaviour scores are hints, not proof. Phase 1 only reports; nothing is blocked.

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
