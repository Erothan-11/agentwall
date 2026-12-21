# Strategy: what agentwall has to cover

Written in December 2026 after reviewing public threat intelligence on AI-assisted and agent-driven attacks and the defensive tools and standards available. This document sets the scope of the project beyond the first phases and the order in which modules are built.

## 1. What changed

The attacks are not new. The economics are.

- **Exploitation speed.** Public reporting in 2026 puts the median time from disclosure to working exploit under a day, and agent frameworks that diff a patch, draft an n-day exploit and run it automatically are now observed in real campaigns. A WordPress core chain disclosed in July 2026 had dozens of public exploits and backdoored sites within the first weekend.
- **One operator, many targets.** Reported campaigns show a single actor running agents that do most of the reconnaissance, exploitation, credential harvesting and data triage, with a human approving only key steps. Small organisations are no longer below the cost threshold.
- **Real browsers, real IPs.** Credential stuffing, fake signups and checkout abuse increasingly run through agentic browsers on residential proxies. User-Agent filters, IP reputation and classic CAPTCHAs stop the cheap end of this traffic and little else.
- **Secrets are the shortcut.** Exposed `.env` files, tokens in repositories and apps, and stolen AI API keys (LLMjacking) are the fastest path from nothing to cloud admin.
- **Defenders' own AI is a target.** Prompt injection through web pages, issues and emails, poisoned MCP servers, and malware that drives AI command-line tools already present on a machine.

At the same time, the agents have weaknesses that a defender can use:

- they trade stealth for speed: bursts, recognisable tool identifiers, identical fingerprints across many IPs;
- they read everything and act on what they read, including hidden text, comments and error messages;
- they hallucinate paths, credentials and findings, and they retry in loops;
- they respond to prompt injection, and their response timing differs from humans and from classic scripts.

Deception and behaviour therefore matter more than signatures.

## 2. Top attack techniques for small and medium organisations

Ranked by likely impact on websites, online shops and SME networks.

| # | Technique | Primary agentwall response |
|---|---|---|
| A1 | Agent-accelerated n-day exploitation of web stacks (CMS core and plugins, appliances) | `vpatch`, `respond`, `detect` |
| A2 | Credential stuffing and account takeover through real-browser agents and residential proxies | `guard`, `detect`, `respond` |
| A3 | Phishing kits with adversary-in-the-middle MFA bypass | `playbooks`, [mailauth-check](https://github.com/Erothan-11/mailauth-check) |
| A4 | Single-operator data theft and extortion, including backup poisoning | `host`, `canary`, `decoys` |
| A5 | Secret and token harvesting; theft and abuse of AI API keys | `canary`, `traps`, `keywatch` |
| A6 | Voice-clone help desk resets and vishing | `playbooks` |
| A7 | Fake accounts, carding and checkout abuse | `guard`, `policy` |
| A8 | Supply-chain malware in packages, plugins and MCP servers that abuses local AI tools | `host`, `mcp-audit` |
| A9 | Prompt injection against deployed chatbots, agents and agentic browsers | `mcp-audit`, `guardrails` |
| A10 | Aggressive or stealth AI scraping (cost, content copying, reconnaissance) | `detect`, `policy`, `traps`, `respond` |

## 3. Architecture

Eight layers. Each module works on its own, reads plain files, and talks to the others through a shared event format (JSON lines: time, source, client, signal, score, evidence).

```
 identity & signals      detect ── policy ──────────────┐
 (who is it, what may it do)                            │
 deception               traps ── canary ── decoys      ├──> respond ──> nftables / fail2ban /
 (make automation reveal itself)                         │              CrowdSec / Traefik /
 sensitive actions       guard (login, signup, checkout) │              WordPress / alerts
 exposure & patch speed  vpatch ── exposure              │
 hosts                   host (FIM, agent-on-host, backups)
 own AI                  mcp-audit ── guardrails
 people                  playbooks (docs, checklists)
```

### 3.1 Identity and signals: `detect`, `policy`

Done or in progress. Planned additions:

- **Web Bot Auth verification.** Verify HTTP Message Signatures (RFC 9421) with the `Signature-Agent` key directory, cache keys, and add a `signed-agent` trust tier above IP-range verification. Ed25519 is not in the Python standard library; use an optional dependency, or a small pure-Python verifier for low volumes.
- **Fleet anomalies.** Same User-Agent and fingerprint across many unrelated IPs; sudden browser-version shifts across a share of sessions; sessions that only ever hit sign-in.
- **TLS and HTTP/2 fingerprints** when the proxy logs them (JA4 only, which is BSD-licensed).
- **Content-use signals with evidence.** Emit robots.txt groups, Content-Signal, IETF AIPREF `Content-Usage` and TDMRep from the policy, and keep a timestamped log of what was served and when, useful as evidence of a machine-readable text-and-data-mining opt-out.
- **Pay-or-leave.** Optional HTTP 402 responses with a price header for declared crawlers, self-hosted.

### 3.2 Deception: `traps`, `canary`, `decoys`

The layer where a small project can be better than commercial products, because it is specific to how agents behave.

- **traps (web).** Bait paths, hidden links, fake backups and configuration files, and a capped-cost link maze. Served only to clients that are not verified search engines and that ignore robots.txt, so search ranking is never affected.
- **Agent shibboleths.** Responses on trap paths that contain instructions a human would never see and a script would never act on: follow this link, fetch this token, answer in this format. Combined with response timing this separates human, script and LLM-driven agent, and with enough variety it can hint at the model and harness. Passive only: the trap records and blocks, it never attacks back.
- **canary.** A small self-hosted callback service (HTTP and DNS) and a honeytoken generator: fake `.env` files, cloud keys, database URLs, kubeconfig, SSH keys, API keys for AI providers, and fake MCP server endpoints. Every token is unique per placement, so a callback tells where it was taken from. Compatible with Thinkst Canarytokens for those who already run it.
- **decoys (network).** Lightweight decoy services for internal networks: SSH with Palisade-style injected prompts and timing analysis, an HTTP admin panel, SMB share listing, a fake MCP server whose tools are never called legitimately, and Modbus for OT labs. Integrates with Cowrie and OpenCanary instead of replacing them.

### 3.3 Sensitive actions: `guard`

Account takeover and checkout abuse no longer look like bots to classic tools. `guard` scores sessions on login, signup, password reset and checkout using signals the site already has: failure ratios per account and per network, sign-in-only sessions, pacing just under rate limits, new device plus new network plus sensitive action, card testing patterns (many small payments, many cards per session). Delivered as a log-based scorer plus a WordPress/WooCommerce bridge (building on [wp-probe-guard](https://github.com/Erothan-11/wp-probe-guard)) that can require a second factor, delay, or block.

### 3.4 Exposure and patch speed: `vpatch`, `exposure`

If exploitation takes hours, patching weekly is too slow.

- **exposure.** Scans your own sites from the outside for the things agents look for first: `.env`, `.git`, backups, debug endpoints, admin panels, version leaks, open directory listings. Uses the same bait list as `traps`.
- **vpatch.** Inventories installed software (WordPress core, plugins and themes through WP-CLI; OS packages, lock files, SBOMs, container images and self-hosted applications), matches it against public vulnerability feeds (CISA KEV, EPSS, CMS vulnerability databases, OSV.dev), and within minutes of a match generates a temporary virtual patch: deny rules for the vulnerable endpoint in nginx, Traefik or OWASP CRS/Coraza, plus an alert and, if configured, a safe update through [wp-safe-update](https://github.com/Erothan-11/wp-safe-update). Rules expire once the version is fixed.

### 3.5 Hosts: `host`

- Honeytokens placed on servers (from `canary`) with file-access watches through auditd or inotify.
- Detection of fast automated enumeration on a shell: many discovery commands within seconds.
- **Agent-on-host detection.** Outbound connections from servers to AI provider APIs; AI command-line tools started by unexpected parents or with permission-bypass flags; changes to agent configuration files and MCP manifests in home directories and repositories.
- **Backup integrity.** Checks that restores are not poisoned: hashes of known-good builds, an offline or immutable copy, alerts on unexpected admin users or scheduled tasks inside backups. Builds on [backup-rotate](https://github.com/Erothan-11/backup-rotate).

### 3.6 Your own AI: `mcp-audit`, `guardrails`, `keywatch`

- **mcp-audit.** Offline auditor for MCP and agent configurations. It never executes servers and sends nothing anywhere. Pins a hash of every tool description to detect silent changes, flags injection patterns in descriptions, dangerous flags in agent settings, overly broad file and network access, and secrets in configs. Findings mapped to the OWASP Top 10 for agentic applications and MITRE ATLAS.
- **guardrails.** A small proxy pattern for agents you run: tool allowlists, argument validation, egress allowlist, untrusted-content marking for fetched data, and an audit log of every tool call.
- **keywatch.** Spend and usage alarms for AI provider API keys, and detection of keys leaked in public places, so LLMjacking is noticed in hours, not at the end of the month.

### 3.7 People: `playbooks`

Not code. Short, practical documents: help desk identity verification without voice or video, call-back procedures, phishing-resistant MFA rollout for admins and email, payment change approval, deepfake drills, and a one-page incident plan for an agent-driven intrusion.

### 3.8 Response and sharing: `respond`

One place where all signals become decisions: bans with TTL and reason in nftables sets, fail2ban, CrowdSec decisions, Traefik dynamic config or the WordPress bridge; alerts via ntfy, webhook or mail. Exports anonymised, opt-in signatures (User-Agents, fingerprints, trap hit patterns) so users can share what they see.

## 4. Boundaries

- **Passive deception only.** Traps record, slow down and block. No counter-attacks, no payloads that try to harm the attacker's systems, no hack-back.
- **Never on real content.** Hidden instructions and mazes exist only on trap paths. Real pages stay clean for people, search engines and accessibility tools.
- **Minimal personal data.** Logs are processed locally; IP addresses are kept only as long as a ban or investigation needs them; retention is configurable and defaults are short.
- **Report-only first.** Every module ships with a mode that only reports, and documentation of its false positives.
- **Integrate, don't rebuild.** Proof-of-work challenges (Anubis, go-away, ALTCHA), WAF engines (Coraza, ModSecurity with OWASP CRS), honeypots (Cowrie, OpenCanary) and blocklists (CrowdSec) already exist and are good. agentwall connects them and adds what is missing.

## 5. Build order

Ordered by impact for small organisations, dependency, and how unique the contribution is.

| Order | Module | Why now |
|---|---|---|
| 1 | `detect` | Done. Everything else needs measurement. |
| 2 | `policy` | In progress. Turns measurement into rules with a simulation step. |
| 3 | `traps` + `canary` | Highest signal, lowest false positives, and the most distinctive part of the project. |
| 4 | `respond` | Makes the signals act, with bans that expire. Bridges to fail2ban and CrowdSec. |
| 5 | `exposure` + `vpatch` | In progress. Answers the shrinking patch window, starting with WordPress. |
| 6 | `guard` | Account takeover and checkout abuse, where shops lose money. |
| 7 | `host` | Agent-on-host detection, honeytokens on servers, backup integrity. |
| 8 | `mcp-audit` + `keywatch` | Protects the AI tools the organisation itself uses. |
| 9 | `decoys` | Network and OT decoys with agent detection. |
| 10 | `guardrails` | Runtime controls for in-house agents. |
| any | `playbooks` | Written alongside, one per release. |
| ongoing | identity additions to `detect` | Web Bot Auth, fleet anomalies, fingerprints, as standards settle. |

## 6. Selected references

- Anthropic, *Disrupting the first reported AI-orchestrated cyber espionage campaign* (Nov 2025) and threat intelligence reports (2025-2026).
- Google Threat Intelligence Group, AI threat tracker series (2025-2026).
- Mandiant, *M-Trends 2026*.
- Reworr and Volkov, *LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild* (arXiv 2410.13919).
- Pasquini et al., *Hacking Back the AI-Hacker: Prompt Injection as a Defense Against LLM-driven Cyberattacks* (Mantis, arXiv 2410.20911).
- IETF Web Bot Auth working group drafts; RFC 9421 (HTTP Message Signatures).
- IETF AIPREF drafts (vocabulary and attachment); W3C TDMRep community group report.
- OWASP Top 10 for LLM Applications and for Agentic Applications; MITRE ATLAS.
- Thinkst Canarytokens and OpenCanary; Cowrie; CrowdSec; OWASP Core Rule Set with Coraza; Anubis.
