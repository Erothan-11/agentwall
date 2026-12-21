# Roadmap

Each phase ships something usable on its own. A phase is done when it has run in report-only mode against real traffic for at least a week and the false positives are understood.

## Phase 1 - detect (see)

Goal: know how much of the traffic is AI-driven, who it is, and whether it is who it claims to be.

- Parse nginx/Apache combined logs and Traefik JSON/CLF access logs, plain and gzip, rotated files included.
- Signature database (`signatures/bots.toml`-style plain file): User-Agent patterns for AI crawlers, AI search fetchers, user-triggered agent fetchers, common scraping libraries, with operator, purpose (training, search, user-action, unknown) and verification method.
- Verification:
  - published IP range lists fetched and cached locally (operators that publish JSON ranges);
  - forward-confirmed reverse DNS for operators that document it;
  - result per client: verified, spoofed (claims a bot identity from an unrelated IP), unverifiable.
- Behavioural score for clients without a bot label: request rate and burstiness, ratio of HTML to assets, no CSS/JS/image fetches, sequential or exhaustive URL walking, header anomalies, error ratio, hits on paths no human visits.
- Output: terminal report, JSON, CSV; top operators, bandwidth and request share, spoofers, high-score unknowns, timeline.
- Offline by default; range lists refreshed with an explicit command.

## Phase 2 - policy (decide)

- One YAML-free policy file (INI/TOML-like) with rules per operator and purpose: allow, rate-limit, deny, challenge; path scopes (`/checkout`, `/wp-login.php`, `/my-account`, search).
- Compilers: `robots.txt`, `ai.txt`, `llms.txt`; nginx `map` + `limit_req`; Traefik middlewares; nftables sets fed with verified ranges.
- Dry-run diff against the current config.

## Phase 3 - traps (deceive)

- Bait paths that only an automated client would request (`robots.txt`-disallowed decoys, hidden links, fake backups, canary `.env`).
- Honeytoken credentials whose use is detectable (fake API keys and passwords that alert when used against your own services).
- Tarpit and link maze that waste an agent's time and budget without costing server resources.
- Counter-prompt text in trap responses, aimed at LLM-driven agents (stop, report, or follow a dead end). Only served on trap paths, never on real content.
- Every trap hit is a high-confidence signal for phase 4.

## Phase 4 - respond (block)

- Long-running daemon tailing logs, combining detect score, policy and trap hits.
- Actions: nftables set with timeout, fail2ban, Traefik dynamic config, WordPress plugin bridge, optional CDN API.
- TTLs, allowlists, reasons stored per ban, `agentwall unban`, alerts via ntfy/webhook.

## Phase 5 - host

- Honeytokens on servers: decoy SSH keys, credentials in configs and shell history, fake cloud credentials files.
- auditd/inotify watches on the decoys, alert on read.
- Detection of fast automated enumeration (many `id`, `uname`, `find /`, `cat /etc/*` in seconds).

## Phase 6 - network

- Small decoy services (SSH, RDP, SMB, HTTP admin panels, Modbus for OT labs) that log and alert.
- Internal scan detection from firewall or flow logs.

## Phase 7 - guardrails

- For AI agents you operate: tool allowlists, argument validation, prompt injection screening of fetched content, audit log of every tool call.
