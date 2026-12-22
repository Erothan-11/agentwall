# Incident response: agent-driven intrusion

An intrusion run by a language model agent looks like a fast, patient, curious human: reconnaissance at machine speed, every error message read, credentials tried as soon as they are found, and a next step chosen from what the last one returned. The same playbook covers a second case that is becoming common: **your own agent** (a coding assistant, an ops bot, an MCP-connected helper) misused through prompt injection, a poisoned tool or a stolen token. The OWASP Top 10 for Agentic Applications 2026 names both sides: agent goal hijack (ASI01), tool misuse (ASI02), identity and privilege abuse (ASI03), agentic supply chain (ASI04) and rogue agents (ASI10) ([OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)).

This playbook follows the usual phases (detect, triage, contain, eradicate, recover, learn; see [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)) and maps each to the agentwall module that helps. Commands are shown as `agentwall ...`; use `python3 -m agentwall ...` if it is not installed as a command. Paths are examples: use your own.

The [one-page checklist](#one-page-checklist) is at the end.

## Before an incident

Most of what helps on the day has to exist before it:

- [ ] On-call contact and deputy, and the MSP's emergency number, printed ([callback.md](callback.md) for verifying them).
- [ ] Who can revoke AI provider keys, cloud keys, the domain registrar and DNS, and how (with phishing-resistant MFA: [mfa-rollout.md](mfa-rollout.md)).
- [ ] agentwall events going somewhere that survives the host: `/var/log/agentwall/*.jsonl` shipped off by syslog or a log shipper, alerts to ntfy, a webhook or mail.
- [ ] Honeytokens planted ([host.md](../host.md#honeytokens)), canary tokens placed ([canary.md](../canary.md)), traps and decoys running ([traps.md](../traps.md), [decoys.md](../decoys.md)).
- [ ] A known-good backup manifest signed with a key kept off the server ([backup.md](../backup.md)), and a restore tested this quarter.
- [ ] Agent and MCP config baselines recorded (`agentwall host configs baseline`) and tool description pins (`agentwall mcp-audit pin`).
- [ ] Your own agents behind guardrails with a signed audit log (`audit_key_file`) whose key the agent cannot read ([guardrails.md](../guardrails.md#audit-log)), and behind the egress proxy ([egress.md](../egress.md)).
- [ ] A way to isolate each server that does not depend on the server itself: cloud security group, hypervisor network, upstream firewall.

## 1. Detection sources

| Signal | Module | What it means | Where to look |
|---|---|---|---|
| A client acknowledged an agent notice (`trap-ack`, `decoy-ack`), or a shibboleth was followed | `traps`, `decoys` | An LLM agent, almost certainly, was crawling or probing | `agentwall traps report /var/log/agentwall/traps.jsonl`, `agentwall decoys report /var/log/agentwall/decoys.jsonl` |
| A canary token was used (fake API key, kubeconfig, DB credential) | `canary` | Someone read a file they should not have and is using what they found | canary events and alerts; `agentwall canary show ID` for where it was placed |
| Trap paths, maze depth, high behaviour score, spoofed bot | `detect`, `respond` | Automated recon of the website | `agentwall respond explain IP`, `agentwall respond bans` |
| Honeytoken read on the server (`host-honeytoken`) | `host` | Someone on the host is reading credential files | `/var/log/agentwall/host.jsonl`, `agentwall host honey check` |
| Recon burst (`host-enum`) with `fast` and `regular` timing | `host` | A script or an agent is enumerating the box through a shell | `agentwall host enum` |
| AI CLI with approvals off, AI API egress from a web server or cron (`host-agent-exec`, `host-agent-egress`) | `host` | An agent is running where none should be | `agentwall host agents` |
| New MCP server or hook, approvals disabled (`host-agent-config`) | `host`, `mcp-audit` | Persistence through agent configuration | `agentwall host configs check`, `agentwall mcp-audit scan` |
| Internal scans, lateral movement, agent-paced timing, honeypot logins | `netwatch` | The intruder is moving inside the network | `agentwall netwatch scan ...`, `agentwall netwatch explain ADDRESS LOG ...` |
| SSH, admin panel, MCP or SMB decoy contacted | `decoys` | Something inside is touching services nobody uses | `agentwall decoys report` |
| AI key in a log, a repo or posted to your site; spend spike, new key, new model, quiet-hours use | `keywatch` | Your AI keys are leaked or being used by someone else | `/var/log/agentwall/keywatch.jsonl`, `agentwall keywatch usage` |
| Stuffing, spraying, resets, takeover patterns | `guard` | Credentials are being tried against your shop accounts | `agentwall guard explain ...` |
| `guardrail-deny`, `guardrail-injection`, `guardrail-tamper`, egress denials | `guardrails`, `egress` | Your own agent is trying things it should not, or its log was altered | `agentwall guardrails audit show`, `agentwall egress report` |
| New PHP in uploads, new administrators in the dump, new cron jobs | `backup` | Persistence that made it into last night's backup | `agentwall backup verify` output |

Signals that combine (an `llm-agent` label in the trap report, then a honeytoken read on the same host, then AI API spend at 3 a.m.) are what separate an incident from noise.

## 2. Triage (first 30 minutes)

1. **Open an incident record** (time in UTC, who is handling it, what was seen). Write down every action from now on.
2. **Scope.** Which hosts, accounts and keys appear in the signals? Pull everything known about each source:
   ```sh
   agentwall respond explain 203.0.113.7
   agentwall netwatch explain -c /etc/agentwall/netwatch.ini 10.10.5.23 /var/log/firewall/*.log
   agentwall traps report --json /var/log/agentwall/traps.jsonl /var/log/agentwall/canary.jsonl > traps.json
   agentwall host scan -c /etc/agentwall/host.ini --since 24h --json -o host-scan.json
   ```
3. **Classify.**
   - *External recon only* (traps, detect, decoys at the edge; nothing on hosts): handle with `respond`, no incident beyond that.
   - *Foothold* (honeytoken read, canary used, enum burst, unexpected agent on a host): an incident. Continue.
   - *Own agent misbehaving* (guardrails denials or injection flags, egress denials, unexpected tool calls): go to [section 7](#7-when-your-own-agent-went-rogue-or-was-prompt-injected) as well.
4. **Preserve before you change anything.** Snapshot the VM or disk if you can. Copy logs off the host with hashes:
   ```sh
   ts=$(date -u +%Y%m%dT%H%M%SZ)
   tar czf /root/ir-$ts.tar.gz /var/log/agentwall /var/log/audit /var/log/nginx /var/log/auth.log* \
       /var/lib/agentwall 2>/dev/null
   sha256sum /root/ir-$ts.tar.gz > /root/ir-$ts.tar.gz.sha256
   # copy both files off the host (scp to a machine the attacker cannot reach), then record the hash in the incident record
   ```
   `ss -tnp`, `ps auxww` and `last -F` outputs are worth saving before containment changes them.
5. **Escalate** according to your plan: management, MSP, insurer. If personal data may be involved, the clock for regulator notification may already be running (72 hours under the GDPR); note when you became aware.

## 3. Containment

Order matters: cut the agent's ability to act and to spend, then its access, then its persistence. An attacker's agent reacts to what it sees in seconds, so do the cut-offs together, not one per hour.

### Revoke AI and API keys

Revoke first, investigate later ([keywatch.md](../keywatch.md#when-a-key-leaks) lists where for each provider). Then add the old key ids to `[alarms] retired_keys` so any later use is a finding:

```sh
agentwall keywatch scan /srv /home /etc --git -o keywatch-findings.txt   # every key on disk, redacted
agentwall keywatch usage -c /etc/agentwall/keywatch.ini --poll           # spend since the leak
```

Do the same for cloud access keys, Git hosting tokens, deployment tokens, payment provider API keys and MCP server tokens that were readable from the affected host.

### Block the attacker's addresses

```sh
agentwall respond ban 203.0.113.7 --ttl 1w --reason "IR-2026-001 agent intrusion" --dry-run
agentwall respond ban 203.0.113.7 --ttl 1w --reason "IR-2026-001 agent intrusion" --apply
```

`--apply` applies the ban even when respond runs in report-only mode. Networks wider than /24 need `--force`. Agents rotate addresses quickly; address bans buy time, they do not end the incident.

### Block egress

An agent on a host needs the network to reach its model and to exfiltrate. For a dedicated agent user, `egress rules` prints rules that only allow the local proxy:

```sh
agentwall egress rules --user agent -o /root/agent-egress.nft    # review, then: nft -f /root/agent-egress.nft
```

For a compromised host, isolate it at the cloud security group, hypervisor or upstream firewall when you can. If the host's own firewall is all you have, keep one SSH path from your admin address and drop everything else:

```sh
ADMIN=198.51.100.10        # your admin workstation or bastion
nft add table inet ir_isolate
nft add chain inet ir_isolate in  '{ type filter hook input  priority -10; policy drop; }'
nft add chain inet ir_isolate out '{ type filter hook output priority -10; policy drop; }'
nft add rule  inet ir_isolate in  iifname lo accept
nft add rule  inet ir_isolate out oifname lo accept
nft add rule  inet ir_isolate in  ip saddr $ADMIN tcp dport 22 accept
nft add rule  inet ir_isolate out ip daddr $ADMIN tcp sport 22 accept
# undo: nft delete table inet ir_isolate
```

Run it from a session that comes from `$ADMIN`, and have console access ready. The shop goes offline while isolated; put up a maintenance page elsewhere if you can.

### Isolate and stop

- Stop the processes found by `agentwall host agents` and `host enum` (note the PID, parent, user and command line first): `kill -STOP PID` freezes a process for later memory capture, `kill PID` ends it.
- Disable the accounts used: lock the Unix user (`usermod -L user`, expire with `chage -E0 user`), remove unknown `authorized_keys` entries, end sessions (`pkill -u user`).
- WordPress/WooCommerce: change all administrator passwords, remove unknown administrators, invalidate sessions by rotating the salts (`wp config shuffle-salts`), and check the users the backup dump showed as administrators.
- Cloud: disable the access keys and sessions of the identities used, then look at what they created (users, keys, functions, instances).

### Rotate secrets

Assume everything the compromised user could read is known: `.env` files, `wp-config.php`, database passwords, SMTP credentials, API keys, SSH private keys, kubeconfigs, the agentwall secrets on that host. Rotate in this order: identity provider and admin accounts, cloud and registrar, database and application secrets, then the rest. Do not reuse the old values anywhere.

Canary tokens and honeytokens that fired are decoys, not real secrets: keep their events as evidence, and plant new ones after recovery, because the attacker now knows the old ones.

## 4. Eradication

Find every way back in before you reconnect anything:

```sh
agentwall host configs check                         # new MCP servers, hooks, approvals turned off
agentwall mcp-audit scan /root /home /srv --json -o mcp-audit.json
agentwall mcp-audit verify mcp/tools --lock mcp/tools.lock.json --key-file ~/.local/share/agentwall/mcp-audit.key
agentwall backup inspect site=/srv/www db=/root/ir-dump.sql      # webshells, admins, cron in the live data
```

Also check by hand: cron (`crontab -l` for every user, `/etc/cron.*`), systemd units and timers, `authorized_keys`, sudoers, new users in `/etc/passwd`, web server configs, must-use plugins and `.htaccess`, mailbox forwarding rules and OAuth app grants in your mail tenant, CI/CD secrets and workflows, and DNS records.

If the host was rooted, rebuild it from a clean image rather than cleaning it.

## 5. Recovery

1. **Pick a backup from before the intrusion** and verify it against the known-good manifest, not one made afterwards (a baseline taken after a compromise accepts the compromise):
   ```sh
   agentwall backup verify -c /etc/agentwall/backup.ini -m /var/lib/agentwall/backup/known-good.json.gz \
       --fail-on critical site=/srv/backups/site-2026-12-18.tar.gz db=/srv/backups/db-2026-12-18.sql.gz
   ```
2. **Restore to a scratch host first** and run `agentwall backup inspect` on what came back.
3. **Rebuild, patch, restore data**, with the rotated secrets. Check the vulnerable entry point is closed: `agentwall vpatch check` and `agentwall exposure scan` for the site ([vpatch.md](../vpatch.md), [exposure.md](../exposure.md)).
4. **Re-plant** honeytokens and canaries, record new config baselines and tool pins, make a new known-good backup manifest after review.
5. **Watch closely for two weeks**: respond in enforce mode for the attacker's patterns, `host scan` every 10 minutes, `keywatch usage` with `retired_keys` set, netwatch on the internal segment.

## 6. Lessons learned

Within two weeks, a blameless review: timeline, how it got in, which signal came first and which was missed, how long each phase took, what was slow (approvals, finding the right person, revoking keys). Turn each gap into an owner and a date. Update this playbook and run the scenario as a tabletop ([deepfake-drills.md](deepfake-drills.md#6-agent-driven-intrusion-tabletop-only)).

## 7. When your own agent went rogue or was prompt-injected

Signs: `guardrail-deny` or `guardrail-injection` alerts, egress denials to unknown hosts, an agent touching files or tools outside its task, unexpected commits, messages or tickets, spend spikes on the agent's key, a changed MCP config.

1. **Stop it.** End the agent session and its process; stop any scheduled or CI runs that start it. Disable its MCP servers in the config (do not delete the config; it is evidence). Leave the guardrails and egress configuration in place.
2. **Preserve the audit log**, all of it, before anything rotates it: the log, its rotated files `.1` ... `.N`, and the `.head` file.
   ```sh
   ts=$(date -u +%Y%m%dT%H%M%SZ); mkdir -p /root/ir-agent-$ts
   cp -p /var/log/agentwall/guardrails-audit.jsonl* /root/ir-agent-$ts/
   sha256sum /root/ir-agent-$ts/* > /root/ir-agent-$ts/SHA256SUMS
   ```
3. **Verify the chain** with the audit key (kept where the agent could not read it):
   ```sh
   agentwall guardrails audit verify --log /root/ir-agent-$ts/guardrails-audit.jsonl \
       --key-file /etc/agentwall/guardrails-audit.key --require-signed
   ```
   A broken chain, a log that ends before its head, or a `tamper` record means the log was edited or cut: treat the agent's host as compromised, not only the agent.
4. **Read what it did.**
   ```sh
   agentwall guardrails audit show --log /root/ir-agent-$ts/guardrails-audit.jsonl --decision deny,ask --since 48h
   agentwall guardrails audit show --log /root/ir-agent-$ts/guardrails-audit.jsonl --flagged --json > flagged.json
   agentwall egress report /var/log/agentwall/egress.jsonl
   ```
   Allowed calls matter as much as denied ones: the damage is in what got through. Find the first flagged result (injected instructions, hidden characters) and the content it came from.
5. **Revoke its tokens**: the model API key, Git hosting tokens, MCP server credentials, cloud and ticketing tokens, anything in its environment or config. Check each provider's audit log for use after the time it was stopped.
6. **Review its configuration and tools.**
   ```sh
   agentwall mcp-audit scan --json -o mcp-audit.json                       # configs on this machine
   agentwall mcp-audit verify mcp/tools --lock mcp/tools.lock.json --key-file ~/.local/share/agentwall/mcp-audit.key
   agentwall host configs check
   agentwall untrusted scan suspicious-page.html                           # the content that carried the injection
   ```
   Look for unpinned or changed MCP packages, tool descriptions that changed since they were pinned, auto-approve settings, new hooks, and broad filesystem or shell access.
7. **Undo its changes**: revert commits, close or correct tickets and messages, restore files from backup, and tell anyone who received output from it.
8. **Before restarting it**: narrower profile, fewer tools, `ask` for anything that writes, sends or spends, an egress allowlist enforced by firewall rules (not only `HTTPS_PROXY`), the agent running as its own user without access to the policy, the audit key or the log ([guardrails.md](../guardrails.md), [egress.md](../egress.md), [untrusted.md](../untrusted.md)). Add the injection that got through as a `guardrails test` case.

## One-page checklist

```
INCIDENT: agent-driven intrusion            ID:            Opened (UTC):
Handler:                     Deputy:                 MSP/contact called:

DETECT / TRIAGE
[ ] Signals collected: traps/decoys ack · canary · honeytoken · host enum/agents
    · netwatch · keywatch · guard · guardrails/egress · backup
[ ] Affected hosts, accounts, keys listed
[ ] Evidence preserved (snapshot, log archive + SHA-256 copied off host)
[ ] Severity decided; management / insurer / DPO informed; awareness time noted

CONTAIN (together, not one by one)
[ ] AI provider keys revoked; ids in keywatch retired_keys
[ ] Cloud, Git, deploy, payment, MCP tokens revoked
[ ] Attacker addresses banned (respond ban --apply)
[ ] Host isolated (security group / hypervisor / ir_isolate table) or agent egress blocked
[ ] Malicious processes frozen or stopped; accounts locked; sessions ended
[ ] Secrets rotated: admin/IdP -> cloud/registrar -> DB/app -> rest

ERADICATE
[ ] host configs check · mcp-audit scan/verify · backup inspect on live data
[ ] cron, systemd, authorized_keys, sudoers, users, web config, mu-plugins
[ ] mail forwarding rules, OAuth grants, CI secrets, DNS
[ ] Rooted host rebuilt from clean image

RECOVER
[ ] Pre-incident backup verified against known-good manifest
[ ] Restored on scratch host and inspected first
[ ] Entry point closed (patch, vpatch, exposure scan)
[ ] Honeytokens, canaries, baselines, pins, known-good manifest renewed
[ ] Two weeks of close monitoring scheduled

OWN AGENT (if involved)
[ ] Agent stopped; MCP servers disabled; config kept as evidence
[ ] Audit log + rotations + .head copied and hashed
[ ] audit verify --require-signed with the key: result ______
[ ] audit show deny/ask/flagged reviewed; egress report reviewed
[ ] Agent tokens revoked; provider logs checked
[ ] mcp-audit scan/verify, host configs check, untrusted scan on the source
[ ] Agent's changes reverted; restart only with narrower profile

LEARN
[ ] Blameless review within 2 weeks; actions with owners and dates
[ ] Playbook updated; tabletop scheduled
```

## Sources

Checked on 2026-12-22.

- OWASP GenAI Security Project, [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), released 9 December 2025 ([announcement with the list](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)).
- NIST, [SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile](https://csrc.nist.gov/pubs/sp/800/61/r3/final), April 2025.
- CISA, FBI and partners, [Scattered Spider, AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a), updated 29 July 2025: monitoring for risky logins and account misuse, phishing-resistant MFA for critical services.
- ENISA, [ENISA Threat Landscape 2025](https://www.enisa.europa.eu/news/etl-2025-eu-consistently-targeted-by-diverse-yet-convergent-threat-groups), 1 October 2025.
