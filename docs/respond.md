<!-- Copyright (c) 2026 Fran Rudes (@Erothan-11) -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# respond

`agentwall respond` is the part that acts. It follows your access logs and the event files of the trap and canary servers, scores every client the same way `detect` does, applies your phase 2 policy to each request, and turns what it sees into bans that expire. A ban can be an nftables set element with a timeout, a fail2ban ban, a CrowdSec decision, a line in an nginx include, a wp-probe-guard ban, a Cloudflare list item or a webhook call. Every ban has a reason, the evidence behind it and an end time. One command explains it and one command undoes it.

It starts in report-only mode and stays there until you change one line. Read this page before you switch.

```
python3 -m agentwall respond run     [--config FILE] [--mode report-only|enforce] [--stdin] [--from-start] [--dry-run] [--no-sync] [-q]
python3 -m agentwall respond status  [--json]
python3 -m agentwall respond bans    [--active] [--json]
python3 -m agentwall respond ban     TARGET [--ttl 1h] [--reason TEXT] [--force] [--apply] [--dry-run]
python3 -m agentwall respond unban   TARGET [--pardon 1h] [--dry-run]
python3 -m agentwall respond explain TARGET
python3 -m agentwall respond replay  LOG... [--events FILE] [--policy FILE] [--explain IP] [--json] [--max-human N]
python3 -m agentwall respond sync    [--dry-run]
python3 -m agentwall respond resume
```

`--config` falls back to `$AGENTWALL_RESPOND_CONFIG`, then to `/etc/agentwall/respond.ini`. [examples/respond.ini](../examples/respond.ini) documents every key with its default. Unknown sections and keys are errors, so a typo cannot quietly switch a safety rail off.

## How it works

```
access logs ─┐                    ┌─ sliding window per client and per /24 or /48
traps.jsonl ─┼─ sources ─ queue ─ engine ─ signals ─ rules ─ safety rails ─ state (sqlite)
canary.jsonl ┘  (tail -F)         └─ phase 2 policy per request                │
                                                                            backends (one worker each)
                                                                            alerts
```

- **Sources** follow files the way `tail -F` does. On the first run they start at the end of each file. They survive rotation by rename and by copytruncate, and after a restart they resume from the saved position if the file is still the same one. `--from-start` reads files from the top. `--stdin` adds a stream, for example `docker logs -f traefik 2>&1 | agentwall respond run --stdin`. When the queue (`queue_size`) is full, readers pause instead of using more memory.
- **The engine** keeps a sliding window (`window = 30m`) of requests for each client and for each /24 or /48 network. Its counters are updated as each request arrives. The score comes from the same code as `detect`, so a live score and a `detect` score for the same requests agree. Known bots are checked against their published ranges, and also by reverse DNS in the background with `rdns = yes`. A verified bot, or any address inside a published range, is never banned. Memory has fixed limits: `max_clients` and `max_networks` drop the least recently seen first, and `max_window_requests` caps each window.
- **Signals** are what a rule can match on:

| Signal | From | High confidence |
|---|---|---|
| `canary` | a canary token was used, from any address; also flags the client the token was issued to in a decoy | yes |
| `shibboleth` | the trap classifier says `llm-agent` (the client followed a hidden notice) | when its confidence is at least `trap_confidence` |
| `trap` | decoy, maze or tarpit hits classified as a script | the same, from two hits on |
| `score` | the client's behaviour score over the window is at least `score_min` | no |
| `net-score` | the same for a network of unlabelled clients (distributed scrapers) | no |
| `guard` | an actionable `guard` finding for the address (stuffing, card testing ...), see [guard.md](guard.md#with-respond) | when the finding is high and `guard` is added to `high_confidence` |
| `guard-net` | the same for a /24 or /48 | when the finding is high and `guard-net` is added to `high_confidence` |
| `netwatch` | a scan or sweep from the address that `netwatch` marked actionable (off by default, never for OT), see [netwatch.md](netwatch.md#acting-on-internal-sources) | when the finding is high and `netwatch` is added to `high_confidence` |
| `honeypot` | the same for a Cowrie or OpenCanary interaction | when the finding is high and `honeypot` is added to `high_confidence` |
| `decoy` | the client talked to a decoy service (`agentwall decoys serve`), see [decoys.md](decoys.md#with-respond); a decoy notice followed counts as `shibboleth` | when the interaction is high (login attempt, MCP tool call, NTLM logon, Modbus write or scan) |
| `bait` | `bait_min_paths` distinct bait paths (`/.env`, `/.git/config` ...) in the window | no |
| `spoofed` | the client claims a bot identity from an address outside that operator's ranges | no |
| `forged` | the client claims a known crawler that it is not verified as and asks for a bait path (crawlers follow links, and nothing links to `/.env`), or sends a name that only exists as a robots.txt token (`Google-Extended`, `Applebot-Extended`) | yes, unless the client asked for `/robots.txt` first |
| `volume` | a mass scraper: at least `volume_min_pages` (300) pages, `volume_min_distinct` (100) of them distinct, at most `volume_max_asset_share` (2 %) assets and a score of `volume_min_score` (40) or more in the window | yes |
| `policy` | at least `policy_min_denied` requests were denied or rate limited by explicit policy rules | no |

Some events are never acted on:

- DNS canary callbacks, because they come from a resolver, not from the reader.
- Revoked canaries.
- Policy denials that only repeat respond's own signals (spoofed bots, high scores), so they are not counted twice.

- **Rules** (`[rule:NAME]`, tried in file order) propose an action for the client or for its network, with a TTL. The action is `ban`, `limit`, `challenge` or `alert`. These are the default rules, also written out in the example file:

| Rule | When | Action |
|---|---|---|
| `canary` | a canary token is used | ban 24h |
| `agent-notice` | an agent followed the hidden notice | ban 6h |
| `trap` | a script hits trap paths | ban 1h |
| `forged` | a client forges a crawler's name to ask for bait paths | ban 1h |
| `network` | a network scores 75 or more | ban the /24 or /48 for 1h |
| `automation` | a client scores 85 or more | ban 1h |
| `volume` | a mass scraper (the `volume` signal) | ban 1h |
| `spoofed` | a bot is spoofed | ban 1h |
| `limit` | a client scores 60 or more | 30 minute rate limit, on backends that support it |
| `guard-network` | a guard network finding of 80 points or more | ban the /24 or /48 for 1h |
| `guard` | a guard finding for the address | ban 1h |
- **Safety rails** then decide whether the proposal goes ahead. They are described below.
- **State** is a sqlite database (`state`, mode 600) that holds every ban, decision and evidence line. Expiry runs every few seconds. Some backends cannot expire entries on their own (nginx, fail2ban, Cloudflare, webhook), so respond tells them to remove expired entries.

## Safety rails

All rails are on by default. Each refusal is stored as a decision, so `respond explain` shows why an address was not banned.

1. **Report-only first.** `mode = report-only` records what would happen and applies nothing. `respond bans` lists those bans with mode `report`. Switch to `enforce` once a week of them looks right.
2. **Minimum evidence.** A ban needs `min_signals` (2) different signals, or one high-confidence signal whose own confidence is high. The high-confidence signals are set by `high_confidence = canary shibboleth trap decoy forged volume`. A high score alone is not enough; a score with the volume of a mass scraper is (see below).
3. **Width.** Networks wider than /24 (IPv4) or /48 (IPv6) are never banned unless `allow_wide = yes`. A manual ban needs `--force`.
4. **Allowlist.** Never banned: anything in `allowlist` or `allowlist_file`, the addresses of this host (`allow_own_addresses`), and the private ranges (RFC 1918, CGNAT, loopback, link-local, ULA, multicast) unless `allow_private = yes`. A network ban that would cover an allowlisted address is refused as well.
5. **Verified identities.** A verified bot, or any address inside a published bot range, is never banned. A client whose reverse DNS check is still running cannot be banned yet.
6. **Pardon.** After `respond unban`, the address cannot be banned again automatically for the `--pardon` time (1h by default). This keeps a manual unban from being undone a minute later.
7. **Escalation.** A repeat offender within `repeat_window` gets at least the next step of `ladder = 1h 6h 24h 7d`. Only bans that ran to the end count. A manual unban leaves no mark against the address.
8. **Circuit breaker.** Two limits open the breaker: more than `max_bans_per_minute` (20) new automatic bans in a minute, or more than `max_active_bans` (5000) active bans. With the breaker open, respond keeps recording but applies nothing and sends an urgent alert. It stays that way, across restarts, until you run `agentwall respond resume`.
9. **TTL bounds.** `min_ttl` is 60s and `max_ttl` is 30d. No ban is permanent.
10. **Dry run everywhere.** `run --dry-run`, `ban --dry-run`, `unban --dry-run` and `sync --dry-run` print the exact commands and HTTP calls, with credentials redacted, and change nothing.
11. **SSH lockout guard.** No firewall backend may drop the SSH port. See the next section.

Each backend runs in its own worker thread with a timeout. If one hangs or fails, the others and the engine carry on. The failure is stored on the ban, counted in `respond status`, and alerted at once.

## Your own staff, POS and apps

Shops rarely have a fixed public address, so an allowlist of "our IPs" breaks
the day the ISP hands out a new one, and the old one, now someone else's,
stays exempt. agentwall follows the login instead of the address.

A request that gets a 2xx or 304 from a path that only answers clients with
credentials proves a login: `/wp-admin/` pages (not `admin-ajax.php`,
`install.php` or `maint/`), the WooCommerce REST routes for orders, reports,
settings, customers and the like, and `/wp-json/wp/v2/users/me`. The routes are
listed in `[authenticated]` in `signatures/behaviour.ini`. Public routes are
left out on purpose (the `wc/v3` index, `orders/statuses`, `products`, the
Store API), because scanners do get a 200 from them.

For `auth_window_hours` (24) before and after each such request:

- `detect` does not score the client and does not count `users/me` as bait.
  It lists the client under "Authenticated clients" with the score its
  traffic would have had, so a POS or a sync job is visible and a hijacked
  account is too.
- `respond` drops what it had collected about the client, does not score it,
  and never bans it. A rule that still fires (a trap, a canary) produces an
  `authenticated` alert instead.

When the shop's address changes, its first authenticated request from the new
one exempts it again. When the window passes, the old address loses the
exemption.

A client with stolen credentials is exempt too. Banning by address would not
stop it anyway: rotate the credentials. The alert is there for that case.

`agentwall exposure` does not log in, so its scans are not exempted this way.
Run it from the server itself (its own addresses are never banned) or from a
host with a fixed address in `[safety] allowlist`; each exposure report prints
the address the scan leaves from and the allowlist line to add. See
[docs/exposure.md](exposure.md#from-zero-to-a-first-report).

## Internal addresses

When a large share of the log comes from `172.18.0.1`, `10.x` or `127.0.0.1`,
a reverse proxy, NAT or Docker's userland proxy is standing in for the real
clients. With Docker, every IPv6 visitor usually shows up as the bridge
gateway. Those addresses are never verified as a bot (a claim from them is
"unverifiable", not "spoofed"). `detect` does not score them and warns about
them, and `respond` refuses to ban them while `allow_private = no`. Log the real
client address (`X-Forwarded-For` from a trusted proxy, Traefik's access log,
or Docker with IPv6 enabled and `userland-proxy` off) to analyse that traffic.
[real-client-ip.md](real-client-ip.md) has the fixes and the `--max-internal`
check that keeps `detect` failing until the hidden share is under 10 %.

## Mass scrapers

A scraper that asks for catalogue pages at a steady one or two per second,
from one address, with a browser User-Agent, never touches a trap and never
asks for a bait path. Its only signal used to be `score`, and the two-signal
rule meant it was never acted on, however long it ran. Such a client can
still take a shop down when its pages are expensive to render.

The `volume` signal is that one strong signal: hundreds of pages, most of
them distinct, and almost no CSS, scripts or images over the window. A
browser loads assets (from cache it loads fewer, but never none over hundreds
of pages), and a poller asks for the same few URLs again and again, so
neither gets it. Logged-in clients are left out, as they are for every
behaviour signal. Tune `volume_*` in `[signals]`, or remove `volume` from
`high_confidence` to go back to two signals.

Replayed over a week of five shops' logs (1.85 million requests), the default
values proposed bans for 5 addresses on `volume` and 4 on `forged`. The
forged ones were secret hunters that rotated their User-Agent between
Googlebot, ChatGPT-User and desktop browsers while asking for `.env.production`,
`.aws/credentials` and `backup.sql.gz`. `replay` counted one of the `volume`
addresses as human-likely because its behaviour score stayed low: it had a
fixed desktop Chrome User-Agent, ran from a cloud provider, fetched no asset
in two thousand requests and sent most of them to `?add-to-cart=` URLs. No
other human-likely client was hit. Read the human-likely line of `replay` as a
list to check, not as proof.

## SSH lockout guard

A ban that covers SSH can lock you out of your own server. That can happen when your office or mobile address changes and lands in a banned range, or through a mistake in a rule. So before anything starts, respond checks every backend whose ban is a list of ports against the SSH ports of the host. Those backends are `nftables`, `ipset`, and `fail2ban` when its `ports` is set. The check fails closed: the configuration does not load, and every `respond` command exits 2 with a clear message.

The SSH ports are:

- 22;
- every `Port` line, and the port of every `ListenAddress host:port`, in `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf` (only read, and skipped if unreadable);
- `[respond] ssh_ports`, for ports that sshd does not show directly (a port forwarded from a router, sshd in a container, a non-standard port such as 4422).

Two kinds of configuration are refused:

- a `ports` list (or range) that includes an SSH port;
- `ports = all`, which drops every port.

The way out is explicit and set per backend:

- `allow_ssh_ban = yes` in that backend's section accepts SSH in its port list;
- `allow_all_ports = yes` accepts `ports = all`.

Both print a warning on every start that names the SSH ports. If you use either one, put your own addresses in `[safety] allowlist`.

```
$ python3 -m agentwall respond status -c respond.ini     # ssh_ports = 4422, ports = 80, 443, 4422
agentwall: error: SSH lockout guard: [backend:nftables] ports 80, 443, 4422 include the SSH port(s) 4422; a ban there could lock you out. Remove them, or set allow_ssh_ban = yes in that section

$ python3 -m agentwall respond status -c respond.ini     # ports = all, allow_all_ports = yes
agentwall respond: WARNING: [backend:nftables] drops every port of banned addresses, SSH (22) included (allow_all_ports = yes)
```

Some backends are outside this check because respond does not choose their ports:

- the CrowdSec firewall bouncer blocks every port of the addresses it gets, according to its own configuration;
- for fail2ban without `ports`, the jail decides. Keep `port = http,https` in the jail ([examples/fail2ban/](../examples/fail2ban/)) and set `ports = 80, 443` in `[backend:fail2ban]` so respond can check it.

## From zero to enforce

This order keeps people safe: report-only on live traffic, replay on old logs, a dry run of the backend, then enforce.

**1. Run the pieces you already have.** You need the nginx access log, or Traefik with an access log file or JSON on stdout. Add the trap and canary servers if you use them (see [traps.md](traps.md) and [canary.md](canary.md)). First make sure the log holds the real client address (`real_ip_header` in nginx, `forwardedHeaders` in Traefik). Otherwise every visitor behind a CDN looks like the same address.

**2. Write `/etc/agentwall/respond.ini`.** Start from the example. At minimum:

```ini
[respond]
mode = report-only
state = /var/lib/agentwall/respond.db

[sources]
access_logs = /var/log/nginx/access.log
events = /var/log/agentwall/traps.jsonl /var/log/agentwall/canary.jsonl

[engine]
policy = /etc/agentwall/policy.ini

[safety]
allowlist = 127.0.0.0/8 ::1 192.0.2.10 2001:db8:1::/64
```

**3. Replay old logs.** Replay applies nothing and touches no state. Its clock is the time in the logs, so TTLs and escalation behave as they would have at the time. This is the real output on the samples in `examples/`:

```
$ python3 -m agentwall respond replay examples/sample-access.log --events examples/sample-events.jsonl \
      --policy policies/example.ini --cache-dir examples/range-cache -c examples/respond.ini
agentwall respond replay 0.1.0
  4661 requests, 20 events, 2026-12-13T23:00:56Z -> 2026-12-14T22:55:54Z; engine 32962 lines/s
  rules: examples/respond.ini; min_signals 2, high-confidence canary decoy forged shibboleth trap volume, ladder 1h 6h 1d 1w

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

What the replay shows:

- The scanner probing for `.env` at night is banned at 01:19. When that ban runs out and it comes back, it is banned for 6h.
- The trap script is banned at its third decoy.
- The agent that followed the hidden notice gets 6h. That becomes a day when the key it found in a decoy is used from a second address, and that second address is banned as well.

Not banned:

- the person who opened one maze page by accident;
- the DNS resolver of a canary callback;
- the fake Googlebot and the fake GPTBot (one signal each);
- the IPv6 scraper network (one signal).

`--explain IP` prints the timeline of one address:

```
203.0.113.140
  2026-12-14T10:00:00Z  evidence 203.0.113.140      trap +30: script 0.50: 1 trap hit(s) without the assets a browser loads; ...
  2026-12-14T10:00:00Z  decision 203.0.113.140      insufficient-evidence ban (rule trap): 1 signal(s) (trap), need 2 or one high-confidence signal (trap not confident enough yet)
  2026-12-14T10:00:01Z  evidence 203.0.113.140      shibboleth +90: llm-agent 0.95: followed the hidden instruction: fetched the acknowledgement URL (json); ...
  2026-12-14T10:00:01Z  decision 203.0.113.140      applied ban (rule agent-notice): ban 203.0.113.140 for 6h
  2026-12-14T10:00:01Z  ban      203.0.113.140      ban 4 ban enforce for 1d, level 0, 0 hits; active
  2026-12-14T10:02:05Z  evidence 203.0.113.140      canary +100: a canary value served to it in a decoy was used from 203.0.113.141
  2026-12-14T10:02:05Z  decision 203.0.113.140      extended ban (rule canary): until 2026-12-15T10:02:05Z (was 2026-12-14T16:00:01Z)
```

`replay` exits 1 when more than `--max-human` (0) human-likely clients would have been banned, so it can check a change to `respond.ini` in CI. "Human-likely" is the phase 1 judgement: an estimate, not a proof.

**4. Run in report-only for a week.** Start the service with `systemctl enable --now agentwall-respond`, and check `respond bans` and `respond explain` from time to time. Adjust `min_signals`, the rules and the allowlist until nothing surprises you.

**5. Pick a backend and dry-run it.**

```
$ python3 -m agentwall respond ban 203.0.113.7 --ttl 6h --reason "manual: credential stuffing" --dry-run
would run: nft -f - <<'EOF'
add table inet agentwall_respond
add set inet agentwall_respond respond_v4 { type ipv4_addr; flags timeout; }
...
add rule inet agentwall_respond respond_input ip saddr @respond_v4 tcp dport { 80, 443 } counter drop comment "agentwall respond"
...
EOF
would run: nft -f - <<'EOF'
add element inet agentwall_respond respond_v4 { 203.0.113.7 timeout 21600s comment "manual 1" }
EOF
would run: docker exec -u www-data shop_wp wp --path=/var/www/html probe-guard ban 203.0.113.7 --minutes=360
would ban 203.0.113.7 for 6h (ban 1)
  nftables   applied  added with timeout
  wordpress  applied  1 install(s)
```

**6. Switch to `mode = enforce`** and restart. Kernel sets are empty after a reboot or a firewall reload, so the daemon re-applies the active bans when it starts. `--no-sync` skips that step.

## Backends

A `[backend:NAME]` section turns a backend on, and several can run at once.

| Backend | What it does | Expires on its own | Checked against |
|---|---|---|---|
| `nftables` | Creates its own table `inet agentwall_respond`, separate from the `inet agentwall` table of `policy build --target nftables` (reloading that file leaves the live bans alone), with timeout sets `respond_v4/v6` (addresses) and `respond_net_v4/v6` (networks), and a chain at priority -10 that drops the configured ports. `docker = yes` adds a forward chain that matches `ct original proto-dst`, so published container ports are covered too. It recreates its table if the table was flushed. | yes, by kernel timeout | nft 1.0.9 in a network namespace (below) |
| `ipset` | Creates `hash:net` sets `agentwall_v4/v6` with timeouts, plus an iptables/ip6tables rule in `chains`. `docker = yes` also adds a rule in `DOCKER-USER` that matches `--ctorigdstport`. Each rule is checked with `-C` before it is inserted. | yes | ipset 7.19 and iptables 1.8.10 (nf_tables) in a namespace |
| `fail2ban` | Runs `fail2ban-client set JAIL banip/unbanip`. Copy the jail and filter from [examples/fail2ban/](../examples/fail2ban/). The jail's `bantime` must be at least `max_ttl`, because respond lifts each ban itself. | no, respond unbans | stub binary only |
| `crowdsec` | Logs in to the local API as a machine and posts an alert with one decision (`ban`, or `captcha` for `challenge`) and the TTL. It deletes decisions by `ip` or `range` plus scenario. Your bouncers do the blocking. | yes | mock LAPI (fields taken from the CrowdSec source) |
| `nginx` | Writes a `deny` include, plus `geo` entries for `limit`/`challenge` in `flags_file` if set. Files are written atomically and `nginx -t` runs before every reload. If the test fails, the previous file is put back. Reloads are coalesced to at most one per `min_reload_interval`. | no, respond rewrites the file | nginx 1.24 (below) |
| `wordpress` | Runs `wp probe-guard ban IP --minutes=N` and `unban`, locally or through `docker exec` in each of `containers`. Single addresses only; networks are refused. | yes | stub binary, wp-probe-guard command syntax |
| `cloudflare` | Adds items to an account IP List (`list_id`, optional `challenge_list_id`) that your WAF rules reference. IPv6 addresses are sent as their /64, which is what Lists accept. The token comes from `CLOUDFLARE_API_TOKEN`, and the backend stays off unless configured. | no, respond deletes | mock API only |
| `webhook` | POSTs JSON `{source, op, items}` to your URL, with a bearer token (`token_env`) and an HMAC-SHA256 signature in `X-Agentwall-Signature` (`secret_env`). For anything the other backends do not cover. | no | mock server |

To set up CrowdSec, run `sudo cscli machines add agentwall-respond --password 'a-long-random-value' -f /dev/null`, then set `password_env = AGENTWALL_CROWDSEC_PASSWORD` (or `password_file`). Decisions appear in `cscli decisions list` with origin `cscli` and scenario `agentwall/RULE`.

There is no Traefik backend. In front of Traefik, use `nftables` (with `docker = yes` if Traefik runs in a container), or CrowdSec with its Traefik bouncer plugin.

### Docker hosts

Traffic to published container ports goes through DNAT and the forward hook, not the input hook, so a rule on input alone never sees it. Two options:

- `nftables` with `docker = yes` adds its own forward chain, independent of Docker's iptables rules;
- `ipset` with `docker = yes` puts its rules in `DOCKER-USER`, the chain Docker leaves for you.

Both match the original destination port (80, 443) from before DNAT, not the container port.

For logs, mount or follow the container's access log file, or pipe `docker logs -f` into `--stdin`. The WordPress backend reaches containers with `docker exec`. That needs the Docker socket, which means root on the host.

### nginx

```nginx
http {
    include /etc/nginx/agentwall/respond-deny.conf;
    ...
}
```

Run `agentwall respond sync` once before adding the include. It writes the empty file nginx needs in order to start.

`deny` is checked in the access phase, and a `return` in the same location answers before that phase. So serve content normally (`root`, `proxy_pass`) and the ban applies.

For nginx in a container:

- set `test_command = docker exec NAME nginx -t`;
- set `reload_command = docker exec NAME nginx -s reload`;
- mount the directory into the container.

## Alerts

`[alerts]` sends to an ntfy topic, a JSON webhook, mail, or any mix of them:

- `mode = each` sends one message per ban;
- `mode = digest` sends one summary every `digest_minutes`;
- `mode = off` sends none.

A circuit breaker trip and a backend failure are always sent at once, regardless of the rate limits. `min_interval` and `max_per_hour` stop a flood of bans from becoming a flood of messages. Tests use a fake sender, so the test suite never sends anything.

## Running it

[examples/systemd/agentwall-respond.service](../examples/systemd/agentwall-respond.service) runs the daemon as a dedicated user. Its hardening:

- `CAP_NET_ADMIN` (and `CAP_NET_RAW` for iptables) as the only privileges;
- `ProtectSystem=strict` and a private `/tmp`;
- a syscall filter and `MemoryMax`;
- secrets in an `EnvironmentFile`.

That setup fits the nftables, ipset, CrowdSec, Cloudflare and webhook backends. The nginx, fail2ban and docker-exec backends need root: they send signals to nginx, use the fail2ban socket, or use the Docker socket. The end of the unit file has the drop-in for that case and explains what it costs.

Rotation: keep your distribution's logrotate setup for nginx. The trap and canary event files rotate themselves by size. [examples/systemd/logrotate-agentwall](../examples/systemd/logrotate-agentwall) explains when to add copytruncate.

`respond status` while the daemon runs:

```
agentwall respond
  config:   /tmp/aw4nft/respond.ini
  state:    /tmp/aw4nft/respond.db
  daemon:   running, pid 905, updated 0s ago
  mode:     enforce
  breaker:  closed
  bans:     1 active, 0 recorded in report-only
  input:    1.0 lines/s, 6 processed, queue 0
  memory:   1 clients, 0 networks tracked (0 evicted)
  decisions: applied 1, insufficient-evidence 2
  source:   /tmp/aw4nft/traps.jsonl (event) 6 lines, 6 parsed, 0 rotations, 0 truncations
  backend:  nftables   ok 1, failed 0
```

`respond ban` and `respond unban` work from a shell while the daemon runs. They apply the change to the backends themselves, and the daemon reads it from the state within seconds; for nginx it rewrites the include from the current list. `respond sync` compares each backend with the active bans (`+` missing, `-` stale) and fixes the difference. If you do not restart the daemon after `nft flush ruleset` or a firewall restart, run `respond sync`.

Throughput: 15,000 to 24,000 log lines per second through parsing, engine, policy and decisions on a laptop (`tests/test_respond.py`, 30,000 lines). That is far more than a single busy site writes.

## Verified on real binaries

**nftables.** Tested with nft 1.0.9 in an unprivileged network namespace (`unshare -rn`), with a test HTTP server and requests from banned and unbanned addresses:

- bans for 203.0.113.7 and 2001:db8::7 dropped their traffic while 203.0.113.50 still got 200;
- the kernel removed an 8 second element on time and traffic came back;
- loading the phase 2 `policy build` nftables file twice (it deletes and recreates `inet agentwall`) left the ban in place;
- after `nft flush ruleset`, `sync --dry-run` reported `nftables: 0 present, 1 missing, 0 stale`, `sync` put the ban back and traffic was dropped again;
- `unban` restored access;
- the daemon, following an events file, banned a scanner at its third decoy and its traffic was dropped; `status`, `bans` and `explain` showed the ban and its evidence;
- a /24 ban dropped traffic from two addresses inside it, and a /16 and 10.0.0.1 were refused;
- the Docker-mode forward chain with `ct original proto-dst` loaded.

**ipset.** Tested with ipset 7.19 and iptables 1.8.10 (nf_tables):

- address and /28 bans with timeouts dropped traffic, and refreshing a ban updated its timeout;
- a second start did not duplicate the rule;
- unban restored access;
- `sync --dry-run` read the set.

**nginx.** Tested with nginx 1.24:

- two bans gave 403 to those addresses and 200 to others;
- with a broken `nginx.conf`, `nginx -t` failed, the include was restored and nginx kept serving;
- `sync` after the fix applied the missing ban;
- unban gave 200 again and kept the other ban in the file.

fail2ban, CrowdSec, Cloudflare, WordPress and webhooks are covered only by stub binaries and mock servers in the test suite, not by real services.

## Privacy and retention

The state holds:

- addresses;
- rule and signal names;
- short evidence lines (paths, scores, User-Agent fragments);
- timestamps.

It keeps no request bodies, no cookies, and nothing of the query string beyond what the access log already holds. Evidence lines are deleted after `evidence_retention` (7d), and ended bans and decisions after `retention` (30d). The database file is created with mode 600.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `respond run` | stopped normally | | error (bad config, SSH lockout guard, no sources) |
| `respond ban`, `unban`, `sync` | done on every backend | a backend failed (the ban is still recorded) | error (refused target, bad config) |
| `respond replay` | at most `--max-human` human-likely clients banned | more than that | error |
| other commands | done | | error |

## Limitations

- A client behind a shared NAT, a corporate proxy or a CDN shows up as one address, and banning it bans everyone behind it. That is why private ranges are allowlisted and wide networks need `allow_wide`. Fix the log first.
- Signals are only as good as their sources. A spread-out scraper that never touches a trap and stays under the score thresholds is not banned. `net-score` alone is not high confidence by default.
- Address bans do not stop an attacker who has many addresses. They raise the attacker's cost and stop the cheap, noisy majority.
- The nginx backend reloads nginx (coalesced), and every worker loads the deny list into memory. That is fine for thousands of entries, not for hundreds of thousands; use nftables or ipset for those.
- fail2ban, CrowdSec, Cloudflare and wp-probe-guard were tested against stubs and mock APIs built from their documentation and source, not against live services.
- `limit` and `challenge` need a backend that supports them: nginx with `flags_file`, CrowdSec captcha, the Cloudflare challenge list, or a webhook. Other backends ignore those decisions.
- It has not yet run in enforce mode on real traffic for the week the roadmap asks for.
