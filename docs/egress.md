# egress

`agentwall egress` limits where an AI agent you run can connect to. A policy names, per agent profile, the hosts, ports and schemes it may reach; a local forward proxy enforces it for every request and logs each one; `egress rules` prints the firewall rules that make the proxy the agent's only way out; `egress check` and `egress test` judge URLs offline for CI; `egress report` summarises the logs.

It is for agents you operate (a coding agent on a build server, a browsing agent, an in-house tool-calling service), not for visitors of your sites. The threat is an agent that was talked into doing something by content it read (prompt injection, see [untrusted.md](untrusted.md)): sending a repository, a key or the conversation to a host it never needed, or reading the cloud metadata service of the machine it runs on (SSRF).

```
python3 -m agentwall egress check --policy examples/egress.ini https://api.example.com/v1/models
python3 -m agentwall egress test  --policy examples/egress.ini examples/egress/cases.txt
python3 -m agentwall egress proxy --policy /etc/agentwall/egress.ini
HTTPS_PROXY=http://127.0.0.1:3128 HTTP_PROXY=http://127.0.0.1:3128 NO_PROXY= your-agent
python3 -m agentwall egress rules --user agent              # prints nftables rules; nothing is changed
python3 -m agentwall egress report /var/log/agentwall/egress.jsonl
```

## A proxy is only enforcement if it cannot be bypassed

`HTTPS_PROXY` is a convention. Most HTTP clients honour it, but any process can ignore it and open a socket, and an agent that runs shell commands can unset it. On its own, the proxy gives you a log and stops well-behaved clients; it does not stop an agent that wants out. To make it binding, the agent must have no other route:

- **Dedicated user.** Run the agent as its own user (say `agent`, uid 1500) and load the rules from `egress rules --uid 1500` (or `--user agent`): sockets owned by that uid may reach `127.0.0.1`/`::1` on the proxy port and nothing else. The proxy runs as another user, so its own connections are not affected.
- **systemd unit or cgroup.** `egress rules --cgroup system.slice/agent.service` matches the unit's cgroup v2 path instead of a uid.
- **Container.** `egress rules --format docker` prints a compose file with the agent on an `internal: true` network whose only other member is the proxy container; no host firewall change is needed. The proxy then listens on `0.0.0.0` inside its container, which is fine there and nowhere else.

Unix sockets, files and other local services are outside these rules: the Docker socket, a local database or a cloud agent's credential file are ways around any network control. Give the agent user no access to them.

### What `egress rules` prints and what it never does

- nftables (default): a table `inet agentwall_egress` with an output-hook chain; the uid or cgroup jumps to a chain that first **returns** for TCP source ports 22, every `Port`/`ListenAddress` in `/etc/ssh/sshd_config` and `sshd_config.d/*.conf`, and `--ssh-port`, so an SSH session of the agent user (sshd's session process runs under that uid) is never cut; then accepts loopback to the proxy port (and `--allow-loopback-port`, `--dns` resolvers if you name them), logs at most 10 drops a minute and rejects the rest. No input rule, no other user's traffic.
- `--format iptables`: the same as iptables and ip6tables commands with an `AGENTWALL_EGRESS` chain and the commands to remove it. Print only.
- `--format docker`: the compose file.
- uid 0 is refused (root's sockets include sshd). `--apply` exists for nftables only: it writes the ruleset to a temporary file, runs `nft -c -f` and loads it only if the check passes. Printing and reviewing (`-o file`, then `nft -f file` yourself) is the recommended way. The tests never change a firewall.

## Policy

One INI file; `examples/egress.ini` is commented. Without a file there is one empty `default` profile that allows nothing.

```ini
[egress]
listen = 127.0.0.1:3128         ; the default profile; other profiles set their own listen
default_profile = coder
log = /var/log/agentwall/egress.jsonl
allow_events = no               ; also send allowed requests to [events] file
max_connections = 256
connect_timeout = 10
idle_timeout = 120
max_seconds = 3600              ; longest tunnel

[profile:coder]
hosts = api.example.com .example.org *.cdn.example.net git.example.com:22443
deny_hosts = uploads.example.org
ports = 443
schemes = https
cidrs =
methods =
max_request_bytes = 10485760
max_response_bytes = 209715200
rate = 300/minute
require_tls = yes
check_sni = yes

[profile:research]
listen = 127.0.0.1:3129
...
```

| key | meaning |
|---|---|
| `hosts` | `api.example.com` exact; `*.example.com` any subdomain, not the apex; `.example.com` apex and subdomains; `HOST:PORT` that host on that port only. Matching is on the lower-cased name without a trailing dot; non-ASCII names must be given in punycode. |
| `deny_hosts` | same patterns, refused even when `hosts` matches |
| `ports` | allowed ports (default 443), ranges like `8000-8100` |
| `schemes` | `https`, `http` (default `https`); a CONNECT tunnel counts as https |
| `cidrs` | networks reachable by address: IP literals in URLs, and resolved addresses inside the deny ranges (an internal API on 10.0.5.20). Never a metadata address. |
| `methods` | methods for plain HTTP (default any); CONNECT is not affected |
| `max_request_bytes` | upload cap per connection: a larger Content-Length is answered 413, a tunnel or chunked body is cut at the cap |
| `max_response_bytes` | download cap per connection; the connection is closed at the cap |
| `rate` | requests per destination host, `N/second`, `N/minute` or `N/hour`, token bucket (default 120/minute); over it the answer is 429 |
| `require_tls` | a tunnel must start with a TLS ClientHello (default yes) |
| `check_sni` | the ClientHello server name, when sent, must be the CONNECT host (default yes) |
| `listen` | where the proxy serves this profile |

Profiles are chosen by the port the agent connects to. Give each agent its own port and, with the firewall rules, its own user, so one agent cannot use another's broader profile. Proxy credentials are not used to select profiles: any local process could send any user name.

## SSRF, metadata and DNS rebinding

`signatures/egress.ini` has two lists:

- `[deny-networks]`: this network, loopback, RFC 1918 and unique local, shared CGNAT space, link-local, IETF protocol assignments, benchmarking, multicast, reserved, deprecated site-local. A destination in one is refused unless a profile CIDR covers it.
- `[metadata]`: `169.254.169.254` (AWS, Azure, GCP, Oracle, DigitalOcean, OpenStack), `169.254.170.2` (ECS task credentials), `169.254.169.253`, `fd00:ec2::254` (AWS over IPv6), `100.100.100.200` (Alibaba Cloud), and the names `metadata.google.internal`, `metadata.goog`, `metadata`, `instance-data`, `instance-data.ec2.internal`. Refused in every profile, whatever its CIDRs say, and recorded as `egress-ssrf`.

IPv4 addresses inside IPv6 (`::ffff:a.b.c.d`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) are checked as the IPv4 address they carry, and legacy IPv4 forms in host names (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, all 169.254.169.254) are read as the address `inet_aton` makes of them.

DNS rebinding works by answering a name with a harmless address when it is checked and an internal one when it is used. The proxy resolves each name **once**, checks **every** address in the answer (one bad answer fails the request, recorded as `egress-ssrf`), and connects to the checked address itself; the client never gets a second lookup. For plain HTTP the request goes out with `Host` set from the URL, hop-by-hop and proxy headers removed, `Expect` dropped and `Connection: close`, one request per connection: a second request on the same connection could otherwise name another virtual host behind the same address.

## What the proxy sees

- **CONNECT** (`https://` through a proxy): host and port, the TLS server name in the ClientHello, byte counts both ways, duration. The tunnel is never decrypted, so paths, headers and bodies are invisible. An allowed host can still receive anything the agent sends to it: keep `hosts` narrow, keep `max_request_bytes` low for agents that only read, and watch the volumes in `egress report`. A shared front (a CDN serving many sites on one address) can route by the HTTP `Host` inside TLS (domain fronting); `check_sni` catches a mismatched server name but not a mismatched inner `Host`.
- **Plain HTTP**: also the method and the path. The path goes to the log through the same redaction as `host` (tokens and passwords in query strings become `[redacted]`), cut to 200 characters.

`https://` URLs sent in absolute form (without CONNECT) are refused with 400; WebSocket upgrades over plain HTTP are not proxied (the `Upgrade` header is removed).

## Logs, events and alerts

Every request becomes one JSON line in the event format shared by all modules (`agentwall/events.py`): `source` `egress`, `type` `egress-allow`, `egress-deny` or `egress-ssrf`, the agent's address in `client`, the destination in `host`, `method`, `path` for plain HTTP, and in `evidence` the profile, scheme, port, connected address, decision, reason, upstream status, `bytes_up`, `bytes_down`, seconds and a note (cap reached, SNI seen). All of them go to `[egress] log` (or `--log`, default stdout); refusals also go to `[events] file` (or `--events`), and allowed requests too with `allow_events = yes`. Scores are 0: the agent is yours.

Alerts use the respond notifier (ntfy, webhook, mail): one message per refused profile and host per `min_interval`, at most `max_per_hour`, for the kinds in `[alerts] on` (default `egress-ssrf egress-deny`).

`egress report` reads logs (also `.gz` and stdin) and prints per profile and host: requests, refusals, SSRF attempts, bytes up and down, the AI API operator for hosts in `signatures/host.ini` `[ai-endpoints]` (32 AI API host patterns), and labels: `ssrf`, `deny`, `ai-api`, and `exfil` when a host received at least `--exfil-bytes` (5 MiB) or more than 1 MiB and four times what it sent back. `exfil` is a reason to look, not a finding: uploads to an object store or a CI artefact service look the same. `--fail-on` (default `ssrf,exfil`) sets the labels that exit 1.

## CI: check and test

`egress check URL...` prints the decision for each URL without making a request (exit 1 when one is refused). Host names are judged without DNS unless `--resolve` is given, which looks the name up once and checks the answers like the proxy would.

`egress test --policy P CASES` runs a file of expected decisions, one per line:

```
allow https://api.example.com/v1/models
deny  https://cdn.example.net/              # *. means subdomains only
ssrf  https://api.example.com/ ip=203.0.113.10,169.254.169.254
allow http://docs.example.org/guide profile=research method=GET
```

`deny` passes for any refusal, `ssrf` only for an SSRF refusal; `ip=` stands in for the DNS answer, so rebinding cases need no network. Exit 1 when a case fails. `examples/egress/cases.txt` covers the example policy.

## For other code

The guardrails proxy and in-house agents can call the policy directly:

```python
from agentwall.egress import policy

pol = policy.load("/etc/agentwall/egress.ini")
d = pol.decide("https://api.example.com/v1/models", profile="coder")       # host-level decision
d = pol.decide(url, profile="coder", addresses=["203.0.113.10"])          # with the resolved addresses
bad = pol.check_addresses("coder", ["10.0.0.7"])                           # None, or the refusing Decision
d = policy.check_url(url, "/etc/agentwall/egress.ini", "coder", resolve=True)
d.allowed, d.kind, d.reason, d.host, d.port, d.address                    # kind: allow, deny, ssrf
```

`agentwall.egress.proxy.EgressProxy(policy, writer, log, notifier, resolver)` runs the proxy in a background thread (`start()` returns the ports, `stop()` ends it); `resolver(host, port)` returns the addresses and can be replaced in tests.

## Limits

- The proxy is advisory until the firewall rules or the container network are in place, and those only cover TCP and UDP from that uid, cgroup or container. Shared local services, mounted credentials and anything the agent user can run with more privileges bypass them.
- An allowed host is a channel: data can leave through it inside TLS. Narrow host lists, upload caps and the volume report reduce this; they do not remove it. Allowing a whole platform (`.example.com` for a code host or a cloud provider) allows every tenant on it.
- No TLS interception: paths and bodies of HTTPS requests are never seen, so there is no per-path policy for HTTPS.
- DNS is resolved by the proxy with the system resolver. A DNS-based exfiltration channel (data in query names) runs through the resolver, not the proxy: block the agent user's DNS (the default rules do) and let only the proxy resolve.
- HTTP/1.1 only towards the client; HTTP/2 and HTTP/3 (QUIC over UDP) are not proxied, and the default rules reject UDP. Clients normally fall back.
- Rate limits are per destination host and process; they reset when the proxy restarts.
- Tests run the proxy on loopback against a local HTTP server and a TCP echo, with a fake resolver. Claude Code ran through it with only `api.anthropic.com` allowed ([field-tests.md](field-tests.md)); it also tries `mcp-proxy.anthropic.com` (claude.ai connectors) and a telemetry host, which can stay refused. It has not yet run in front of agents for a long period. The `--uid` nftables ruleset was loaded and removed with nft 1.0.9 (WSL), but enforcement with a second user was not shown; the `--cgroup` ruleset needs the kernel's `nft_socket` support, which the WSL kernel lacks (nft answers "No such file or directory"). The iptables output was only read.
