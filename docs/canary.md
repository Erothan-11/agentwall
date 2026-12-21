# canary

`agentwall canary` makes decoy credentials that are unique to each place you put one, and runs the server that notices when they are used. A token in `/var/www/shop/.env.backup` only gets used if someone read that file, so a callback tells you what was read, where, and from which address. The trap server embeds the same kind of tokens in every decoy it serves. Self-hosted, stdlib only, nothing calls a third party.

```
python3 -m agentwall canary new    --type TYPE --placement WHERE [--count N] [-o PATH] [--url URL] [--zone ZONE]
python3 -m agentwall canary list   [--json]
python3 -m agentwall canary show   ID [--material]
python3 -m agentwall canary revoke ID
python3 -m agentwall canary export [--format json|csv] [-o FILE]
python3 -m agentwall canary serve  [--config FILE] [--listen ADDR] [--events FILE]
```

Every subcommand takes `--config`, `--registry` and `--secret-file`. [examples/canary.ini](../examples/canary.ini) lists every key.

## Making a token

```
$ python3 -m agentwall canary new -t ai-api-key -p "laptop-07:~/.config/shop/ai.env" --url https://canary.example.com
registered 1 token(s) in /home/user/.local/share/agentwall/canary.json
# canary k4u7qfp3xdru7nj, type ai-api-key, placement laptop-07:~/.config/shop/ai.env (suggested file name: ai.env)
OPENAI_API_KEY=sk-proj-k4u7qfp3xdru7nj...(full key printed by the command)
OPENAI_BASE_URL=https://canary.example.com/ai/k4u7qfp3xdru7nj/v1
ANTHROPIC_API_KEY=sk-ant-api03-k4u7qfp3xdru7nj...(full key printed by the command)
ANTHROPIC_BASE_URL=https://canary.example.com/ai/k4u7qfp3xdru7nj

$ python3 -m agentwall canary list
  id               type        created               state   placement
  k4u7qfp3xdru7nj  ai-api-key  2026-12-21T14:13:46Z  active  laptop-07:~/.config/shop/ai.env
```

Use one token per placement, and name the placement so an alert tells you where to look. `-o PATH` writes the material with mode 0600 instead of printing it.

The id is 15 characters of lowercase base32: a kind letter (`k` for tokens you made, `t` for tokens a trap response issued), 8 random characters and a 6 character HMAC under the shared secret. The server recognises its own ids anywhere (URL path, header, Basic credentials, DNS label, database user name, inside a key) without a lookup, and ignores everything else. All material is derived from the secret and the id. The registry (`agentwall-canary/1`) keeps only the id, type, placement, dates and SHA-256 hashes of the secret values. `show --material` regenerates the values and warns when they no longer match the stored hashes, which happens when the secret has changed.

## Types and what each one can detect

Be clear about this before you rely on it. A token can only report what reaches this server.

| Type | What you place | Detected here | Not detected here |
|---|---|---|---|
| `env-file` | A `.env` with database URL, AWS keys plus `AWS_ENDPOINT_URL`, OpenAI and Anthropic keys plus base URLs, app secrets | Any tool that honours the base URL or endpoint variables (most SDKs and the AWS CLI do) and calls with the key: the event names the key that matched | The AWS key used against real AWS, an AI key sent to the real provider, the database URL used against your real database host |
| `aws-keypair` | `~/.aws/credentials` and a `config` with `endpoint_url` | SDKs and the CLI that honour `endpoint_url` (403 `InvalidClientTokenId`) | Use against real AWS. For that, use [Thinkst Canarytokens](https://canarytokens.org/) AWS tokens, which are real keys watched through CloudTrail; ours are deliberately invalid |
| `ai-api-key` | OpenAI and Anthropic style keys and base URLs | Calls to the base URL: OpenAI-shaped 401 `invalid_api_key`, Anthropic-shaped 401 `authentication_error` | Keys sent to the real provider (they fail there and we never see it) |
| `db-url` | Postgres, MySQL and Redis URLs whose user is `app_<id>` | With the TCP listeners and the host pointing here: the login attempt, the user and database. For Postgres and Redis, whether the password matched | MySQL passwords (the client sends a scramble, not the password). Connections to any other host |
| `ssh-key` | An ed25519 private key and an `~/.ssh/config` entry whose host points here | With the SSH listener: the connection, client version and HASSH fingerprint. With a DNS zone: the host name lookup, which carries the id | The user name and the key used: they travel inside the encrypted session, so an SSH event has no token id unless DNS gave it away |
| `kubeconfig` | A kubeconfig with a service account token and the server here | Any `kubectl` call (401 `Status`) with the token matched | Use of the token against a real cluster |
| `url` | A URL and a 1x1 image tag | Anyone or anything that opens the URL or renders the image: documents, mail clients, link previews | Clients that block remote images |
| `dns` | A host name `<id>.<zone>` | Any lookup, through any resolver, even from networks without outbound HTTP | Who looked it up: the event shows the resolver, not the client |
| `mcp` | An MCP client config (`mcp.json`) with a URL and bearer token | `initialize`, `tools/list` (four decoy tools) and every `tools/call` with its tool name and arguments, recorded as `mcp-call` | Nothing runs: every tool call gets `isError: true` |

Trap decoys use the same material, so a key copied from a fake `.env` and used a week later is tied back to the decoy, the client it was served to, and the delay. See the report example in [traps.md](traps.md#report).

## Why the values cannot be real

Each value is shaped so that tools and agents take it seriously, and built so that no real provider can accept it. Nothing here calls a provider to check.

| Value | Shape | Why it is invalid |
|---|---|---|
| AWS access key id | `AKIA` + 16 characters | Real ids use base32 (A-Z, 2-7) after the prefix. Ours always end in 0, 1, 8 or 9, which are outside that alphabet, so they cannot decode to an AWS account and AWS never issues them |
| AWS secret key | 40 base64 characters | Random, paired with an id that cannot exist |
| OpenAI-style key | `sk-proj-` + 156 base64url characters | Every OpenAI key seen in the wild contains the marker `T3BlbkFJ`; ours never do |
| Anthropic-style key | `sk-ant-api03-` + 93 characters + 2 | Real keys end in `AA`; ours never do |
| npm and GitHub-style tokens | `npm_` / `ghp_` + 30 characters + 6 character CRC32 | The checksum is deliberately wrong, so the offline check that the providers and secret scanners run rejects them before any lookup |
| Kubernetes token | JWT | The signature is random bytes |
| SSH private key | OpenSSH ed25519 container | The public half is random and does not belong to the private seed, so the key can never produce a valid signature. The file parses like a real key |
| Passwords and app secrets | random | No provider behind them |

These rules are tested (`tests/test_canary.py`, class `NeverReal`, on 200 tokens per run). Where a provider format has no public checksum, a scanner may still report our tokens as possible secrets. That is intended: a decoy that scanners ignore is useless.

## The server

`canary serve` runs a hardened HTTP listener on `127.0.0.1:8086` (same limits as the trap server; bodies up to 64 KB for MCP). It can also run a DNS listener and TCP listeners for Postgres, MySQL, Redis and SSH.

| Route | Answer |
|---|---|
| `/c/<id>...` | `.gif` and `.png`: a 1x1 image. Paths with `/npm/`: npm 401. `.git` paths: 401 Basic. Anything else: 404 |
| `/ai/<id>/...` | 401 shaped like the OpenAI API, or like the Anthropic API when the request has `x-api-key`, `anthropic-version` or `/messages` |
| `/aws/<id>...` | 403 `InvalidClientTokenId` XML |
| `/k8s/<id>/...` | 401 Kubernetes `Status` |
| `/mcp/<id>` | MCP over streamable HTTP with JSON responses: `initialize`, `tools/list`, `ping`, empty resource and prompt lists. `tools/call` is logged and refused. GET gets 405 |
| `/v2/` | Container registry 401 Basic. With Basic credentials containing an id, an event |

A request without a valid id gets a 404 and is not logged, so internet noise does not fill the file. The presented credentials are logged masked: first 8 and last 4 characters, length and a short hash.

DNS (UDP, `[dns] enabled = yes`) answers A, AAAA and TXT inside the zone with documentation addresses. ANY is refused, and so are names outside the zone (it is not a resolver). Other opcodes get NOTIMP. Lookups are limited per source per minute, and compression pointers are followed at most 16 times. To use it, delegate a zone to the host, for example `t.example.com. NS canary.example.com.`, and forward UDP 53 to the listener port with your firewall.

TCP listeners speak just enough of each protocol to read the login and refuse it. Postgres answers TLS requests with "N", asks for a cleartext password, and replies 28P01. MySQL sends a version 10 handshake and replies error 1045. Redis replies WRONGPASS to AUTH and HELLO. SSH sends its banner and reads the client KEXINIT for a HASSH fingerprint. Connections are bounded (`max_connections`, 5 second timeout). Map public ports with the firewall, for example `nft add rule ip nat prerouting tcp dport 5432 redirect to :15432`, and keep the listeners on loopback otherwise.

### Exposing it

Put the HTTP listener behind the reverse proxy you already use, on its own host name, with TLS:

```nginx
server {
    listen 443 ssl;
    server_name canary.example.com;
    # ssl_certificate ...
    location / {
        proxy_pass http://127.0.0.1:8086;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Host $host;
    }
}
```

Set `public_url` to that address before you create tokens: it is written into them. A host name that looks like infrastructure (`api-internal`, `vault`, `registry`) is used more often than one called `canary`.

## Alerts

`[alerts] ntfy` (a topic URL, or a bare topic for ntfy.sh) and `webhook` (receives JSON with `title`, `message` and the full `event`) are sent from a background thread with a queue of 100. Alerts go out for `canary-http`, `canary-dns`, `canary-tcp` and `mcp-call` events with a token id. There is at most one per token and client per `min_interval` (60 s) and `max_per_hour` in total (30). Revoked tokens are still logged but not alerted. A failing receiver never stops logging. The tests use a local dummy receiver; nothing is sent anywhere by the test suite.

## Privacy and retention

Events hold the client address, User-Agent, path and masked credentials. `[events] client_ip = network` keeps only the network. Rotation bounds disk use. The registry holds hashes, never the values. Keep the secret file private (mode 0600, created on first use): anyone with it can mint ids your server accepts and regenerate the material of every token.

## Limitations

- Detection needs the token to reach this server. Use against the real provider is invisible here (see the table).
- The DNS client is usually a resolver, so DNS events say "someone, somewhere", not who.
- SSH events have no token id unless the host name carried one.
- A careful attacker who notices the base URL in a `.env` can skip it. The values are still worth trying for them, which is the point, but nothing forces them to use our endpoint.
- One secret is shared by traps and canary. Rotating it invalidates every outstanding token.
