# Policy (phase 2)

One file says what each kind of client may do on a site. agentwall checks it, replays real access logs against it so you can see who it would hurt, and compiles it into configuration for the places that enforce it: `robots.txt`, nginx, Apache, Traefik, nftables, Cloudflare and a JSON export for WordPress.

The workflow is always the same:

```bash
agentwall policy check    my-site.ini                        # lint
agentwall policy simulate my-site.ini /var/log/nginx/access.log*   # who would be blocked
agentwall policy build    my-site.ini --target nginx,robots -o /etc/agentwall --diff   # what changes
agentwall policy build    my-site.ini --target nginx,robots -o /etc/agentwall          # write
```

Start from [`policies/example.ini`](../policies/example.ini), which is commented line by line, or from one of the presets:

| Preset | For |
|---|---|
| [`shop-strict.ini`](../policies/presets/shop-strict.ini) | Shops. Verified search allowed, AI training denied, assistants on content pages but never on cart, checkout or account, unknown automation rate limited, spoofed bots denied. |
| [`blog-open.ini`](../policies/presets/blog-open.ini) | Blogs and documentation that want to be read and cited. Declared AI crawlers allowed at a crawl rate, spoofers denied. |
| [`lockdown.ini`](../policies/presets/lockdown.ini) | Incidents. Only people and search engines verified by address. |

## File format

A policy is an INI file (Python `configparser`: `key = value`, `#` comments at the start of a line, values continue on indented lines). Keys are case-insensitive. Lists are separated by spaces or commas.

### [policy]

| Key | Meaning |
|---|---|
| `name` | Short name, shown in generated headers. |
| `description` | Free text. |

### [defaults]

What happens to a request that no `[match:]` section decided, and the values limits use when they do not set their own.

| Key | Default | Meaning |
|---|---|---|
| `human` | `allow` | Requests that look like a person (no bot User-Agent, score below the thresholds). |
| `verified` | `allow` | Bots verified by address. |
| `unknown` | `log-only` | Everything else: unverified bot User-Agents, scripting libraries, assistants that cannot be verified. |
| `spoofed` | `deny` | A known bot User-Agent from outside that bot's published ranges. |
| `limit_above` | `60` | Behaviour score (0-100) from which a client is rate limited. `off` disables it. |
| `deny_above` | `85` | Score from which a client is denied. Must be higher than `limit_above`. |
| `rate` | `60/min` | Rate for limits that do not set one. `N/s` or `N/min`. |
| `burst` | `20` | Extra requests allowed at once on top of the rate. |
| `limit_by` | `client` | `client`: one budget per address. `bot`: one budget shared by every address of the same bot. |

### [content]

Usage preferences for robots.txt, ai.txt and the `Content-Usage` header. They are requests, not controls (see [Usage preferences](#usage-preferences-emerging-not-binding)).

| Key | Values | Meaning |
|---|---|---|
| `training` | yes / no | May the content train AI models. |
| `search` | yes / no | May it be indexed for search results. |
| `ai_input` | yes / no | May it be used as input to AI answers (retrieval, grounding). |
| `signals` | `content-usage`, `content-signal` | Which vocabularies to write into robots.txt. Empty: none. |
| `http_header` | yes / no | Also send `Content-Usage` from nginx, Apache and Traefik. |
| `ai_txt` | yes / no | Write `ai.txt` (default yes, when `training` is set). |
| `llms_txt` | yes / no | Write an `llms.txt` skeleton (also `build --llms-txt`). |
| `site_name`, `site_summary` | text | Used in the llms.txt skeleton. |

A key left out says nothing about that use.

### [match:NAME]

A rule. `NAME` uses letters, digits, `-`, `_` and `.`. Every key present must match (AND); a key with several values matches when any of them does (OR); a key left out matches anything.

| Key | Values | Selects |
|---|---|---|
| `category` | see [Categories](#categories) | The class of the request. |
| `bot` | section names from `signatures/bots.ini` | That bot, by User-Agent. Case-insensitive. |
| `operator` | operator names (comma separated) | Every bot of that operator. |
| `purpose` | `training`, `search`, `user-action`, `ai-assistant-fetch`, `scraper-library`, `unknown` | Bots with that purpose. |
| `verified` | yes / no | `yes`: verified by address only. `no`: anything not verified. |
| `paths` | patterns | The request target (see [Paths](#paths)). |
| `methods` | `GET`, `POST`, ... | The HTTP method. |
| `action` | `allow`, `deny`, `limit`, `challenge`, `tarpit`, `log-only` | What to do. Required. |
| `rate`, `burst`, `limit_by` | as in [defaults] | For `limit`. A `tarpit` takes no rate: the trap server caps its own cost, and `policy check` warns that the rate is ignored. |
| `note` | text | Copied into generated files as a comment. |

`bot`, `operator` and `purpose` are intersected: `operator = OpenAI` with `purpose = training` selects GPTBot only.

## Categories

Every request falls in exactly one category, computed the same way by the simulator and by every server target.

| Category | What it is |
|---|---|
| `human` | No known bot or library User-Agent and not flagged by score. "Human-likely", not proven. |
| `verified-search` | A classic search engine (Googlebot, Bingbot, Applebot...) from inside its operator's published ranges. |
| `verified-ai-crawler` | An AI crawler (training, AI search, unknown purpose) from inside its published ranges. |
| `ai-user-fetch` | A fetch a person triggered through an assistant (ChatGPT-User, Claude-User, Perplexity-User...), verified or not verifiable. Combine with `verified = yes` to require verification. |
| `unverified-ai-ua` | An AI crawler User-Agent whose operator publishes no ranges, or whose list is not cached. |
| `unverified-bot-ua` | The same for non-AI bots. |
| `spoofed` | A bot User-Agent from outside that bot's published ranges, or an address a detect run found spoofing. |
| `scraper-library` | `python-requests`, `curl`, headless browsers and the like. |
| `high-score` | Not a declared bot, but its behaviour score reached `limit_above` in a detect run. |

Verification here means the address is inside the ranges the operator publishes, read from the local range cache (`agentwall update-ranges`). Reverse DNS is not used, because no web server can do it per request; bots that only document reverse DNS (PetalBot) count as unverifiable. If a list is missing from the cache, its bots become unverifiable and `build` prints a warning. Refresh the cache before building.

## Evaluation order

1. **Public files.** `GET` and `HEAD` for `/robots.txt`, `/ai.txt` and `/llms.txt` are always answered, so a denied bot can still read why.
2. **Rules.** `[match:]` sections are tried in the order they appear in the file. The first one that matches decides; later ones are not looked at.
3. **Defaults**, in this order: `spoofed`; `deny_above`; `limit_above`; `verified`; `human`; `unknown` for everything left.

Order matters. With

```ini
[match:everyone]
action = allow

[match:no-cart-for-bots]
category = scraper-library
paths = /cart*
action = deny
```

the second rule never runs: the first one already matched. `policy check` reports it as unreachable, with both line numbers. Put narrow rules first and broad ones last.

### How it is enforced

Every request is reduced to one string:

```
flag|category|verification|bot|METHOD|/raw/request?target
```

for example `|verified-ai-crawler|verified|GPTBot|GET|/shop/?page=2` or `score-limit|high-score|none|python-requests|GET|/`. Each rule becomes a regular expression over that string. nginx tests the regex entries of a `map` in order and stops at the first match, Apache's rewrite chain stops setting `AW_RULE` once it is set, and the simulator uses the same expressions, so all three take the same decision for the same request. The test suite checks this on every request of the sample log, and the generated configs were checked against nginx 1.24 and Apache 2.4.58 with a 648-request matrix of addresses, User-Agents, methods and paths.

Traefik and Cloudflare cannot evaluate one string in order, so they get an equivalent expression per rule: User-Agent regex plus `ClientIP` lists (Traefik) or `cf.client.bot` (Cloudflare), with priorities or rule order carrying the first-match logic.

## Paths

- A pattern is a prefix of the raw request target: path and query string, as sent by the client and as written in the access log.
- `*` matches any run of characters, `/` included.
- A trailing `$` anchors the end: `/robots.txt$` does not match `/robots.txt.bak`.
- Everything else is literal, `?` included: `/?s=*` is the WordPress search, `/*?orderby=*` any sorted listing.
- Matching is case-sensitive and on the undecoded target. `/Cart/` or `/%63art/` do not match `/cart*`; WordPress and WooCommerce treat those as different URLs anyway, but add variants if your application does not.

These are also robots.txt patterns (RFC 9309), so they are copied to robots.txt without translation.

## Actions

| Action | nginx | Apache | Traefik | nftables | Cloudflare | robots.txt |
|---|---|---|---|---|---|---|
| `allow` | nothing | nothing | router to your service | `return` for verified ranges | `skip` remaining custom rules | `Allow` |
| `deny` | `return 403` | `[F]` (403) | ipAllowList that admits nobody (403) | drop, for spoofers and `deny_above` from a detect run | `block` | `Disallow` |
| `limit` | `limit_req` zone, 429 | marked `AW_LIMIT_*` (mod_qos sketch) | `rateLimit` middleware, 429 | - | rate limiting rule + `skip` | `Crawl-delay` |
| `challenge` | `auth_request` to the trap server, proof-of-work page (401) until a valid cookie; `return 429` without `--traps` | proof-of-work page, cookie presence only; `[R=429]` without `--traps` | `forwardAuth` to the trap server; strict shared rate limit without `--traps` | - | `managed_challenge` (Cloudflare's own challenge) | `Disallow` |
| `tarpit` | capped maze from the trap server (`error_page 419`); 429 without `--traps` | proxied to the maze; 429 without `--traps` | `replacePath` to the maze; 429 without `--traps` | - | `managed_challenge` | `Disallow` |
| `log-only` | nothing, `$aw_rule` for the log | nothing, `AW_RULE` for the log | nothing | - | `skip` with logging | `Allow` |

`challenge` and `tarpit` need the trap server ([traps.md](traps.md)): build with `policy build POLICY --traps traps.ini`. Without `--traps`, nginx, Apache and Traefik answer 429 and `policy check` notes every rule that uses them. With `--traps` the outputs also route the decoy paths and the trap prefix to the trap server, keep verified search engines out of them, and robots.txt disallows the prefix. The simulator counts every tarpitted request as `tarpitted`.

Limits are per address by default. With `limit_by = bot`, nginx keys the zone on the bot name, so every GPTBot address shares one budget; Traefik and Cloudflare approximate it with the User-Agent header. In nginx a request with an empty limit key is not counted, so a per-bot limit never applies to requests without a bot.

The simulator replays limits with nginx's leaky bucket (`rate`, `burst`, `nodelay`). Measured on nginx 1.24: 10/min with burst 5 lets 6 requests through at once, then answers 429. Traefik's own burst lets one fewer through, so the Traefik target writes `burst + 1` to match.

## Usage preferences (emerging, not binding)

None of these stops a crawler. They tell honest ones what you want, in vocabularies that are still being defined. agentwall writes them only when `signals` (or `ai_txt`, `http_header`, `llms_txt`) asks for them, with a comment saying what they are.

- **IETF aipref.** The AI Preferences working group drafts define a vocabulary (draft-ietf-aipref-vocab, version 09 at the time of writing, 2026-12) with the categories `train-ai` (AI training), `ai-use` (input to AI models) and `search`, each `y` or `n`, and a way to attach it (draft-ietf-aipref-attach, version 05): a `Content-Usage` line inside a robots.txt group and a `Content-Usage` HTTP response header. `[content]` maps `training` to `train-ai`, `ai_input` to `ai-use` and `search` to `search`. Drafts change: check the current versions before relying on the exact names.
- **Content Signals Policy.** Published by Cloudflare under CC0 ([contentsignals.org](https://contentsignals.org/)): a `Content-Signal: search=yes, ai-input=yes, ai-train=no` line in robots.txt groups. Cloudflare's managed robots.txt also tests a `use=` field; agentwall does not write it.
- **ai.txt.** A convention proposed by Spawning: robots.txt syntax with `Disallow: /` to opt out of training datasets. Only tools that chose to read it honour it.
- **llms.txt.** A proposal for a Markdown index of the pages you want language models to read. agentwall only writes a skeleton to fill in.

Crawlers that do not know a robots.txt line ignore it (RFC 9309, section 2.2.4), so adding them does not break existing parsers.

Bots that only exist as robots.txt tokens (Google-Extended, Applebot-Extended) never send requests; the real traffic arrives as Googlebot or Applebot. robots.txt gets `Disallow: /` for them when `training = no` or a rule denies them by name.

## Lint: `policy check`

Reports, with file and line:

- **errors**: unknown sections or keys, unknown actions, categories, bots, operators or purposes, unreadable rates, path patterns not starting with `/`, `limit_above` not lower than `deny_above`, duplicate sections or keys;
- **warnings**: rules that can never match or are shadowed by an earlier, broader rule; rules that deny, challenge or tarpit verified search engines on the whole site; rules that block human visitors (site-wide or on specific paths); spoofed bots not blocked by any rule or default; `defaults.human` other than allow; `defaults.verified` blocking with no rule allowing search engines;
- **notes**: `challenge` and `tarpit` rules (they need `policy build --traps`, otherwise servers answer 429), site-wide limits on people or search engines, rules that only name robots.txt tokens, and rules that let training crawlers in while `[content]` says `training = no`.

Exit code 0 with notes only, 1 with warnings, 2 with errors. `--json` gives the findings as a list.

## Simulation: `policy simulate`

```
agentwall policy simulate POLICY [LOG ...] [--max-human-deny PCT] [--events FILE] [--json] [-o FILE]
                                 [--since T] [--until T] [--cache-dir DIR] [--format F]
```

The logs are classified exactly as `detect` does (same signatures, range cache and behaviour score). Addresses are flagged the way a detect run over the same logs would flag them (spoofers, scores at or above `limit_above` and `deny_above`, high-score networks), so the result is what the servers would do after `policy build --detect` on that report. Then every request is decided by the policy and limits are replayed in time order.

The report gives, per outcome (`allowed`, `logged`, `limited-pass`, `limited-reject`, `denied`, `challenged`, `tarpitted`): requests, clients and bytes, plus the bytes that would not be served; per category; and per rule, hit counts and the rules never hit.

The most important line is the **estimated false positives**: requests that phase 1 considers human-likely and that the policy would deny, challenge, tarpit or reject by rate, with the paths most affected and the rule responsible. With `--max-human-deny PCT` (default 0.1, meaning 0.1 %) the command exits 1 when that share is higher, so it can gate a deployment in CI.

"Human-likely" is a hint, not a fact: a slow scraper with a browser User-Agent counts as human until its score is high enough. The estimate is a lower bound for bots and an upper bound for people.

`--events FILE` (repeatable) adds trap and canary events ([traps.md](traps.md#events)) to the behaviour score before flagging, so a client that hit a decoy or used a canary value is flagged the way `respond` flags it ([respond.md](respond.md)). `detect --events` does the same for a detect run.

## Comparing: `policy diff` and `build --diff`

`agentwall policy diff OLD NEW [LOG ...]` lists defaults, content keys and rules added, removed, moved or changed. With logs it also simulates both files and shows how the outcomes and the human-likely blocks change. Exit 1 when the files differ.

`agentwall policy build ... --diff` compiles into memory and prints a unified diff against what is in the output directory, writing nothing. Exit 1 when something would change.

## Build targets

```
agentwall policy build POLICY [--target T[,T...]|all] [-o DIR] [--diff] [--detect REPORT.json]
                              [--cache-dir DIR] [--host HOST] [--traefik-service NAME]
                              [--traefik-entrypoint NAME] [--no-traefik-tls]
                              [--nft-timeout T] [--nft-ports PORTS] [--llms-txt] [--sitemap URL]
```

Output goes to `DIR/<target>/`. Each file starts with a header naming the policy file and its SHA-256, the range lists used and the detect report, and carries no timestamp: the same inputs always give the same bytes, so the files can be kept in git and reviewed as diffs.

`--detect REPORT.json` takes the output of `agentwall detect --json`. Spoofers and clients or networks scoring at or above `limit_above` become address lists (nginx `geo`, Apache `-R`, Traefik `ClientIP`, nftables sets, Cloudflare `ip.src`). These lists are a snapshot; `agentwall respond` bans new ones live ([respond.md](respond.md)).

### robots

`robots/robots.txt`, `robots/ai.txt`, optionally `robots/llms.txt`. Groups are derived by asking the policy what it would do with each declared crawler when it is who it says it is, using the product tokens from `signatures/bots.ini` (`robots_tokens` where they differ from the section name). Bots that get the same lines share a group; bots that get the same as `User-agent: *` are left out. robots.txt uses the longest matching path, not the first rule, so when a rule allows a path inside a denied area the result can differ from the server; the server-side targets are authoritative.

### nginx

`agentwall-http.conf` goes inside `http { }`, `agentwall-server.conf` inside every `server { }` to protect.

- `map $http_user_agent $aw_bot`: the bot, first match in signature file order.
- one `geo $aw_rN` per published range list; a `map` combines them so a bot is verified only from its own ranges, otherwise spoofed.
- `geo $aw_flag`: addresses from the detect report.
- `map ... $aw_rule`: the decision, one regex per entry in policy order. `$aw_rule` and `$aw_cv` can be added to a `log_format`.
- one `limit_req_zone` per limiting entry (10 MB of state each).

The server include uses `if (...) { return 403; }` at server level, which is safe, and `limit_req` lines that every location inherits unless it sets its own `limit_req`. `limit_req` runs after the rewrite phase: a location that answers with `return` never reaches it; locations that proxy or serve files do. The `Content-Usage` header uses `add_header ... always`, which a location with its own `add_header` replaces.

Checked with `nginx -t` (nginx 1.24.0) for the example and every preset, and with live requests (decisions and 429s) as described above.

### Apache

`apache/agentwall.conf`, to `Include` inside every `<VirtualHost>` (rewrite rules are not inherited from the main server without `RewriteOptions Inherit`). It needs mod_rewrite, and mod_headers for the header. Verification uses ap_expr `-R 'CIDR'` per range. Apache has no built-in request rate limit: limiting entries set `AW_LIMIT_<id>` and the file contains a commented mod_qos sketch (`QS_ClientEventLimitCount`), untested; otherwise leave them to fail2ban or phase 4.

Checked with `apache2 -t` (Apache 2.4.58) and with live requests.

### Traefik

`traefik/agentwall-v3.yml` and `traefik/agentwall-v2.yml`, for the file provider. Set the service that receives allowed requests with `--traefik-service` (default `app@docker`), the entry points with `--traefik-entrypoint` (default `websecure`, with `tls: {}`; `--no-traefik-tls` for plain HTTP), and `--host` to restrict every router to one Host.

- One router per policy entry, priorities from 100010 upwards in reverse policy order, so they win over the application router (whose default priority is the length of its rule) and the first policy entry wins among them. Entries after the last non-allow one are left out: the application router serves them.
- Classes are rebuilt from `HeaderRegexp` on User-Agent (`(?i)` plus the signature regex) and `ClientIP` lists from the cached ranges, one `ClientIP` per prefix joined with `||`.
- **deny**: the router goes to `noop@internal` through an `ipAllowList` (`ipWhiteList` in v2) whose only source range is `255.255.255.255/32`, so every request gets 403 without a plugin.
- **challenge**: with `--traps`, a `forwardAuth` middleware that asks the trap server for a valid cookie and returns the proof-of-work page otherwise. Without it, `noop@internal` behind a `rateLimit` of one request a day shared by the whole Host: the first request of the day gets 418 from `noop@internal`, the rest 429.
- **tarpit**: with `--traps`, a `replacePath` middleware that sends the request to the maze on the `agentwall-traps` service; without it, 429.
- **traps** (with `--traps`): an `agentwall-traps` service and the routers `aw-traps` (decoy paths and prefix) and `aw-traps-search` (verified search engines on those paths go to your service instead), above every policy router.
- **limit**: a `rateLimit` middleware per entry (`average`, `period` 1s or 1m, `burst + 1`). `limit_by = bot` uses `sourceCriterion.requestHeaderName: User-Agent`.
- `ClientIP` matches the address of the TCP peer. Behind a CDN or another proxy, configure `forwardedHeaders.trustedIPs` on the entry point, or verification fails and verified bots look spoofed.

Differences between the two files:

| | Traefik v3 | Traefik v2 |
|---|---|---|
| User-Agent matcher | `HeaderRegexp` | `HeadersRegexp` |
| Allow list middleware | `ipAllowList` | `ipWhiteList` |
| Path with a wildcard inside | `PathRegexp(`^...`)` | `Path(`/{aw:...}`)` |
| Query patterns (`/?s=*`) | `Path` + `QueryRegexp` | `Path` + `Query(`s={aw:.*}`)` |

Matchers take one value each and are combined with `||`, which both versions accept. Query patterns match when the parameter is present anywhere in the query string, which is slightly broader than the prefix match nginx does. Patterns Traefik cannot express (a wildcard before `?`, several parameters) are left out with a build warning.

Checked by starting Traefik v3.8.3 and v2.11.67 on the generated files for the example and every preset (all routers enabled, no errors in the log), and with the same request matrix as nginx: identical decisions except the first `challenge` request (418, see above).

### nftables

`nftables/agentwall.nft`: its own `inet agentwall` table with `verified_v4`/`verified_v6` (published ranges, never dropped here) and `deny_v4`/`deny_v6` (interval sets with a timeout, 24h by default, `--nft-timeout`) holding the spoofers and `deny_above` clients of the detect report. The chain hooks `prerouting` so that Docker-published ports are covered too, and drops only the ports in `--nft-ports` (default 80 and 443). The file deletes and recreates the table, so loading it again replaces the previous version.

Checked with `nft -c -f` and by loading it twice with `nft -f` (nftables 1.0.9) inside a throwaway network namespace (`unshare -rn`).

### Cloudflare

`cloudflare/custom-rules.txt` (one expression per rule, in order, to paste in the dashboard), `cloudflare/custom-rules.json` and `cloudflare/rate-limit-rules.json` (for the Rulesets API: `http_request_firewall_custom` and `http_ratelimit` phases). No API calls are made.

- Verified categories use Cloudflare's own verification: `cf.client.bot` and `cf.verified_bot_category` (`Search Engine Crawler`; `AI Crawler`, `AI Search`; `AI Assistant`).
- Rules naming bots use `http.user_agent matches "(?i)..."` with `cf.client.bot`. A bot User-Agent without `cf.client.bot`, for a bot that publishes a way to verify it, counts as spoofed: check in Cloudflare Radar that Cloudflare lists that bot as verified before relying on it.
- allow becomes `skip` of the remaining custom rules, limits become a `skip` plus a rate limiting rule with `requests_per_period = rate + burst` over 60 seconds.
- `matches` needs a Business or Enterprise plan, `log` needs Enterprise; expressions over 4096 characters are flagged.

Not validated against the Cloudflare API: only the JSON structure and balanced expressions are tested.

### wordpress

`wordpress/agentwall-policy.json`, meant for [wp-probe-guard](https://github.com/Erothan-11/wp-probe-guard) to read later. Schema `agentwall-policy/1`:

```json
{
  "schema": "agentwall-policy/1",
  "generator": "agentwall 0.1.0",
  "policy": {"file": "example.ini", "name": "example shop", "sha256": "..."},
  "key_format": "flag|category|verification|bot|METHOD|request_target",
  "content": {"training": false, "search": true, "ai_input": true, "signals": ["content-usage"], "...": "..."},
  "defaults": {"limit_above": 60, "deny_above": 85},
  "bots": [
    {"name": "GPTBot", "operator": "OpenAI", "purpose": "training", "ai": true,
     "ua_regex": "\\bGPTBot/", "class_verified": "verified-ai-crawler|verified",
     "class_other": "spoofed|spoofed", "ranges": ["192.0.2.0/28"]}
  ],
  "flags": [{"network": "203.0.113.66/32", "flag": "spoofed", "reason": "claims GPTBot"}],
  "entries": [
    {"id": "r1_spoofed", "name": "spoofed", "kind": "rule", "line": 72, "action": "deny",
     "rate": null, "rate_per_second": null, "burst": null, "limit_by": null,
     "categories": ["spoofed"], "verification": null, "bots": null, "methods": null,
     "paths": null, "flags": null, "key_regex": "^[^|]*\\|spoofed\\|", "note": null}
  ]
}
```

A consumer does what nginx does: match the User-Agent against `bots[].ua_regex` in order (case-insensitive) to get the bot, use `class_verified` when the client address is inside `ranges`, `class_other` otherwise (`human|none` without a bot; `high-score|none` when the address is flagged `score-*` and there is no bot), look up the address in `flags`, build the key and take the first entry of `entries` whose `key_regex` matches (`kind` is `builtin`, `rule` or `default`; the last entry matches everything). The regular expressions use only syntax shared by PCRE and Python.

## Limitations

- The server targets know what a detect run knew when the policy was built. Scores and spoofers found later need a new build, or `agentwall respond` to ban them as they appear.
- Verification is by published ranges only. A bot whose list is not cached, or that only documents reverse DNS, is unverifiable and falls under `unknown`.
- A User-Agent that matches two signatures gets the first one in nginx, Apache and the simulator; Traefik and Cloudflare test each signature on its own and may pick either.
- Apache limits are only marked; Cloudflare output is not checked against the API.
- robots.txt cannot express everything the servers enforce (methods, rates other than `Crawl-delay`, first-match order).
