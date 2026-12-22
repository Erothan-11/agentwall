# guard

`agentwall guard` scores abuse of the sensitive actions of a site: login, second factor, signup, password reset, checkout, saved payment methods and coupons. It is built for the attacks that no longer look like bots to classic tools: credential stuffing and password spraying through residential proxies, card testing, coupon guessing, fake signups and account takeover.

It has two parts:

- **The scorer** (`agentwall guard`, Python, stdlib only). It reads access logs and bridge events, scores addresses, networks, accounts, sessions and mail domains, and writes three outputs: `guard-*` events for `agentwall respond` and the alerting, a decision file for the bridge, and a small device history per account.
- **The bridge** (`integrations/wordpress/agentwall-guard/`, a WordPress/WooCommerce plugin). It records what the access log cannot see, such as the account, the outcome and the payment result. It also applies the scorer's decisions: delay, challenge, second factor or block. Its own local counters keep working when the scorer is not running.

Both start in report mode: `log-only` in guard.ini and `log-only` in the plugin. Nothing is enforced until both say `enforce`.

## Threats and what answers them

| Threat | Kind | Main signals |
|---|---|---|
| Credential stuffing from one address | `stuffing` | many accounts failing, failure ratio, unknown usernames, sign-in-only, pacing |
| Stuffing spread over a /24 or /48 | `stuffing` on the network | the same, summed over the network; a network that one address explains is not reported twice |
| Password spraying (few passwords, many real accounts, slow) | `spraying` | many accounts with wrong passwords for real accounts, regular pacing |
| One account attacked from many networks | `account-attack` | failures from `networks_min` networks, failure count |
| Brute force on one account | `brute-force` | `fails_min` failures on one account from one source |
| XML-RPC `system.multicall` stuffing | `xmlrpc-stuffing` | logins per request (bridge), xmlrpc.php POSTs with no browsing (log) |
| Logins seen only in the access log | `login-failures` | failed POSTs, sign-in-only, pacing; never `high`, because the accounts are unknown |
| Card testing | `card-testing` | declined ratio, many payment methods, small amounts, add-payment-method failures |
| Coupon guessing | `coupon-guessing` | distinct invalid codes, codes of the same shape (`AAAA9999`) |
| Fake signups | `signup-abuse` | signups per source, disposable domains, one mailbox behind many addresses (`+tags`, Gmail dots) |
| A signup wave over the whole site | `signup-burst` | `site_signups` in `signup_window`; alert only |
| Password reset flood | `reset-flood` | resets for many accounts from one source |
| Account takeover | `takeover-risk` | a login from a device and a network the account never used, followed by an email, password or address change, or a payment |

The `behaviour` family (sign-in-only, pacing, rate limit evasion) never makes a finding by itself. Every finding needs a primary family: logins, cards, coupons, signups, resets or takeover.

### Signals

The weight is the number of points at full strength. A finding's score is the sum of its signals, capped at 100. Thresholds and weights can be changed in `[thresholds]` and `[weights]`, as listed in [examples/guard.ini](../examples/guard.ini).

| Signal | Points | Meaning |
|---|---|---|
| `many_accounts` | 45 | at least `accounts_min` distinct accounts failed from one source |
| `failure_ratio` | 20 | at least `failure_ratio` of the logins failed |
| `unknown_users` | 15 | at least `unknown_share` of the failures were for usernames that do not exist (stuffing lists) |
| `failures` | 35 | failed logins from the access log, where the accounts are unknown |
| `brute_force` | 35 | `fails_min` failures on one account |
| `many_networks` | 35 | one account failed from `networks_min` networks |
| `xmlrpc` | 45 | logins inside XML-RPC requests, or xmlrpc.php POSTs from a client that fetched nothing else |
| `second_factor` | 30 | `twofa_min` second-factor failures |
| `signin_only` | 20 | sensitive requests with no page or asset fetched before them (needs an access log) |
| `pacing` | 15 | attempts at machine-regular intervals (gap variation below `pacing_cv`) |
| `under_limit` | 15 | at least three periods just under `rate_limit` |
| `checkouts` | 35 | checkout failures from the access log (Store API 400/402) |
| `declines` | 45 | at least `decline_ratio` of `checkout_min` payments declined |
| `small_amounts` | 20 | at least `small_share` of the payments were `small_amount` or less |
| `payment_methods` | 30 | `pm_min` distinct payment methods, or add-payment-method attempts |
| `coupons` | 35 | `coupon_min` distinct invalid codes |
| `coupon_shape` | 15 | `shape_min` invalid codes with the same shape |
| `signups` | 35 | `signup_min` signups from one source in `signup_window` |
| `disposable` | 25 | at least `disposable_share` of them used a disposable mail domain |
| `mailbox` | 30 | `mailbox_min` signups that map to one mailbox |
| `site_signups` | 75 | `site_signups` signups on the whole site in `signup_window` |
| `resets` | 40 | resets for `reset_min` accounts, or many resets for one account |
| `new_device` | 60 | a login from a new device and a new network, then a sensitive change |

### Actionable, high and authenticated

Three flags on each finding decide what can happen to it:

- **actionable.** Only address and network findings with a kind that covers many accounts or payments (`stuffing`, `spraying`, `login-failures`, `xmlrpc-stuffing`, `card-testing`, `coupon-guessing`, `signup-abuse`, `reset-flood`). Some findings are never actionable:
  - a single-account finding (`brute-force`, `account-attack`, `takeover-risk`, resets for one account);
  - an internal address;
  - an authenticated client.

  A person who forgot their password, or someone attacking one account from a botnet, must not get an address banned.
- **high.** Actionable, a score of at least `high` (80), and either two families or three signals of at least 10 points each. `login-failures` is never high. `respond` reads this flag.
- **authenticated.** The client logged in as staff through the bridge, or made an authenticated request in the access log (wp-admin, the WooCommerce REST API with keys, application passwords), within `auth_window`. Tills, POS terminals and shop apps make many small payments and fail logins. They are scored and listed under "Authenticated", but never acted on. In `analyse`, a proof later in the day also counts, so a POS that authenticates at 10:00 is exempt for its 09:00 traffic too.

## Privacy

guard handles account identifiers, so its design follows data minimisation. In GDPR terms the HMACs are pseudonymous data, which is still personal data: protect the secret, set a retention, and list guard in your record of processing activities. Its purpose is the security of the service. Recital 49 names network and information security as a legitimate interest.

- **No clear identifiers are stored.** Every username, email, session id, device string, coupon code and payment token is replaced by `HMAC-SHA256(secret, purpose + "\0" + normalised value)`, cut to 24 hex characters. The secret is per install. A different purpose gives a different hash, so an account hash cannot be joined to a mailbox hash.
- **Normalisation.** Values are trimmed and lowercased. For the mailbox hash, `+tags` are dropped, and Gmail dots are removed (`googlemail.com` becomes `gmail.com`). The mail domain is hashed too. The disposable list is checked before hashing: by the bridge, or by the scorer when an event carries a clear email.
- **The bridge hashes before writing.** Clear fields that reach the scorer anyway (`user`, `email`, `login`, `code` ...) from another source are hashed as they are read. They never reach a finding, an event, the decision file or the state. The tests check every output for `@`, the domains and the raw values.
- **Card data is never seen.** There is no PAN, no BIN and no expiry. A checkout event carries only the gateway outcome (`ok`, `declined`, `failed`), the amount and currency, and a hashed payment method token (the gateway's token id, never card data).
- **Query strings are dropped** from access log lines (`?user_login=` and the like never get in).
- **The state** keeps, per account hash, the hashed devices and networks with their last-seen times, a staff flag and the last login. Nothing else is kept. Accounts not seen for `retention` (30 days) are removed on every `watch` flush and by `guard purge`. `guard purge --all` forgets everything. The file is mode 600.
- **Event files** of the bridge rotate at `max_bytes` into one `.1` file, so at most twice `max_bytes` is kept. Use logrotate if you want a time limit as well. They hold no clear identifiers either.
- **Finding a person.** `agentwall guard hash alice@example.org` prints the hash, and `guard explain account:alice@example.org` shows that account's timeline. Use these for access and erasure requests: the state entry can be deleted by hash.

The secret id (`sha256("agentwall-guard-secret\0" + key)`, first 12 hex) appears in the decision file and in the plugin's status page, so you can see that both sides use the same secret without showing it.

## Setup

1. Create the secret and give the bridge read access to it, outside the web root:

   ```console
   $ agentwall guard init -c /etc/agentwall/guard.ini
   secret created: /var/lib/agentwall/guard.secret
   secret id:        5e2dd6a56d89 (the bridge shows the same id when it reads the same file)
   WordPress bridge: Settings > agentwall guard > Secret file = /var/lib/agentwall/guard.secret
                     or define('AGENTWALL_GUARD_SECRET_FILE', '/var/lib/agentwall/guard.secret') in wp-config.php
   ```

   In Docker, bind-mount the file read-only into the WordPress container. If no secret file is set, the plugin creates its own secret in an option. That works for the bridge alone, but the scorer cannot then match its hashes.

2. Install the plugin by copying `integrations/wordpress/agentwall-guard/` to `wp-content/plugins/`, then activate it. Under Settings > agentwall guard, set:
   - `Event file`: where the plugin appends events, for example `/var/log/agentwall/wp-guard.jsonl`, writable by PHP;
   - `Decision file`: what it reads;
   - `Trusted proxies`, and the header that carries the client address behind them. When wp-probe-guard is active, its resolver is used.

   Leave the mode on `log-only`.

3. Point guard.ini at both files:

   ```ini
   [guard]
   decisions = /var/lib/agentwall/guard-decisions.json
   events_out = /var/log/agentwall/guard.jsonl
   [sources]
   access_logs = /var/log/nginx/access.log
   events = /var/log/agentwall/wp-guard.jsonl
   ```

4. Run `agentwall guard watch -c /etc/agentwall/guard.ini` as a service (see `examples/systemd/` for the respond unit; guard is the same). `analyse` runs once on files, `explain` shows one target, and `status` shows the configuration, the secret id, the state and the decision file.

5. After a week of `log-only`, read the `decision` events of the bridge. They say what it would have done. Then set both modes to `enforce`.

On the sample files, which use a sample secret:

```console
$ agentwall guard analyse --secret-file examples/guard-sample.secret examples/guard-access.log --events examples/guard-events.jsonl
agentwall guard 0.1.0, mode log-only
  511 requests, 340 bridge events; 541 observations (auth 223, signup 12, reset 16, checkout 54, coupon 30, change 1, xmlrpc 4)
  logins and checkouts taken from the bridge events; the access log only adds browsing and authenticated requests

Findings (score 60 or more)
  entity                score  kind             confidence  actionable  reasons
  2001:db8:c3::200        100  xmlrpc-stuffing  high        yes         40 accounts failed to log in; 1000 logins tried through xmlrpc.php; ...
  2001:db8:c4::150        100  signup-abuse     high        yes         6 signups for one mailbox (+tags or dots); 12 signups in 6h; ...
  203.0.113.21             92  stuffing         high        yes         40 accounts failed to log in; 100% of 40 logins failed; one attempt every 4s
  ...
  2001:db8:c0::77          84  card-testing     high        yes         16 of 20 payments declined; 7 different payment methods; ...
  2001:db8:77::/48         80  spraying         high        yes         30 accounts failed to log in; 100% of 30 logins failed; ...
  203.0.113.0/24           77  stuffing         medium      yes         160 accounts failed to log in; ...
  2001:db8:c2::99          75  reset-flood      medium      yes         password reset requested for 15 accounts; ...
  account:24b10bd90ec1     64  account-attack   low         no          failed logins from 6 networks; 18 failures on one account
  2001:db8:c1::88          62  coupon-guessing  medium      yes         30 invalid coupon codes; ...; 30 of them shaped AAAA9999
  account:2300b1e608c2     60  takeover-risk    low         no          login from a new device and a new network, then email

Authenticated (staff, POS, apps): scored, never acted on
  entity                score  would be      reasons
  198.51.100.20            59  card-testing  9 different payment methods; 9 of 9 payments of 5.00 or less
```

The till at 198.51.100.20 and the customer at 198.51.100.27, who failed five times and then reset the password, are not findings. With the access log alone (no `--events`), the four stuffing addresses still come out as `login-failures` 83, actionable but not high.

Exit codes: `analyse` returns 0 when there is no finding, 1 when there are findings, and 2 on an error.

## The decision file

The decision file uses schema `agentwall-guard-decisions/1` and is written atomically. It has one table per entity: `ips`, `networks`, `accounts`, `sessions` and `domains`. Each entry has the following fields:

```json
{"action": "challenge", "areas": ["checkout", "payment-method"], "until": 1797300000, "score": 84, "kind": "card-testing"}
```

| Score | Address or network | Account | Session or domain |
|---|---|---|---|
| `delay_at` (50) | delay | delay | delay |
| `second_factor_at` (60) | | second factor | |
| `challenge_at` (70) | challenge | | challenge |
| `block_at` (85) and high | block | never | block (card testing, coupons, signups) |

A finding that is not actionable gets at most a delay on its address. Entries expire after `decision_ttl`.

The bridge reads the file (cached by modification time) and applies the strictest entry that matches the request: its address, network, account, session or the mail domain of a signup. It adds its own counters on top:
- `fail_limit` login failures per address in 15 minutes;
- `decline_limit` declined payments per address or session in an hour;
- `coupon_limit` invalid coupons in 15 minutes.

Those counters work without the scorer. An account entry with `block` is turned into second factor. Delays are capped by `delay_max`. A challenge is a signed form token that must be at least two seconds old and can be used once. Second factor uses an installed 2FA plugin (Two Factor, or the `agentwall_guard_second_factor` filter); otherwise, if it is turned on, a 6-digit code is sent by email. Blocked requests get a generic message that does not say whether the account exists.

`wp agentwall-guard status` and `wp agentwall-guard unblock 203.0.113.21 --minutes=60` are available on the command line, and the same unblock is in the settings page.

## With respond

`guard watch` and `guard analyse --emit` write events with source `guard` and type `guard-<kind>`. respond maps them as follows:

| Event | Signal | Default rule |
|---|---|---|
| address finding, actionable and not authenticated | `guard` | `guard`: ban 1h |
| network finding, actionable | `guard-net` | `guard-network`: ban the /24 or /48 for 1h, at 80 points or more |
| account, session or domain finding | none | ignored: an account is never a reason to ban an address |

Every respond rail still applies. `guard` is not in the default `high_confidence`, so a guard finding alone gives `insufficient-evidence`. It needs a second signal from respond, such as a high score, bait or a trap. To let a high guard finding ban by itself, opt in:

```ini
[safety]
high_confidence = canary shibboleth trap decoy guard guard-net
```

Even then, the rest of the rails apply:
- report-only, the allowlist and private ranges;
- verified bots, the width limit and the breaker;
- authenticated clients.

Only findings flagged `high` count as high confidence. A stuffing run from a residential proxy pool is better answered by the bridge (delay and challenge on the login form for the address and network) than by a firewall ban that also hits the next household on the same address.

## Beyond WordPress

The scorer reads JSON lines. Any platform can write the same events as the bridge, with `"source": "wp-guard"`: Magento, PrestaShop, Shopify apps through webhooks, Django, Rails, Keycloak event listeners, or a reverse proxy that knows the login outcome. The fields are:

| type | fields |
|---|---|
| `login-failed` | `client`, `account`, `reason` (`unknown-user`, `bad-password`, `locked`), `via`, `session`, `device` |
| `login-ok` | `client`, `account`, `staff` (true for staff and POS logins), `device`, `session` |
| `second-factor` | `client`, `account`, `ok` |
| `xmlrpc` | `client`, `failures`, `accounts` (list) |
| `signup` | `client`, `account`, `domain`, `mailbox`, `disposable` |
| `reset-request` | `client`, `account`, `known` |
| `checkout` | `client`, `session`, `result` (`ok`, `declined`, `failed`), `amount`, `currency`, `code`, `pm`, `staff` |
| `payment-method` | `client`, `session`, `ok`, `pm` |
| `coupon` | `client`, `session`, `code` (hash), `shape`, `valid` |
| `account-change` | `client`, `account`, `what` (`email`, `password`, `address`) |

Each event also carries `ts` (ISO 8601 UTC) and `type`.

Hash the identifiers at the source, with the shared secret and the same normalisation (`agentwall/guard/privacy.py`, about forty lines, is the reference; the PHP version is in `class-awg-events.php`). If a source sends clear `user`, `email` or `code` fields, the scorer hashes them as it reads them, but they have then passed through the event file in clear.

The decision file is plain JSON, so the same platforms can read it and apply delay, challenge, second factor or block in their own login and checkout code. Platforms that cannot be changed can still be protected from outside. The access log already gives:
- login and checkout failures by path and status;
- Store API checkouts;
- REST token endpoints;
- my-account paths (`account_paths`).

respond can then act at the firewall, nginx or Cloudflare on the address and network findings.

## Limits

- **No geolocation, so no impossible travel.** Takeover risk is based on new device plus new network plus a sensitive change, not on distance.
- **Access logs have no account.** Log-only findings are `login-failures` and are never high. Spraying cannot be told apart from stuffing without the bridge.
- **XML-RPC.** WordPress core stops `system.multicall` after the first failed login of a request, so the bridge sees one failure per request. The `xmlrpc` signal also counts the requests themselves. Disabling XML-RPC, when nothing needs it, is still the better fix.
- **The challenge is light.** It stops clients that post without loading the form, and replays. A real browser driven by an agent passes it. For those, the delay and the scoring of what they do next matter more. The `agentwall_guard_challenge_passed` filter can plug in a CAPTCHA or proof of work.
- **Store API.** A Store API checkout cannot show a form challenge, so a challenge there becomes a delay. A block becomes a 403.
- **Email codes are opt-in** (`second_factor = email`). They are only as strong as the mailbox, and they are not a replacement for a real 2FA plugin for staff.
- **Classic checkout.** The block checkout, the Store API, coupons, login, reset and signup were exercised on a live WordPress with WooCommerce. The classic shortcode checkout and the add-payment-method page were checked only through the code paths.
- **One secret on both sides.** If the bridge and the scorer use different secrets, nothing matches. `status` on both sides shows the secret id.
- **Unicode case.** Normalisation lowercases with Python `str.lower()` and PHP `strtolower()` after trimming. For non-ASCII usernames the two can differ, and then the hashes differ. Emails and ASCII logins match, which the tests check against the PHP code.
- **Shared addresses.** Mobile carrier NAT and large offices put many people behind one address. The account-level rules and the "never ban on a single-account signal" rule limit the damage. Watch the `log-only` output for such networks and add them to `ignore` if needed.
