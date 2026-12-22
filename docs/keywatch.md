# keywatch

`agentwall keywatch` deals with AI provider keys, which carry a real cost. A key leaked in a repository, a container image or a log gets found by scanners within minutes and used for someone else's workload, and the bill comes to you. keywatch covers two parts of that:

- **Leaked keys.** `keywatch scan` finds AI provider keys in files, directories, git history, staged changes, container image tars and logs. It runs locally and offline, and it prints only a redacted form of each key.
- **Usage and spend.** `keywatch usage` reads exported usage and cost files, or the providers' admin usage APIs when you configure an admin key. It raises alarms for budgets, spikes, quiet-hour use, keys and models never seen before, retired keys in use, and sudden token volume on one key.

`keywatch logs` uses the same detectors on access logs and agentwall event files, for keys posted to your site or written into your own logs.

Reference settings: [examples/keywatch.ini](../examples/keywatch.ini). Detectors (key shapes, with sources and the date they were researched): [signatures/keywatch.ini](../signatures/keywatch.ini).

```
agentwall keywatch scan PATH... [--git] [--staged] [--baseline F] [--sarif] [--verify-own]
agentwall keywatch usage [--import FILE]... [--poll] [--as-of DATE]
agentwall keywatch logs LOG... [--follow]
agentwall keywatch rules      the detectors
agentwall keywatch digest     digest of one of your keys, read from stdin without echo
```

The report commands take `--json`, `-o FILE`, `--emit FILE` (append `keywatch-*` events), `--fail-on high|medium|low|none` (exit 1 at that level or above, default `medium`), `--no-alert` and `--verbose`. The text report hides low findings unless `--verbose` is given; `--json`, `--sarif` and the events always include them.

## What scan detects

| Provider | Shape | Level |
|---|---|---|
| OpenAI | `sk-proj-`, `sk-svcacct-`, `sk-admin-` and legacy `sk-` keys with the `T3BlbkFJ` marker | high |
| OpenAI | the same prefixes, long, without the marker | medium |
| Anthropic | `sk-ant-api03-`, `sk-ant-admin01-` and other `sk-ant-<type><nn>-` keys ending in `AA` | high |
| Google (Gemini, AI Studio) | `AIza` + 35 characters; high with an AI word nearby (gemini, generativelanguage, vertex, GOOGLE_API_KEY...), low without one, since Maps and other Google APIs use the same shape | high / low |
| Mistral | 32 mixed-case alphanumeric characters with "mistral" on the same or the next line | medium |
| Groq | `gsk_` + 52 | high |
| xAI | `xai-` + 80 | high |
| DeepSeek | `sk-` + 32 lowercase characters; medium with "deepseek" nearby, low without | medium / low |
| OpenRouter | `sk-or-v1-` + 64 hex | high |
| Hugging Face | `hf_` user tokens and `api_org_` organization tokens, 34 characters | high |
| Replicate | `r8_` + 37 | high |
| Together AI | `tgp_v1_` project and `tgo_v1_` organization keys; 64-hex older keys with "together" nearby | high / medium |
| Perplexity | `pplx-` + 48 | high |
| Cohere | 40 mixed-case alphanumeric characters with "cohere" or `CO_API_KEY` nearby | medium |
| Azure OpenAI | 32 hex characters (or the newer 84-character form) within 6 lines of an `*.openai.azure.com`, `*.cognitiveservices.azure.com` or `*.services.ai.azure.com` endpoint or an `AZURE_OPENAI` name; the endpoint is kept with the finding | medium |
| AWS Bedrock | `ABSK` long-lived Bedrock API keys and `bedrock-api-key-` short-lived tokens | high |
| AWS Bedrock | `AKIA`/`ASIA` access key ids with "bedrock" within 8 lines; low without | medium / low |

**False positives.** A match is dropped when the part after the prefix has low entropy, when it lacks a character class the rule requires, when it contains a placeholder word (`example`, `xxxx`, `your_`, `placeholder`, `redacted`, `changeme`...), or when it holds a run of six identical characters. Shapes that are not distinctive on their own, such as 32 hex characters or 32 or 40 alphanumeric characters, are reported only when the provider is named nearby. Where two rules match the same text, only the more specific one is kept.

**Not covered.** Keys without a fixed shape that appear with no context word, keys split across lines or encoded (base64, URL encoding of the whole value), and the providers that are not in the table. Each rule is a few lines in signatures/keywatch.ini, so adding one is easy.

### Where scan looks

- **Files and directories.** Text files are read line by line in bounded batches, `.gz` included. Binary files, files over `max_file_mb` (100) and `.git`, `node_modules`, `__pycache__`, virtualenvs and caches are skipped. `--exclude GLOB` and `[keywatch] exclude` skip more.
- **Git history.** `--git` also runs `git log -p --all -U0` in each PATH and scans the lines each commit added. A key that was committed and removed later still counts: it is in the history, in every clone and in every fork. Findings name the file, the line and the commit, never the author. `--git-since 90d` (anything `git log --since` accepts) limits the range. Git is only read; nothing is checked out or rewritten.
- **Staged changes.** `--staged` scans `git diff --cached`, which is what the pre-commit hook uses.
- **Container images and archives.** A tar (from `docker save`, `podman save`, an OCI layout or a plain `.tar`/`.tar.gz`) is streamed member by member, and layer tars inside it, gzipped or not, are opened in memory. Nothing is extracted to disk. Findings are named `image.tar!blobs/sha256/<layer>!app/.env`. Overlay whiteouts are skipped, so a key deleted in a later layer is still reported from the layer that added it, because it is still in the image.
- **stdin.** `-` reads standard input, for example `kubectl get secret -o yaml | agentwall keywatch scan -`.

### Redaction

A key is never printed, logged or stored. Each finding has:

- `redacted`: the fixed prefix and the last four characters, for example `sk-ant-api03-...` followed by four characters. Keys with no fixed prefix (Mistral, Cohere, Azure) show only the last four. Keys shorter than 24 characters show the last two.
- `digest`: `sha256:` and the first 16 hex characters of the SHA-256 of the key. It is stable, so you can tell whether two findings are the same key, and it is the value to list in `[own] keys`.
- `preview` (`--verbose` and JSON only): the line with every key replaced by its redacted form. The rest of the line goes through the same redaction as `host`, which covers passwords, bearer tokens and long opaque strings.

The same rule applies to the JSON report, SARIF, the baseline, events and alerts. The test suite checks each of these outputs for the keys it generates.

### Accepting findings

- **Inline.** Add a comment with `keywatch:allow` to the line, or put `keywatch:allow-next-line` on the line above it. Use it for documented test values. Allowed findings are counted in the stats and not reported.
- **Baseline.** `scan --baseline .keywatch-baseline.json --update-baseline PATH` records every current finding as accepted. Later scans with `--baseline` report only new ones. Entries are fingerprints of the rule, the key digest and the file path, not the line number, so editing the file does not reopen them. The baseline holds redacted forms and digests only, so it can be committed. It is no substitute for revoking a real key.

### CI: SARIF

`--sarif` writes SARIF 2.1.0: one rule per detector, one result per finding (error, warning or note), and a `partialFingerprints` entry that matches the baseline fingerprint. GitHub Actions example:

```yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 0}            # full history for --git
- run: python3 -m agentwall keywatch scan . --git --sarif --no-alert -o keywatch.sarif --baseline .keywatch-baseline.json || test $? -eq 1
- uses: github/codeql-action/upload-sarif@v3
  with: {sarif_file: keywatch.sarif}
```

The `|| test $? -eq 1` lets the upload run when there are findings. Leave it out to fail the job instead.

### Pre-commit

- Plain git hook: link [contrib/keywatch/pre-commit](../contrib/keywatch/pre-commit) to `.git/hooks/pre-commit` in each repository (`ln -s /opt/agentwall/contrib/keywatch/pre-commit .git/hooks/pre-commit`). It scans the staged changes and refuses the commit when they add a key at medium or above. `KEYWATCH_BASELINE` names a baseline file and `PYTHON` the interpreter. On Windows, Git Bash's `ln -s` makes a copy unless symlinks are enabled, and a copy cannot find its checkout: write a two-line `.git/hooks/pre-commit` instead (`#!/bin/sh` and `AGENTWALL=/c/tools/agentwall exec /c/tools/agentwall/contrib/keywatch/pre-commit "$@"`). Without a checkout the hook refuses the commit with exit 2 and says so. `PYTHON` defaults to `python3`, or `python` when there is no `python3`.
- [pre-commit](https://pre-commit.com) framework: this repository has a `.pre-commit-hooks.yaml` with the hook id `agentwall-keywatch`.

A hook runs on the developer's machine and can be skipped with `git commit --no-verify`. Run the same scan in CI as well.

## --verify-own: is my key still live?

Checking a key against its provider **uses that key**. The provider logs a request made with that credential, and if the key is not yours, you have just used someone else's credential. keywatch therefore never verifies keys by default. `--verify-own` checks only keys whose digest appears in `[own] keys`:

```
agentwall keywatch digest            # paste the key; nothing is echoed; prints sha256:...
# keywatch.ini
[own]
keys = sha256:0123456789abcdef sha256:fedcba9876543210
```

For each listed key found, keywatch sends one read-only request, with an 8-second timeout (`verify_timeout`), to the cheapest endpoint the provider has: list models for OpenAI, Anthropic, Google, Mistral, Groq, DeepSeek, Together, Cohere and Azure (which needs the endpoint found next to the key); `/v1/api-key` for xAI, `/api/v1/key` for OpenRouter, `whoami-v2` for Hugging Face and `/v1/account` for Replicate. OpenAI and Anthropic admin keys go to a list endpoint with a limit of one. Perplexity and AWS have no check here. Each key is checked once per run. The key goes only into the request header (`x-goog-api-key` for Google, never the URL). Errors are reduced to the HTTP status or the exception name, so no key ends up in a message.

The result goes in `verified`. `valid` raises the finding to high. `rejected` (HTTP 401) lowers it to low, since a revoked key costs nothing, but the key should still be removed. `forbidden` (403) means the key exists but may not call that endpoint. `error: ...` means no answer. The provider sees that request: the check shows up in your usage and in its logs.

## usage: spend and usage alarms

### Inputs

**Exported files** (`--import FILE`, repeatable, or `[usage] imports`):

- saved responses of the usage APIs below, as JSON: one page or a list of pages, OpenAI or Anthropic, told apart by their shape;
- CSV exports. Columns are matched by name through `[usage-columns]` in signatures/keywatch.ini (`start_time_iso`, `usage_date_utc`, `api_key_id`, `workspace`, `num_model_requests`, `cost_usd`, `Cost ($)` and more). The provider is guessed from the header or given with `--provider`. Rows with a `token_type` and a `usage` column are split into input and output tokens. Rows with a time of day are hourly.
- Google Cloud billing CSV (Billing, Reports, download): only rows whose service or SKU names Gemini, Generative Language or Vertex AI are kept. Google has no per-key usage API for Gemini keys, so billing is the only source; for daily rows, export by day.

Console export formats change without notice. The column aliases were checked against the API field names, not against current console downloads. If an export is rejected or read wrong, add its column names to `[usage-columns]`.

**Admin usage APIs** (`--poll`), with the admin key in an environment variable (`OPENAI_ADMIN_KEY`, `ANTHROPIC_ADMIN_KEY`, or the names in `admin_key_env`) or in a file of mode 600 (`admin_key_file`):

| Provider | Endpoints (GET, read-only) | Grouped by |
|---|---|---|
| OpenAI | `/v1/organization/usage/completions` (daily for `days`, hourly for `hourly_days`), `/v1/organization/costs` (daily) | `api_key_id`, `project_id`, `model`; costs by project and key |
| Anthropic | `/v1/organizations/usage_report/messages` (daily and hourly), `/v1/organizations/cost_report` (daily; amounts are in cents and converted) | `api_key_id`, `workspace_id`, `model`; costs by workspace and description |

Pages are followed through `next_page` up to `max_pages`. Requests time out after `timeout` seconds. An HTTP error is reported with its status and path only, and that run exits 2. Sources: the OpenAI API reference (organization usage and costs) and the Anthropic Admin API reference (usage and cost report), read on 2026-12-22. Anthropic now documents a newer Usage and Cost Analytics API and calls these endpoints legacy, but they are still served.

Rows go into a sqlite file (`[keywatch] state`, default `~/.local/share/agentwall/keywatch.sqlite`), keyed by provider, day, hour, key, project, model, kind and source, so importing the same file twice replaces its rows. Rows older than about three months are pruned. When the same day comes from two sources (an export and the API), the API is used. If there is no API data, the larger source is used. The two are never added together.

### Alarms

Alarms cover today (UTC, or `--as-of`) and `lookback_days - 1` days before it:

| Alarm | Event | Level |
|---|---|---|
| Daily or monthly cost above `[budget]` (`daily`, `monthly` for all providers; `daily_openai`, `monthly_anthropic`... per provider) | `keywatch-spend` | high; medium from `warn_ratio` (0.8) of the budget |
| Day cost above `spike_factor` (3) times the median of the previous `spike_days` (14) days, with at least `spike_min_days` (5) days of history and `spike_min_cost` ($5). Tokens are used when there is no cost data (`spike_min_tokens`) | `keywatch-spike` | medium; high above twice the factor |
| One key's daily tokens above `token_factor` (5) times its own median, at least `token_min` | `keywatch-tokens` | medium |
| Use in `quiet_hours` (local time, `utc_offset`) of at least `quiet_min_requests` requests per key and day (1000 times that in tokens for Anthropic, which reports no request counts); needs hourly data | `keywatch-odd-hours` | medium |
| A key or a project/workspace outside `known_keys`/`known_projects`, or, when those are empty, first seen in the evaluated days after older data exists | `keywatch-new-key` | medium |
| A model outside `allowed_models` (medium), or first seen (low) | `keywatch-new-model` | medium / low |
| Use of a key in `retired_keys` | `keywatch-retired-key` | high |

The first import of a provider learns its keys, projects and models and reports none of them as new. The usage APIs identify keys by id (`key_...`, `apikey_...`), never by value, so these findings hold no secrets.

### Setting budgets

Start with the last month: run `usage --import` on an export of it, look at the daily costs in `--json`, and set `daily` a little above a busy day and `monthly` a little above last month. Per-provider budgets catch a key that leaks at a provider you use less. These are alarms, not limits. Set a hard limit in each provider's console as well (OpenAI project budgets, Anthropic workspace spend limits, Google Cloud budget alerts and quota caps), because keywatch sees spend only after the provider reports it, which takes minutes for the APIs and a day for exports.

Cron, hourly:

```
17 * * * * agentwall agentwall keywatch usage -c /etc/agentwall/keywatch.ini --poll --emit /var/log/agentwall/keywatch.jsonl -o /var/tmp/agentwall-keywatch.txt
```

Every run reports all current findings. An alarm is alerted only once (its fingerprint is stored in the state), so a budget passed at 10:00 does not page you every hour. `--repeat-alerts` sends them again.

### Creating the admin key

- **OpenAI.** An organization owner creates an admin key under the organization settings (Admin keys). Admin keys can manage the organization: invite users, create projects and keys. No usage-only scope was found when this was written. Keep the key in a file of mode 600 on the host that runs keywatch, or in a secret manager that sets the environment variable, rotate it like any other credential, and do not reuse it elsewhere. If your organization offers a read-only admin role, use it.
- **Anthropic.** An organization admin creates an admin key (`sk-ant-admin...`) in the Console under the organization settings (Admin keys). Like OpenAI's, it administers the whole organization. The same precautions apply.
- **Google.** No key is needed or used: export billing as CSV, or set up a Cloud Billing export to BigQuery and dump the Gemini rows to CSV for `--import`.

keywatch sends only GET requests to the endpoints in the table and nothing else. Of the admin key it keeps only its use in the request headers: it never stores, prints or logs the key.

## logs

```
agentwall keywatch logs /var/log/nginx/access.log /var/log/agentwall/traps.jsonl
agentwall keywatch logs --follow /var/log/nginx/access.log --emit /var/log/agentwall/keywatch.jsonl
```

Each line is scanned with the same detectors. Access log lines (combined, Traefik JSON) add the client address, time, method and status. agentwall event lines add the event type and client. A form submitted to a trap with a key in it, for example, is a key someone tried on your site. Findings are aggregated per key and client, with a count and first and last times. `where` says whether the key was in the URL, a header (`Authorization`, `x-api-key`) or elsewhere on the line. A key in a URL means it is also in every proxy log on the way and in the browser history. Your own key in your own logs (a client that sends it as `?key=`, a debug proxy that logs headers) has leaked to everyone who can read those logs, so rotate it and fix the logging. `--follow` handles rotation and truncation like `tail -F`.

## When a key leaks

1. **Revoke first, investigate later.** Revoking is the only step that stops the spend. Rotating means creating the new key, deploying it and then revoking the old one. With a leaked key, revoke right away even if something breaks for a while.
2. **Revoke at the provider** (menu names change; these were the names when this was written):
   - OpenAI: platform dashboard, API keys (project keys) or organization Admin keys; delete the key. Check the project's usage for the period.
   - Anthropic: Console, API keys; disable or delete. Admin keys under the organization's Admin keys.
   - Google: AI Studio, API keys, or Google Cloud console, APIs & Services, Credentials; delete the key or regenerate it. Add API restrictions to the new key (only the Generative Language API) and application restrictions where you can.
   - Azure OpenAI: the resource in the Azure portal, Keys and Endpoint, regenerate the leaked key (key 1 or key 2). Switch to keyless Entra ID authentication if possible.
   - AWS Bedrock: IAM, the user's access keys, deactivate and then delete; Bedrock API keys in the Bedrock console or IAM service-specific credentials. Check CloudTrail for `InvokeModel` calls with the key id.
   - Mistral, Groq, xAI, DeepSeek, OpenRouter, Together, Perplexity, Cohere: the API keys page of each console; delete the key. Hugging Face: Settings, Access Tokens, invalidate and refresh. Replicate: account settings, API tokens.
3. **Mark the old key as retired.** Add its id to `[alarms] retired_keys`. Any use that shows up later in the usage data is a high finding, which tells you whether the revocation worked and catches a copy you missed.
4. **Clean up after revoking.** Remove the key from the file, the image and the logs. Rewriting git history (git filter-repo) only helps if every clone and fork is rewritten too, so treat any key that was ever pushed as public. Rebuild the image without the key, and pass the new one at run time as a secret.
5. **Look at the usage.** Run `keywatch usage` for the leak window (`--as-of` each day) and compare it with the provider's usage page, per key and model. Then contact the provider's support about fraudulent charges.

GitHub forwards keys from several of these providers (OpenAI, Anthropic, Google, Groq, xAI, OpenRouter, Hugging Face, Replicate, Azure) to the provider when they are pushed to a public repository, and the provider may revoke them on its own. Do not count on that: it covers public GitHub only, and only those providers.

## Events and alerts

Findings are written as [shared events](../agentwall/events.py) with `source: "keywatch"` and score 0: `keywatch-leak`, `keywatch-key-in-log` (with `client` when the log names one), `keywatch-spend`, `keywatch-spike`, `keywatch-tokens`, `keywatch-odd-hours`, `keywatch-new-key`, `keywatch-new-model` and `keywatch-retired-key`. `evidence` holds the finding: level, rule, provider, redacted key, digest, path, line, commit, or for usage alarms the day, provider, key id and values. `respond` does not act on them.

`[alerts]` takes the same settings as host.ini and sends through the `respond` notifier (ntfy, webhook, mail): one message per finding at or above `level` (high), deduplicated and capped per hour.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `scan`, `logs` | nothing at `--fail-on` (medium) or above, or `--update-baseline` done | a finding at `--fail-on` or above | error (missing path, git failed, bad config) |
| `usage` | no alarm at `--fail-on` or above | an alarm at `--fail-on` or above | error, including an admin API that failed with no alarm raised |

## Samples

`python tests/make_keywatch_sample.py` writes the files below. The suite checks that they are current:

- `examples/keywatch-leaks.env` and `examples/keywatch-access.log` hold `AWFAKE-<rule>-...` demo keys, which keywatch accepts only with `--demo`. They are not shaped like any real key, so they trigger no secret scanner on push. `scan --demo examples/keywatch-leaks.env` shows two findings and one inline allow.
- `examples/keywatch-openai-usage.json`, `keywatch-anthropic-usage.json` and `keywatch-google-billing.csv` cover 17 days of made-up usage, with a spike, a new key and a new model on the last day and an Anthropic burst at 03:00 UTC:
  ```
  agentwall keywatch usage -c examples/keywatch.ini --state /tmp/kw.sqlite --as-of 2026-12-21 --no-alert \
      --import examples/keywatch-openai-usage.json --import examples/keywatch-anthropic-usage.json \
      --import examples/keywatch-google-billing.csv
  ```

## Limits

- **Shapes, not proof.** A match is a string shaped like a key. Only `--verify-own` asks the provider, and only for your own keys. A key with no fixed shape and no context word nearby is missed. A test value shaped exactly like a real key is reported until you allow it.
- **Shapes change.** Providers change key formats. The rules were researched on 2026-12-22 from the gitleaks and trufflehog rule sets, the GitHub secret scanning pattern list and provider documentation. Three shapes are not confirmed by any of them: the length of Together keys, the 84-character Azure key, and Mistral keys being 32 characters. Those rules need context and are medium.
- **Usage is late and coarse.** The usage APIs lag behind real use by minutes, and exports by up to a day. A leaked key can cost a lot before the first alarm, so keep hard limits at the providers. Anthropic reports no request counts, OpenAI costs are daily only, and Google is covered only through billing exports. Baselines need a few weeks of history.
- **Not validated live.** The admin API clients and `--verify-own` were tested against mocked HTTP built from the documented request and response shapes, not against the real services. Console CSV formats were not checked against real downloads.
- **Admin keys are powerful.** The usage APIs need organization admin keys, which can do much more than read usage. Store them like any other root credential.
