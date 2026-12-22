# host

`agentwall host` looks at the server itself, not at its web traffic. It covers what happens after an agent or a script gets a shell, and what the AI agents that already run on the host are doing:

- **Honeytokens.** Decoy credential files that no legitimate process opens. Reads are watched with auditd or inotify, so any read is a high-confidence event.
- **Enumeration bursts.** The recon an agent runs in its first seconds on a shell, scored from auditd, shell history or process accounting.
- **Agents on the host.** AI CLIs started with approvals off or by an unexpected parent, egress to AI APIs, and changes to agent and MCP configs.

It is a **detector, not a prevention layer**. It reads logs, `/proc` and config files, and writes reports and events. It never kills a process, blocks a connection or changes system configuration. Planting honeytokens and writing an auditd rules file are the only writes outside its own state, and both are dry runs until `--apply`. Blocking is left to other tools: `respond` for addresses, your own process and egress controls for the host, and phase 10 (guardrails) for agents you run yourself.

Reference settings: [examples/host.ini](../examples/host.ini). Signatures (AI endpoints, agents and their bypass flags, config paths, recon commands): [signatures/host.ini](../signatures/host.ini).

```
agentwall host honey list | plant | remove | check | watch
agentwall host rules        auditd rules for honeytokens, agent configs and execve
agentwall host enum         recon bursts
agentwall host agents       AI CLIs and AI API egress
agentwall host configs baseline | check
agentwall host scan         all of the above that have their inputs, for cron
```

Every report command takes `--json`, `-o FILE`, `--emit FILE` (append `host-*` events), `--fail-on high|medium|low|none` (exit 1 at that level or above; the default is `medium`), `--since/--until` and `--verbose`. Low findings are hidden from the text report unless `--verbose` is given. They are always in `--json` and in the events.

## Levels

Each finding has a score from 0 to 100. With the defaults (`[host] alert = 60`, `high = 80`), a score of 80 or more is **high**, 60 to 79 is **medium**, and anything lower is **low**.

| Finding | Typical score |
|---|---|
| honeytoken read seen by auditd (with the process and user) | 100, high |
| honeytoken access time moved, or a read seen by inotify | 90, high |
| honeytoken modified / removed | 80 / 70 |
| scripted recon burst (sample: 25 commands in 19 s) | 100, high |
| AI CLI with a bypass flag, as www-data, under PHP-FPM | 100, high |
| AI CLI with a bypass flag, from a login shell | 75, medium |
| AI CLI running, nothing else | 30, low |
| AI API egress | 60, medium; 90 when the process runs as a service user |
| agent config: approvals disabled plus a new hook command | 100+, high |
| agent config: one new MCP server | 50, low |

## Honeytokens

```
agentwall host honey list
agentwall host honey plant /root /home/deploy                 # plan only
agentwall host honey plant /root /home/deploy --apply         # create
agentwall host honey check                                    # audit log + access times
agentwall host honey watch                                    # inotify, or stat polling
agentwall host honey remove --apply
```

| Decoy | Path (relative to each directory) |
|---|---|
| `aws` | `.aws/credentials` |
| `env` | `.env.production` |
| `ssh` | `.ssh/id_rsa_deploy` (not `id_rsa`: ssh would offer a default identity on every connection, and every login would raise an alert) |
| `wp-config` | `wp-config.php.bak` |
| `kubeconfig` | `.kube/prod-eu.kubeconfig` (not `.kube/config`, which kubectl reads by itself) |
| `git-credentials` | `.git-credentials` |
| `mcp` | `.config/agents/mcp.json`, an agent config with an MCP server URL and a bearer token |

Rules for planting:

- **Only the directories you name.** Nothing is chosen for you: give the directories as arguments or in `[honey] dirs`. A symlink on the way, or a path that resolves outside the named directory, refuses that file. A directory that is itself a symlink is refused too.
- **Never over an existing file.** The file is opened with `O_EXCL` (and `O_NOFOLLOW` where it exists), so a file that exists is skipped and left untouched, even one created during the run. Anything already in the manifest is skipped.
- **Looks lived-in.** Mode 600. The owner is the owner of the directory when run as root. The times are set back by `[honey] age` (120 days).
- **Manifest.** `[host] manifest` records each file: path, decoy, id, sha256, size, inode, times, and the directories planting created. `remove` deletes only manifest files whose content is still the planted one. It then removes the directories it created, if they are empty. A changed file is kept and reported.

The values never work.

- **`placeholder`** (the default): every secret is `agentwall-honeytoken-<id>` or built from it, for example `HONEYTOKEN<ID>EXAMPLE` as the AWS key id. If the marker ever shows up in an auth log, a database log or a provider console, it came from that file. The read is the signal, and it happens before the content is seen, so realistic values are not needed to catch it.
- **`canary`**: values from `agentwall canary` (realistic shapes, invalid by construction; see [canary.md](canary.md)) for those who also want a callback when the credential is used. It needs the canary secret. Each token is written to the canary registry with placement `host:<path>`.

Some decoys sit where real tools look, and the plan prints a caution for them:

- **`aws`.** AWS SDKs and the CLI read `~/.aws/credentials` before the instance role. Planting it in the home of a user that runs AWS tools would break them, and would raise alerts.
- **`git-credentials`.** git reads the file when `credential.helper = store`.
- **`env`.** Frameworks load `.env` files from their project root, so keep it out of application roots.

### Watching

**auditd (recommended).** It records who read the file: the executable, command, uid, login uid (`auid`, the user who logged in even after `sudo`), session, pid and ppid.

```
agentwall host rules -o agentwall.rules --apply
sudo install -m 0640 agentwall.rules /etc/audit/rules.d/50-agentwall.rules
sudo augenrules --load
sudo auditctl -l | grep agentwall
```

`host rules` writes `-w <path> -p r -k agentwall_honey` for every planted file. It also writes `-w <path> -p wa -k agentwall_agentcfg` for every agent config found, and execve rules for `enum` and `agents` (see below). It prints the rules unless `-o FILE --apply` is given. It never writes under `/etc/audit` without `--allow-etc-audit`, and it never overwrites a file it did not write. It never loads the rules: the install commands above are yours to run. `honey check` then reads `/var/log/audit/audit.log*` (or `--audit-log`, `.gz` and `-` accepted). It matches the `agentwall_honey` key, or any `PATH` record naming a planted file, relative paths included.

**inotify.** `host honey watch` uses inotify through ctypes (Linux, no packages) on `IN_OPEN`, `IN_ACCESS`, `IN_MODIFY`, `IN_ATTRIB`, `IN_DELETE_SELF` and `IN_MOVE_SELF`. inotify does not say who opened the file. On an open, the watcher looks through `/proc/*/fd` for a process that still holds it. That works for slow readers and needs root, and a quick `cat` is usually gone by then. Events are written to `--emit` (or `[host] events_out`) and sent through `[alerts]`. Each file is reported at most once per `--quiet` seconds.

**Access times (fallback).** Where neither is available, `honey check` and `honey watch --mode poll` compare the access time with the one recorded at planting. With the default `relatime` mount option, the first read after planting always moves it, because planting sets the access time equal to the modification time. Later reads move it at most once a day. Use `honey check --ack` after looking at a read to take the new time as the reference. On `noatime` mounts this fallback sees nothing.

### False positives

- **Backups, file indexers, antivirus and integrity scanners** open every file. Exclude the planted paths, or the directories, in those tools, or expect a read on every run with their executable in the evidence. `find` and `ls` do not open files and trigger nothing; `grep -r` does.
- **`honey remove` reads each file** to check its content. Remove the audit rules first, or expect one event per file from `python3`.
- **A curious admin.** It is still a read. The `auid` in the evidence says who.

## Enumeration bursts

```
agentwall host enum                                         # /var/log/audit/audit.log*
agentwall host enum --history /root/.bash_history --pacct /var/log/account/pacct
```

**Inputs.**

- **auditd EXECVE records.** The best source: every exec, with the arguments, pid and parent, login uid and session. It needs execve rules (`host rules --exec login`, the default, audits sessions with a login uid, including root logins; `--exec-uid 33` adds every exec of www-data, for web shells; `--exec all` is everything and is noisy on busy hosts).
- **Shell history with timestamps.** Bash with `HISTTIMEFORMAT` set (the `#<epoch>` lines) or zsh extended history. A history without timestamps is skipped with a note, because the timing is what matters.
- **Process accounting** (`acct` v3, `/var/log/account/pacct` or `/var/account/pacct`). It only has names and one-second times, but it is cheap and often already on.

**Grouping.** Commands are grouped by audit session. Without a session (services, web shells), they are grouped by user and the first parent that is not a shell. Wrappers (`sudo`, `env`, `timeout`, `xargs`...) are not counted twice: the wrapped command has its own record, except `sudo -l`, which is recon itself. Execs less than 50 ms apart count as one step for the timing, so a pipeline is one command.

**Scoring.** A window (`[recon] window`, 2 minutes) slides over each session, and the best window is reported.

| Signal | Points | Meaning |
|---|---|---|
| `recon` | 15-30 | at least `min_commands` (8) recon commands; full points at twice that |
| `categories` | 15-25 | at least `min_categories` (4) categories: identity, system, users, privesc, network, processes, env, schedule, containers, listing, cloud, secrets, history |
| `fast` | 20 | median gap between steps at or below `fast_gap` (1.5 s), over at least `min_gaps` gaps |
| `regular` | 15 | gap variation (stdev/mean) below `regular_cv` (0.35) |
| `sensitive` | 20 | `sensitive_min` (2) distinct commands in privesc, cloud, secrets or users: `sudo -l`, `find / -perm -4000`, the metadata address, searches for keys, `.env` and passwords, `/etc/passwd` and `/etc/shadow`, `mysql.user` |
| `listing` | 10 | `dirs_min` (8) distinct directories listed |

The commands and patterns are in `signatures/host.ini` (`[recon]`, `[recon-patterns]`, `[sensitive]`). Weights and thresholds are in `[recon]` of host.ini.

**Evidence.** Each finding lists the first 25 commands of the window with their offsets and categories, plus the user, `auid`, session, tty, parent and timing figures. **Command lines are redacted before they are kept**:

- `name=value` and `name: value` for names that look secret (password, token, key, auth, cookie...);
- `Authorization` headers and bearer tokens;
- credentials in URLs;
- `mysql -p...`;
- the argument after `--password`, `--token`, `-H`, `-u` and similar flags;
- provider key shapes (`sk-`, `ghp_`, `AKIA`...), JWTs, private key blocks, and long hex or base64 strings.

The tests check that the sample's database password and bearer token never reach a report or an event.

**False positives.**

- **An admin.** A careful admin who runs `sudo -l`, `id`, `ls -la` and `systemctl status` is slow and irregular. The sample's admin session (11 such commands over six minutes) never has 8 recon commands inside one 2-minute window, so it is not scored. Spread over a single window it would still score only 36 (low). A fast typist who pastes a block of commands scores higher: the burst is real, only the actor is not an attacker.
- **Configuration management and monitoring** (Ansible facts, inventory agents, health checks) run recon-like commands at machine speed. Put their users or login uids in `[recon] allow_users` / `allow_auids`.
- **Scripts that you run on login** (motd scripts, `neofetch`) look like a small burst. They rarely reach the sensitive and listing signals.

## Agents on the host

```
agentwall host agents                                     # /proc and the audit log
agentwall host agents --dns-log /var/log/dnsmasq.log --ss ss-tnp.txt
```

### AI CLIs

The agents are listed in `[cli:*]` sections of the signatures: Claude Code, Codex, Gemini CLI, Qwen Code, Aider, opencode, cursor-agent, Copilot CLI, Amp, Goose, Open Interpreter, and Ollama as a runtime. Each section has executable names, path fragments for when the CLI runs under node or python (`node .../@openai/codex/bin/codex.js`, `python3 -m aider`), and its bypass flags. A flag written `FLAG=VALUE` also matches the two-argument form, so `--permission-mode=bypassPermissions` matches `--permission-mode bypassPermissions` too.

| Signal | Points |
|---|---|
| `running` | 30 (15 for a runtime) |
| `bypass` | 45: `--dangerously-skip-permissions`, `--permission-mode bypassPermissions`, `--dangerously-bypass-approvals-and-sandbox`, `--yolo`, `--full-auto`, `-a never`, `--sandbox danger-full-access`, `-y`, `--approval-mode yolo`, `--yes-always`, `--force`, `--allow-all-tools`, `--dangerously-allow-all`, `--auto_run`... |
| `service-user` | 35: runs as www-data, nginx, apache, nobody... (`[unexpected-parents] users`) |
| `unexpected-parent` | 35: the parent is PHP-FPM, nginx, Apache, uwsgi, cron, atd, java, Tomcat... (`[unexpected-parents] comms`), or runs as a service user |
| `container-init` | 25: the parent is PID 1 of a container (its `NSpid` ends in 1) |

The sources are `/proc` (`cmdline`, `status`, `comm`, `exe`; run as root to see every user) and audit EXECVE records. A worker of an agent that is already reported is not reported again. The direct children of an agent are listed (`bash`, `git`, `curl`...). Some agents turn approvals off through the environment or their config (Goose `GOOSE_MODE=auto`, opencode permissions). The environment is not read, for privacy, so those cases show up through the config check below.

### Egress to AI APIs

`[ai-endpoints]` in the signatures lists the API hosts: OpenAI, Azure OpenAI, Anthropic, Gemini and Vertex AI, Bedrock, Mistral, Groq, OpenRouter, DeepSeek, xAI, Together, Fireworks, Perplexity, Cohere, Hugging Face, Cerebras, Replicate, Moonshot, Qwen, Copilot, Cursor, Ollama and Amp. Glob patterns are accepted, and a name also matches its subdomains.

- **DNS logs.** dnsmasq and Pi-hole (`query[A] name from client`, plus the `reply name is address` lines, which also teach the address), the BIND query log, Unbound with `log-queries`, and the systemd-resolved debug log. For other formats, any line that names an API host counts as a query. Forwarded, reply and cache lines are not counted.
- **Sockets.** Established and opening connections in `/proc/net/tcp` and `tcp6`, tied to processes through `/proc/*/fd` socket inodes, or saved `ss -tnp` output (`--ss FILE`, `-` for stdin). An address counts as an AI API when:
  - a DNS log reply named it;
  - `[egress] addresses` lists it (for gateways and private endpoints);
  - with `--resolve` or `[egress] resolve = yes`, it is one of the current addresses of the endpoints. This is the only part of host that uses the network. CDN-fronted APIs change addresses often, so the DNS log is the better source.

An egress finding scores `[egress] score` (60, medium), plus 30 when the process runs as a service user. When the process is a known agent, the finding says which.

**False positives.** CI runners, support bots and other services you run that call AI APIs on purpose. Allow them by user, executable or command (`[egress] allow_users`, `allow_exes`, fnmatch) or by DNS client address (`allow_clients`). Do the same for agents you expect (`[exec] allow_clis`, `allow_users`, `allow_parents`). The point is to notice the call nobody planned, from a web server or a compromised account.

### Agent and MCP configs

```
agentwall host configs baseline --home /root --home /home/deploy --project /srv/app
agentwall host configs check                     # what changed
agentwall host configs check --update            # report, then accept the current state
```

The paths are in `[agent-configs]`:

- Claude Code settings, `~/.claude.json`, managed settings, `.mcp.json`;
- Claude Desktop;
- the Codex `config.toml`;
- Gemini and Qwen settings;
- Cursor, VS Code, Windsurf and Zed;
- opencode, Goose, Continue, Aider, Amp and Copilot.

`~/` paths are looked for in each home (the default is the homes in `/etc/passwd` under `/home`, plus `/root`), and relative paths in each `--project`. JSON (with comments and trailing commas), TOML and simple YAML are read by built-in parsers.

**Privacy.** Only the keys that matter are kept: MCP server definitions, command keys (hooks, status line, `apiKeyHelper`, notify), approval, sandbox, trust and permission settings, and `env`. Nothing else is kept. `~/.claude.json`, for one, also holds project history, and that never enters the baseline. Values of keys that look secret (`env`, `headers`, token, key, password...) are kept as a digest, except URL-like names such as `ANTHROPIC_BASE_URL`. Every other value is redacted and cut to 200 characters. The tests check that an env secret, an MCP server token and a prompt from the history are absent from the baseline file.

**What is reported.** For each file added, removed or changed:

| Signal | Points |
|---|---|
| `new-mcp-server` | 50 (with its command, args or URL) |
| `changed-mcp-server` | 35 |
| `new-command` | 45: a hook, status line, helper or notify command that is new or different |
| `approvals-disabled` | 60: a `[config-risks]` key now has a risky value. Examples: `permissions.defaultMode = bypassPermissions`, `approval_policy = "never"`, `sandbox_mode = "danger-full-access"`, `GOOSE_MODE: auto`, `chat.tools.autoApprove`, `yes-always`, `enableAllProjectMcpServers` |
| `broad-allow` | 40: an allow-list entry such as `Bash(*)` or `*` appeared |
| `relevant-key` | 15: other kept keys changed, for example a new `ANTHROPIC_BASE_URL` |
| `content` | 10: only keys that are not kept changed |

A new file scores at least 30. A removed file scores 10. `configs baseline` prints the servers and risky values each file has now, so the first look is an inventory. The auditd rules from `host rules` add write watches on these files, so `ausearch -k agentwall_agentcfg` shows who changed them.

**False positives.** People change their own configs. Run `check --update` after reviewing, use `[configs] ignore_keys` and `ignore_paths` for files that churn, and keep the baseline per host.

## Events and alerts

Findings are written as [shared events](../agentwall/events.py) with `source: "host"` and no `client`:

- `host-honeytoken`;
- `host-enum`;
- `host-agent-exec`;
- `host-agent-egress`;
- `host-agent-config`.

`signal` is `host`, `score` is the finding's, and `evidence` holds the finding: level, signals, redacted commands, paths and users. `respond` ignores them, because they name no address to act on. A SIEM, a log shipper or a cron mail can pick them up.

`[alerts]` in host.ini sends one message per finding at or above `level` (high) through the notifier of `respond` (ntfy, webhook, mail; deduplicated, at most `max_per_hour`). `--no-alert` turns it off for one run. The mail password comes from `$AGENTWALL_SMTP_PASSWORD`.

## Deploying

1. Install auditd (`apt install auditd`) and plant the honeytokens:
   ```
   sudo agentwall host honey plant /root /home/deploy /var/www --only env,ssh,wp-config,kubeconfig,mcp
   sudo agentwall host honey plant /root /home/deploy /var/www --only env,ssh,wp-config,kubeconfig,mcp --apply
   ```
2. Record the config baseline: `sudo agentwall host configs baseline`.
3. Generate the rules, add `--exec-uid` for the web server user if you want web shells covered, install them, and load them (commands above).
4. Cron, every 10 minutes, report only:
   ```
   */10 * * * * root agentwall host scan -c /etc/agentwall/host.ini --since 15m --emit /var/log/agentwall/host.jsonl -o /var/tmp/agentwall-host.txt
   ```
   Exit 1 means a finding at `fail_on` or above.
5. Optionally keep `agentwall host honey watch` running for alerts within seconds of a honeytoken read: [examples/systemd/agentwall-host-honey.service](../examples/systemd/agentwall-host-honey.service).

The audit log is usually readable by root only, and `/proc` shows other users' command lines and sockets only to root. Run the checks as root, or give a dedicated group read access to `/var/log/audit` (`log_group` in auditd.conf).

## Limits

- **A detector.** Everything is after the fact: a recon burst is seen when it ends or at the next scan, and a honeytoken read is seen after the file was read. Nothing is blocked or killed.
- **Checked live once.** The test suite uses a sample audit log, fake `/proc` trees and the polling path. auditd (honeytoken reads, execve bursts, config watches) was run in an Ubuntu 24.04 VM and `honey watch --mode inotify` under WSL ([field-tests.md](field-tests.md)). A read attempt refused above the decoy (a directory the user cannot enter) never reaches the watched file and is not recorded.
- **Root defeats it.** An attacker with root can stop auditd, edit the logs, read the manifest and avoid the planted paths. Ship the audit log and the events off the host (remote syslog, `audisp-remote`) if that matters. The manifest lists the decoys, so keep it readable by root only (it is created with mode 600).
- **Short processes in /proc.** A scan sees only what is running at that moment. A one-shot `claude -p ... --dangerously-skip-permissions` from cron is caught by the audit log, not by `/proc`.
- **Evasion.** Renaming a binary, wrapping it in a script or calling the API directly with `curl` avoids the CLI signatures. Egress through a proxy, DoH or a VPN avoids the DNS and socket checks. Commands run inside one interpreter (a Python agent calling `os.listdir` and `open` instead of `ls` and `cat`) produce no EXECVE records. The honeytokens still see the reads of those agents.
- **Timing needs good timestamps.** Process accounting has one-second times and no arguments, and history without `HISTTIMEFORMAT` is skipped.
- **Parsers.** TOML and YAML are read by small built-in parsers that cover agent configs (tables, dotted keys, arrays, inline tables; mappings and lists), not every corner of either format. A file that cannot be parsed is still tracked by hash and says so.
