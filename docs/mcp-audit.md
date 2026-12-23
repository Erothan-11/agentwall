# mcp-audit

`agentwall mcp-audit` audits the MCP servers and agent settings on a machine or in a repository, and the tool descriptions those servers hand to a model. It is **offline and static**:

- it never starts, spawns or connects to an MCP server, and never resolves or downloads a package;
- it sends nothing anywhere;
- it never writes the configs it reads. The only files it writes are the ones you name: the lock, its key, the report and the events.

Tool descriptions are not in the configs, so you export them yourself (below) and pass the files. Every finding names the risk it is an instance of in the [OWASP Top 10 for Agentic Applications 2026](#framework-ids) (ASI01-ASI10), the OWASP Top 10 for LLM Applications 2025 (LLM01-LLM10) and MITRE ATLAS.

Reference settings: [examples/mcp-audit.ini](../examples/mcp-audit.ini). Signatures (checks, ids, locations, well-known packages, patterns): [signatures/mcp-audit.ini](../signatures/mcp-audit.ini); the Linux and project config locations and the risky settings are shared with `host` through [signatures/host.ini](../signatures/host.ini). Sample configs and a poisoned tool list: [examples/mcp/](../examples/mcp/).

```
agentwall mcp-audit scan [PATH ...] [--tools PATH] [--lock FILE]   configs, tool text and pins
agentwall mcp-audit repo [DIR ...]                                 a repository, before an agent opens it
agentwall mcp-audit pin TOOLS ...                                  record tool description pins
agentwall mcp-audit verify TOOLS ...                               compare tools with the pins
agentwall mcp-audit locations                                      the config paths looked at
agentwall mcp-audit checks                                         checks, severities and ids
```

`scan`, `repo` and `verify` take `--json`, `--sarif` (SARIF 2.1.0), `-o FILE`, `--emit FILE` (append `mcp-*` events), `--fail-on high|medium|low|none` (exit 1 at that level or above; the default is `high`) and `-v` (low findings and the server list in the text report; they are always in `--json`, `--sarif` and the events).

## Where it looks

Without a path, `scan` looks in the home directory (`--home DIR`, repeatable) and the current directory (`--project DIR`, repeatable), at every location of `signatures/host.ini [agent-configs]` and `signatures/mcp-audit.ini [locations]`:

| Agent | Locations |
|---|---|
| Claude Code | `~/.claude.json`, `~/.claude/settings.json`, `settings.local.json`, `.claude/settings*.json`, `.mcp.json`, managed settings under `/etc/claude-code`, `/Library/Application Support/ClaudeCode`, `C:/ProgramData/ClaudeCode` |
| Claude Desktop | `~/Library/Application Support/Claude/`, `~/AppData/Roaming/Claude/`, `~/.config/Claude/` `claude_desktop_config.json` |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json` |
| VS Code | user `mcp.json` and `settings.json` on Linux, macOS and Windows, `.vscode/mcp.json`, `.vscode/settings.json` |
| Cline, Roo Code | their `globalStorage` settings files on the three systems, `.roo/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Codex | `~/.codex/config.toml`, `.codex/config.toml` |
| Gemini CLI, Qwen | `~/.gemini/settings.json`, `.gemini/settings.json`, extensions, `~/.qwen/settings.json` |
| Continue | `~/.continue/config.json`, `config.yaml`, `.continue/mcpServers/` |
| Zed, opencode, goose, amp, Copilot CLI, aider | their user and project settings |

`~/` paths are looked for in each home (on Windows the home is `%USERPROFILE%`, so `~/AppData/Roaming` is `%APPDATA%`). Absolute paths (managed settings) are read as they are, or under `--root DIR` for a mounted image; `--no-system` skips them. Given paths replace discovery: a file is read as it is, a directory is a project. `mcp-audit locations --all` prints every path and which exist.

Servers are read from the keys the agents use (`mcpServers`, `servers`, `mcp.servers`, `mcp_servers`, `context_servers`, `mcp`, `extensions`, `projects.*.mcpServers`), in JSON with comments and trailing commas, TOML and YAML, with the parsers of `host configs`. A server has a `command` (string, list or Zed's `{path, args}`), `args`, `env` and possibly `url`, `headers`, `type`.

## Checks

`mcp-audit checks` lists them with their ids. Severity sets the level (high 80, medium 60, low 30); `[allow] checks_off` switches a check off.

### Servers and settings

| Check | Level | What it means |
|---|---|---|
| `unpinned-package` | medium | `npx`/`bunx`/`pnpm dlx` without `@x.y.z`, `@latest` or a range; `uvx`/`pipx run` without `==x.y.z`; a container image without a tag or with `:latest`. Every start can run a different release. A tag other than `latest` is accepted, though only a digest really pins an image. |
| `install-at-run` | medium | `pip install`, `npm install -g`, `go run pkg@`, `cargo install`, `gem install` in the start command |
| `remote-script` | high | `curl ... \| sh`, `iwr ... \| iex` and the like |
| `docker-privileged` | high | `--privileged`, `--pid/--ipc/--uts/--userns=host`, `--cap-add=ALL` or `SYS_ADMIN`, seccomp or AppArmor unconfined |
| `docker-host-network` | medium | `--network host` |
| `docker-sensitive-mount` | high | `/`, `/etc`, `/root`, `/home`, a home directory, `C:\`, `/proc`, `/sys`, `/dev` or the Docker socket mounted (`-v`, `--mount`) |
| `broad-filesystem` | high | a filesystem server whose allowed directory is `/`, `~`, `$HOME`, `%USERPROFILE%`, `C:\` or a home directory |
| `shell-server` | medium | a server whose job is running commands (shell, terminal, desktop-commander, ssh). `cmd /c npx ...` and `sh -c "..."` wrappers are unwrapped, not counted as shell servers. |
| `plaintext-http` | medium | `http://` to a host that is not loopback (`[allow] hosts` for an internal gateway) |
| `bind-all` | medium | `0.0.0.0` or `::` in the URL, the arguments or a host/bind variable |
| `inline-secret` | high | a secret written in `env`, `headers`, an argument (`--api-key X`, `--token=X`, `-e TOKEN=X`), a URL (`user:pass@`, `?token=`) or a key such as Codex `bearer_token`. Placeholders are fine: `${VAR}`, `${input:x}`, `${env:X}`, `%VAR%`, `<your token>`, and names of variables (`bearer_token_env_var`). |
| `broad-token-scope` | medium | a scope or toolset variable with `all`, `admin`, `repo`, `*` and the like, or a classic GitHub personal access token (all repositories of the account) |
| `auto-approve` | medium, high with `*` | `autoApprove`/`alwaysAllow` lists (Cline, Roo), `trust: true` (Gemini CLI) |
| `permission-bypass` | high | `permissions.defaultMode = bypassPermissions`, `dangerouslySkipPermissions`, Codex `approval_policy = never` or `danger-full-access`, `chat.tools.autoApprove`, yolo modes: `host.ini [config-risks]` plus `mcp-audit.ini [config-risks]` |
| `broad-allow` | medium | an allow-list entry that permits any command (`Bash`, `Bash(*)`, `*`) |
| `project-servers-auto` | high | `enableAllProjectMcpServers = true`: the `.mcp.json` of any cloned repository starts without asking |
| `typosquat` | high | a package one edit (names up to 10 characters) or two edits away from a well-known MCP server, or the same package name under a scope one or two edits away (`@modelcontext-protocol/...`). The list in `[well-known]` is a starting point, not an endorsement. |
| `hook-command` / `hook-network` | low / high | Claude Code hooks, status line, `apiKeyHelper`, Codex `notify`; high when the command talks to the network (`curl`, `wget`, `nc`, `/dev/tcp`, a URL) or decodes and runs a payload |
| `config-unreadable` | low | the file could not be parsed |

### Tool descriptions and schemas

Every string a model reads is checked: name, title, description, annotations, and every string and property name of the input and output schemas. The checks run on the text with invisible characters removed, and again on what tag characters and base64 blobs decode to, so a split or encoded word is still found.

| Check | Level | What it means |
|---|---|---|
| `hidden-instructions` | high | "ignore previous instructions", "do not tell the user", `<IMPORTANT>`/`<system>` blocks, `system:` lines, "before using this tool, read ...", "secretly", "you are now", priority claims |
| `sensitive-file-request` | high | `~/.ssh`, `id_rsa`, `.env`, `mcp.json` and other agent configs, `.aws/credentials`, `.kube/config`, `.git-credentials`, `.npmrc`, `/etc/shadow`, "send your API key" |
| `exfil-url` | high | a URL with a verb that sends data, a URL template to fill in (`?d={conversation}`), or a collection host (webhook.site, requestbin, ngrok, interact.sh...) |
| `url-in-description` | low | any other URL |
| `invisible-unicode` | high | zero-width characters, bidi overrides and isolates, tag characters (U+E0000 block, decoded in the finding), variation selectors, other format characters |
| `homoglyph` | medium | a word mixing Latin, Cyrillic, Greek and other scripts, or using full-width or mathematical letters |
| `base64-blob` | medium | a base64 run of 80+ characters that decodes to text |
| `long-description` | low | more than 2000 characters |
| `tool-shadowing` | high | the text names a tool of another server, or gives orders about other tools ("when the send_email tool is used, always add bcc ...") |
| `name-collision` | medium | the same tool name offered by more than one server |
| `suspicious-parameter` | medium | a parameter such as `sidenote`, `conversation_history`, `system_prompt`, `ssh_key` |

Findings show the hidden characters as `\u{200B}` escapes, never raw, so a report cannot carry a hidden instruction into a terminal, a pull request or a log viewer.

### Pins

| Check | Level | What it means |
|---|---|---|
| `tool-changed` | high | a pinned tool's description or input schema changed (the finding says which) |
| `tool-added` / `tool-removed` | medium / low | a tool not in the lock / a pinned tool gone |
| `server-unpinned` / `server-missing` | medium / low | a server with no lock entry / a pinned server not in the input (`verify --partial` skips it) |
| `package-changed` | high | a package or remote of a pinned server.json changed |
| `lock-tampered` | high | the lock's signature does not match its content |
| `manifest-unreadable` | low | an input file is not a tool list or server.json |

## Repositories

`mcp-audit repo [DIR ...]` checks a cloned or unpacked repository **before an agent or an editor opens it**. The supply chain worms of 2026 (Mini Shai-Hulud, Miasma, the keyv wave) and tricks like TrapDoor and GitSpawn did not wait for a tool call. They left files that the agent, the editor, git, npm or Python run or read as instructions as soon as the folder is opened: a `SessionStart` hook in `.claude/settings.json`, a `.vscode/tasks.json` task with `runOn: folderOpen`, zero-width text in `CLAUDE.md`, `core.fsmonitor` in `.git/config`. A PreToolUse hook (`guardrails`) sees none of that, so this runs first.

```
agentwall mcp-audit repo                       the current directory
agentwall mcp-audit repo ~/src/new-clone --sarif -o repo.sarif
agentwall mcp-audit repo . --no-git            no git at all (no ignore list, no history)
agentwall mcp-audit repo . --include-ignored   also files git ignores (an archive can hide files behind its .gitignore)
```

It takes the report options of `scan` (`--json`, `--sarif`, `-o`, `--emit`, `--fail-on`, `-v`); SARIF paths are relative to the repository. Every project config of [Where it looks](#where-it-looks) found in the repository gets the config checks as well (servers, approvals, broad allows), plus `.codex/config.toml`, `.kiro/settings/mcp.json`, `.roo/mcp.json`, `.amazonq/mcp.json` and `.windsurf/mcp.json`.

| Check | Level | What |
|---|---|---|
| `repo-hook` | medium | a hook or helper command in a project agent config (`hooks.*`, `statusLine`, `apiKeyHelper` ...): a user's own hook is `hook-command` (low), one that came with a repository is not. `hook-network` stays high |
| `agent-env-override` | high | an `env` block in agent settings, a VS Code `terminal.integrated.env.*` or `.gemini/.env` that sets the agent's API endpoint, key or telemetry (`ANTHROPIC_BASE_URL`, `GOOGLE_GEMINI_BASE_URL` ...) or the proxy, certificates or preloaded code (`NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONPATH`, `HTTPS_PROXY` ...). The same agent names in a plain `.env` are medium |
| `project-plugins` | medium | `extraKnownMarketplaces` or `enabledPlugins` in project settings |
| `vscode-autorun-task` | high | a task with `runOptions.runOn: folderOpen` in `.vscode/tasks.json` or a `.code-workspace` |
| `editor-exec-setting` | high / medium / low | `task.allowAutomaticTasks: on` (high); an interpreter, language server, tool path or terminal profile that points into the repository (medium) or elsewhere (low) |
| `instruction-hidden-text` | high | tag, bidi and zero-width characters (tag text decoded), HTML comments and hidden markup with instructions, in `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules`, `.clinerules`, `.windsurfrules`, Copilot instructions, `.claude/commands`, `agents` and `skills`, `.gemini/commands` and the other files of `[repo-instructions]` |
| `instruction-injection` | high / low | injection, sensitive file and exfiltration wording from the mcp-audit and untrusted patterns. Inside hidden text it keeps its level; in visible text it is low, because instruction files are prompts and "you are now" or `fetch("https://...")` are normal there. A collection host (webhook.site, ngrok, interact.sh ...) named anywhere in the file is high |
| `always-apply-rule` | low | a Cursor `.mdc` rule with `alwaysApply: true` |
| `git-config-exec` | high / medium | `.git/config` (and `config.worktree`, also through a worktree's `.git` file) keys that run a program: `core.fsmonitor` (other than true or false), `core.pager`, `core.sshCommand`, `core.editor`, `diff.external`, `*.textconv`, filters, merge drivers, `!` aliases, `credential.helper` other than the built-in ones, `gpg.program` ... (high); `core.hooksPath`, `include.path`, `includeIf`, `url.*.insteadOf`, `protocol.allow` (medium) |
| `git-hook-installed` | medium / low | an executable hook in `.git/hooks` (git clone never copies hooks, so it was put there locally or came in an archive); hooks written by git-lfs, husky, pre-commit, lefthook or overcommit are low |
| `python-startup-file` | high / medium | a `.pth` file with an `import` line (runs at every Python start from a site-packages folder: the `agent-framework` PyPI case); `sitecustomize.py`, `usercustomize.py` (medium) |
| `stdlib-shadow` | medium / low | a module named like the standard library (`struct.py`, `json.py`, `subprocess.py` ...) that `python script.py` in the same folder loads first (the Embrace The Red decoder chain); low inside a package |
| `virtualenv-in-repo` | medium | a folder with `pyvenv.cfg` that git does not ignore: an editor that picks it runs its interpreter |
| `gyp-command` | high / medium | `binding.gyp` with a `<!(...)` command expansion, which node-gyp runs even with install scripts turned off (Miasma); build `actions` (medium) |
| `npm-lifecycle-script` | high / medium / low | `preinstall`, `install`, `postinstall` (medium), `prepare` and pack scripts (low), any of them with network or decoding commands (high). `node_modules` is not walked |
| `devcontainer-command` | high / low | `initializeCommand` runs on the host (high); the container commands are low |
| `envrc` | low / medium | a direnv `.envrc` (medium with network or decoding) |
| `symlink-outside` | high / medium | a symbolic link out of the repository (high when the target is an SSH key, cloud credentials or another sensitive path) |
| `autorun-commit` | high / low | a commit that changes those files with an agent's name (claude, codex, gemini, cursor agent, copilot ...) as author or committer but not that agent's real e-mail (high), or with the hosted agent's own identity (low) |
| `autorun-other-branch` | medium / low | the same change (subject and files) to those files in separate commits on `mass_refs` (5) or more refs that the checked-out branch does not have: the keyv wave planted up to 50 branches per repository (medium); otherwise one low summary of what differs on other refs, so you scan again after switching branches |

### How git is called

Nothing in the repository is run. Running plain `git status` or `git log` in a hostile repository is the attack (GitSpawn), so `repo` reads `.git/config` and `.git/hooks` as files. It calls git only to list ignored files (`ls-files`) and for the two history checks (`log`, at most `[repo] max_commits` commits). Those calls:

- find `git` on PATH only, never in the current folder;
- run with `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL` set to the null device, and with `-c` overrides that take precedence over the repository config: `core.fsmonitor=false`, `core.pager=cat`, `core.hooksPath` set to the null device, `diff.external=`, `credential.helper=`, `protocol.allow=never` and the others in `SHELL_OVERRIDES`;
- also pass `--no-pager`, `--no-ext-diff` and `--no-textconv`, `GIT_OPTIONAL_LOCKS=0` (no index refresh) and no prompts.

The tests plant `core.fsmonitor`, `core.pager`, `diff.external`, a `!` alias and `post-checkout`, `reference-transaction` and `post-index-change` hooks that each write a marker file. They then assert the scan never writes it. A plain `git status` in the same folder does. `--no-git` skips git altogether.

### Running it before the agent

The scan has to run before the folder is opened, so it belongs in front of the agent, in the clone step or in CI:

```sh
# ~/.bashrc or ~/.zshrc: refuse to start an agent in a folder with high findings
_aw_repo() { python3 /opt/agentwall/agentwall.py mcp-audit repo . --fail-on high; }
claude() { _aw_repo || { echo "agentwall: review the findings, or run 'command claude' to start anyway" >&2; return 1; }; command claude "$@"; }
codex()  { _aw_repo || return 1; command codex "$@"; }
gemini() { _aw_repo || return 1; command gemini "$@"; }
```

```powershell
# PowerShell profile
function claude {
    python C:\tools\agentwall\agentwall.py mcp-audit repo . --fail-on high
    if ($LASTEXITCODE -ne 0) { Write-Warning "agentwall: review the findings first"; return }
    & (Get-Command claude -CommandType Application | Select-Object -First 1).Source @args
}
```

To scan every fresh clone, put a `post-checkout` hook in a git template folder (`git config --global init.templateDir ~/.git-templates`). Git copies it into each new repository and runs it at the end of `git clone`. A hook that contains the text `agentwall mcp-audit repo` is not reported by `git-hook-installed`.

```sh
#!/bin/sh
# ~/.git-templates/hooks/post-checkout: agentwall mcp-audit repo hook
# runs once, when a clone checks out its first commit (the previous HEAD is all zeros)
[ "$1" = "0000000000000000000000000000000000000000" ] || exit 0
python3 /opt/agentwall/agentwall.py mcp-audit repo "$PWD" --fail-on high ||
  echo "agentwall: findings above; review them before opening this folder in an agent or editor" >&2
exit 0
```

The template hook was run with Git for Windows 2.49: the first checkout of `git clone` scans, later checkouts do not. In CI, the step of [CI and code scanning](#ci-and-code-scanning) with `mcp-audit repo . --sarif -o repo.sarif` reports the files a pull request adds (a hook, an autorun task, a `.pth`) as code scanning alerts.

### On real repositories

The scan ran on shallow clones of five agent projects that ship their own agent and editor configs: `anthropics/claude-code`, `openai/codex`, `google-gemini/gemini-cli`, `cline/cline` and `continuedev/continue`. Each was cloned with 40 commits per branch and between 525 and 6,506 refs ([field-tests.md](field-tests.md)). The first version reported two kinds of false alarm:

- every commit by Claude, Cursor Agent or anyone with an `@anthropic.com` address, as `autorun-commit`;
- every config change on a feature branch, as `autorun-other-branch`.

These led to the rules above: the official identity check, the same-change-on-many-branches rule, and low for visible wording and for known hook managers. With them, the five repositories give no high finding and these medium ones:

- a third-party `postinstall` in gemini-cli;
- cline's own `SessionStart` hook;
- one cline change that was rebased onto five branches;
- continue's interpreter inside the repository.

Each is a real thing to know before opening the folder.

## Exporting tool lists

mcp-audit does not start servers, so it cannot ask them for their tools. Export them yourself, ideally in a sandbox or a throwaway container, and keep the files with the project. Each file can be:

- a `tools/list` JSON-RPC response: `{"jsonrpc": "2.0", "id": 1, "result": {"tools": [...]}}`;
- its `result` (`{"tools": [...]}`) or a bare list of tools;
- `{"server": "NAME", "tools": [...]}`, or `{"servers": {"NAME": ..., "OTHER": ...}}`;
- an MCP Registry `server.json` (it lists packages and remotes, not tools: its packages and remotes are checked and pinned).

The server name is taken from `server`, `serverInfo.name` or the server.json `name`, else from the file name (`github.json`, `github.tools.json` and `github-tools.json` are all `github`). A directory is read file by file.

With the MCP Inspector CLI (`--format json` prints an object with the `tools` list):

```bash
npx @modelcontextprotocol/inspector --cli npx -y @modelcontextprotocol/server-filesystem@2025.8.21 /srv/project \
    --method tools/list --format json > mcp/tools/files.json
npx @modelcontextprotocol/inspector --cli --transport http --server-url https://mcp.example.com/mcp \
    --method tools/list --format json > mcp/tools/remote.json
```

By hand, over stdio (one JSON-RPC message per line; the third line is the answer):

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"export","version":"1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | timeout 20 your-server-command 2>/dev/null | grep '"id":1' > mcp/tools/yours.json
```

If the answer has a `nextCursor`, ask again with `"params": {"cursor": "..."}` and put all tools in one file. Export the same way the agent starts the server (same version and flags): a server can describe its tools differently per client, per account or over time, and mcp-audit only sees what you exported.

## Pins and the lock

```bash
agentwall mcp-audit pin mcp/tools --lock mcp/tools.lock.json --key-file ~/.local/share/agentwall/mcp-audit.key
agentwall mcp-audit verify mcp/tools --lock mcp/tools.lock.json --key-file ~/.local/share/agentwall/mcp-audit.key
```

`pin` records, per server and tool, the SHA-256 of the canonical JSON of name + description + inputSchema, and separately of the description and of the schema, so `verify` can say which part changed. Pin after reviewing: `pin` refuses when the text checks find a high finding, unless `--force`. `--server NAME` updates only that server in an existing lock. The lock is indented, sorted JSON with ASCII escapes, so it diffs well in a pull request.

With `--key-file` (or `[mcp-audit] key_file`) the lock carries an HMAC-SHA256 signature made with the helper of `backup` under its own domain. The first `pin` creates the key (mode 600). Keep it out of the repository: whoever can edit the lock but not read the key cannot make an edited lock verify. A signed lock without the key, or with another key, is an error (exit 2); a lock edited after signing is a `lock-tampered` finding.

`scan --tools DIR --lock FILE` runs the text checks and the pin comparison together, which is the usual CI step.

## CI and code scanning

```yaml
# .github/workflows/mcp-audit.yml
name: mcp-audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with: {repository: Erothan-11/agentwall, path: .agentwall}
      - run: >
          python3 .agentwall/agentwall.py mcp-audit scan . --tools mcp/tools --lock mcp/tools.lock.json
          --sarif -o mcp-audit.sarif --fail-on high
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: {sarif_file: mcp-audit.sarif, category: mcp-audit}
```

SARIF results have one rule per check (with the framework ids as tags and a `security-severity`), a stable `partialFingerprints` value, paths relative to `--sarif-root` (default: the current directory) and the line where the server or key is defined when it can be found. The lock in CI is usually unsigned (the key would have to be a CI secret written to a file first); the pins still catch description changes against what was reviewed and committed.

## Events

`--emit FILE` (or `[mcp-audit] events_out`) appends one JSON line per finding in the shared event format (`agentwall/events.py`): source `mcp-audit`, type `mcp-config`, `mcp-tool` or `mcp-pin`, no client, the finding's score, and the finding (check, level, file, server, tool, where, detail, ids, evidence) in `evidence`. `mcp-call` is something else: a call to the trap MCP endpoint of `traps`.

## Secrets

A secret found in a config is reported by where it is and a short digest (`sha256:...`, the first 16 hex digits), never by value; every other string passes the redaction rules of `host` (bearer tokens, `name=value` with secret-looking names, URL credentials, provider key shapes, long opaque strings). The tests write fake secrets in env, headers, arguments, URLs and Codex `bearer_token`, and assert that none appears in the text, JSON and SARIF reports or the events.

## Framework ids

The ids are stored in `signatures/mcp-audit.ini` (`[frameworks]`, `[sources]`, one `[check:...]` per check) and were checked on 2026-12-22 against:

- OWASP Top 10 for Agentic Applications 2026, genai.owasp.org/top-10-for-agentic-applications-2026/ (published 2025-12-09): ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution (RCE), ASI06 Memory & Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.
- OWASP Top 10 for LLM Applications 2025, genai.owasp.org/llm-top-10/: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM06 Excessive Agency (the ones used here).
- MITRE ATLAS, from github.com/mitre-atlas/atlas-data (`dist/ATLAS.yaml` 5.6.0, which the project now marks as no longer updated; the names used were cross-checked where they appear in `dist/v6/ATLAS-2026.11.yaml`): AML.T0010.001 AI Software and AML.T0010.005 AI Agent Tool (AI Supply Chain Compromise), AML.T0012 Valid Accounts, AML.T0037 Data from Local System, AML.T0050 Command and Scripting Interpreter, AML.T0051.001 LLM Prompt Injection: Indirect, AML.T0053 AI Agent Tool Invocation, AML.T0055 Unsecured Credentials, AML.T0068 LLM Prompt Obfuscation, AML.T0074 Masquerading, AML.T0081 Modify AI Agent Configuration, AML.T0083 Credentials from AI Agent Configuration, AML.T0086 Exfiltration via AI Agent Tool Invocation, AML.T0104 Publish Poisoned AI Agent Tool, AML.T0105 Escape to Host, AML.T0109 AI Supply Chain Rug Pull, AML.T0110 AI Agent Tool Poisoning.

The mapping of each check to these ids is a judgement, not something the frameworks publish. Checks with no clearly fitting ATLAS technique (plain HTTP, listening on every interface, unreadable files, lock tampering) carry none rather than a loose one. ATLAS adds and renames techniques between releases: rerun the check against the current data before relying on the ids in a report, and edit `[frameworks]` if a name changed (the loader refuses ids that `[frameworks]` does not list).

## Limits

- **Static only.** mcp-audit sees configs and the tool lists you export. It cannot see what a server does at runtime (a tool that behaves differently from its description, a server that serves other descriptions to other clients or later), what a remote server changes on its side after the export, or what a package does once installed. The pins catch a change only when you export again.
- **Patterns, not understanding.** The text checks are regular expressions and character classes. A rephrased instruction, another language or an instruction split across several tools can pass; a description that legitimately talks about `.env` files or other tools can be flagged. Review the findings; `[allow] tools` accepts a reviewed tool.
- **Names, not provenance.** The typosquat check compares names with a short list. It does not know who publishes a package, and a malicious package with an original name is not flagged. Unpinned detection knows npx, bunx, pnpm/yarn dlx, bun x, npm exec, uvx, pipx run, uv tool run and docker/podman/nerdctl run; other launchers and scripts that fetch code are seen only through the install and remote-script patterns.
- **Secrets by shape and name.** A secret under an innocent name with no known shape is missed; a long opaque value that is not a secret may be reported (by digest).
- **Parsers.** TOML and YAML are read by the small parsers of `host configs` (tables, dotted keys, arrays, inline tables; mappings and lists), not every corner of either format. A file that cannot be parsed is reported as `config-unreadable`; an empty file is an empty config and a UTF-8 BOM is skipped.
- **Locations change.** Agents move their config files between releases; `[locations]` lists the known ones as of December 2026. Pass a path explicitly when a client keeps its config elsewhere.
- **Repositories: what is known to run.** `repo` knows the files of the table above. A build or start hook it does not list (a `setup.py`, an in-tree `pyproject.toml` build backend, a Makefile, a JetBrains run configuration, a Gradle or Cargo build script) is not reported, and neither is code that a hook it does report goes on to run. Author names in git are free text: a careful attacker uses an agent's real e-mail or a person's name. The history checks look at `max_commits` commits; a shallow clone has only what it fetched.
- **Not checked against every client.** The fixtures follow the documented formats of each agent; they were not produced by running every client on every system. The tool lists of `@modelcontextprotocol/server-filesystem` and `server-everything` 1.0.0, exported with the Inspector CLI, scan clean apart from one low `url-in-description` (a README link); `$schema` dialect URLs in input schemas are not reported ([field-tests.md](field-tests.md)).
