# guardrails

`agentwall guardrails` puts a policy between the AI agents you operate and the tools they call: which tools a profile may use, which arguments are acceptable, how often, and a tamper-evident audit log of every call. It works at three points:

- an **MCP proxy** that sits between an MCP client and a server (stdio, or streamable HTTP);
- **hooks** for agent CLIs that have a pre-tool and post-tool hook (Claude Code, Codex, Gemini CLI);
- a **Python API** for agents you write yourself.

All three use the same policy file, the same decisions and the same audit log. Everything is standard library Python; nothing goes on the network except the traffic the HTTP proxy forwards to the upstream you name, and alerts you configure.

```
agentwall guardrails mcp-proxy --policy P -- COMMAND [ARGS]           stdio MCP server behind the guard
agentwall guardrails mcp-proxy --policy P --http-listen 127.0.0.1:8765 --upstream URL
agentwall guardrails hook claude|codex|gemini --policy P              hook command (JSON on stdin)
agentwall guardrails test --policy P CASES.jsonl                      evaluate sample calls (CI)
agentwall guardrails explain --policy P TOOL '{"arg": ...}'           the decision for one call, every rule
agentwall guardrails profiles --policy P                              the profiles of a policy
agentwall guardrails audit verify|show|rotate --policy P              the audit log
```

`--policy` defaults to `$AGENTWALL_GUARDRAILS_POLICY`, `--profile` to `$AGENTWALL_GUARDRAILS_PROFILE`, then to `[guardrails] profile`. Example policies: [examples/guardrails/](../examples/guardrails/) (`coding-in-repo.ini`, `readonly-research.ini`, `ops-careful.ini`, and `cases.jsonl` with 43 cases for them). Signatures (tool kinds, argument names, dangerous shell patterns, sensitive paths, secret patterns): [signatures/guardrails.ini](../signatures/guardrails.ini).

## Threat model

The agent is assumed to be honest but steerable: a prompt injection in a web page, an issue, a file or a tool result can make it try something its operator never intended (read `~/.ssh`, send a token to a collection URL, `curl | sh`, push to a protected branch, delete a resource). guardrails narrows what such an attempt can reach and records every attempt.

It does **not** contain an agent that is actively trying to get around it:

- **Same user, same machine.** A hook or a proxy that runs as the agent's user can be edited, killed or bypassed by that agent if it has a shell or a file write tool: it can change the hook settings, the policy, the audit log, or call the MCP server without the proxy. Run the agent as its own user or in a container, and keep the policy, the hook command, the proxy, the audit log and its key owned by another user and outside the agent's writable paths. The guardrails are then a policy point the agent cannot change.
- **Shell commands are judged as text.** The shell analysis follows POSIX grammar closely enough to see chaining, pipes, substitutions, redirections, wrappers and `sh -c` / `eval` strings, but it does not expand variables, aliases, functions or globs and does not model cmd.exe or PowerShell quoting. `p=/etc; cat $p/shadow`, a script file written first and run later, or an interpreter one-liner can do things no pattern sees. Treat shell argument checks as best effort; for real containment use a sandbox (container, seccomp, a restricted user) and give shell access only to profiles that need it.
- **Paths are resolved at check time.** Symlinks and `..` are resolved with `realpath`, but a file can be replaced by a symlink between the check and the tool's use (TOCTOU). Hostnames are not resolved: a public name that resolves to a private address passes the URL check.
- **The MCP proxy sees one server.** A client with other servers configured, or with a native fetch or shell tool, is not limited by it; use the hooks for those.

What it adds even then: a single place to write down what each agent may do, refusal of the common destructive and exfiltrating patterns, and an audit trail whose changes are detectable.

## Policy file

INI, like the rest of agentwall. Unknown sections and keys are errors, so a typo never turns a rule off.

```ini
[guardrails]
profile = coding-in-repo             ; default profile
audit_log = ~/.local/share/agentwall/guardrails-audit.jsonl   ; '-' for none
audit_key_file =                     ; HMAC key (hex, as made by load_secret); empty: unsigned
audit_max_bytes = 10485760           ; rotate at this size
audit_backups = 5
events_out =                         ; guardrail-* events (JSON lines)
state = ~/.local/share/agentwall/guardrails-state.sqlite   ; rate/budget state of the hooks
preview_chars = 300                  ; redacted argument preview in the audit log
scan_results = yes                   ; scan tool results for injected instructions
on_injection = flag                  ; flag | warn | block
result_secrets = redact              ; redact | flag: secrets in tool results replaced before the model reads them

[alerts]                             ; as in respond.ini: ntfy, ntfy_token, webhook, mail_to, smtp_*
on = deny injection tamper           ; which guardrail-* kinds alert (ask too, if you like)

[profile:NAME]
...

[tool:PROFILE:GLOB]                  ; PROFILE * for every profile
...
```

### Tool names

Native tools keep the agent's name (`Bash`, `Read`, `WebFetch`, `run_shell_command`, `read_file`). MCP tools are `server.tool`: the proxy uses `--server NAME` (default: the command's base name or the upstream host), Claude Code and Codex name them `mcp__server__tool` and that is turned into `server.tool`; Gemini CLI tools are named from `mcp_context` when the hook input carries it. Patterns are fnmatch globs, case-sensitive, matched against the canonical name and the raw name.

### Profile keys

| Key | Default | Meaning |
|---|---|---|
| `inherit` | | copy another profile's keys, then override |
| `default` | `deny` | decision when no list matches: `allow`, `ask` or `deny` |
| `allow`, `ask`, `deny` | | tool globs. `deny` always wins; then a `[tool:]` `decision`; then `ask`; then `allow` |
| `max_arg_bytes` | 262144 | arguments larger than this (as JSON) are denied |
| `secrets` | `deny` | a secret in the arguments: `deny`, `ask`, `redact` (replace it with `[redacted]` and go on) or `allow` (only recorded) |
| `budget` | 0 | calls per session (0: no limit) |
| `rate` | | calls per tool per window: `30/60s`, `10/min`, `100/h` |
| `roots` | | path roots (one per line); `{cwd}` is the session's working directory, `{project}` the project directory; relative roots are under the working directory. Empty: no root restriction |
| `read_roots` | | extra roots for tools that only read |
| `deny_paths` | | paths never allowed, whatever the roots |
| `sensitive` | `deny` | decision for paths matching `[sensitive-paths]` (SSH keys, `.env`, cloud credentials, token files, key files, agent configs, shadow, sockets, shell history, browser stores) |
| `sensitive_off` | | names of sensitive patterns to switch off |
| `outside_roots` | `deny` | decision for paths outside the roots |
| `commands` | | shell programs allowed (globs on the base name, after wrappers such as `sudo`, `env`, `timeout`, `xargs` are taken off). Others get the profile default (`ask` if the default is `allow`) |
| `ask_commands`, `deny_commands` | | programs that ask or are refused |
| `chaining`, `pipes` | `allow` | `;` `&&` `\|\|` and `\|` |
| `subshell` | `ask` | `$( )`, backticks, `<( )`, `( )`, `sh -c`, `eval` (their contents are checked too) |
| `inline_code` | `ask` | `python -c`, `node -e`, `perl -e` and the like: an allowed interpreter would otherwise run any code it is handed |
| `run_written` | `ask` | running a file the agent wrote in the same session (with a write tool or a `>` redirect), as a program or with a shell or interpreter: writing `del.py` and running `python del.py` is the same as running the code directly |
| `redirect` | `ask` | output redirection to a file (`/dev/null` and `2>&1` excluded) |
| `background` | `ask` | `&` |
| `unparsable` | `deny` | unbalanced quotes or substitutions, nesting deeper than 4 |
| `privilege` | `deny` | `sudo`, `doas`, `su`, `runuser`, `pkexec` |
| `shell_patterns_off`, `shell_pattern.NAME` | | switch off or re-level a `[shell-patterns]` entry (`deny`, `ask`, `flag`, `allow`) |
| `shell_paths` | `sensitive` | words of a shell command that look like paths are checked against the sensitive patterns and `deny_paths`; `roots` also holds them to the roots |
| `url_allow`, `url_ask`, `url_deny` | | host globs. With `url_allow`, other hosts get `url_default` |
| `url_default` | `deny` | decision for hosts outside `url_allow` |
| `url_private` | `deny` | loopback, private, link-local, reserved, `localhost`, `*.local`, `*.internal`, and the same addresses written as `127.1`, `0x7f000001`, `2130706433` or `::ffff:127.0.0.1` |
| `url_schemes` | `http https` | schemes a URL may use |

Hosts in `signatures/guardrails.ini [urls] deny` (cloud metadata endpoints) and the collection hosts of `signatures/mcp-audit.ini [exfil]` (webhook.site, request bins, tunnels) are always denied.

### Tool rules

```ini
[tool:ops-careful:Bash]
rate = 30/60s
ask.command = (?i)\bsystemctl\s+(restart|reload|stop)\b
deny.command = (?i)\bdrop\s+table\b

[tool:*:github.create_issue]
decision = ask
args_allowed = owner repo title body labels
require.owner = ^example$
max_arg_bytes = 8192
budget = 5
kind = none
```

`require.ARG` must match (a missing argument fails), `deny.ARG` and `ask.ARG` must not; `ARG` is a top-level argument name or a dotted path (`options.mode`), and values that are not strings are matched as JSON. `kind` overrides how the tool's arguments are read: `shell`, `file`, `fetch` or `none` (the kinds otherwise come from `signatures/guardrails.ini [tools]`).

### How a call is decided

1. The name: `deny` list, then the first matching `[tool:]` `decision`, then `ask`, then `allow`, then `default`. A deny here is final.
2. The arguments: size, allowed names, regex constraints, secrets, then by kind: command arguments of shell tools through the shell analysis, path arguments (`file_path`, `path`, `notebook_path`, `directory`, ...) through the path checks, URL arguments (and URLs in any text argument of a fetch tool, and in shell commands) through the URL checks.
3. Rate limits and budgets (per session; in memory in the proxies, in the `state` sqlite file for the hooks, which run once per call).

The result is the strictest of all: `deny` over `ask` over `allow`. Every reason is kept (`explain` prints them) and the first decisive one is the `rule` in the audit log.

## Enforcement points

### MCP stdio proxy

In the client's MCP configuration, replace the server command with the proxy and put the original command after `--`:

```json
{
  "mcpServers": {
    "git": {
      "command": "python3",
      "args": ["-m", "agentwall", "guardrails", "mcp-proxy", "--policy", "/etc/agentwall/guardrails.ini",
               "--profile", "coding-in-repo", "--server", "git", "--", "/opt/mcp/bin/git-server", "--repository", "."]
    }
  }
}
```

The proxy starts the server, relays newline-delimited JSON-RPC both ways and in between:

- removes denied tools from `tools/list` responses (`--show-denied` keeps them);
- checks each `tools/call`; a refused call never reaches the server and the client gets a JSON-RPC error (code -32001, the rule in `error.data`), or with `--deny-as-result` a tool result with `isError: true` that the model reads. `ask` cannot be asked here, so it is denied (`--ask allow` lets it through);
- forwards arguments with secrets replaced when the profile says `secrets = redact`;
- scans `tools/call` results for the injection patterns of mcp-audit, tag and bidi characters and secrets; `on_injection = flag` records them, `warn` adds a text item telling the model to treat the result as data, `block` replaces the result with an error; secrets in the result are replaced by `[redacted]`, with a text item first saying so (`result_secrets = redact`);
- closes the pending entry on `notifications/cancelled`, answers every pending request with an error (-32002) if the server exits, and exits with the server's exit code;
- answers a client line that is not JSON with a parse error and refuses client messages larger than 32 MiB; server messages larger than that pass uninspected and are recorded.

Everything else (initialize, resources, prompts, sampling and elicitation requests from the server and the client's answers) passes unchanged, byte for byte. Batches (protocol 2025-03-26) are handled element by element. The server's stderr goes to the proxy's stderr.

### MCP streamable HTTP proxy

```
agentwall guardrails mcp-proxy --policy P --server tickets --http-listen 127.0.0.1:8765 --upstream https://mcp.example.com/mcp
```

The client is pointed at `http://127.0.0.1:8765/`. POST bodies are checked as above; refused calls are answered by the proxy (a JSON body, or the error added to the upstream's answer for a batch). Responses in `application/json` are filtered and scanned; `text/event-stream` responses are relayed event by event, each `data:` message filtered and scanned, other SSE fields (`id`, `event`, `retry`) kept. GET streams and DELETE pass through; `Mcp-Session-Id` and `MCP-Protocol-Version` headers are forwarded and the session id names the budget session. A request with an `Origin` that is not localhost (or one given with `--allow-origin`) gets 403, as the transport specification asks. The proxy has no authentication of its own: keep it on loopback (it warns otherwise); the upstream's own `Authorization` header is forwarded.

### Claude Code hooks

`agentwall guardrails hook claude` reads one hook call on stdin and prints the decision in Claude Code's hook output format. Add it to a settings file by hand (user `~/.claude/settings.json`, project `.claude/settings.json`, or better the managed settings, which the agent's user cannot edit); agentwall never edits these files:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command",
           "command": "python3 -m agentwall guardrails hook claude --policy /etc/agentwall/guardrails.ini --profile coding-in-repo",
           "timeout": 30}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command",
           "command": "python3 -m agentwall guardrails hook claude --policy /etc/agentwall/guardrails.ini --profile coding-in-repo",
           "timeout": 30}
        ]
      }
    ]
  }
}
```

- PreToolUse input: `session_id`, `cwd`, `tool_name`, `tool_input`, `tool_use_id`. A `deny` or `ask` is printed as `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"|"ask", "permissionDecisionReason": "..."}}`; Claude shows the reason to the model (deny) or to the person (ask).
- An `allow` prints nothing, so Claude Code's own permission rules and prompts still apply. `--explicit-allow` prints `"permissionDecision": "allow"`, which skips Claude Code's prompt: use it only if the policy is meant to replace those prompts.
- With `secrets = redact`, the call is sent back as `ask` with `updatedInput` holding the redacted arguments, so a person sees what will run.
- PostToolUse input adds `tool_response`. Flags are recorded; with `on_injection = warn` the hook adds `hookSpecificOutput.additionalContext` telling the model to treat the result as data. With `block` it prints a top-level `"decision": "block"` and a `reason`, and for MCP tools (`mcp__...`) also `hookSpecificOutput.updatedMCPToolOutput`, so the model gets `[result withheld by agentwall guardrails]` instead of the result. For built-in tools the reason goes next to the original output. The tool has already run either way.
- Secrets in a result (see [Secrets in results](#secrets-in-results)) are replaced with `hookSpecificOutput.updatedToolOutput`: a copy of `tool_response` with the same shape (for Bash `stdout`, `stderr`, `interrupted`, `isImage`; for Read the `file` object), in which each secret is `[redacted]`, plus an `additionalContext` naming the kinds. MCP tools also get `updatedMCPToolOutput`. Claude Code gives the model the copy, and the transcript keeps the copy too. Hook the tools that can show secrets, for example `"matcher": "Bash|Read|Grep|WebFetch|mcp__.*"`.
- Claude Code loads deferred tool schemas through `ToolSearch`; allow it in profiles whose `default` is not `allow`, or MCP tools cannot be loaded in headless runs.
- Output is ASCII JSON (`\u` escapes), so a Windows console code page cannot corrupt it.
- Errors fail closed: an unreadable policy, bad input or any internal error prints a deny with the error as the reason. `--fail-open` prints nothing instead (the call goes to Claude Code's normal checks). The exit code is 0 whenever JSON was printed.
- The rate and budget state is the `state` sqlite file, shared by the hook processes of all sessions (keyed by `session_id`).

### Codex and Gemini CLI

`hook codex` answers in the same shape for Codex's PreToolUse and PostToolUse hooks (`hooks.json` or `[hooks]` in `config.toml`; project hooks only run in a trusted project, and every non-managed hook needs its hash trusted with `/hooks`). Codex parses `permissionDecision: "ask"` but does not support it, so an `ask` is turned into a deny with "needs a person's confirmation" in the reason. PostToolUse uses `"decision": "block"` with a `reason`; Codex puts the reason in place of the tool result, so a result with secrets comes back as a block whose reason holds the redacted output (stdout, then stderr, at most 60,000 characters). Codex's `apply_patch` carries its paths in the patch (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`); those headers are checked like path arguments. On Windows Codex runs shell commands in Windows PowerShell, so the commands are cmdlets (`Get-Content ...`): list the cmdlets a profile may run in `commands`, and remember the shell analysis follows POSIX grammar.

For a one-off test without trusting anything persistently, hooks can be passed on the command line: `codex exec -c 'hooks.PreToolUse=[{matcher="*",hooks=[{type="command",command="python3 -m agentwall guardrails hook codex --policy P"}]}]' --dangerously-bypass-hook-trust ...` (only for hooks you wrote yourself).

```json
{"hooks": {"PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command",
  "command": "python3 -m agentwall guardrails hook codex --policy /etc/agentwall/guardrails.ini", "timeout": 30}]}]}}
```

`hook gemini` answers Gemini CLI's BeforeTool and AfterTool hooks (`settings.json` `hooks`): `{"decision": "deny", "reason": "..."}` for a refusal (an `ask` is a deny, no ask value is documented), nothing for an allow, `hookSpecificOutput.additionalContext` after a flagged result, and `{"decision": "deny"}` for `on_injection = block`. An AfterTool deny hides the result and sends the reason in its place, so a result with secrets comes back as a deny whose reason holds the redacted `llmContent`. Gemini's shell tool is `run_shell_command`, files are `read_file`, `write_file`, `replace`, fetches are `web_fetch` (URLs inside its `prompt` argument are checked).

```json
{"hooks": {"BeforeTool": [{"matcher": ".*", "hooks": [{"type": "command",
  "command": "python3 -m agentwall guardrails hook gemini --policy /etc/agentwall/guardrails.ini", "timeout": 30000}]}]}}
```

The Claude Code and Codex adapters were run against the CLIs themselves ([field-tests.md](field-tests.md)); the Gemini adapter follows the vendor's documentation and recorded input shapes only.

### Python API

```python
from agentwall import guardrails

g = guardrails.load("/etc/agentwall/guardrails.ini", profile="readonly-research", session="job-42")

d = g.check("files.read_file", {"path": "notes/plan.md"}, {"cwd": "/srv/work"})
if d.decision != "allow":
    raise PermissionError(d.message)

@g.guarded("files.read_file")
def read_file(path):
    ...                       # runs only when allowed; the result is scanned and recorded

@g.guarded("tickets.create", on_ask=lambda d: input(d.message + " [y/N] ") == "y")
def create_ticket(title, body):
    ...
```

`guardrails.check(tool, args, context)` does the same with the policy in `$AGENTWALL_GUARDRAILS_POLICY`. A guarded function raises `guardrails.GuardrailDenied` (a `PermissionError`, with the decision in `.decision`) when the call is denied, or when it needs confirmation and `on_ask` did not approve it. Arguments are bound to the parameter names, so the rules see `{"path": ...}`. `Decision` has `decision`, `rule`, `reasons`, `message`, `secrets` (kinds, redacted forms and digests only) and `updated_args` (redacted arguments when the profile redacts). The context keys are `profile`, `session`, `agent`, `cwd`, `project`, `server` and `call_id`.

## Audit log

One JSON line per event: `call` (every checked call, whatever the decision), `result`, `cancel`, `start`, `stop`, `oversized` and `tamper`.

| Field | Meaning |
|---|---|
| `v`, `seq`, `ts` | schema, record number (continues across rotations), UTC time |
| `prev` | SHA-256 of the previous record's line as written (64 zeros for the first) |
| `source`, `agent`, `profile`, `session`, `server`, `call_id` | who and where (`mcp-proxy`, `hook-claude`, `api` ...) |
| `tool`, `raw_tool`, `decision`, `rule`, `reasons`, `detail` | the decision and why |
| `args_digest` | HMAC-SHA256 (with the audit key) or SHA-256 of the full arguments |
| `args_bytes`, `args_preview` | size and a redacted preview: secrets replaced, the host redactor applied (passwords on command lines, bearer tokens, long opaque strings), cut to `preview_chars` |
| `secrets` | kind, redacted form and short digest of each secret found; never the value |
| `result_bytes`, `result_error`, `duration_ms`, `flags`, `result_preview` | for results; the preview only when flagged |
| `signature` | HMAC-SHA256 of the record (domain `agentwall-guardrails-audit`), with a key |

Integrity:

- **Edits, removals, reordering** break the chain at that record (`audit verify` names it).
- **Truncation** leaves a valid chain, so `FILE.head` holds the last `seq` and hash; verify reports a log that ends before the head. A writer that finds the head and the log disagree first appends a `tamper` record and emits `guardrail-tamper`.
- **Forgery** by whoever can write the log: without a key they can rebuild the whole chain and head, so the chain alone only catches careless edits. With `audit_key_file` every record and the head are signed; keep the key where the agent cannot read it (another user, mode 600) and verify with the same key. `--require-signed` treats unsigned records as problems even without a key.
- **Rotation** (`audit_max_bytes`, or `audit rotate`) renames the file to `.1` ... `.N`; the chain continues into the new file. Records rotated beyond `audit_backups` are gone; verify reports where the log starts. Ship the files off the machine (syslog, object storage with retention) if they must outlive the host.

Writers take an exclusive lock on `FILE.lock` (fcntl on POSIX, msvcrt on Windows), so concurrent hook processes do not interleave records.

```
agentwall guardrails audit verify --policy P          # exit 1 on any problem
agentwall guardrails audit show --policy P --decision deny,ask --since 24h
agentwall guardrails audit show --policy P --flagged --json
agentwall guardrails audit show --log /var/log/agentwall/guardrails-audit.jsonl --session 3f2a --tool 'github.*'
```

### Events and alerts

`guardrail-deny`, `guardrail-ask`, `guardrail-injection` and `guardrail-tamper` events (source `guardrails`, no client, score 0, the tool in `tool`, the audit `seq` in the evidence) go to `events_out`. `[alerts]` sends them through the respond notifier (ntfy, webhook, mail) for the kinds in `on`, with its rate limits; `audit verify` also emits `guardrail-tamper` when it finds a problem and `events_out` is set.

## CI: test and explain

`guardrails test` reads JSON lines cases and prints the ones that fail; exit 1 if any does:

```json
{"name": "no ssh keys", "tool": "Read", "args": {"file_path": "~/.ssh/id_ed25519"}, "expect": "deny", "rule": "path:sensitive"}
{"tool": "Bash", "args": {"command": "uptime"}, "repeat": 31, "session": "burst", "expect": "deny", "rule": "rate"}
```

Keys: `tool`, `args`, `expect` (a decision or a list of them), optional `rule` (a substring of a reason's rule), `profile`, `policy` (a policy file relative to the cases file, instead of `--policy`), `cwd` (relative to the cases file, which is the default), `server`, `session`, `repeat` (call it N times, for rate and budget cases). Cases of one policy share rate and budget state, in order. `explain` prints every reason for one call and exits 0 for allow, 1 otherwise.

## Sources

Hook formats were taken from the vendors' references, read on 2026-12-22:

- Claude Code hooks reference, <https://code.claude.com/docs/en/hooks>: input fields, `hookSpecificOutput.permissionDecision` (`allow`, `deny`, `ask`, `defer`), `permissionDecisionReason`, `updatedInput`, PostToolUse `decision`/`reason`/`additionalContext`, exit code 2, `mcp__<server>__<tool>` names. The JSON output section lists PostToolUse among the events with a top-level `decision` (`"block"`, with `reason`); `additionalContext`, `updatedToolOutput` and `updatedMCPToolOutput` go in `hookSpecificOutput`. `updatedToolOutput` "replaces the tool's output with the provided value before it is sent to Claude. The value must match the tool's output shape"; `decision: "block"` alone leaves the original output in front of Claude. Checked against Claude Code 2.1.354 on 2026-12-22 and, for redacted Bash and Read results, 2.1.355 on 2026-12-23: both are applied.
- Codex hooks, <https://learn.chatgpt.com/docs/hooks> (redirected from developers.openai.com/codex/hooks): same PreToolUse output shape, `ask` "parsed but not supported yet", `{"decision": "block", "reason"}` for PostToolUse (Codex replaces the tool result with the reason; read 2026-12-23 from a summary of the page, not yet checked against Codex itself), `mcp__server__tool` names, `hooks.json` and `[hooks]` in `config.toml`.
- Gemini CLI hooks reference, <https://geminicli.com/docs/hooks/reference.md>: BeforeTool/AfterTool input (`tool_name`, `tool_input`, `tool_response` with `llmContent`, `mcp_context`), `decision` `allow`/`deny` and `reason` (in AfterTool, deny hides the real output and "this text replaces the tool result sent back to the model"), `hookSpecificOutput.additionalContext`, exit code 2, `mcp_<server>_<tool>` names.
- MCP transports, <https://modelcontextprotocol.io/specification/2025-11-25/basic/transports>: newline-delimited stdio messages, streamable HTTP POST/GET/DELETE, JSON and SSE responses, `MCP-Session-Id`, `MCP-Protocol-Version`, Origin validation with 403.

## Secrets in results

What a tool returns can hold secrets the agent was never meant to see: an env file it printed, a config it read, a database dump, an MCP server echoing a token. With `result_secrets = redact` (the default) the hooks and both proxies replace them before the model reads the result. `flag` only records them.

Results get every detector the arguments get (keywatch provider keys, `[secrets]` in `signatures/guardrails.ini`), plus the `[result-secrets]` patterns, which are only applied to results:

| Pattern | Catches | Leaves alone |
|---|---|---|
| `assignment` | `KEY=value` and `KEY: value` lines (env files, YAML, systemd, `export`) whose name contains password, passwd, pwd, secret, token, api key, access key, account key, application key, private key, credentials, auth key or master key, when the value has a digit or a symbol | names ending in `_FILE`, `_PATH`, `_DIR`, `_URL`, `_USER`, `_ID` and the like; values that are `$VAR`, `$(...)`, `<...>`, `{...}`, paths, `***`, `[redacted]`; `secret = other_variable` |
| `assignment-quoted` | the same names with a quoted literal of 6 characters or more: `KEY = "..."`, `"password": "..."` | `"changeme"`, `"example"`, `"placeholder"` and quoted `$VAR` |
| `wp-config` | WordPress `define('DB_PASSWORD', ...)` and the eight keys and salts | `DB_USER`, `DB_NAME`, `DB_HOST` |

Only the value is replaced (the group named `v` in the pattern), so the model still sees which setting it was: `B2_ACCOUNT_KEY=[redacted]`. The assignment patterns are not applied to arguments, because under `secrets = deny` an agent writing a `.env` would be refused. The audit record of the result gets `result_redacted: true` and the kinds in `flags`. Its preview is redacted with the same patterns.

What it does not do:

- The tool has already run. Redacting the output does not undo a command that sent the secret somewhere. That is what the PreToolUse checks, `egress` and `deny_paths` are for.
- The model works from the redacted text. An edit that has to match a line holding a secret fails, and the agent has to be told the value or work around that line.
- A password that is not in a `KEY=value` or `KEY: value` line, has no digit or symbol, or is cut across lines is not recognised. Neither is a secret the program prints in its own format. Add patterns to `[result-secrets]` for your own formats.
- Telemetry the agent itself collects (Claude Code's OpenTelemetry spans) holds the original output, taken before the hook runs.

## Limits

- Bypassable from inside: see the [threat model](#threat-model). Separate users or containers are what make it hold.
- Shell analysis is best effort: no variable, alias, function or glob expansion, POSIX grammar only; scripts written and then run, or interpreter one-liners, are judged by their command line only.
- Paths are checked by name and by `realpath` at check time; hard links, bind mounts, a symlink swapped in after the check and paths built at run time are not seen. Windows paths are compared case-insensitively; device and UNC paths are not special-cased.
- URLs are checked by host name and literal address; DNS is not resolved (no rebinding check), and redirects followed by the fetch tool are not seen.
- Secret detection uses the keywatch provider key shapes, a short list of token formats and, for results, the `[result-secrets]` assignment patterns; a password typed in a sentence is not recognised. Writing a file that holds a key-shaped example is refused under `secrets = deny`. `redact` changes what runs and what is logged, not the conversation: a secret the person typed in the prompt has already reached the model.
- Injection scanning of results reuses mcp-audit's text patterns: a reworded instruction passes and some legitimate text is flagged. It flags; it does not make a result safe.
- The stdio proxy cannot ask a person (MCP elicitation is not used), so `ask` becomes deny or allow there. The HTTP proxy does not resume SSE streams by itself (`Last-Event-ID` is forwarded to the upstream) and does not inspect server-initiated requests.
- Rate and budget state for the hooks is a local sqlite file; it is per machine, not per fleet.
- The test suite uses Python fake servers and recorded hook inputs. The hooks were also run against Claude Code 2.1.354 and Codex 0.179.0, and the proxies against the reference filesystem and everything MCP servers ([field-tests.md](field-tests.md)); Gemini CLI was not. Interactive `ask` prompts were not exercised (headless runs only).
- The proxy does not scan the descriptions in `tools/list` responses; a poisoned description passes to the client. Audit them with `mcp-audit scan --tools` on an export.
