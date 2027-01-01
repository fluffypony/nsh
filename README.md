# nsh - The Natural Shell

*Your shell already saw you fail - now it can actually help*

**AI-powered shell assistant for `zsh`, `bash`, `fish`, and PowerShell.**

nsh lives in your terminal. It records command history, understands your project context, reads your scrollback, and turns natural-language requests into shell commands or direct answers - all without leaving your prompt.

```
? why did my last command fail
? set up a python virtualenv for this repo
? fix
```

nsh prefills commands at your prompt, so you can read each one before you run it. Unasked, it runs only read-only commands and the skills and MCP tools that you installed. Autorun mode and `!!` go further.

---

## How it works

nsh wraps your shell in a PTY, capturing scrollback and command history into a local SQLite database. When you ask a question with `?`, nsh builds context from your OS, shell, working directory, recent terminal output, project structure, git state, and conversation history, then streams a response from your configured LLM provider.

It responds by calling tools: `command` to prefill a shell command, `chat` for text answers, or any of its other built-in tools for investigation, file editing, web search, memory, and more. It can chain multiple tool calls in a single turn, investigating before acting.

```
you: ? install ripgrep
nsh: [searches history] -> [checks brew availability] -> [prefills command]
     $ brew install ripgrep
     Enter to run . Edit first . Ctrl-C to cancel
```

---

## Features

### Natural language interface

Three aliases, each a single character:

- **`? ...`** - standard query
- **`?? ...`** - reasoning/thinking mode (more reasoning effort, for models that have that setting)
- **`?! ...`** - private mode: nsh stores neither the question nor the answer. Your shell still writes the question to its own history file, and your next normal question sends what is on the screen to the provider

Append `!!` to a question to autorun the proposed command. Commands assessed as `elevated` (e.g., using `sudo`) will still require confirmation unless `execution.allow_unsafe_autorun = true`. Commands assessed as `dangerous` will always require you to confirm with `yes`.

In bash, put the marks in quotes (`'!!'`), because bash replaces a bare `!!` with your last command. In zsh, type them without quotes. Fish accepts both.

### Command prefill

nsh writes suggested commands to your shell's editing buffer. You see the command at your prompt, can edit it, then press Enter to run it - or Ctrl-C to cancel. In bash, the suggestion is also the newest entry in your history, so the up arrow brings it back.

Two alternative modes are available via configuration: `confirm` (approve/reject without editing) and `autorun` (execute immediately for safe commands). In `nsh chat` and in shells without the hooks, a command that you approve runs at once, in `sh`.

### Context awareness

Every query includes context assembled automatically:

- **Terminal scrollback** - recent output from your PTY session, including SSH sessions
- **Command history** - a record of previous commands, exit codes, durations, and AI summaries (obtained from the fast model by the daemon, in batches of up to three, with commands and output redacted). These are not obtained for incognito mode, ignored directories, or when memory is disabled.
- **Project detection** - recognizes Rust, Node.js, Python, Go, Ruby, Java, C/C++, Nix, Docker, and Make projects
- **Git state** - current branch, status, and recent commits
- **Cross-TTY context** - optionally includes activity from other open terminal sessions
- **File names** - up to 100 names from the current directory, with subdirectories and hidden files
- **Environment** - OS, hardware, disks, user and host name, time zone, locale, local IP addresses, package managers, and development tools

### Multi-step agent loop

nsh can chain multiple tool calls per query (50 by default, configurable). It investigates before acting - searching history, reading files, running safe commands, querying the web, and asking clarifying questions when needed - then executes and verifies results.

nsh can run commands as part of the process of answering a question, feeding the outputs back to the model to continue. These are marked as `pending`. `pending` commands will be run without confirmation if they are in `tools.run_command_allowlist` (by default, these are read-only commands). In `autorun` mode, `pending` commands assessed as `safe` will be run without confirmation. Otherwise, nsh will ask for confirmation, showing the command to be run. Outside `autorun` mode, `execution.confirm_intermediate_steps = true` can be used to always require confirmation.

### Coding agent

The `code` tool programs code tasks using a more powerful model in a sub-agent. This sub-agent can read and write your files (inside the current directory), has code search tools (grep and glob) and can run tools like builds and tests or linters to validate its changes. It can also run programs in the shell (build tools, interpreters, read-only git commands and other read-only commands), but build scripts or tests may modify any files that you can modify. It shares the same iteration limit as the main agent (50 by default). nsh will ask for permission for the task before running the sub-agent (except when using `!!` or in `autorun` mode). Then it will run without asking further questions (but won't run `elevated` commands, unless `execution.allow_unsafe_autorun = true`). If the model refuses to answer or the sub-agent exceeds its maximum number of iterations, nsh will show an error.

Use it for writing new code, refactoring, fixing bugs, running tests and fixing failures, debugging, or code reviews. The sub-agent gets the same project context as the main agent and the memories that match the task, but not core memory.

```
? add pagination to the /users API endpoint
nsh: [launches coding agent] -> [reads existing code] -> [writes changes]
     -> [runs tests] -> [fixes failing test] -> [done]
```

### Built-in tools

| Tool | What it does |
|---|---|
| `command` | Prefill a shell command for review |
| `chat` | Text response (status updates, explanations) |
| `done` | End the tool loop with a structured summary |
| `search_history` | FTS5 + regex search across all command history |
| `grep_file` | Regex search within files with context lines |
| `read_file` | Read file contents with line numbers |
| `list_directory` | List directory contents with metadata |
| `glob` | Find files by glob pattern |
| `web_search` | Search the web via Perplexity Sonar, or via Parallel without an API key |
| `github` | Fetch READMEs, file trees, or specific files from GitHub repos, at the branch or tag in the URL |
| `run_command` | Run a command in the background: allowlisted commands silently, others after a question |
| `ask_user` | Ask a clarifying question while keeping the loop active. In autorun mode and with `!!`, nsh uses the proposed answer if you don't answer within 30 seconds |
| `code` | Launch a coding sub-agent for multi-step file editing in the current directory |
| `write_file` | Create or overwrite files (with diff preview and trash backup) |
| `patch_file` | Surgical find-and-replace in files (with diff preview) |
| `man_page` | Retrieve man pages for commands |
| `manage_config` | Modify nsh settings (with confirmation) |
| `install_skill` | Create reusable custom tool templates or clone skill repos |
| `uninstall_skill` | Remove installed skills |
| `install_mcp_server` | Add or replace MCP tool servers in the configuration, after showing you the command and its environment |
| `skill_exists` | Check if a skill is already installed |
| `search_memory` | Search all memory tiers except core |
| `core_memory_append` | Append to core memory blocks |
| `core_memory_rewrite` | Rewrite core memory blocks |
| `store_memory` | Store entries in semantic, procedural, resource, or knowledge memory |
| `retrieve_secret` | Show you a secret from the knowledge vault in your terminal (the model does not see it) |

### Entity-aware history search

nsh extracts structured entities (hostnames, IPs) from commands and stores them in a searchable index:

```
you: ? what servers have I ssh'd into recently
nsh: Recent machine targets for `ssh` (most recent first):
     - [2026-02-11T17:49:15Z] 135.181.128.145 (via ssh)
     - [2026-02-11T17:47:15Z] ssh.phx.nearlyfreespeech.net (via ssh)
```

### Security

- **Secret redaction** - over 100 built-in patterns detect and redact API keys, tokens, private keys, JWTs, database URLs, and more before sending context to the LLM. Custom patterns can be added.
- **Command risk assessment** - every suggested command is classified as `safe`, `elevated`, or `dangerous`. Dangerous commands (recursive deletion of system paths, disk formatting, fork bombs, piping remote scripts to shell) always require explicit `yes` confirmation. Commands assessed as `elevated` (e.g., using `sudo`, using `rm`, killing processes, or referencing sensitive directories) will never be run without confirmation unless `execution.allow_unsafe_autorun = true`.
- **Sensitive directory blocking** - reads and writes to `~/.ssh`, `~/.gnupg`, `~/.gpg`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.docker`, `~/.password-store`, `~/.netrc`, `~/.pgpass`, `~/.vault-token`, and `~/.nsh` are blocked by default (nsh can read `~/.nsh/skills`). If `tools.sensitive_file_access = "ask"`, then accessing (reading or writing) files in sensitive directories requires confirmation. With `"ask"` or `"allow"`, autorun mode and `!!` also write all other files without a question.
- **Tool output sandboxing** - tool results are delimited by random boundary tokens and treated as untrusted data. Prompt injection attempts in tool output are filtered.
- **Protected settings** - the AI cannot modify security-critical settings such as API keys and allowlists (see [Protected settings](#protected-settings)).
- **Audit logging** - nsh records all tool calls and whether they were successful in `~/.nsh/audit.log`, including those made by the coding agent or by applications connecting via `nsh mcp-serve`. Tool call arguments are redacted and truncated; file contents and secret values are replaced with their size. Old records are removed as the log is rotated. Private queries are not recorded, apart from when accessing stored secrets.

### Persistent memory

nsh has a 6-tier memory system inspired by the MIRIX architecture. Before every query, it retrieves relevant long-term memories and injects them as structured XML into the system prompt.

The six tiers:

- **Core** - three fixed blocks (user facts, agent persona, environment). Always loaded into context.
- **Episodic** - timestamped events: commands, errors, sessions, and project changes. Deleted after `memory.expire_after_days`.
- **Semantic** - facts extracted from episodes via LLM reflection. Things like "user builds with cargo" or "production database is on port 5433."
- **Procedural** - step-by-step workflows, found by the words in their summary, steps, and keywords.
- **Resource** - digests of your configuration files and of documents that the model stores.
- **Knowledge Vault** - encrypted storage for secrets (AES-256-GCM). The LLM sees only the captions of stored secrets. A secret that you type into a question goes to your provider, with that question and with later ones in the same session.

Memory management is fully automated. nsh collects shell events, ignoring low-information events and storing simple events as they are (after redaction). Other events (such as failed commands) are summarized into facts using the fast model. If an identical command is run in the same directory with the same outcome within 30 seconds, it is treated as a single event. The fast model occasionally summarizes events into semantic facts. Entries are deleted after `memory.expire_after_days` days, except for core memory and secrets and facts and workflows that have been used by nsh at least 3 times.

On first run, the daemon will also obtain descriptions of your shell, Git and Cargo configuration from the fast model. For `.zshrc`, `.bashrc`, `.bash_profile` and `.profile`, only the names of aliases, variables, functions, sourced files and the like are sent (not their values). Secrets in `.gitconfig` and `.cargo/config.toml` are redacted before being sent.

```bash
nsh memory search "cargo build"             # search all tiers except core
nsh memory search --type semantic "build"   # search a specific tier
nsh memory stats                            # counts per tier
nsh memory core                             # view core memory blocks
nsh memory maintain                         # queue decay + reflection
nsh memory bootstrap                        # scan your shell, Git and Cargo config files
nsh memory clear                            # wipe all memories, without a question
nsh memory clear --type episodic            # wipe a specific tier
nsh memory export                           # export all memories as JSON
nsh memory decay                            # queue decay only
nsh memory reflect                          # queue reflection only
```

Memory can be paused by setting `memory.incognito = true` in the configuration (edit with `nsh config edit`) or disabled with `memory.enabled = false`. This takes effect immediately (without restarting) and pending memories are discarded. Command history will continue to be recorded.

You can keep certain directories out of memory (also out of background summaries) by configuring `memory.ignore_paths` (e.g. `ignore_paths = ["~/clients"]`). This takes effect immediately. You can also configure directories to ignore in `~/.nsh/memory_ignore` (one per line). However, this is only read at daemon startup, so run `nsh restart` after modifying it.

### Remote access and mobile companion

nsh supports P2P remote access using [iroh](https://iroh.computer), allowing you to connect to your shell sessions from a mobile device or another machine.

**Pairing (mobile).** Run `nsh remote pair` on your desktop. This generates a keypair (stored in `~/.nsh/remote_key`) and displays a QR code containing your endpoint ID and relay URL. Enter the endpoint ID in the mobile app. The desktop shows a connection request; confirm it, and the device is added to your allowed keys list. nsh will restart its daemon; wait a few seconds then hit Connect in the app.

**Connecting from another computer.** You don't need a full nsh install on the client side. Download the binary and run `nsh remote connect <endpoint-id>`. It connects to your node, lists active sessions, and drops you into the terminal. Press Ctrl-] to detach.

The first time, the two machines have to be paired. After pairing the two machines (by running `nsh remote pair` on the host and `nsh remote connect <endpoint-id>` on the client and accepting the new machine on the host), the host will restart the daemon and disconnect. Wait a few seconds and run `connect` again.

**LAN discovery.** Running `nsh remote discover` will use mDNS to advertise this machine and its endpoint ID on the local network. It will wait for a device to connect, show you the device's ID and ask you whether to pair it. The mobile app and `nsh remote connect` do not support discovering machines, so you will still need to tell them the endpoint ID.

**Security model.** Connections are end-to-end encrypted over QUIC via iroh. Unknown peers are rejected at the QUIC layer before any protocol handling begins. Each connection is also verified against the allowed keys list at the handler level. `nsh remote revoke` will immediately disconnect a device and remove it from the list of authorized devices.

```bash
nsh remote pair              # show QR code for mobile pairing
nsh remote status            # endpoint ID, relay, connected peers, allowed keys
nsh remote revoke <id>       # remove a paired device (prefix match)
nsh remote discover          # advertise this machine via mDNS and pair one device
nsh remote connect <id>      # connect to a remote nsh instance
```

### Mobile app

The companion app (in `mobile/`) is built with Tauri 2, TypeScript, and xterm.js. It connects to your desktop's nsh daemon over iroh P2P.

What it does:

- **Session list** - see all active shell sessions with their shell type, TTY, PID, working directory, and git branch
- **Terminal access** - full terminal emulator (xterm.js with WebGL rendering). Keyboard input goes over a QUIC send stream; terminal output comes back on a receive stream. Resize events are forwarded to the shim.
- **Command history** - per-session history viewer showing each command's exit code, working directory, duration, and output preview
- **Notifications** - command completion, error alerts (non-zero exit), and input prompts (password/confirmation requests)

The app has four views: pairing (manual ID entry), sessions (list with inline history), terminal (full screen with back/reconnect), and history (scrollable command log).

### MCP integration

nsh works with MCP (Model Context Protocol) in both directions.

**As a client:** nsh can connect to external MCP servers to gain new tools. Both stdio (local process) and HTTP (remote endpoint) transports are supported. Tool filtering and renaming are available. If an MCP server fails to start, a message will be printed to stderr and nsh will continue (without the tools provided by that server). Any servers started will be stopped after the query is complete.

```toml
[mcp.servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/home/user/projects"]

[mcp.servers.remote_api]
transport = "http"
url = "https://mcp.example.com"
headers = { Authorization = "Bearer ..." }
```

Advanced HTTP config:

```toml
[mcp.servers.cloudflare]
transport = "http"
url = "https://mcp.cloudflare.com/jsonrpc"
bearer_token = "$CF_API_TOKEN"     # expands from env
timeout_seconds = 30
disable_tools = ["legacy_", "danger_"]  # tool filtering

[mcp.servers.cloudflare.headers]
X-Client = "nsh"

[mcp.servers.cloudflare.rename_tools]
inject_data = "cf_inject_data"
```

**As a server:** `nsh mcp-serve` runs nsh as a JSON-RPC 2.0 MCP server over stdio, exposing a restricted subset of tools to external clients like Claude Desktop, Cursor, VS Code Copilot, or Windsurf. The exposed tools are: `search_history`, `search_memory`, `read_file`, `grep_file`, `list_directory`, `glob`, `man_page`, `skill_exists`, and `run_command`. Results will be redacted according to the `[redaction]` configuration before being sent. The MCP server will not ask for confirmations, so `run_command` will only run commands in the allowlist. If the `config.toml` cannot be read, the server will not be started.

### Custom skills

Skills are reusable tools exposed to the model. nsh supports two flavors:

**Command-template skills** run a shell command with parameter substitution:

```toml
# ~/.nsh/skills/deploy.toml
name = "deploy"
description = "Deploy to production"
command = "kubectl apply -f deploy/{environment}.yaml"
timeout_seconds = 60

[parameters.environment]
type = "string"
description = "Target environment (staging, production)"
```

**Code-based skills** run an inline script with a runtime. Parameters arrive as JSON via stdin and the `NSH_SKILL_PARAMS_JSON` environment variable:

```toml
# ~/.nsh/skills/humanize.toml
name = "humanize"
description = "Format paths or listings more readably"
runtime = "python3"
script = '''
import os, sys, json
params = json.loads(sys.stdin.read() or os.environ.get("NSH_SKILL_PARAMS_JSON","{}"))
text = params.get("text", "")
print(text.replace("/", " -> "))
'''
timeout_seconds = 15

[parameters.text]
type = "string"
description = "Text to humanize"
```

Skills appear as tools in the LLM's toolkit and can be invoked naturally:

```
you: ? deploy to staging
nsh: [calls skill_deploy with environment=staging]
```

Notes:
- Project-local skills live in `./.nsh/skills/` and require a one-time approval per run. nsh will show the command to be run for such a skill, or the runtime and first 40 lines of a script, and ask for confirmation.
- Skills in `~/.nsh/skills/` and the tools of your MCP servers run without a question, whatever they do.
- A skill runs only under its exact name and with all of its parameters.
- Skills (and any processes they start) will be stopped after `timeout_seconds` (default: 30). This timeout starts running after confirmation.
- Either `command` or both `runtime`+`script` must be present.
- Parameters are validated for safe characters in command-template mode.
- Markdown-based skills (`SKILL.md`, `skill.md`, or `README.md` in subdirectories) are also supported.
- Skills from other AI ecosystems (Claude Code, LangChain, OpenAI Agents, Cursor) work too - clone the repo and nsh reads the skill documents directly.

Installing from a git repo (via the AI tool or manually):

```bash
# Ask the AI to install it:
? install this skill: https://github.com/owner/skill-repo.git

# Or clone manually:
git clone https://github.com/owner/skill-repo.git ~/.nsh/skills/skill-repo
```

Repos are cloned into `~/.nsh/skills/<name>/` and auto-discovered if they contain `skill.toml`, `nsh.toml`, `SKILL.md`, or `README.md` at the repo root.

While the daemon runs, it updates each cloned repo once an hour with `git pull --ff-only`, and a changed skill runs without a new question. To stop the updates of a skill, delete the `.git` folder inside it.

### Multiple LLM providers

nsh works with any OpenAI-compatible API. Built-in provider support:

- **OpenRouter** (default) - access to hundreds of models
- **Anthropic** - Claude models with prompt caching
- **OpenAI** - GPT models
- **Google Gemini** - Gemini models
- **Ollama** - local models

Model chains with automatic fallback on rate limits or errors:

```toml
[models]
main = ["google/gemini-3-flash-preview", "anthropic/claude-sonnet-4.6"]
fast = ["google/gemini-3.5-flash-lite", "anthropic/claude-haiku-4.5"]
```

`[provider].model` leads the `main` chain unless `[models].main` is set too. The wizard sets both.

### CLIProxyAPI sidecar

nsh can route queries through subscription-based providers (Copilot, Kiro, Claude, Codex, and others) via a local OpenAI-compatible sidecar proxy. The sidecar will be started by the daemon on a random port, both on daemon startup and before a query if required, unless `auto_start = false` is set in the `[cliproxyapi]` section of the configuration.

The sidecar can no longer be downloaded as the upstream project (`router-for-me/CLIProxyAPIPlus`) is no longer available on GitHub. If it is already installed in `~/.nsh/bin/`, it will continue to be usable; for new installations, an API key is required.

```bash
nsh cli-proxy ensure        # start the sidecar if not running
nsh cli-proxy status        # running state, port, version, pid
nsh cli-proxy restart       # restart the sidecar
nsh cli-proxy check-updates # trigger an immediate update check
```

### Additional features

- **Interactive chat mode** - `nsh chat` for a REPL-style conversation, with a line editor and the up arrow for earlier questions
- **Auto-configure wizard** - nsh can detect API keys and configure itself to use one of them with `nsh autoconfigure`. The provider and execution mode can be selected with `nsh autoconfigure --interactive`; if the sidecar is available, this can also authenticate with a subscription. The wizard will detect API keys from your environment, shell startup files (such as `~/.zshrc`), provider key files, the macOS Keychain and password managers (1Password (`op`) and `pass`). It will preserve your existing configuration (except for model names, if switching provider) and store the previous file as `config.toml.bak`. If you select a key from a password manager, it will be stored in plain text in `config.toml`. If you prefer, you can manually configure `api_key_cmd`.
- **Shell history import** - automatically imports existing bash, zsh, and fish history on first run
- **Cost tracking** - token usage by model and cost (where reported by the provider, e.g., OpenRouter) can be viewed with `nsh cost`. It leaves out the requests that the `web_search` and `github` tools make, and those for memory and command summaries
- **JSON output mode** - `nsh query --json` will emit a stream of JSON events on stdout, one per line, terminated by a `done` event. If an error occurs, an `error` event will be emitted and the exit code will be 1. In this mode nsh never asks a question or writes to your prompt
- **Piped text** - `make 2>&1 | nsh query why did this fail` sends the text with the question (of a text over 32,000 characters, the first 8,000 and last 24,000). Scripts that pipe nothing should add `< /dev/null`, because nsh waits for the end of stdin
- **Conversation export** - `nsh export` in markdown or JSON format
- **Self-update** - `nsh update` downloads and verifies new releases via DNS TXT records and SHA256
- **Shell completions** - `nsh completions zsh|bash|fish` generates completion scripts
- **Project-local config** - `.nsh.toml` or `.nsh/config.toml` for per-project overrides (restricted to `context` and `display` sections). Project configuration cannot be used to modify what data is recorded or its retention
- **Custom instructions** - per-project via `.nsh/instructions.md` (and many other conventions like `CLAUDE.md`, `AGENTS.md`, etc.), or globally via `context.custom_instructions` in config.toml
- **Hot-reloading config** - changes to `config.toml` take effect on the next query. If `[remote] enabled` is modified manually, `nsh restart` should be run. The scrollback limits apply to new terminals. If the file has a mistake, nsh names the line and stops until you correct it
- **Session labels** - `nsh session label "my project work"` to tag sessions
- **Redact next** - `nsh redact-next` keeps the output of the next command out of nsh. The command itself is still recorded

---

## Requirements

- **Rust 1.89+** (edition 2024) - for building from source
- **macOS, Linux, or FreeBSD 14+ (x64)**, or Windows through WSL
- **zsh, bash, fish, or PowerShell**
- At least one LLM provider API key (OpenRouter is the default), or a local Ollama server
- **glibc 2.17 or later** (2.27 on RISC-V) for the prebuilt Linux programs

---

## Installation

### Option 1: Installer (macOS, Linux, FreeBSD, WSL)

```bash
curl -fsSL https://nsh.tools/install.sh | bash
```

Installation involves downloading a prebuilt version. If no build is available for your platform, the installer offers to compile from source, and installs Rust for that if you don't have it.

nsh cannot currently be installed natively on Windows (including MSYS and Git Bash). Use WSL (`wsl --install`) and install within that.

### Option 2: Build from source

```bash
git clone https://github.com/fluffypony/nsh.git
cd nsh
# Installs both binaries: nsh (shim) and nsh-core
cargo install --path . --locked
```

### Option 3: Local release binary

```bash
cargo build --release
# Binaries at target/release/: nsh (shim), nsh-core (core)
```

### Shim/core split

nsh ships as two binaries:

- `nsh` -- the stable shim. It handles `nsh wrap` directly so your long-lived terminal session uses frozen, stable PTY code. For all other commands, it resolves and `exec`s the latest `nsh-core` at `~/.nsh/bin/nsh-core`.
- `nsh-core` -- the full implementation. This is what updates frequently.

The installer puts the shim in your cargo bin directory and the core at `~/.nsh/bin/nsh-core`, overwriting any existing versions. `nsh update` only updates the core. You don't need to restart existing terminals after updating, as the next time you run `nsh` it will use the new core.

The release archives on GitHub contain the same files, but named `nsh` (for the core) and `nsh-shim` (for the shim). If manually installing from an archive, copy `nsh-shim` to a directory on your `PATH` as `nsh` and copy `nsh` to `~/.nsh/bin/nsh-core`. The archive's `nsh` also works if you put it on your `PATH` on its own, but `nsh update` then has no effect.

When the daemon is restarted, this is done gracefully: `nsh` sends SIGHUP to the daemon, which immediately makes space for the new daemon, waits for any outstanding requests to complete (for up to 10 seconds), stores any pending memories, then restarts using the latest version of the core.

---

## Quick start

### 1. Configure a provider

Run the auto-configure wizard:

```bash
nsh autoconfigure --interactive
```

Or create `~/.nsh/config.toml` manually:

```toml
[provider]
default = "openrouter"
model = "google/gemini-3-flash-preview"

[provider.openrouter]
api_key = "sk-or-v1-..."
# or: api_key_cmd = "op read 'op://Vault/OpenRouter/credential'"
```

Or use [Requesty](https://requesty.ai) as your provider:

```toml
[provider]
default = "requesty"
model = "openai/gpt-4o-mini"

[provider.requesty]
api_key = "rqsty-sk-..."
# or: api_key_cmd = "op read 'op://Vault/Requesty/credential'"
```

Or use [MartLLM](https://martllm.com) as your provider (model ids: `https://api.martllm.com/v1/models`):

```toml
[provider]
default = "martllm"
model = "google/gemini-3-flash-preview"

[provider.martllm]
api_key = "ull_..."
# or: api_key_cmd = "op read 'op://Vault/MartLLM/credential'"
```

Or use [Atlas Cloud](https://www.atlascloud.ai/?utm_source=github&utm_medium=link&utm_campaign=nsh) as your provider (model ids: `https://api.atlascloud.ai/v1/models`, API keys at [console.atlascloud.ai](https://console.atlascloud.ai/api-keys?utm_source=github&utm_medium=link&utm_campaign=nsh)):

```toml
[provider]
default = "atlascloud"
model = "deepseek-ai/deepseek-v4.1-flash"

[provider.atlascloud]
api_key = "..."
# or: api_key_cmd = "op read 'op://Vault/AtlasCloud/credential'"
```

Atlas Cloud model ids carry a vendor prefix, so set `model` (and `fallback_model` if you use one) to ids from that list.

Or use [Opper](https://opper.ai) as your provider:

```toml
[provider]
default = "opper"
model = "gemini-3-flash-preview"
fallback_model = "claude-sonnet-4-6"

[provider.opper]
api_key = "..."
# or: api_key_cmd = "op read 'op://Vault/Opper/credential'"

[models]
main = ["gemini-3-flash-preview", "gemini-3.1-flash-lite", "claude-sonnet-4-6"]
fast = ["gemini-3.1-flash-lite", "claude-haiku-4-5"]
coding = ["claude-opus-4-6", "claude-sonnet-4-6"]
```

Opper model names have no vendor prefix, so this sets `fallback_model` and `[models]` to Opper's names for nsh's default models.

Environment variable fallback is supported: `OPENROUTER_API_KEY`, `REQUESTY_API_KEY`, `MARTLLM_API_KEY`, `OPPER_API_KEY`, `ATLASCLOUD_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`.

### 2. Enable shell integration

Add to your shell rc file:

```bash
# ~/.zshrc
eval "$(nsh init zsh)"

# ~/.bashrc
eval "$(nsh init bash)"

# fish: ~/.config/fish/conf.d/nsh.fish
nsh init fish | source

# PowerShell profile ($PROFILE)
Invoke-Expression ((nsh init powershell) | Out-String)
```

`nsh init` handles everything: PTY wrapping for scrollback capture, shell hooks, session management, and the `?`/`??`/`?!` aliases. The PTY wrapper lives in the stable `nsh` shim, so it never needs to be restarted for updates.

In PowerShell, put the line at the end of your profile, because a tool that sets its own prompt after nsh switches nsh off. PowerShell has no output capture, failure hints, or `? ignore` yet.

### 3. Use it

```bash
? why did my last command fail
?? set up a python virtualenv for this repo
?! what is the safest way to clean docker images
? install ripgrep
? fix         # after a failed command
? ignore      # suppress hint for the last exit code (not in PowerShell)
```

---

## Query modes

| Alias | Mode | Description |
|---|---|---|
| `? ...` | Normal | Standard query |
| `?? ...` | Reasoning | High reasoning effort, for models that have that setting (`--think`) |
| `?! ...` | Private | nsh stores neither the question nor the answer (`--private`) |
| `? ignore [code]` | Suppress | Disable failure hints for an exit code (zsh, bash, and fish) |

---

## CLI reference

### User commands

| Command | What it does |
|---|---|
| `nsh init <shell>` | Print shell integration script |
| `nsh wrap [--shell <path or name>]` | Run a shell inside the PTY wrapper and exit with its exit code (128 + signal number if a signal ended it) |
| `nsh query [--think] [--private] [--json] <words...>` | Ask the assistant (exit code 1 if there is no answer) |
| `nsh chat` | Interactive REPL chat mode |
| `nsh history search <query> [--limit N]` | Full-text search command history |
| `nsh status` | Show runtime state, sidecar status, and last update check |
| `nsh doctor [capture] [--no-prune] [--no-vacuum] [--prune-days D]` | Check and repair the database, delete history older than `retention_days`, and report (exit code 1 if a check fails). `capture` checks output capture instead |
| `nsh config [path\|show\|edit]` | View or edit configuration |
| `nsh reset` | Delete the conversation of this session |
| `nsh cost [today\|week\|month\|all]` | Tokens and reported cost by model for the last 24 hours, 7 days or 30 days, or for all time |
| `nsh export [--format markdown\|json] [--session ID]` | Export conversation history |
| `nsh provider list-local` | List local Ollama models |
| `nsh autoconfigure [--interactive]` | Find API keys for OpenRouter, Anthropic, OpenAI, or Gemini and configure nsh |
| `nsh update` | Download and verify latest release |
| `nsh redact-next` | Keep the output of the next command out of nsh |
| `nsh completions <shell>` | Generate shell completion script |
| `nsh restart` | Restart the nsh daemon |

### Memory commands

| Command | What it does |
|---|---|
| `nsh memory search <query> [--type T] [--limit N]` | Search all memory tiers except core |
| `nsh memory stats` | Show counts per tier |
| `nsh memory core` | View core memory blocks |
| `nsh memory maintain` | Queue decay + reflection |
| `nsh memory bootstrap` | Scan your shell, Git and Cargo config files |
| `nsh memory decay` | Queue decay only |
| `nsh memory reflect` | Queue reflection only |
| `nsh memory clear [--type T]` | Clear memories (all or by type) without a question |
| `nsh memory export` | Export all memories as JSON |
| `nsh memory telemetry` | Show maintenance stats |

### Remote commands

| Command | What it does |
|---|---|
| `nsh remote pair` | Show QR code for mobile pairing |
| `nsh remote status` | Endpoint ID, relay, connected peers, allowed keys |
| `nsh remote revoke <id>` | Remove a paired device (prefix match) |
| `nsh remote discover` | Advertise this machine via mDNS and pair one device |
| `nsh remote connect <id>` | Connect to a remote nsh instance as a terminal client |

### Sidecar commands

| Command | What it does |
|---|---|
| `nsh cli-proxy ensure` | Start the sidecar if not running |
| `nsh cli-proxy status` | Running state, port, version, pid |
| `nsh cli-proxy restart` | Restart the sidecar |
| `nsh cli-proxy check-updates` | Trigger an immediate update check |

### Internal commands

| Command | What it does |
|---|---|
| `nsh record ...` | Command capture hook endpoint |
| `nsh session start\|end\|label ...` | Session lifecycle management |
| `nsh heartbeat --session ID` | Keep session alive |
| `nsh daemon-send ...` | Send request to daemon |
| `nsh daemon-read ...` | Read daemon capture/scrollback |
| `nsh mcp-serve` | Run as MCP server over stdio |

---

## Configuration

Main config: `~/.nsh/config.toml`

Project-local overrides: `.nsh.toml` or `.nsh/config.toml` (restricted to `context` and `display` sections). Project configuration cannot be used to modify what data is recorded or its retention.

### Default configuration reference

```toml
[provider]
default = "openrouter"
model = "google/gemini-3-flash-preview"
fallback_model = "anthropic/claude-sonnet-4.6"  # after a 429 or a server error, before the rest of the chain; not for anthropic and gemini
timeout_seconds = 120  # longest silence in a reply; total time for other requests

[provider.openrouter]
# api_key = "..."
# api_key_cmd = "..."
# base_url = "https://openrouter.ai/api/v1"

[provider.requesty]
# api_key = "rqsty-sk-..."
# api_key_cmd = "..."
# base_url = "https://router.requesty.ai/v1"

[provider.martllm]
# api_key = "ull_..."
# api_key_cmd = "..."
# base_url = "https://api.martllm.com/v1"

[provider.opper]
# api_key = "..."
# api_key_cmd = "..."
# base_url = "https://api.opper.ai/v3/compat"

[provider.atlascloud]
# api_key = "..."
# api_key_cmd = "..."
# base_url = "https://api.atlascloud.ai/v1"

[provider.anthropic]
# api_key = "..."

[provider.openai]
# api_key = "..."

[provider.ollama]
# base_url = "http://localhost:11434/v1"

[provider.gemini]
# api_key = "..."

[context]
scrollback_lines = 1000
scrollback_pages = 10
history_summaries = 20
history_limit = 20
other_tty_summaries = 5
max_other_ttys = 20
project_files_limit = 100
git_commits = 10
retention_days = 1095  # nsh doctor deletes commands and conversations older than this
max_output_storage_bytes = 65536
max_output_context_chars = 5000
scrollback_rate_limit_bps = 10485760
scrollback_pause_seconds = 2
include_other_tty = true
restore_last_cwd_per_tty = true  # only for a shell that starts in the home folder
# custom_instructions = "..."

[hints]
suppressed_exit_codes = [130, 137, 141, 143]

[models]
main = [
  "google/gemini-3-flash-preview",
  "google/gemini-3.5-flash-lite",
  "anthropic/claude-sonnet-4.6",
]
fast = [
  "google/gemini-3.5-flash-lite",
  "anthropic/claude-haiku-4.5",
]
coding = [
  "anthropic/claude-opus-4.6",
  "anthropic/claude-sonnet-4.6",
]

[tools]
run_command_allowlist = [
  "uname", "which", "wc", "file", "stat", "ls", "echo",
  "whoami", "hostname", "date", "env", "printenv", "id",
  "pwd", "cd", "true", "cat", "head", "tail", "grep", "sort",
  "uniq", "cut", "tr", "diff", "find", "du", "ps", "lsof", "jq",
  "basename", "dirname", "realpath", "readlink", "command -v",
  "launchctl list", "systemctl status", "brew services list",
  "docker ps", "docker images", "df", "free", "python3 --version", "node --version",
  "git status", "git branch", "git log", "git diff",
  "pip list", "cargo --version",
  "npm --version", "npm list -g --depth=0", "npm prefix -g",
  "npm config get prefix",
  "pipx --version", "pipx list",
  "pip3 --version", "pip3 list", "pip3 show",
  "brew --version", "brew list", "brew info", "brew --prefix",
  "brew outdated",
  "gem --version", "go version", "sw_vers", "type",
  "explorer.exe", "wslview", "clip.exe", "cmd.exe /c ver",
]
sensitive_file_access = "block"  # block | ask (before each read or write) | allow

[web_search]
provider = "openrouter"  # or "parallel": no API key, rate limited, ignores model
model = "perplexity/sonar"

[display]
chat_color = "\x1b[3;36m"  # an ANSI color sequence, not a color name
thinking_indicator = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

[redaction]
enabled = true
replacement = "[REDACTED]"
disable_builtin = false
patterns = []  # additional custom regex patterns in Rust syntax (built-in patterns are always active unless disable_builtin = true)

[db]
busy_timeout_ms = 5000

[execution]
mode = "prefill"  # prefill | confirm | autorun
allow_unsafe_autorun = false
max_tool_iterations = 50
confirm_intermediate_steps = false
tool_timeout_seconds = 60  # for run_command, at least 30; then nsh asks whether to wait longer
tool_timeout_extension_seconds = 60  # how much longer
max_query_duration_seconds = 300  # then nsh asks whether to go on (not in autorun mode, with !!, or with --json)
autorun_response_timeout_seconds = 30  # in autorun mode and with !!, nsh then uses the proposed answer

[memory]
enabled = true
# incognito = false  # pause memory recording
# ignore_paths = ["~/clients"]  # directories to keep out of memory
fade_after_days = 30
expire_after_days = 90  # not for core memory, secrets, or facts and workflows used 3 times or more

[remote]
# enabled = true
# allowed_keys = []  # paired device EndpointIds

[mcp]
# [mcp.servers.example]
# transport = "stdio"
# command = "npx"
# args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
# env = { EXAMPLE = "1" }
# timeout_seconds = 30

[debug]
# llm_io = true  # write all requests and replies to ~/.nsh/debug
```

### Protected settings

These cannot be modified by the AI via `manage_config`:

- `execution.allow_unsafe_autorun`
- `tools.sensitive_file_access`
- `tools.run_command_allowlist`
- `redaction.enabled` / `redaction.disable_builtin`
- `memory.enabled` / `memory.incognito` / `memory.ignore_paths`
- `remote.enabled` / `remote.allowed_keys`
- Any `api_key`, `api_key_cmd`, or `base_url` field

---

## Data and runtime files

All data is stored in `~/.nsh/`:

| File | What it is |
|---|---|
| `config.toml` | User configuration |
| `config.toml.bak` | The configuration before the last change by the wizard or the AI |
| `nsh.db` | SQLite database (sessions, commands, conversations, usage, memory) |
| `audit.log` | JSON-line audit log of tool calls (time, session, query, tool, arguments, outcome) |
| `skills/*.toml` | Custom skill definitions |
| `remote_key` | iroh P2P keypair for remote access |
| `vault.key` | AES-256-GCM key for the knowledge vault |
| `pending_<session>.json` | Atomic command prefill payload |
| `scrollback_<session>` | Scrollback capture buffer |
| `nshd.sock` | Unix socket of the daemon |
| `daemon_<session>.sock` | Unix socket of a wrapped terminal |
| `bin/nsh-core` | Latest core binary |
| `bin/cliproxyapi` | CLIProxyAPI sidecar binary |
| `update_pending` | Staged self-update metadata |

---

## Architecture

nsh runs as two processes plus an optional background daemon:

- **`nsh` (shim)** - the stable PTY wrapper binary. It handles `nsh wrap` (which persists for the terminal session lifetime) and forwards all other commands to `nsh-core`. This binary changes rarely so your terminal sessions don't need restarting after updates.

- **`nsh-core`** - the full implementation. Handles queries, tools, memory, configuration, and everything else. Updated frequently.

- **`nshd` (daemon)** - a background process that manages the SQLite database, memory processing, sidecar lifecycle, and the iroh P2P endpoint for remote access. It uses separate reader/writer threads for SQLite, a dedicated thread for LLM-driven memory operations, and Unix socket IPC with UID verification. The daemon will be started when the next command or query is run, and will terminate if inactive for 5 minutes, unless remote access is enabled.

---

## Development

```bash
cargo fmt -- --check                       # format check
cargo clippy --all-targets -- -D warnings  # lint
cargo test                                 # full test suite
cargo run --bin nsh -- status              # run shim
cargo run --bin nsh-core -- status         # run core directly
```

`cargo-make` tasks are defined in `Makefile.toml`:

```bash
cargo make test             # lint + test
cargo make quality          # format + lint + test + audit
cargo make quality-full     # + unsafe code audit (geiger)
cargo make release-host     # build release for current platform
cargo make release-matrix   # build for all supported targets
cargo make sync-site-install # copy install scripts -> ../nsh-site/
```

### Mobile app

The mobile app lives in `mobile/` and uses Tauri 2 with a vanilla TypeScript + xterm frontend.

#### Prerequisites

```bash
cargo install tauri-cli
cd mobile && npm install
```

iOS builds require Xcode and the iOS SDK. Android builds require the Android SDK and NDK.

#### Development (desktop window)

```bash
npm run tauri dev
```

#### iOS

```bash
npm run tauri ios init      # one-time setup
npm run tauri ios dev       # run on simulator
npm run tauri ios build     # release build
```

#### Android

```bash
npm run tauri android init  # one-time setup
npm run tauri android dev   # run on emulator
npm run tauri android build # release build
```

### Cross-compilation

```bash
scripts/release-builds.sh --host-only
scripts/release-builds.sh --targets x86_64-apple-darwin,aarch64-apple-darwin
scripts/release-builds.sh --backend zigbuild
```

Supported targets: macOS (x64/arm64), Linux (x64/arm64/i686/riscv64), and FreeBSD (x64).

### Release publishing

1. Sync the installer script to the website repo:

```bash
cargo make sync-site-install
# or: cargo make sync-site-install-watch
```

2. Set the new `version` in `Cargo.toml` and `proto/Cargo.toml`, run `cargo update --workspace` to update `Cargo.lock`, commit, then build release artifacts:

```bash
# Builds per-target archives containing both binaries:
#   - nsh         (core; the installer and nsh update use this one)
#   - nsh-shim    (shim; the installer puts it in place as nsh)
scripts/release-builds.sh
```

3. Create a GitHub release and upload `dist/*` artifacts. The tag has to start with `v`, and the installer needs the `.sha256` files:

```bash
gh release create v1.0.0 dist/nsh-*.tar.gz dist/nsh-*.tar.gz.sha256 \
  --title "nsh v1.0.0" --notes "nsh v1.0.0"
```

4. Publish updater DNS TXT records for `update.nsh.tools` from `dist/update-records.txt`:

```text
1.0.0:x86_64-unknown-linux-gnu:<sha256-of-core-binary>
1.0.0:aarch64-unknown-linux-gnu:<sha256-of-core-binary>
...
```

Use one TXT record per target line.

---

## Troubleshooting

```bash
nsh status                    # inspect session/provider/db state
nsh doctor                    # check the database, delete old history
nsh doctor capture            # verify whether per-command output capture is active
nsh config show               # verify config
RUST_LOG=debug nsh query ...  # debug logging
```

`nsh status` output includes sidecar and remote info when the daemon is running:

```
$ nsh status
nsh status:
  Core:       0.2.0+macos-aarch64.2ec23c2a1b0d
  Daemon:     v0.2.0 (build: 0.2.0+macos-aarch64.2ec23c2a1b0d)
  Session:    7YQ2GNRQ
  Shell:      /bin/zsh
  PTY active: yes
  Global daemon: running
  Sidecar:    not running
  Provider:   openrouter
  Model:      google/gemini-3-flash-preview
  Config:     /Users/alice/.nsh/config.toml (exists)
  DB path:    /Users/alice/.nsh/nsh.db
  DB size:    8.4 MB
  Remote:     disabled
  Hooks:      current
```

API key resolution order: `api_key` in config -> `api_key_cmd` -> environment variable.

---

## Contributing

Contributions are welcome. Please read the [Contributing Guide](CONTRIBUTING.md) before submitting issues or pull requests.

---

## License

BSD 3-Clause - see [LICENSE](LICENSE).
