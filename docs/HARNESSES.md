# Providers, models and harnesses

A **harness** is the coding agent StateEngine launches for a saved agent. Claude Code
and Codex are built in; Grapt (`grapt`; the legacy name `secode` is still accepted)
and agents that speak the Agent Client Protocol (ACP) are also supported.

## Providers and sign-in

Install **one** provider before `se init`, using its official instructions:

- [Codex CLI](https://developers.openai.com/codex/cli/) version 0.152.0 or newer: run
  `codex login`, finish browser sign-in, then check `codex login status`.
- [Claude Code](https://code.claude.com/docs/en/setup) version 2.1.287 or newer: run
  `claude auth login`, finish sign-in, then check `claude auth status`.

Continue only when the provider reports that you are signed in; an open sign-in page
is not a completed login. Run the provider and StateEngine as the same OS user on the
same machine. Provider access and billing belong to your provider account;
StateEngine does not supply one.

Choose the first agent's provider with `se init --provider claude` or
`se init --provider codex`, and add more with `se agent add NAME --provider ...`.

## Permission profiles and presets

A permission profile is the saved set of rules for what an agent may do. Choose the
headless permission preset during setup with `se init --preset locked|default|full`.
On a new home, `se init` without `--preset` selects `full`; running `se init` again
keeps the saved preset unless you pass `--preset`.

- `full` saves `[profiles.full]` with `bypass = true` and `network = true`: each
  harness's native full-access mode (Claude Code `bypassPermissions`, Codex
  `danger-full-access`, and every ACP permission request approved), with no approval
  prompts.
- `default` allows file edits and shell commands in each harness's native workspace
  mode, with network off unless the profile sets `network = true`. Codex runs inside
  its `workspace-write` sandbox, Claude Code uses its `auto` permission mode, and ACP
  agents have file edits checked against the project workspace (see below). Claude
  Code's `auto` mode and ACP shell commands are not confined to the workspace by the
  operating system. Requests outside the preset pause for Owner approval
  (`se approve` / `se deny`); a profile with `approval = "never"` refuses them instead.
- `locked` keeps agents read-only (read and search only; no edits or shell). A
  locked agent never receives your SSH agent (`SSH_AUTH_SOCK`).

`se init` adds each missing built-in preset profile to the state home's `config.toml`
as `[profiles.NAME]` (`[delegation].max_preset` caps delegated, agent-initiated, and
remote launches rather than local Owner setup):

<!-- BEGIN GENERATED: preset-profiles (do not edit between the markers) -->
| `se init --preset` | `sandbox` | `bypass` | `network` |
| --- | --- | --- | --- |
| `locked` | `read-only` | `false` | `false` |
| `default` | `workspace-write` | `false` | `false` |
| `full` | `workspace-write` | `true` | `true` |
<!-- END GENERATED: preset-profiles -->

A custom profile you write yourself with `preset = "full"` and without `bypass = true`
stays sandboxed: Claude Code uses `acceptEdits` with shell allowed, Codex keeps
`workspace-write`, and ACP agents have every request approved except web fetch while
`network = false`. Running `se init --preset full` explicitly upgrades a legacy
`[profiles.full]` that has `sandbox = "workspace-write"`, `bypass = false`,
`network = false`, `git_write = false`, and no `approval` to the built-in `full`
bypass-and-network profile shown above. `[profiles.default]` never combines with
`bypass`.

Every headless harness enforces the same preset: Claude Code runs with explicit
permission flags (`--setting-sources project,local`, keeping personal user plugins and
settings out, and disabling web tools unless `network = true`), Codex runs inside its
configured sandbox, and ACP protocol agents have each tool permission request answered
by the active preset. Profiles live as named `[profiles.NAME]` sections in the state
home's `config.toml`; for example, set `network = true` under `[profiles.default]` to
allow network access. Relaunch the agent to apply a change.

## Per-agent model settings

A saved agent can use its own Codex model provider without changing other agents or
shared provider defaults. Replace `AGENT`, `LOCAL_MODEL` and the example endpoint:

```sh
se agent add AGENT --provider codex --model LOCAL_MODEL --model-provider local --base-url http://127.0.0.1:8080/v1 --wire-api responses --reasoning-effort high --context-window 200000
```

Read or change a saved value with `se config get agent.AGENT.model_provider` or
`se config set agent.AGENT.reasoning_effort high`. The other supported keys are
`base_url`, `wire_api` and `context_window`. Use `null` to inherit the provider
default; clear `base_url` and `wire_api` before clearing their `model_provider`.
Changes apply on the next launch; they do not reconfigure a running session.
`se config set` checks caller authority by ancestry rather than requiring a TTY for
every key: a managed agent may tune its own `model`, `model_provider`,
`reasoning_effort`, and `context_window`; the Owner or the Owner's standalone lead
agent (outside any StateEngine-managed agent tree) may also set `can-create`,
`external`, `network`, and non-bypass `profile`; selecting a sandbox-bypass profile and
destructive `--yes` operations still require an interactive human terminal.

Endpoints must contain no credentials, query or fragment; authentication stays with
the provider's own setup. MCP agent creation uses the same keys inside
`provider_settings`. Claude Code validates its own `reasoning_effort` labels, including `xhigh`.
StateEngine accepts 1–64 UTF-8 bytes without control characters. ACP harnesses
that advertise a `thought_level` config option (such as Antigravity, Copilot, DeepSeek, Factory Droid, Grok, Hermes, and Oh My Pi) apply
`reasoning_effort` through ACP `session/set_config_option`; the Codex routing
and context fields are refused for other providers.

Profiles containing these overrides require a version of StateEngine that supports
them. Older readers refuse those profiles rather than drop settings.

## ACP protocol agents

An ACP agent is a separately installed assistant that speaks Agent Client Protocol
version 1 over standard input and output. Configure its executable and arguments in
your state home's `config.toml`; StateEngine does not run a shell to interpret those
arguments. StateEngine gives the agent its tools over authenticated HTTP MCP when the
agent advertises support, and otherwise attaches `se mcp --stdio`. Each launch attaches
that server under a fresh `stateengine_<hex>` name, and a permission request counts as
a StateEngine tool call only when every present identity signal agrees on that exact
server (with Antigravity's verified `<server>_<8hex>` suffix accepted only for
configured Antigravity `call_mcp_tool` dispatches), so a decoy `"stateengine"` MCP
server in the agent's own configuration, or a tool with a crafted
`mcp__stateengine__...` title, is never approved as one. Resuming also
requires loading saved sessions; agents without that capability can start fresh by
omitting `--resume`. Sign in and select a model using that agent's own setup.

The native agent owns its permissions and sandboxing. StateEngine does not add an
execution sandbox or network restriction to the protocol, so choose the agent's
native permission level explicitly. For headless ACP launches, StateEngine answers each
protocol permission request according to the saved preset (`locked`: reads and search
only; `default`: reads, in-workspace file edits/deletes/moves, and shell commands,
plus web fetch only when `network = true`; `full`: every request), selecting
`"allow once"` when permitted and never a persistent `"always allow"`. StateEngine's
own MCP tools are allowed under every preset. When a harness asks permission outside
the preset (under `default`: edits, deletes, or moves outside the project workspace,
and other tool kinds such as `other` and `switch_mode`), requests pause for
Owner approval via `se approve` / `se deny` under profiles with
`approval = "on-request"`. Harnesses that do not ask before editing and shell commands
are not OS-confined to the workspace. Only a named bypass profile with
`approval = "never"`, such as the `full` profile `se init` saves, approves every
permission request without preset filtering, and even then StateEngine still picks
only an `"allow once"` option and cancels any request that does not offer exactly one.
When an agent offers several `"allow once"` options, StateEngine never picks for you:
the request waits for the Owner, who names one with `se approve <approval> --option <id>`
(`se deny` takes `--option` too). An agent that supports forms may also ask you to fill one in.
No preset answers a form: it waits for the Owner, who runs
`se approve <approval> --form '{"FIELD": ANSWER}'` or `se deny <approval>`. Under a profile
that never asks, the form is declined. For Gemini CLI under `default` and `full`, StateEngine sets
`GEMINI_CLI_TRUST_WORKSPACE=true` for the Owner-registered project folder so Gemini
loads its StateEngine MCP server (this also permits repo-local `.gemini/settings.json`;
Gemini remains unavailable under `locked`). For Antigravity under `default`,
StateEngine passes `--cli_dir_name stateengine-default` and enforces
`mode = "default"` via ACP `session/set_mode` so personal CLI settings do not
bypass approval prompts; Antigravity remains unavailable under `locked` because
`agy` still loads repository/global hooks and plugins and permits silent `/tmp`
writes. For Grok under `default` and `full`, StateEngine passes
`--permission-mode default` with `agent --no-leader stdio` so personal
`~/.grok/config.toml` default permission modes (such as `bypassPermissions` or
`dontAsk`) are overridden and Grok stays out of a shared background leader
process while StateEngine's active preset decides each permission request
(Grok still honors explicit allow/deny rules and hooks in user and project
config; unmodified stock `[harnesses.grok]` entries saved by earlier versions
with `["--no-auto-update", "agent", "stdio"]` automatically receive these flags
at launch, while customized entries keep their own arguments).
When Grok advertises standard `grok.com` or `xai.api_key` authentication and an
interactive `grok login` session is absent or expired while `XAI_API_KEY` is
set in the forwarded environment, StateEngine automatically authenticates with
`xai.api_key` (API-key billing); OIDC single sign-on sessions (`GROK_OIDC_ISSUER`)
stay on `grok login` rather than switching to API-key billing. Grok remains unavailable under `locked`
because its built-in allowlist auto-runs `mkdir`, `touch`, and `web_search`
and loads user/project configuration and hooks. For Hermes under `default` and
`full`, StateEngine enforces `mode = "default"` (`edit_approval_policy = "ask"`)
via ACP `session/set_mode` so file writes and multi-file patches ask permission
(unmodified stock `[harnesses.hermes]` entries saved by earlier versions with
`command = "hermes"`, `arguments = ["acp"]`, `model_environment = "HERMES_MODEL"`,
and an empty stock `default`/`full` permission table automatically enforce
`mode = "default"` and select models through ACP `session/set_model`); Hermes remains unavailable
under `locked` because ordinary non-dangerous shell commands and web search run
without prompting and Hermes loads user/project configuration, skills, and hooks.
For Oh My Pi (`omp`) under `default` and `full`, StateEngine launches
`omp acp --approval-mode always-ask` and enforces `mode = "default"` so write
and command tools ask ACP permission by default rather than running under Oh My Pi's
`yolo` default (unmodified legacy stock `[harnesses.omp]` entries saved by earlier
versions with `command = "omp"` or a resolved absolute `omp` / `omp.exe` path,
`arguments = ["acp"]`, empty `model_arguments`/`model_environment`, the stock
10-variable `environment` allowlist, and an empty stock `default`/`full`
permission table automatically upgrade to `--approval-mode always-ask` and
`mode = "default"` without altering their environment allowlist). Both user
(`~/.omp`) and project (`<repo>/.omp/config.yml`) `tools.approval` rules, as well
as project extensions and tools, can still auto-approve tools under `default` and
`full`. When any ACP harness returns `-32601` (Method not found) to
`session/set_model` and advertises a valid `model` select config option (including
Oh My Pi), StateEngine falls back to ACP `session/set_config_option` and verifies
readback. Oh My Pi remains unavailable under `locked` because
`--approval-mode always-ask` auto-allows read-tier tools, user or project
`tools.approval` rules override `--approval-mode`, and Oh My Pi loads user and
project extensions, skills, rules, and config.
For GitHub Copilot (`copilot`) under `default` and `full`, StateEngine launches
`copilot --no-auto-update --acp` with `COPILOT_AUTO_UPDATE=false` (disabling
automatic CLI and plugin updates), appends `--model {model}` when a model is saved,
enforces `mode = "https://agentclientprotocol.com/protocol/session-modes#agent"` via
ACP `session/set_mode`, and under every non-bypass profile enforces Copilot's
`allow_all` permission option to `"off"` (Manual) via ACP `session/set_config_option`
on both new and resumed sessions (refusing `autopilot` and failing closed if `allow_all`
is absent, ambiguous, or unconfirmed) so persisted Allow-All or Assisted states cannot
bypass StateEngine permission checks. Copilot titles a permission request with only
the tool's display name, so StateEngine verifies Copilot MCP permissions exclusively
against the earlier correlated `tool_call` update naming the per-launch server
(disabling generic `_meta`, title/label, and `call_mcp_tool` heuristics); neither a
decoy `"stateengine"` entry in `~/.copilot/mcp-config.json` nor a third-party tool with
crafted labels or metadata can spoof StateEngine's MCP permissions.
Saved repository/user allow rules (`~/.copilot/permissions-config.json`), user and
repository hooks, plugins, and built-in GitHub MCP servers still apply under `default`
and `full`, so GitHub Copilot remains unavailable under `locked`.
For Devin (`devin`) under `default` and `full`, StateEngine launches
`devin acp --process-model in-process` (keeping the local agent inside the
StateEngine-managed process tree with no detached background `devin daemon`),
appends `--model {model}` when a model is saved, passes
`_meta["cognition.ai/persistOnCreate"] = true` when advertised so idle sessions can be
resumed via `session/load`, and enforces `mode = "accept-edits"` (Devin's Code mode:
workspace edits without pausing, shell commands and outside-workspace writes routed
through ACP `session/request_permission`) via ACP `session/set_mode` on both new and
resumed sessions so a persisted `bypass` or `smart` mode cannot bypass StateEngine
permission checks. `DEVIN_PERMISSION_MODE` is intentionally excluded from the forwarded
environment allowlist. Sign in with `devin auth login` (or
`devin auth login --force-manual-token-flow` over SSH); unauthenticated sessions fail
with JSON-RPC `-32000` and surface that recovery command. Devin loads user/project
rules, skills, plugins, and MCP servers from `~/.config/devin/` and `~/.devin/` and
auto-approves workspace edits in `accept-edits`, so Devin remains unavailable under
`locked`.
For Cline (`cline`) under `default` and `full`, StateEngine launches
`cline --acp --auto-approve false` with `CLINE_NO_AUTO_UPDATE=1` (disabling background
auto-updates), enforces `mode = "act"` via ACP `session/set_mode`, sets a saved model
via ACP `session/set_model`, and under every non-bypass profile enforces Cline's
`auto_approve` boolean config option to `"false"` via ACP `session/set_config_option` on
both new and resumed sessions (failing closed if `auto_approve` is absent, ambiguous,
malformed, non-boolean, refused, or drifts to `true` at runtime) so sessions started with
`auto_approve = true` (such as `--yolo`) have Cline's ACP auto-approve flag reset to
`false` before work starts. User or project Cline settings, hooks, skills, plugins, and
`cline_mcp_settings.json` still apply under `default` and `full`. Upstream `cline --acp` (verified
at `3.0.77`) does not advertise `mcpCapabilities.http` and does not connect to ACP
`session/new` `mcpServers` entries (it reads MCP servers from `cline_mcp_settings.json`
/ `cline mcp add`). Cline remains unavailable under `locked` because `plan` mode still
enables shell (`Bash`), `WebFetch`, and `spawn_agent`, and Cline loads user/project
hooks, skills, plugins, and `cline_mcp_settings.json`.
For Factory Droid (`droid`) under `default` and `full`, StateEngine launches `droid acp` with `FACTORY_DROID_AUTO_UPDATE_ENABLED=false` (disabling automatic updates), enforces `mode = "normal"` via ACP `session/set_mode` on both new and resumed sessions (resetting Droid's `auto-medium` default and any `.factory/settings.json` autonomy override to Droid's documented `normal` mode; StateEngine controls only the ACP `session/request_permission` requests Droid actually sends), sets a saved model via ACP `session/set_model`, sets `reasoning_effort` via `session/set_config_option`, and attaches StateEngine's authenticated HTTP MCP server. When `FACTORY_API_KEY` is set in the forwarded environment and Droid returns an authentication-required error, StateEngine retries non-interactively via ACP `authenticate` (`factory-api-key`); otherwise sign in with `droid` in your own terminal. Under `default` and `full`, `normal` mode still auto-approves read operations and Factory Droid loads user and project `.factory/` hooks, skills, droids, MCP servers, `AGENTS.md`, and `REVIEW.md` unless you set `FACTORY_REQUIRE_FOLDER_TRUST=1` in the host environment or add `--require-folder-trust` to `[harnesses.droid].arguments`, so Factory Droid remains unavailable under `locked`.
For DeepSeek (`deepseek`, `@deepseek-ai/dsh`) under `default` and `full`, StateEngine launches `node <@deepseek-ai/dsh/lib/bin.js> --profile acp`, attaches StateEngine's authenticated HTTP MCP server, sets a saved model via ACP `session/set_config_option` (falling back after `dsh`'s `-32601` on `session/set_model`, using `dsh`'s grouped route values such as `["deepseek-official","deepseek-v4-flash"]`), and sets `reasoning_effort` via `session/set_config_option`. StateEngine controls only the ACP `session/request_permission` requests `dsh` sends (`dsh` reports tool calls with `kind = "other"`, so when `dsh` offers an `allow_once` option, non-MCP requests pause for Owner approval under `default` with `approval = "on-request"` and refuse in non-interactive mode, while `full` auto-allows them unless metadata conflicts or no `allow_once` option is offered). Missing-key prompt errors (`-32603`) surface the DeepSeek `DEEPSEEK_API_KEY` / `dsh web` recovery step. Upstream `dsh` advertises `session/resume` but not `loadSession`, so `--resume` refuses honestly and conversations start fresh. Because `dsh` loads its own filesystem, shell, web, subagent, and skill plugins, DeepSeek remains unavailable under `locked`.
For Amp (`amp`, `amp-acp` + `@ampcode/cli`, with `amp` installed on `PATH`), StateEngine offers `full` and named bypass profiles only (`se init --harness amp` on a fresh home defaults to `full`, or pass `--preset full`): both `locked` and `default` stay unavailable (fail closed, including on an existing home whose ACP profile is `default`). StateEngine launches `node <amp-acp/dist/index.js>`, forwards only `AMP_API_KEY`, `AMP_HOME`, and `AMP_ACP_STATE_DIR` (excluding executable/settings override variables such as `AMP_CLI_PATH` and `AMP_SETTINGS_FILE`), attaches StateEngine's authenticated HTTP MCP server, sets a saved model via ACP `session/set_config_option` (`amp-model`, falling back after `-32601` on `session/set_model`), sets `reasoning_effort` via `session/set_config_option` (`reasoning-effort`), and supports conversation resume via `session/load`. Under `full` and named bypass profiles (`bypass = true`), StateEngine enforces `execution-environment = "local"` on every new and resumed session (resetting persisted `orb` threads and rejecting conflicting `current_mode_update` or configured `orb` modes so work stays in the local workspace with StateEngine's MCP tools attached) while leaving Amp's `permission` setting unconstrained; under any custom non-bypass profile (`bypass = false`) mapped in `[harnesses.amp.permissions.<profile>]`, StateEngine enforces both `execution-environment = "local"` and `permission = "default"`. In both modes, StateEngine requires fresh confirmation on each switch, validates each required option's `mode` category and advertised choices, rejects conflicting `current_mode_update` signals during negotiation and runtime, and fails closed if any required option is absent, ambiguous, malformed, non-select, rejected, or drifts at runtime. Authentication failures surface at the first prompt with the Amp remedy (`amp login`, `amp-acp --setup`, or `AMP_API_KEY`) without an automatic `authenticate` retry. Upstream `amp-acp` never sends ACP `session/request_permission` prompts and delegates tool permissions to Amp's own rules (running tools, shell commands, and network access without prompts unless Amp permissions are configured), so StateEngine cannot enforce `locked`, `default`, or custom `network = false` profiles on Amp.
For Muse Code (`muse`) under `default` and `full`, StateEngine launches
`muse acp` with `MUSE_NO_AUTO_UPDATE=1` (suppressing detached background
launcher updates), appends `--model {model}` when a model is saved, and
enforces `mode = "promptUnmatched"` via ACP `session/set_mode` so unmatched
actions ask ACP permission rather than running under Muse's `onRequest` default.
Explicit user (`~/.config/muse/settings.json`) and project permission rules can
still auto-approve matching tools under `default` and `full`. Muse Code remains
unavailable under `locked` because `denyUnmatched` still honors user and project
permission rules, read tools and bundled skills remain active, and network
sandboxing depends on host sandbox setup.
For Pi (`pi`, `@earendil-works/pi-coding-agent`), StateEngine uses the native
`pi-rpc` driver (`pi --mode rpc --offline --no-approve`) instead of an external
ACP wrapper. On every launch StateEngine writes an ephemeral owner-only
extension (`pi-guard.mjs`) inside the session's protected launch directory and
passes `--no-extensions -e builtin:mcp -e <guard> --session-dir <state>/pi-sessions`.
The extension registers StateEngine's MCP server dynamically under a unique
per-launch name (`se_<tag>`, `exposure: "direct"`) without modifying
`~/.pi/agent/mcp.json` (so any user-defined `"stateengine"` entry in
`~/.pi/agent/mcp.json` cannot collide or bypass permissions) and routes tool
calls back to StateEngine's permission policy over Pi's RPC `confirm` channel:
under `default`, edits and writes inside the project workspace auto-approve while
paths outside the workspace pause for Owner approval (`se approve` / `se deny`)
or fail closed non-interactively; under `locked`, `--no-skills --no-prompt-templates`
are added, active tools are narrowed to `read`, `grep`, `find`, `ls` and
StateEngine MCP tools, and mutating or shell tool calls are refused
non-interactively (or paused for Owner approval when Owner approval is active). Resume
passes `--session <sessionId>` inside StateEngine's managed `pi-sessions`
directory and verifies the returned `get_messages` transcript against the latest
captured exchange before offering new input. A protocol mode or saved StateEngine
profile does not establish OS containment.

Agents that access files or terminals through their ACP client instead of directly can
use workspace-scoped callbacks from StateEngine:

- `fs/read_text_file`: reads UTF-8 text files inside the folder the conversation opened
  in. Every path component is opened without following a link, so links and `..` are
  refused even when they point back inside. One protocol message carries at most 1 MiB
  (larger reads are refused and name the `line` and `limit` to read in parts), and files
  over 4 MiB are not read.
- `fs/write_text_file`: bounded atomic full-file replacement inside that same workspace
  folder when the saved profile permits workspace writes (`workspace-write` or `bypass`).
  Read-only profiles refuse file writes as unavailable.
- `terminal/*` (`terminal/create`, `terminal/output`, `terminal/wait_for_exit`,
  `terminal/kill`, `terminal/release`): workspace-scoped terminal execution advertised
  and answered only when the saved profile sets both `bypass = true` and
  `approval = "never"`. All other profiles refuse terminal calls as unavailable.

These capabilities are derived strictly from the saved profile, never from a protocol
suggestion. They bound only what StateEngine's client callbacks do for the agent; they
are not a sandbox around the native agent.

After installing and configuring a protocol agent, add these sections to the
existing configuration. Replace `protocol-agent` with its native executable,
`YOUR_MODEL` with your configured model, and use the agent's documented protocol
arguments in `acp.arguments`:

```toml
[providers.acp]
command = "protocol-agent"
model = "YOUR_MODEL"
profile = "protocol-work"

[profiles.protocol-work]
bypass = true
network = true
approval = "never"

[acp]
arguments = ["--acp", "--model", "{model}"]
```

`{model}` expands only the saved model inside each argument. If you set `acp.mode`,
it must match the mode the agent reports before receiving work; omit it to use the
agent's announced default, including agents without modes. For a script, including
a package-manager script launcher on Windows, select its native interpreter as
`command` and put the script's absolute path first in `arguments`. StateEngine does
not execute `.cmd`, `.ps1` or shell shims as native images. If the provider needs
additional environment variables, list their names in `acp.environment`; keep
account credentials in the provider's own configuration.

```sh
se init --provider acp
se launch main --task "Read the README and explain what this project does." --detach
se agent show main
se history --agent main
se stop main
se launch main --resume --detach
```

Launch and status disclose that the native agent owns its policy. Status shows
current activity and any permission refusal; streamed text is explicitly provisional
until the completed turn appears in saved history. Resume loads the same conversation
and, before offering new input, checks that it ends with the latest captured exchange
(the last user message and every reply after it). Earlier messages, such as a banner
or a compaction summary, are not compared. A missing, changed, erased or oversized
latest exchange refuses resume instead of silently starting over. If capture was
disabled, omit `--resume` for a fresh conversation.

## Named harnesses

`se init --harness NAME` selects `claude`, `codex` or `grapt` without a
configuration edit. For an installed, signed-in harness from the table below, init
detects the installed executable and any package entrypoint, then saves the shared
protocol descriptor automatically. Missing or unreadable installations refuse
with their actual cause and a native setup link. Init does not install software or
sign in to a provider, and saving the descriptor does not establish a successful
launch: the normal launch still verifies native capabilities and readiness. Existing
named entries take precedence over catalogue names and keep their original command,
permission choices and environment names.

Each catalogue harness supports only the presets it can enforce. A `no` cell fails
closed: launching that harness under the preset refuses, and a helper that inherits
its parent's preset steps down to the next stricter preset the harness supports, or
refuses when there is none.

<!-- BEGIN GENERATED: harness-presets (do not edit between the markers) -->
| `--harness` | Harness | Driver | `locked` | `default` | `full` |
| --- | --- | --- | --- | --- | --- |
| `amp` | Amp | `acp-stdio` | no | no | yes |
| `antigravity` | Antigravity | `acp-stdio` | no | yes | yes |
| `auggie` | Auggie | `acp-stdio` | no | yes | yes |
| `cline` | Cline | `acp-stdio` | no | yes | yes |
| `copilot` | GitHub Copilot | `acp-stdio` | no | yes | yes |
| `cursor` | Cursor | `acp-stdio` | no | yes | yes |
| `deepseek` | DeepSeek | `acp-stdio` | no | yes | yes |
| `devin` | Devin | `acp-stdio` | no | yes | yes |
| `droid` | Factory Droid | `acp-stdio` | no | yes | yes |
| `gemini` | Gemini CLI | `acp-stdio` | no | yes | yes |
| `goose` | Goose | `acp-stdio` | no | yes | yes |
| `grok` | Grok | `acp-stdio` | no | yes | yes |
| `hermes` | Hermes | `acp-stdio` | no | yes | yes |
| `kimi` | Kimi Code CLI | `acp-stdio` | no | yes | yes |
| `muse` | Muse Code | `acp-stdio` | no | yes | yes |
| `omp` | Oh My Pi | `acp-stdio` | no | yes | yes |
| `opencode` | OpenCode | `acp-stdio` | yes | yes | yes |
| `pi` | Pi | `pi-rpc` | yes | yes | yes |
| `qwen-code` | Qwen Code | `acp-stdio` | no | yes | yes |
<!-- END GENERATED: harness-presets -->

A catalogue descriptor's `environment` lists only that agent's own documented variable
names: the provider keys and settings it reads, such as `ANTHROPIC_API_KEY` or
`OPENROUTER_API_KEY` for `opencode`, `goose` and `hermes`, `GOOGLE_API_KEY` or
`GEMINI_API_KEY` for `opencode` and `gemini`, and for `kimi` both the current
`KIMI_MODEL_API_KEY`, `KIMI_MODEL_BASE_URL` and `KIMI_CODE_HOME` and the older
`KIMI_API_KEY`, `KIMI_BASE_URL`, `KIMI_MODEL_NAME` and `KIMI_SHARE_DIR`. `cline` lists `CLINE_DIR`, `CLINE_DATA_DIR`, `CLINE_API_KEY`, `CLINE_PROVIDER`,
`CLINE_MODEL`, and `CLINE_API_BASE_URL` (excluding `CLINE_BIN_PATH`,
`CLINE_TOOL_APPROVAL_MODE`, and `CLINE_TRUST_WORKSPACE`). Likewise `antigravity`
lists `GEMINI_API_KEY` and its Google Cloud project settings, `copilot` lists
`COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`, `COPILOT_HOME`, `COPILOT_GH_HOST`,
`GH_HOST`, `COPILOT_MODEL`, `COPILOT_OFFLINE`, and Copilot's BYOK provider variables
(`COPILOT_PROVIDERS_CONFIG` and `COPILOT_PROVIDER_*`), `devin` lists
`DEVIN_MODEL`, `DEVIN_REFUSAL_FALLBACK`, `DEVIN_SESSIONS_DIR`, `DEVIN_SESSION_STORE`, and
`WINDSURF_API_KEY`, `droid` lists `FACTORY_API_KEY`, `FACTORY_API_BASE_URL`, `FACTORY_APP_BASE_URL`, `FACTORY_HOME_OVERRIDE`, `FACTORY_SESSIONS_HOME`, and `FACTORY_REQUIRE_FOLDER_TRUST`, `cursor` lists
`CURSOR_API_KEY` and `CURSOR_AUTH_TOKEN`, `grok` lists `XAI_API_KEY`, its
`GROK_HOME` directory and its `GROK_CLI_CHAT_PROXY_BASE_URL` proxy override,
`muse` lists `META_API_KEY`, `MUSE_AUTH_PATH`, `MUSE_CHANNEL`, and
`MUSE_INSTALL_DIR`, `pi` and `omp` list their provider keys and `PI_CODING_AGENT_DIR`, and
`deepseek` lists `DEEPSEEK_API_KEY`, `DEEPSEEK_BASE_URL`, `DSH_HOME`, `DSH_AGENTS_HOME`, and `DSH_TELEMETRY_DISABLED`. The `cursor` preset launches
`cursor-agent`, because the shorter `agent` command can also belong to Grok. On
Windows, `se init --harness copilot` resolves either a standalone `copilot.exe`
install or an npm global `@github/copilot` install (`@github/copilot-win32-<arch>/copilot.exe`),
`se init --harness cline` resolves either a standalone `cline.exe` or an npm global
`cline` install (`@cline/cli-windows-<arch>/bin/cline.exe`, falling back to `node` +
`cline/bin/cline`),
`se init --harness droid` resolves either a standalone `droid.exe` or an npm global `droid` / `@factory/cli` install (`@factory/cli-win32-<arch>/bin/droid.exe`),
`se init --harness muse` saves the installed `muse.cmd` launcher path
and resolves `.muse-version` to the active `muse-bin-<version>.exe` image on
each launch so Muse self-updates keep working, and `omp` expects its default
prebuilt executable rather than the Bun package install. The `deepseek` agent offers `session/resume` but not `session/load`, and
`--resume` needs `session/load`, so `deepseek` conversations always start fresh.
StateEngine saves the names,
never values, and you can add or remove names there; an entry saved by an earlier init
keeps its names until you edit it. Every protocol agent also inherits the proxy and TLS
trust variables (`HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and
related), including through the background runtime.

Run `se harness list` (or `--json`) to see built-in providers, configured harnesses,
and catalogue presets with executable detection status. You can also add an agent with
any catalogue preset directly via `se agent add helper --harness gemini` without
re-running `se init`.

With `--json`, each entry also describes how the harness is launched: its `driver`,
`model_arguments` or `model_environment`, and what each permission profile adds.
Environment variables are listed by name (`environment_keys`), never with a value.
`host_supported` says whether this machine's StateEngine can launch the harness at all,
installed or not; when it is `false`, `unsupported_reason` says why and what to use
instead. Headless Grapt, for example, is not supported on Windows. An owner client can
read the same list over local IPC; see [IPC.md](IPC.md#owner-queries-ipcowner_queries).

For any other installed protocol agent, register it live from your own terminal
without stopping the runtime or editing `config.toml` by hand:

```sh
se harness add my-agent --command protocol-agent --arg=--acp --env OPENAI_API_KEY
se agent add helper --harness my-agent
```

`se harness add` appends `[harnesses.my-agent]` to `config.toml`, keeping the existing
contents, maps the `[providers.acp].profile` launch profile to the agent's native
default, and reloads a running host in place without interrupting active agents.
Registration also works before `se init`. `--env` lists variable names only; values
stay in your environment. The command must already be installed, built-in provider
names are refused, and an existing entry is never replaced.

To write the entry yourself, or to give several installed protocol agents the same
adapter, add a named entry to `config.toml` with an explicit mapping for every launch
profile it uses. This example maps `protocol-work` to the agent's announced native
mode; replace the command and arguments with the installed agent's documented values:

```toml
[harnesses.my-agent]
driver = "acp-stdio"
command = "protocol-agent"
arguments = ["--acp", "--model", "{model}"]
environment = []

[harnesses.my-agent.permissions.protocol-work]
arguments = []      # extra native arguments for this profile, if any
mode = ""           # native mode the agent must report; "" keeps its announced default
```

Use `se init --harness my-agent` or `se agent add helper --harness my-agent`.
Selecting a harness implies the ACP provider; a conflicting explicit provider
refuses. The `[providers.acp].profile` setting selects an existing launch profile,
such as `protocol-work` above. Permission entries can supply additional native
arguments, native mode environment values in `environment`, and an expected `mode`
that the agent must report before work starts. They do not override capabilities
reported by the running agent.

Descriptor `environment` lists inherited variable names, never account secrets. For
a model selected through a native environment variable, set
`model_environment = "NATIVE_MODEL_VARIABLE"` instead of an argument `{model}` slot.
To use the native default when no model is saved, put optional model flags in
`model_arguments = ["--model", "{model}"]`; they are appended only for a selected
model. Model slots in the main `arguments` remain required.

The saved agent retains its harness selection across configuration default changes
and resumes. Existing agents without a saved selection keep the legacy
`[providers.acp]` and `[acp]` configuration. Restore a missing descriptor before
launching its saved agents; there is no fallback to a different agent.
Descriptor-bound profiles use event schema version 2, so older binaries refuse them
instead of losing the saved selection.

## Waking external agents

An external seat (`se agent add NAME --external`, connected either through
`se mcp --as NAME` or directly by a native external harness binary over local
IPC v1) is driven by your own runner, so StateEngine cannot see its turns.

### Native external harness binaries

On Linux (`/proc/<pid>/exe`) and Windows (`PROCESS_IMAGE_FILE_MAPPING`), a
standalone harness binary does not need Owner credentials or a child `se mcp`
process to bind an `--external` seat. On macOS, peer hashing still checks the
file at the peer's reported path rather than proving a live mapped image
backing, so claims whose observed digest differs from the host digest are
refused; use the installed `se mcp --as NAME` bridge as the supported macOS
workflow:

1. Connect to the local host over IPC v1 with `external_claim`
   (`ExternalClaimBootstrap`) from the same OS user account as the host, then
   send `claim_open` and park on `claim_wait`.
2. Review the pending claim with `se external list`, which displays the
   claiming binary's observed executable path and `peer_image_sha256` digest,
   and approve it out of band with `se external approve <claim-id>` (or the
   agent name, when it has exactly one pending claim). The installed
   `se mcp --as NAME` bridge approves its own claim with Owner authority when
   it runs outside every StateEngine-managed agent tree.
3. Approval pins that exact `peer_image_sha256` onto the active lease and
   delivers an `external_session` capability over the parked claim connection
   (keep that witness connection open for the lifetime of the seat).
4. Present `external_session` on subsequent IPC connections for every
   operation a launched agent may run (including `session.publish_turn`), `mail_wait`,
   `session_activity`, and `events.subscribe`. Every connection establishment
   verifies both the native OS principal and `peer_image_sha256` (from the
   live mapped executable on Linux and Windows, or the file at the peer's
   reported path on macOS), reuses that handshake `PeerProof` across the open
   connection's requests/streams, and re-verifies on every new connection, so
   an observed digest mismatch refuses admission.

See [docs/IPC.md](IPC.md) for the exact wire frames.

### Short-lived external agents

A client that opens many short conversations can give each one its own agent
without filling the project with permanent ones:

```sh
se agent add NAME --external --temporary --idle-ttl 86400 --can-create
```

StateEngine retires the agent once it has had no live seat for that many seconds.
A connected seat never expires. Retire it sooner with `se delegate cancel NAME`.
`--can-create` lets the agent start helpers with `stateengine_delegate`, within
`[delegation].allow`.

When an external seat ends, the helpers it started stop as well: at once after
`se external revoke` or `se delegate cancel`, and after 60 seconds when the bridge
or the client just goes away. A bridge that reconnects within that time keeps them.

To let agents start only one ACP harness, name it:
`se config set delegation.allow opencode:default`. The name `acp` allows every one.

### Waiting for mail over MCP

A seat connected through `se mcp --stdio` can call `stateengine_msg_wait` to sleep
until mail arrives. It waits up to 60 seconds per call (30 by default). Pass the
`cursor` of the last result as `after` in the next call. Other calls on the same
stdio connection wait until it returns.

### Runner mail-wait loop

Give the runner this loop:

1. Wait for mail: `se msg wait --as NAME --after CURSOR --json`. Pass the cursor
   from the previous `messages` result; omit `--after` the first time.
2. If `status` is `messages`, run `se msg activity busy --as NAME` and start one
   agent turn that names the returned message IDs.
3. When the turn ends, run `se msg activity idle --as NAME`, then go back to step 1.

Start turns only on `messages`. While the seat is `busy`, waits hold new mail
instead of returning it. A wait that times out then reports `busy`: it lists the
held message IDs and returns your `--after` cursor unchanged (or the current
cursor if you passed none), so the runner never interrupts a turn and never skips
that mail later. Use one runner per seat.

After `idle`, the next wait checks unread mail again. If the agent already read
everything during its turn, it keeps waiting and no empty turn starts. Otherwise it
returns the unread messages as one batch, including mail that arrived during the
turn, even if its cursor matches `--after`. A batch holds at most 32 IDs; when
`complete` is `false`, more unread mail remains, so read it with `se msg list`.

The state belongs to the seat's active session in the host. Revoking the seat,
replacing or disconnecting its bridge, lease expiry or a host restart clears it,
and a new seat starts `idle`. Stopping only your runner while the bridge stays
connected does not: report `idle` before the runner exits, or the seat keeps
holding mail. Agents that StateEngine launches itself never need this: their
turns are observed directly and they refuse `se msg activity`.
