<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/stateengine-logo-on-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/stateengine-logo-on-light.svg">
    <img alt="StateEngine" src="docs/assets/stateengine-logo-on-light.svg" width="460">
  </picture>
</h1>

**Give your coding agent a goal. It can map the code, coordinate other agents, and run work on another machine.**

*The local control plane for coding agents — one native Rust binary.*

[![Release](https://img.shields.io/github/v/release/JimmyMederos/StateEngine?display_name=tag)](https://github.com/JimmyMederos/StateEngine/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](docs/INSTALL.md#supported-platforms)
[![Built with Rust](https://img.shields.io/badge/rust-single%20native%20binary-orange.svg)](Cargo.toml)

[Quickstart](#quickstart) · [Works With Your Setup](#works-with-your-existing-setup) · [Capabilities](#what-your-agent-can-do) · [Remote Machines](#work-across-machines-over-ssh) · [Documentation](#documentation)

</div>

---

Coding agents shine in a single chat—until you need them to understand a large diff, bring in a second model to review it, hand off work without losing context, or run a heavy test suite on another machine.

With StateEngine wired into your project, you don't micromanage scripts or switch editors. You give your lead agent a goal:

> *Use Atlas to check what this diff impacts. Ask the Claude Code reviewer to audit the auth changes, delegate the test run to the build box over SSH, and bring me back what passed and what needs my decision.*

Your agent uses StateEngine directly over **MCP**. You keep the tools you already use—**Claude Code**, **Codex**, virtually **any ACP agent**, or your favorite **editor or desktop GUI**—and let your agents coordinate the fleet while you keep Owner control over approvals, permissions, and credentials.

```mermaid
flowchart LR
    U["You"] -->|"Give a goal"| LEAD["Your Lead Agent (Claude Code, Codex, ACP, or GUI)"]
    LEAD <-->|"MCP tools + Hooks"| SE
    U -.->|"Owner approvals & se status"| SE

    subgraph SE["StateEngine (single native Rust binary)"]
        direction TB
        AT["Atlas Code Index (19 languages)"]
        ORCH["Mail, Captain, Assignments & Delegation"]
        STORE["Durable Identities & Context (Bundled SQLite)"]
    end

    SE <-->|"Mail & handoffs"| TEAM["Specialist Agents (Claude Code, Codex, ACP, External Seats)"]
    SE <-->|"Existing SSH setup"| REMOTE["Remote Dev / Build Hosts"]
```

> [!NOTE]
> **Early alpha (`v0.1.6`).** StateEngine is pre-1.0: commands and saved state can change between releases. Start on a backed-up repo and [report issues on GitHub](https://github.com/JimmyMederos/StateEngine/issues).

---

## Works with your existing setup

You don't have to abandon your editor, terminal, or favorite coding assistant. StateEngine is a tool you hand to the agents you already run:

| How you work | What StateEngine supports | How it connects |
| --- | --- | --- |
| **Claude Code & Codex** | First-class built-in support: auto-wired MCP, pre-edit Atlas hooks, verified session resume (Codex may continue a stuck thread as an attested fork), per-agent model/endpoint overrides, and session adoption (`se init --adopt` on Linux & Windows) | `se init --provider claude\|codex` |
| **Universal ACP agents** | Works with virtually any agent that speaks Agent Client Protocol v1—auto-detects **Amp**, **Antigravity**, **Auggie**, **Cline**, **Cursor**, **DeepSeek**, **Devin**, **Factory Droid**, **Gemini CLI**, **GitHub Copilot**, **Goose**, **Grok**, **Hermes**, **Kimi Code CLI**, **Muse Code**, **Oh My Pi**, **OpenCode**, and **Qwen Code**, plus **Pi** through its native RPC mode and any custom ACP agent via `se harness add` | `se init --harness <name>` |
| **Desktop GUIs & Editors (External Seats)** | Keep using desktop apps, chat GUIs, or MCP-enabled editors as named agents on your project team, with the same tools as a launched agent. A bridge you start outside any StateEngine-managed agent tree approves itself as the Owner; otherwise approve it out of band with `se external approve` (child seats are refused) | `se agent add <name> --external` + `se mcp --stdio --as <name>` |
| **Any MCP client** | Connect any read-only MCP tool to inspect project status, Atlas code navigation, captain state, and recorded history | `se mcp` |

See [docs/HARNESSES.md](docs/HARNESSES.md) for permission profiles, per-agent model routing, and custom ACP harness descriptors.

---

## Quickstart

### 1. Install

StateEngine ships as one native `se` executable with bundled SQLite and no external runtime dependencies. You only need [Git](https://git-scm.com/downloads) and at least one signed-in provider ([Claude Code](https://code.claude.com/docs/en/setup) `2.1.287+` or [Codex CLI](https://developers.openai.com/codex/cli/) `0.152.0+`). StateEngine uses your own provider account.

**Linux & macOS**
```sh
curl --proto '=https' --proto-redir '=https' -fsSL https://github.com/JimmyMederos/StateEngine/releases/latest/download/install.sh | sh
```

**Windows (PowerShell)**
```powershell
irm https://github.com/JimmyMederos/StateEngine/releases/latest/download/install.ps1 | iex
```

**npm** (Node.js 18+, installs the matching native binary with `--ignore-scripts` support)
```sh
npm install -g @stateengine/cli
```

Verify from a fresh terminal (or run the absolute path printed by the installer):

```sh
se --version
```

<details>
<summary>Platform support, checksums, and uninstall</summary>

- **Supported platforms:** Linux x86_64 (glibc), macOS (Apple Silicon & Intel), Windows x86_64.
- **Security:** Runs as your normal user (no admin/sudo). Releases are currently unsigned; installers verify SHA-256 checksums before extracting.
- **Upgrade / Uninstall:** Re-run the installer (or `npm update -g @stateengine/cli`). Remove cleanly with `se uninstall` (or `npm uninstall -g @stateengine/cli`) — your repositories, saved history, and provider logins remain intact.
- See [docs/INSTALL.md](docs/INSTALL.md) for pinned versions, manual checksum verification, `--no-modify-path`, and building from source.

</details>

### 2. Initialize your repo and launch your first agent

Open a terminal in your Git repository. If you are starting with a project folder
without a repository, run `git init` in that folder first. The commands below work
in Linux and macOS shells and in Windows PowerShell. If you signed in to Claude
Code, replace `codex` with `claude` on the first line.

```sh
se init --provider codex
se launch main --task "Use Atlas to find the entry point of this repository. Cite the file and line." --detach
se status
se history --agent main
```

Init registers the repository, saves an agent named `main`, and wires in
StateEngine's MCP server. It leaves your working tree and Git history untouched.
The detached launch runs in the background (omit `--detach` to launch in an
interactive terminal). Repeat `se history --agent main` until you see the
assistant's reply. StateEngine builds the Atlas index in the background.

### 3. Stop, resume, and check your setup

After the reply appears, run these commands from the same repository.

```sh
se stop main
se resume --preview main
se launch main --resume --detach
```

`se stop main` stops the agent and prints its resume command (including `--home`
when you use a custom state home). `se resume --preview main` inspects saved
context without restarting the agent, and `se launch main --resume --detach`
reopens the saved provider conversation in the background. Use `se doctor` to
check your installation and provider setup.

```sh
se doctor
```

---

## What your agent can do

Managed Claude Code, Codex, and ACP sessions get StateEngine's MCP tool catalogue (up to **45 MCP tools** across **89 registered operations**, scoped by each session's grants). Owner-approved external seats get the same tools as a launched agent, scoped the same way.

### Map the codebase before editing (Atlas)

Instead of burning context tokens grepping and loading entire files, your agent queries a pure-Rust incremental code index that runs locally on Linux, macOS, and Windows:

- **One call for any question (`se atlas QUESTION` or `stateengine_atlas`):** Give a name, path, `path:line`, exact text, regex or a short description, or several at once. It works out which it is, returns source, callers and tests or the matching lines, and says how it read the question.
- **One-call pre-edit dossier (`stateengine_atlas_inspect`):** Given a path, `path:line`, or symbol name, returns declarations, callers and references, dependents within two hops, likely covering tests, the changes Atlas indexed in that file in the last seven days with the agent behind each edit it witnessed, and linked project mail.
- **Post-edit digest (`stateengine_atlas_impact` with `diff: true`):** Lists the symbols your changed lines touch, the callers to check, the tests to run, other agents' recent edits there, and, as a separate hint, files that Git history often changed together with these.
- **Compact pointers, not file dumps:** Returns file paths, line ranges, and verified byte sizes so the agent reads only the slice it needs.
- **Automatic repo map & pre-edit hooks:** Resume context embeds a compact map of key files and declarations. In Claude Code and Codex (managed or adopted), pre-search and pre-read hooks automatically surface confident Atlas hints within a strict deadline (75 ms, or 100 ms on Windows) and never block tool calls. Claude Code also gets one before an edit, naming any other agent that just edited the same file.
- **19 languages out of the box:** Rust, TypeScript, JavaScript, Python, Go, C, C++, Java, C#, Kotlin, Zig, Shell, SQL, Markdown, TOML, YAML, JSON, Makefile, and Dockerfile (with text indexing for everything else).

<details>
<summary>Run Atlas directly from the CLI</summary>

```sh
se atlas authenticate                  # anything: name, path, "text", regex, description
se atlas inspect authenticate          # pre-edit view for a symbol or file
se atlas find "session timeout"        # search code, text, recent edits & mail
se atlas changes --since 30m           # changes across the repo
se atlas impact --diff                 # after an edit: callers, tests, companions
```

</details>

### Coordinate a cross-provider crew

Run specialists side by side—for example, a Codex implementer, a Claude Code reviewer, an OpenCode or Hermes helper, and your desktop GUI as an external seat—all in the same project:

- **Honest agent mail (`stateengine_msg_send`, `stateengine_msg_list`, `stateengine_msg_read`):** Agents exchange direct mail or shared floor messages. StateEngine records *saved*, *delivered*, *read*, and *acknowledged* separately—never conflating "sent" with "done".
- **Captain & tracked assignments (`stateengine_assignment_write`, `stateengine_assignment_list`):** A designated project captain receives questions, blockers, and completions. Work moves explicitly through `open`, `accept`, `block`, `hand-back` (MCP: `hand_back`), and `done`, with every transition recorded in project history.
- **Bounded one-shot delegation (`stateengine_delegate`):** An agent with an explicit creation grant can spin up a temporary specialist under an allowlisted `(provider, profile)` policy, pass along a bounded context handoff, receive its completion notice, and let it retire automatically when its turn or TTL finishes. With `worktree: true` the specialist works on its own branch in its own Git worktree, and the notice lists what the host saw change there.
- **At-a-glance crew visibility (`se status` / `stateengine_status`):** Shows every agent, session state, **live context-window fill**, unread mail, and Atlas index readiness.

<details>
<summary>Set up a crew or inspect it from the CLI</summary>

```sh
se agent add reviewer --provider codex
se captain set main
se assignment write --action open --assignee reviewer --body "Audit token refresh"
se msg send reviewer "Check retry edge cases in auth.rs"
se status
```

</details>

### Pick up where it left off—even on a different harness

- **Durable identity & working notes:** Every named agent keeps its project identity, inbox, assignments, and compare-and-set working notes (`--expect REV`) across sessions so concurrent edits never silently overwrite each other.
- **Verified native resume:** On supported harnesses with a verified saved session, `se launch main --resume` (or `--resume SESSION_ID`) reopens the exact provider conversation—and refuses with a clear remedy rather than silently starting over if the session cannot be verified. If Codex reports the saved thread in a system error, or it does not settle in time, the resume continues as a new Codex thread forked from the saved one, with its history kept; Codex must attest that lineage or the resume refuses.
- **Cross-harness handoffs (`stateengine_handoff_export`):** Export a deterministic, byte-bounded, model-agnostic handoff packet from committed turns and working notes to move work between Claude Code, Codex, and ACP agents—or into a fresh session when context fills up.
- **Adopt sessions you already started:** On Linux and Windows, `se init --adopt --provider claude` (or `codex`) wires hooks into sessions you launch directly so they capture turns and receive project mail without StateEngine taking over or stopping them.
- **Join from a desktop GUI or editor:** Register an external seat and approve it out of band with Owner authority outside any StateEngine-managed agent tree (human terminal or your own standalone agent; StateEngine child seats are refused, while destructive ops still require a human terminal):

<details>
<summary>Connect an external GUI or editor seat</summary>

```sh
se agent add editor --external
# Point your MCP client at: se mcp --stdio --as editor
# Started by you outside any agent tree, the bridge approves itself as the Owner, also after restarts.
se external list
se external approve editor             # otherwise: approve its one pending claim (or a CLAIM_ID)
se msg wait --as editor                # zero-polling blocking mail wait
```

Already running an agent or terminal outside StateEngine-managed agent trees? Act as the
seat straight away, with no MCP configuration change or restart:

```sh
se msg list --as editor                # the seat's inbox
se msg send lead "done" --as editor    # sent from editor; replies go to its inbox
se working-state --as editor
```

</details>

---

## Work across machines over SSH

Let your local lead agent offload builds, test runs, or long-running work to a paired Linux dev or build box using your existing SSH setup—your `~/.ssh/config`, keys, and host-key verification—with no manual server install required.

- **One-command pairing:** `se remote init` pairs over SSH, stages the matching verified native binary automatically, and initializes the remote project.
- **Agent-driven remote execution:** Through MCP (`stateengine_remote_list`, `stateengine_remote_watch`, `stateengine_remote_send`, `stateengine_remote_launch`, `stateengine_remote_stop`, `stateengine_remote_delegate`), your lead agent can discover remote agents, watch live output, exchange mail (with replies routed back to its inbox), start or stop its own remote launches, and delegate bounded temporary workers.
- **Explicit Owner consent:** Remote launch, remote delegation (`[delegation].remote_allow`), and per-agent revocation (`se remote permissions`) require Owner approval from a terminal. Disconnecting never stops remote work.

<details>
<summary>Pair and inspect a remote machine from the CLI</summary>

```sh
se remote init my-server:/srv/repo --alias build --agent worker --allow-launch
se remote list --host build
se remote watch --host build --target PROJECT_ID/AGENT_ID
```

</details>

> Linux-to-Linux SSH remote is exercised nightly. Cold SSH pairing between Linux and Windows is qualified; remote work with real providers on Windows is still being qualified. macOS remote is not qualified. See [docs/REMOTE.md](docs/REMOTE.md).

---

## Built for reliability, not demos

- **Single native Rust binary:** Workspace-wide `unsafe_code = "forbid"` across core, store, host, MCP, and Atlas (with OS FFI isolated to thin platform crates), backed by bundled SQLite—no containers, no external database server, and no Python or Node.js runtime required.
- **Minimal idle footprint:** Nightly CI across Linux, macOS, and Windows enforces an idle host budget of `< 0.1%` single-core CPU with a live session attached.
- **Honest semantics & safe retries:** Mutations require idempotency keys (`--key` / `idempotency_key`). Absent, unreadable, truncated, and zero states are reported distinctly and never collapsed.
- **Owner-in-the-loop security:** Native OS peer authentication, session capabilities delivered over private IPC (never in `argv`, env vars, or prompts), and terminal human-presence checks for destructive or privilege-changing actions. These guard against mistakes, not against a deliberately hostile agent running as your OS user; see [docs/TRUST.md](docs/TRUST.md) for what is enforced and when you need a separate OS account or container.
- **Operational hygiene:** `se doctor` for installation checks and targeted fixes, `se diagnostic-bundle` for redacted support bundles, `se worktree remove` with symlink/junction safety guards, `se restore` for automatic backup recovery, and `se forget` for irreversible secret erasure.

---

## Documentation

| Guide | What it covers |
| --- | --- |
| [docs/INSTALL.md](docs/INSTALL.md) | Native installers, npm, checksum verification, upgrades, uninstall, building from source |
| [docs/USING.md](docs/USING.md) | Step-by-step walkthrough, status meanings, resume, adoption, Atlas, external seats, MCP arguments |
| [docs/HARNESSES.md](docs/HARNESSES.md) | Providers, permission profiles, per-agent model overrides, ACP & custom harnesses |
| [docs/REMOTE.md](docs/REMOTE.md) | SSH pairing, remote mail, permissions, remote launch, stop, and delegation |
| [docs/OPS.md](docs/OPS.md) | Complete operation inventory (89 registered operations and 45 MCP tools) |
| [docs/IPC.md](docs/IPC.md) | Local-IPC v1 wire protocol, framing, mutual-auth handshake, and capability negotiation |
| [docs/TRUST.md](docs/TRUST.md) | What the Owner/agent boundary enforces under one OS user, its limits, and when to isolate agents |

Built-in help works anywhere, even without a project or running host: run `se guide` for short workflow topics, `se help <command>` for flags, or `se schema <operation> --json` for exact input/output schemas.

---

## Contributing and license

StateEngine is a Rust workspace; see [docs/INSTALL.md](docs/INSTALL.md#build-from-source) to build from source.

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. Third-party components retain their own licenses.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution licensing (standard inbound-equals-outbound `MIT OR Apache-2.0`).
