# Using StateEngine

This guide expands the README quickstart: what each step reports, how to tell a
finished task from a running one, and how adoption, Atlas and the MCP tools behave.

## Words StateEngine uses

- An **agent** is one saved coding assistant in a **project**, the folder containing
  your work. A **session** is one running instance of a saved agent.
- The **state home** is the directory where StateEngine keeps its settings and saved
  conversations, separate from your project. See
  [INSTALL.md](INSTALL.md#state-homes) for default locations.
- The **runtime** is StateEngine's background service. Its listener port is its
  local connection address.
- An **event** identifies a saved change; a **request key** lets a retry refer to that
  same change.
- A **cursor** is a bookmark for later reads. Copy the full `Continue` command a run
  prints rather than constructing one.

## Your first agent, step by step

### 1. Register the project

```sh
cd "/path/to/your/repo"
se init --provider codex          # or --provider claude
```

In PowerShell, for example, use `cd "C:\path\to\your\repo"`. If the folder is not a
Git repository yet, run `git init` there first. Init registers the folder and creates
the saved agent named `main` (pass `--no-config-write` to register a project without creating or modifying home `config.toml`). It writes no files into your working tree and does not
change Git history; once the repository has a `HEAD` commit, init records the
project's identity in `.git/stateengine/` so the project can be found again if the
folder moves. It ends by printing the exact
first-launch command for your project and state home. If you chose a custom home with
`--home` or `SE_HOME`, keep using it, because the default commands select a different
home. Init also prints the permission profile it saved; see
[HARNESSES.md](HARNESSES.md#permission-profiles).

### 2. Give it a task

From the same project folder:

```sh
se launch main --task "Create a file called notes.md with one sentence describing what this repo is for." --detach
se status
se history --agent main
```

`--detach` runs the assistant in the background. **Running does not mean the task has
finished.** Read history again until there is an assistant reply, then open `notes.md`
(`cat notes.md`, or `Get-Content .\notes.md` in PowerShell) and check its contents.
Success means both a reply and the requested file exist and the file says what you
asked for. An empty message inbox is normal: task replies go into conversation
history, not project mail.

If there is no assistant reply or file, run `se agent show main`, read
`se history --agent main` for errors, and recheck `codex login status` or
`claude auth status`. Finish sign-in if it is still pending. To retry after correcting
the cause, stop the agent with `se stop main` and repeat the launch.

### 3. Read what status reports

`Not counted` and `not checked` mean that information was not inspected, not that it
was proved empty or broken. An unknown code-index status likewise does not establish
that no index exists.

Launch may report `Containment: uncontained`. Containment is the OS process boundary
used to track and stop an agent's jobs; uncontained means the OS did not supply that
boundary. It does not mean provider sandbox permissions were bypassed.

Before the first conversation turn is saved, status can say that no conversation
cursor is established yet. That means there is nothing saved to reopen yet: keep the
agent running and read its history after it replies. It does not establish that the
task failed or succeeded.

### 4. Stop and come back

```sh
se stop main
se launch main --resume --detach
```

`se stop main` stops the agent and prints the exact resume command for your
selected home and project (use that printed command if your home or project
differs). `se launch main --resume --detach` reopens the saved provider
conversation in the background; omit `--detach` to open an interactive terminal
session, or pass `--resume SESSION` to select a specific saved session.

If launch refuses because the old session or its jobs (processes it started) are still
running, launch shows the sessions and managed jobs it would stop. An interactive owner
terminal asks for confirmation; scripts and agents must supply `--force`, which is not
needed for an ordinary stop and reopen. See [Reference](#reference) for the details.

### 5. Inspect saved context

```sh
se resume --preview main
```

This is an **owner preview**: you, the current OS user, read the agent's saved
context without restarting it or marking messages read. A snapshot is what was
available at that read. Working state is a saved note about ongoing work
(`se working-state`). **Saved context available (JSON `ready`) and context complete
describe this read only; provider sign-in and task completion are not checked.**
Missing information, unreadable sources and clipped results are reported separately
with follow-up commands.

### 6. Finish for now

```sh
se down
```

This stops the runtime and its active agents while keeping saved work. The next launch
starts the runtime again.

## Adopting sessions you start yourself

On Linux and Windows, capture sessions you start directly in a provider with
`se init --adopt --provider claude` (Claude Code 2.1.295 or newer) or
`se init --adopt --provider codex` (Codex 0.166.0 or newer).

StateEngine adds its hooks to the provider's user settings and preserves existing
hooks, models, permissions and settings text. Codex adoption installs its hooks in
`config.toml` and trusts only those exact definitions through the provider's discovery
hashes. For Claude, review and trust the new hooks in the provider's own prompt.
Status keeps capture and mail unconfirmed until an authenticated hook runs.
Running `se init --adopt` again on an existing adoption preserves any edits or
removals you made to hooks StateEngine already installed, and adds newly
introduced hooks (such as the Atlas context hook) when enabled. If the provider
settings file is unreadable or malformed, setup refuses without changing it.

Only explicitly registered project roots participate. Adopted sessions appear with the
`observed` surface in status. Incoming mail uses the provider's native wake or input
queue; an offer is not a recipient read receipt. Mail never wakes one-shot `claude -p` and
Claude Agent SDK runs: it stays unread in the inbox. StateEngine does not own or stop
these user-started processes. Uninstall removes unchanged integration entries, preserves
later user edits and revokes project adoption.

## Atlas code navigation

Atlas is the code index. Its background indexer runs on Linux, Windows and macOS and
is enabled by default. If you disabled it, edit the `config.toml` in the data home
printed by `se status` (or the file selected by `SE_CONFIG`), set `enabled = true` in
`[atlas]`, then run `se down` and `se up` with the same `--home` you normally use.
`se config set` changes saved agent settings only.

One call answers most questions: `se atlas QUESTION` in a shell, or the
`stateengine_atlas` tool with `query`. The question can be a name (`parse_config`,
`Store::open`), a path, `path:line`, `"exact text"`, a regex, a few words describing
the code, or a question of calls (`who calls parse_config`, `what does main call`,
`how does main reach parse_config`), and the first line of the answer says how it was
read. A name returns its
source, callers and covering tests; a name the index does not have is searched for in
the same call; anything else returns the matching lines or definitions. Up to eight
questions share one answer: `se atlas parse_config Store::open "retry after a timeout"`.
A question that cannot be answered says why in its place and never hides the others.
While the index is still being built, answers may miss some callers and tests, and
say so. A shell removes the outer quotes, so exact text is written `'"exact text"'`.

This is the only local Atlas tool. An agent without a shell sends `impact --diff` or
`impact --diff main` as its `query` for the report of that command. Everything below is a
shell command with one purpose. `se atlas inspect TARGET` returns, in one call, the definition with its signature and first lines,
callers and other references, dependents within two hops with possible covering
tests and linked records, and the changes Atlas indexed in that file in the last
seven days, with the agent and age of each edit StateEngine witnessed. A file target lists its declarations; a
symbol shows its source, the lines that use it with the function each stands in, and the
tests that name it. Everything further off is one count that names the `--section` to ask
for it. A name with several definitions lists them to choose from, likeliest first. A type
is one definition however many Rust `impl` blocks or Swift extensions add to it: they are
listed under it by path and line.
Each section keeps its own coverage; refs and recent changes continue with a cursor.
`se atlas find QUERY` locates symbols, paths and live source text by query. Several
plain words that name nothing (`auto approve file removal`) are read as a description:
after the first lines that hold it as written it ranks the functions and types that fit,
each marked `guess` with the words it matched. It shows eight of them and counts the rest;
`--limit` asks for more. Such an answer is never called complete. `--mode related` returns
only those guesses and `--mode broad` every line with some of the words. Project
messages, working notes, captured agent edits, commits and turns are searched by
setting `--kind`. `se atlas impact` shows what a change reaches: callers, files that
use the name with no import to prove it (marked `possible caller`), dependents,
possible covering tests (or that none reach it) and linked records, for one target or,
with `--diff [BASE]` (default `HEAD`), for what the working tree changed. A diff follows
only the functions and types your changed lines touch, so an edit inside one function
does not list the callers of its neighbours; a change outside every symbol lists what the
whole file reaches. A renamed function, type or constant is paired with its new name
(`renamed: old → new`) and every line that still says the old one is listed, code first,
then comments, strings, docs and configuration; the same goes for one that was removed or
moved and for a deleted file. A data file such as generated JSON shows two such lines and
counts the rest. A changed signature or value lists the lines that use it and counts those
that only import it, name it in comments or data, or mean something else by the same name.
When nothing is left over, the answer says so. It also names changed tests to run and
other agents' witnessed edits of the same files in the last day.
Both forms end with files often changed together with these in Git history, such as
`docs/guide.md · changed together in 6 commits`. That is a habit read from the last 1,000
first-parent commits, without merges or commits of more than 40 files: a hint of what
to look at next, never a caller or a test. A repository that lands work through merge
commits, or renames a file, has less of it.
`se atlas map` returns a short digest of the repository: its largest areas and
the files most others import. `se atlas trace FROM TO` gives
the shortest call paths from one function to the other, each step with its `path:line` and
code; `se atlas callers NAME --depth N`, who calls it and who calls them, with entry points
marked and tests in one line; `se atlas calls NAME`, what it calls and where each is defined. A step marked `?` is
possible, not proven: several declarations share the name, or a trait or base class stands
between. When there is no path it says how far it looked.
In a language or kind of file whose imports Atlas does not follow, the answer says it
cannot tell instead of "none" and is never marked complete.
`se atlas find`, `refs` and `changes` page further with `--cursor`; `outline` and `impact`
answer in one page. They all start the host if it is not running, and `se status` reports preparation and partial coverage. `se atlas changes` takes
`--since` with a duration (`10m`), an ISO UTC time, a commit SHA, a cursor or Unix
milliseconds, and `--in PATH` for one file's history. Over a paired remote connection,
`se remote atlas <find|inspect|refs|impact|outline|map|changes|trace|callers|calls|coverage>
--host NAME --project PROJECT_ID` and MCP `stateengine_remote_atlas` run the same read-only
queries against a remote repository project (capped at 49152 bytes, excluding project
records, edit authorship, the names of private and ignored files, and the coordination home).

Atlas indexes everything Git tracks, whatever its folder is called and whatever an
ignore file says, and every untracked file Git would not ignore, in any language. All of
a text file is searched, also when it is generated, minified or in UTF-16 or an older
8-bit encoding; only what lies past 32 MiB in one file is left out. Images and other data,
and links, are found by their path; a link is never followed. An untracked folder is left
out when a tool wrote it (`node_modules`, a Python environment, a folder with a
`CACHEDIR.TAG`), and `.atlasignore` leaves out whatever you list in it, tracked or not.
Another worktree of the same repository inside the project (`.claude/worktrees/one`) is
left out too; asked from inside it, Atlas answers from an index of its own.
Private files such as `.env`, `.pgpass`, `*.tfvars` and keys, and copies of them such as
`server.key.bak`, are never opened. `se atlas
coverage` counts the project again, sets the index against that count and against Git's own
list, and names each file that is not indexed in full with the reason, and each file that
is still in the index but no longer belongs there:

```
Indexed 2,394 of 2,396 files in full (99.9%), counted against a fresh walk and Git's own list
# indexed in part · 1 file
data/dump.sql (first 32.0 MiB of 40.1 MiB indexed)
# private, never opened · 1 file
.env
```

It says 100% only when nothing is missing, nothing is left over and nothing kept that from
being checked.

Declarations, callers and imports are read in every common language, and in one Atlas has
no rules for by the shape of its code. A name with a scope answers to both spellings, such
as `AlignText` and `s:AlignText` in Vim or `pay` and `shop::pay` in Lisp. When nothing is
found for a kind of file whose users Atlas cannot follow, such as a YAML settings file or
an SQL script, the answer says that it cannot tell and never that nothing uses it.

A change reads `edited by NAME 6m ago` only when StateEngine witnessed that agent's edit:

- its edit hook named the file and the file then changed within 30 seconds, or
- its Claude Code or Codex transcript records a successful edit of the file at the time
  the change was seen.

Everything else reads `unattributed`: your own edits, `git checkout`, files changed by a
shell command, ACP and Pi agents' edits, an edit approved more than 30 seconds after its
hook with no transcript to match, and any change that two agents were about to make at
once. An edit that was refused or never made the file change is not listed at all. The
match is by file and time, so a change made by hand within seconds of an agent's edit of
the same file can carry that agent's name. Everyone in the project sees who edited a
file; the captured edit record itself stays private to its agent and the Owner.
Answers are compact pointers: a line range and byte count show how much source a target
contains before you read it. JSON retains the full span and byte offsets. An extent
that was not measured shows no byte count; stale revisions stay labelled.

An agent's resume and its first-turn context say where its work stands: the files its
checkout has changed since the last commit, latest first, with who edited each when
StateEngine saw it; the lines that still use a name those edits renamed, moved or
removed; and what else was edited in the last day. A small map follows: the largest
areas of the indexed tree, the files most others import with their first declarations,
and the open assignments the agent holds. Both fit in the space the packet has left, say
when the index is not ready or not current, and are left out rather than delaying the
resume. `se resume` in an agent session and `se resume --preview AGENT` show them when a
host is running.

Of the saved conversation, resume shows the newest turns somebody said and the last thing
a person asked for, however far back in the last 200 turns, a message typed while Claude
was working included. Notices a provider or StateEngine wrote itself, such as a finished
background task, are counted among what is left out, and so are turns in which a Grapt
agent only used tools. When Claude or Grapt shortened the conversation, resume also shows
the summary written then: all of it when there is room, else the tasks it left open and
its next step. The Grapt session that wrote one still has it and is not shown it again. A
handoff (`se handoff export`) carries the same part. Codex and ACP agents leave no summary
that StateEngine reads: Codex usually encrypts its own.

An agent need not ask. When Claude Code shortens or reopens a conversation, StateEngine
adds a few lines to it, 1,600 bytes at most: unread mail, open assignments, the saved note,
files not committed, lines that still use an old name, and what others edited. It says so
when some of that could not be read, and adds nothing when there is nothing to say. This
works in Claude Code agents StateEngine launched and in Claude Code and Codex sessions
adopted with `se init --adopt`; re-run that on an existing adoption to add it. An agent
launched into a new conversation is told where its last one stopped. Codex and ACP agents
that StateEngine launched get that line too, but nothing yet when they shorten a
conversation themselves.

Launched agents are told to inspect a file or symbol with Atlas before editing it. With `hooks = true`
in `[atlas]` (the default), managed Claude Code and Codex sessions, and sessions first
adopted with `se init --adopt`, run a hook before a search, single-file read or
single-file edit. When Atlas has a confident answer for that lookup, the agent receives a
few lines of indexed context first. Before an edit that is one line under 300 bytes: which
other agents edited the file in the last 30 minutes (`recent: NAME edited 6m ago`), linked
messages, importers and covering tests. Codex's own patch edits run no hook, so Codex gets
no heads-up before them; its transcript still names it as their author. ACP protocol agents don't get this hook; re-run `se init --adopt`
on an existing adoption to add it. A hook with no confident answer within its deadline
(75 ms, or 100 ms on Windows) adds nothing and never blocks the tool call. Set
`hooks = false` to turn this off.

## Messages, captain and assignments

Direct messages go to one agent. A `question`, `blocker` or `done` message with no
recipient goes to the project's current captain (`se captain set`, shown by
`se captain show`). MCP clients and managed agents can wait for new replies without
polling via `stateengine_msg_wait` (bounded timeout, up to 60 seconds). Project work
is recorded with `se assignment write`, whose `--action` is `open`, `accept`, `done`,
`block` or `hand-back`, and listed with `se assignment list`. Listing, waiting, or
resuming does not mark messages read; reading and acknowledging do, while dismissal
does not. A committed message is not evidence of delivery, reading or task completion.
`se history` shows conversation turns (`session.turn`) by default; pass `--all` (or
`--raw`) to inspect lifecycle and provider metadata events, or `--kind` to filter.
When initialized, the Chief of Staff appears in its own section of `se status` and can
be inspected with `se history --agent chief` while staying isolated from repository
project targets. Temporary delegated agents may also delegate nested sub-agents up to
`[delegation].max_depth` (default `2`, maximum `4`), bounded by their parent chain's
remaining lifetime, active tree cap, and root `can-create` authority.

When a temporary agent finishes, its creator gets one notice with the outcome and what
the host itself saw: how many turns and tool calls were captured, or that nothing was
observed. The notice never claims that the work is correct.

### Delegating in an isolated worktree

`se delegate --worktree --task TEXT` (or `worktree: true` in `stateengine_delegate`)
runs the agent in its own Git worktree on a new branch, `se/delegate/<agent name>`,
starting from the project's current commit. Your checkout, index and current branch are
not touched, and uncommitted changes in your checkout are not copied. The worktree lives
under `worktrees/` in the data home. Git filters and hooks do not run when it is made, so
files kept in Git LFS appear as pointers.

The agent's Atlas queries and edit hints read its own worktree, never your checkout, and
each answer names the worktree. `impact --diff HEAD` shows its uncommitted work; use the
starting commit shown there to include its commits. The index is deleted when the agent
finishes, even if the worktree is kept.

When the agent finishes, is cancelled or expires, an untouched worktree and its branch are
removed. Anything else is kept: new commits, changed, untracked or ignored files, or a
state that could not be read. The notice then lists the commits and files, the path and
branch, and the `se worktree remove` command to run once you are done. Removing a worktree
that way keeps its branch.

The project folder must be the top of a Git repository with at least one commit. A profile
with `git_write = true` is refused, because a worktree shares its `.git` metadata with the
project. For the same reason, a `git_write` launch in the project itself is refused while a
delegated worktree exists; the refusal names what is left and how to remove it. A
worktree whose commit contains symbolic links is always kept.
`se remote delegate` does not offer worktrees.

## Private project instructions

To give every agent in a project the same standing instructions without committing
them to the repository, name a private file in the data home's `config.toml`, keyed
by the project's name or ID. An ID entry always wins, and an ID entry without
`instructions_file` opts that project out. A key spelled like a project ID (`prj_...`)
only ever names that ID, never a project whose name matches it. A name entry applies
only while exactly one registered project has that name; when two share it, launches
refuse until you key the entry by project ID:

```toml
[projects.my-project]
instructions_file = "/absolute/path/to/instructions.md"
```

The file must be an absolute path to a UTF-8 regular file of at most 64 KiB, named
by its real path with no symbolic link anywhere along it, with no second hard link,
and outside every root of the project's repository, which its agents can change.
Agents receive it after the StateEngine operating prompt: Claude Code and external
seats in MCP `initialize`, Codex as its thread's developer instructions (after any
`developer_instructions` in your own Codex configuration), and ACP agents in their
first prompt. MCP `initialize` refuses, rather than truncates, instructions past the
negotiated reply limit. A launch refuses, naming the file and the cause, when the
configured file is missing, unreadable, too large or not UTF-8. The Chief of Staff's
coordination home is not a repository project and never receives one, nor does an
agent launched or delegated by a remote peer, or an external seat before you approve
it. A remote peer cannot resume a saved conversation in such a project, since that
conversation may already hold the file; it can still launch a fresh one. Run
`se down` and `se up` after changing the entry; edits to the file itself apply to
the next launch. Removing the entry applies to new Codex threads; a resumed Codex
thread may keep its earlier instructions until you start it fresh.

## MCP tool arguments

Managed Claude and Codex sessions discover the same compact MCP tool catalogue. It
advertises argument shapes, required fields, enums and defaults; the runtime still
checks complete value grammars, bounds and permissions. For full input and output
schemas, run `se schema OP --json`, for example `se schema message.send --json` or `se
schema atlas.inspect --json`; without `--json` it prints only the operation names. The
[operation reference](OPS.md) lists operation names.

- Omit `agent_id` and `project_id` in a managed session. If supplied, they must match
  its authenticated caller; they never select another caller. Use `target_agent_id`
  only where advertised to select a controlled agent.
- Copy IDs and opaque cursors from results rather than constructing them. For a
  mutation, retain its `idempotency_key`; retry an uncertain result with the same
  arguments and key. Remote mail also pins the same target and expected session.
- Direct messages use `to`; floor messages additionally require `work.action` and
  explicit `work.addressees`. `quiet` leaves mail unread but suppresses its
  notification.
- `working_state_set.expect` is the revision just read, or `absent` on first write.
  Launch starts fresh with StateEngine context. Its first message states the agent's
  identity, unread mail, open assignments and whether it left a saved note, and tells an
  agent with a task and nothing waiting to begin without startup calls. `resume: true` reopens the latest saved
  provider conversation; `resume: "session-id"` selects a saved session. `force`
  explicitly consents to stopping the existing lifecycle and jobs.
- An Atlas `target` is a plain path, `path:line`, symbol name or `path::name`, such as
  `"src/auth.rs"`, `"authenticate"`, or a field or enum value as `"Session.expires"`
  and `"Role::Admin"`. The end of a path is enough: `"auth.rs:authenticate"` is the
  `authenticate` in the one `auth.rs` that declares it. The tagged forms
  `{"Symbol":{"Name":{"name":"authenticate"}}}` and `{"File":"src/auth.rs"}` narrow a
  symbol or force a file. Its `root` selects a registered worktree, and `regex` searches live source with a
  case-sensitive expression (`(?i)` ignores case; an expression naming `\n` matches across
  lines). A search says how many matches it found in how many files, and how many files it
  did not read. Remote watch's `measure` reports
  producer age at release, not a guaranteed delivery-latency bound.

### Asking from a Git worktree or another folder

`se atlas`, and an MCP server a harness starts without a StateEngine session, answer for
the folder they run in. In a worktree made with `git worktree add` from a registered
project, that is the worktree: its first question starts an index of it, and until that is
ready lines are read live. Each answer names the worktree. The index is deleted within
about a minute of the folder going away, after 20 minutes without a question, and when the
host restarts. Six such worktrees are indexed at once; a seventh is not indexed until one
of them ends. `--project` or `--root` selects a checkout yourself. An MCP server keeps the
folder it was started in, whatever folder the agent moves to, and a launched agent's tools
keep the checkout it was launched for.

In any other folder the first line says which folder the answer is about and that this one
is not indexed; such an answer never counts as complete.

## Getting help

Run `se --help`, then a command's own help, such as `se launch --help` or
`se history --help`, for the commands implemented by your installed version. For
workflow guidance, run `se guide` to list short topics, then `se guide TOPIC` to read
one. Agents use `stateengine_help` with no topic for the same index, or with `topic`
set to one exact name. The CLI guide works before project setup and without a running
host. `se doctor` checks an installation and names exact supported repairs, and
`se diagnostic-bundle` saves a private redacted file to share for support.

The [operation reference](OPS.md) describes the operation design; some listed paths
are not shipped.

## Reference

- **Windows shells that close their children.** Some CI runners and IDE terminals on
  Windows place every process they start in a job that ends all of them when the
  shell or task closes, and refuse to let a child leave it. A runtime started there
  stops with that shell, along with its agents. In such an environment run
  `se up --foreground` in a dedicated shell that you keep open, and use other shells
  for your commands.
- **Forced relaunch.** `--force` closes the selected old scopes before starting one
  replacement and preserves captured history. Repeating the same request key rejoins
  that replacement. `--override-live` remains an alias for `--force`.
- **Grapt bindings.** Stopping an embedded Grapt binding retires only that engine
  binding and reports that jobs in its externally owned service were not stopped.
- **Decision ledger.** Decision-ledger commands are retired. Previously stored events
  remain readable through `se history`; retirement does not delete their recorded
  payloads.
- **Linked worktrees.** `se worktree remove PATH` safely removes a linked Git worktree
  after checking for symlinks, junctions and unreadable entries (use `--force` to remove
  a dirty worktree after those safety checks pass).
- **Reconfiguring saved agents and roles.** Update a saved agent's harness, model,
  reasoning effort, permission profile, or role atomically with
  `se agent configure AGENT [--harness NAME] [--model MODEL] [--reasoning-effort EFFORT] [--profile PROFILE] [--role TEXT]`
  (pass `""` to clear model, reasoning effort, or role). You can also set a saved role at
  creation with `se agent add NAME --role TEXT`, or inspect and update it with
  `se config get agent.NAME.role` and `se config set agent.NAME.role VALUE`. Saved roles
  appear in `se agent show` / `se agent list` and are delivered in the start instructions of
  every managed launch.
- **Moving an agent to another home.** `se agent export NAME --output FILE` writes a saved
  agent's settings, working note and newest history to one file. In the other home, run
  `se agent import FILE` inside the project it should join. Add `--name` if that name is
  taken, or `--profile` to choose another permission profile. The import tells you what it
  could not keep and what that home still needs, such as a harness to set up.
  To make sure the agent only runs in one place, stop it, settle its open assignments, and
  export with `--move-to HOME`, where HOME is any label you choose. It then refuses to launch or change
  here, and `se agent show` says where it went. Its history stays readable. Messages,
  assignments, sign-ins and the provider's own conversations are not in the file, so its
  first launch in the new home starts a fresh conversation.
- **External seats.** To let an external MCP client join a project without StateEngine
  launching its process, register the agent with `se agent add NAME --external`, connect
  the client through `se mcp --stdio --as NAME`. A bridge you start outside every
  StateEngine-managed agent tree approves its own claim with the same Owner checks as
  `se external approve`, so the seat binds with no manual step, including after the client
  restarts its bridge. A bridge that is still connected keeps its seat; the new claim then
  waits. If the host stops, a running bridge looks for its replacement automatically
  for about five minutes, then tries again on the next call. It repeats the Owner checks
  and approves itself only when the recorded ending proves the host stopped. It never
  replays an interrupted call. After `se external revoke` or an expiry, even one made just
  before a restart, it never approves itself again: that claim and every later one waits
  for your approval. If it cannot read how its seat ended, that one claim waits too. A bridge inside a managed
  agent tree cannot open a claim. A bridge started with `--require-approval` prints a
  pending claim. Approve it out of band with Owner authority
  outside any StateEngine-managed agent tree (StateEngine child seats are refused) using
  `se external approve NAME` (the agent's one pending claim) or `se external approve
  CLAIM_ID`; `se external list` shows every pending claim. Revoke at any time with
  `se external revoke NAME`. Pass `--no-role` with `--as` to omit the agent's saved role from
  MCP `initialize` instructions while keeping seat identity and project instructions intact.
  Destructive operations (`forget`, `restore`, `remove`, `uninstall` without `--yes`, and
  `doctor --fix`) still require a human terminal. External seats enforce per-agent exclusivity against
  managed launches, expire after 8 hours or on bridge disconnect/host restart, and use
  `se msg wait [--as NAME] [--after CURSOR] [--timeout SECS]` for zero-polling blocking
  mail waits on a separate CLI channel (keeping MCP stdio pipes non-blocking). A runner
  that drives the client reports turns with `se msg activity busy|idle --as NAME` so waits
  never wake a busy agent; see [Waking external agents](HARNESSES.md#waking-external-agents). Run
  `se guide external-seats` for the full walkthrough.
- **Acting as an external seat from the CLI.** An agent or terminal that is already running
  (outside StateEngine-managed agent trees, with no `SE_SESSION`) can act as a registered
  external seat at once, with no MCP configuration change and no restart: add `--as NAME`
  to any command an agent may run, such as `se whoami`, `se msg`, `se working-state`,
  `se atlas`, `se status`, `se assignment`, `se search` or `se msg wait`. Only the Owner
  can do this, `NAME` must be an `--external` agent in the selected project, and the
  command runs as `NAME` with the same grants and limits as `NAME`'s own connection, so
  mail sent this way comes from `NAME` and replies reach its inbox. Reading and writing
  the seat's own mail, state, history and Atlas needs no session. Commands that act in a
  live session (launching, stopping or delegating agents, writing assignments, resuming,
  `se session publish-turn`) use the seat's session while `se mcp --as NAME` is connected
  to a running host, and are refused until it is. Owner commands refuse `--as`, and
  remote commands run only through the seat's own bridge.
- **Published turns.** A harness that runs its own conversations can record each completed
  turn with the `stateengine_session_publish_turn` tool, or from an Owner terminal with
  `se session publish-turn TURN_JSON --key KEY`: a summary, reported token usage, diff
  counts and a decision. A session publishes only its own turns. History shows them,
  `se status` uses the reported usage of the latest turn for context fill until a live
  runtime reports its own, and `se atlas find --kind turn` and `se atlas inspect` show a
  turn's decision and changed paths. `se forget --event ID` erases the summary, decision,
  paths and content digest, and removes the turn from Atlas, while keeping the counts.
