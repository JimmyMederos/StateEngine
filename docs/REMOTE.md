# Working with agents on another machine

StateEngine can list, watch, message, launch and stop agents on another machine over SSH.
`se guide remote` gives the same overview from the installed binary.

## Connect

From your own terminal, use an SSH destination that already works with your normal
SSH configuration and host-key verification.

To pair a machine and initialize a remote project in one Owner-driven command:

```sh
se remote init my-server:/srv/repo --alias build --agent worker
```

Pass `--remote-home <PATH>` (alias `--data-dir`) when you want remote setup to use a
separate StateEngine home on the destination machine instead of its default data
directory. Pass `--allow-launch` only when you explicitly want to grant remote launch
consent for the initialized agent; without it, launch permission stays off by default.
If any phase fails (SSH host-key check, staging, pairing, remote project init, or
launch consent), `se remote init` reports every completed phase alongside the failed
phase rather than claiming success.

To pair a machine without initializing a remote project:

```sh
se remote add my-server --name build
se remote list --host build
se remote watch --host build --target PROJECT_ID/AGENT_ID
```

The first command stages the matching native executable and starts or reuses your
remote host. A compatible running host and its agents keep running. If the saved host
has shut down while idle, the next remote operation starts it again over SSH and waits
for that cold startup.

## Send mail

Use the project, agent and current session IDs from `remote list` when sending:

```sh
se remote send --host build --target PROJECT_ID/AGENT_ID --session SESSION_ID --key request-1 "Check the failing test"
```

Reuse the same key and request when retrying an uncertain send. Launched agents use
the configured MCP remote tools, which preserve their own sending identity. Agent
sandboxes keep their existing permissions; a sandboxed CLI that cannot prove native
ownership directs the agent to MCP.

When a launched agent receives remote mail, its inbox shows the authenticated
sender's machine, project and agent address, with reply instructions outside the
message body. It replies using ordinary mail: select that sender address and set
`reply_to` to the received message ID. Only the original recipient can use that
contact. Replies stay saved while the source is offline and enter its ordinary inbox
when its native session reconnects; either agent can continue the thread. A saved
reply receipt confirms local storage. It does not claim the other agent has received
or read the reply.

## Approvals

An agent on a paired machine may wait for your approval there. You can read and answer it
from here, in your own terminal:

```sh
se remote approvals --host build
se remote approve --host build APPROVAL_ID
se remote deny --host build APPROVAL_ID --reason "Use the staging folder"
```

`se remote list` also shows under each agent what waits on it. The list prints the full
request, with credentials replaced by `[REDACTED]`, and the exact command for each answer.
When a request offers several answers, add `--option ID`. When an agent asks you to fill in a
form, answer with `--form`:

```sh
se remote approve --host build APPROVAL_ID --form '{"branch": "dev"}'
```

An answer needs the exact approval ID, and each approval takes one. If the connection drops
before the reply arrives, run the same command again: the approval either still waits or is
refused as already answered.

Only you can do this. An agent on either machine is refused, also when it uses your paired
connection. Listing needs the machine grant's `list` verb and answering needs `send`; both
machines check it, and the Chief of Staff's coordination home is never shown. A machine
whose StateEngine is too old to report approvals says so. That does not mean nothing waits
there: run `se approve` on that machine.

## Read-only remote Atlas queries

Read-only remote Atlas queries are authorized by the existing paired machine grant
(`list` verb plus project scope); no separate `remote permissions --atlas` consent step
is needed. Narrow grants allow only projects in their target list, and Chief of Staff's
coordination home is always excluded. Query the destination's Atlas code index using an
exact repository project ID from `remote list`:

```sh
se remote atlas map --host build --project PROJECT_ID
se remote atlas find "query" --host build --project PROJECT_ID
se remote atlas inspect SymbolName --host build --project PROJECT_ID
se remote atlas impact --diff HEAD --host build --project PROJECT_ID
se remote atlas callers SymbolName --host build --project PROJECT_ID
```

The read-only subcommands (`find`, `inspect`, `refs`, `impact`, `outline`, `map`,
`changes`, `trace`, `callers`, `calls`, `coverage`) share local `se atlas` flags, `--require-complete` (exit 2 when incomplete),
and compact-by-default output (`--json` for structured JSON), capped at a 49152-byte
budget to fit the paired SSH frame. Remote Atlas never writes, triggers hooks, reads
destination project records (messages, working notes, captured edits, or turns), or
exposes destination edit authorship (witnessed and captured agent names, agent IDs, and
event IDs are redacted across `changes`, `inspect`, and `impact --diff`). Remote `find`
searches repository code, symbols, text, and paths only (`all`, `code`, `symbol`, `text`,
`path`); record-only kinds (`message`, `working`, `edit`, `commit`, `turn`) are refused.
Remote `coverage` counts private, ignored and build-output files without naming them, since
no other remote answer does.
Bound agents call MCP `stateengine_remote_atlas` with `{ host, request: { project, query: { kind, ... } } }`;
kind `trace` with only `to` lists callers and with only `from` lists calls.

A destination older than `trace` and `coverage` cannot read those requests and closes the
connection. You are then told to update StateEngine on that machine. Another request under way
on the same connection ends too: ask again, and retry a send with its original key.

## Disconnect and forget

`se remote disconnect --name build` closes the connection while the remote host and
agents continue. Run `remote add` again to reconnect. `se remote forget --name build`
also removes the saved local connection. Neither command stops remote work.

## Permissions

At the end of `remote add`, choose **destination** or **local** to review source agents
and allow or revoke one address. Revisit destination permissions with
`se remote permissions --name build`, or run `se remote permissions --local` on the
destination to review its incoming sources. These Owner controls require a terminal;
non-interactive pairing reports that permission review was skipped.

Revoking an agent blocks its address across session and machine-grant renewals
without removing the machine grant or other agents' access. An interrupted revoke
stays blocked and appears as pending in that view until you finish it or explicitly
allow the address. Agents appear after their first authenticated message; replying to
an arbitrary address never creates permission. Existing machine grants retain their
list, watch and send permissions.

`se remote grants` lists machine sessions and their authority revisions,
`se remote revoke` revokes a machine session and closes its connections, and
`se remote disable` closes this machine's remote listener.

## Remote launch

Remote launch requires a separate Owner decision. At the end of pairing choose
**launch**, or run `se remote permissions --name build --launch` in a terminal.
Choose an existing destination agent and allow or revoke future launches. The review
shows its saved provider and permission profile. Existing machine grants keep their
list, watch and send verbs; they do not gain launch permission.

A launched lead can call `stateengine_remote_launch`; from the CLI, use IDs from
`remote list`:

```sh
se remote launch --host build --target PROJECT_ID/AGENT_ID --key start-1            # fresh conversation
se remote launch --host build --target PROJECT_ID/AGENT_ID --resume --key start-2   # saved conversation
```

The destination starts that agent headlessly with its saved profile. Without `--resume`
it starts a fresh conversation; `--resume` reopens the latest saved conversation, and
`--resume SESSION` selects a specific saved session. Launch does not create an identity,
override its model, send work, or stop existing work. A start receipt confirms the
original launch; replaying it does not claim the agent is still running. Use its
returned session for remote send, which refuses a stopped or replaced session. A pending
launch retains its key; repeat the same launch with that key to observe its result.
Revoking launch consent blocks future reservations; already admitted launches and
running agents continue.

## Remote stop

A paired machine can stop a session that its own remote launch started. Pass the
target and the session from the launch receipt:

```sh
se remote stop --host build --target PROJECT_ID/AGENT_ID --session SESSION_ID --key stop-1
```

Agents use `stateengine_remote_stop` with the same fields. The destination refuses any
other session, including a later session of the same agent started by its Owner or by
another machine. To stop that work, the destination Owner runs `se stop AGENT` in a
terminal on that machine. Stop needs no extra permission: the recorded launch is the
authority, so it still works after launch consent is revoked. Removing the pairing
refuses any stop not yet admitted. The destination's own stop path ends the session
and reports its witness. If closure is not proved, the command exits 2. Repeating it
does not start the stop again: once a session's stop is admitted, a repeat only
observes its exit and finishes the destination's cleanup. If the exit is still not
observed, the destination Owner runs `se stop AGENT` on that machine.

## Remote delegation

Remote delegation starts one temporary worker beside an agent the destination Owner
allowed for launch. It is off until the destination Owner lists the pairs a paired
machine may start under `[delegation].remote_allow`:

```toml
[delegation]
remote_allow = [{ provider = "claude", profile = "default" }]
```

That list is separate from `[delegation].allow`, which only governs local agents.
Launch consent for the approved agent is still required, and revoking it blocks new
workers.

```sh
se remote delegate --host build --target PROJECT_ID/AGENT_ID --task "Run the test suite" --key job-1
```

A lead agent calls `stateengine_remote_delegate` with the same fields. Both machines
apply their own `[delegation]` settings:

- **This machine** refuses a temporary agent (workers cannot delegate further) and an
  agent without its create grant (`se config set agent.NAME.can-create true`). An agent
  must name `--provider` and `--profile`, and the pair must be in this machine's
  `[delegation].allow`. The lifetime is lowered to this machine's
  `[delegation].ttl_seconds`.
- **The destination** requires the pair in its own `[delegation].remote_allow`, lowers
  the lifetime to its own cap, and limits each paired machine to
  `[delegation].max_active_per_parent` running workers across all its projects. The
  worker's profile cannot grant more than the approved agent's saved profile, and never
  full bypass. Provider and profile default to the approved agent's.

The worker is a new one-shot agent named `tmp-ROLE-XXXXXXXX` in the approved agent's
project. It receives the task as its first prompt, stops after its first turn and is
then retired. The receipt names the
worker's project, agent, session and lifecycle, plus its provider, profile and
lifetime as the destination saved them. Use that worker target and session with
`remote watch` and `remote send` when the machine grant's scope includes it. A pending
result keeps its key; repeat the same delegation with that key to observe its start.

When the worker ends, the agent that sent it receives one completion notice in its own
inbox, as it does for a local worker: which worker, on which machine, how it ended, and that
machine's account of the result. The notice arrives once, also after a restart or a lost
connection. If the ending cannot be learned, because that machine is too old to report it or
stays unreachable for a day past the worker's lifetime, the notice says that instead. The
destination Owner receives a notice there too. A worker that you started yourself, without
an agent, sends no notice here; follow it with `remote watch`.

## Reading IDs and cursors

Remote commands take exact IDs rather than names. `se remote list --host build` prints
each allowed agent's project ID, agent ID and current session ID: use
`PROJECT_ID/AGENT_ID` as `--target`, and the session ID as `--session` for `remote
send`. `remote watch` returns one bounded page with its cursors; pass them back with
`--cursors` to continue from where the page ended rather than constructing them.
Disconnecting or ending a watch never stops remote work.

Linux-to-Linux SSH remote is exercised nightly. Cold SSH pairing between Linux and Windows
is qualified; remote work with real providers on Windows is still being qualified. macOS
remote is not qualified.
