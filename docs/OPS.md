# Product operation allowlist

This is the shipped Rust product's operation inventory. CLI, MCP, IPC and linked calls derive from one synchronous core registry, with async custody execution in the host. The generated command inventory at the end of this document lists the registered operations and tools and any unbuilt rows as planned; a test fails when that inventory drifts from the registry or the design tables. A crate cannot introduce an unlisted public operation. The generated inventory identifies registered commands and planned entries separately.

## Remote machine connections

The optional remote adapter, included in the standard release archive, exposes
`remote.list`, `remote.watch`, `remote.send`, `remote.launch`, `remote.stop` and
`remote.delegate` through CLI and MCP. They use the source host's shared
machine connection and preserve its admitted calling agent. Owner-only machine
setup, transport removal and session administration are CLI commands with no
MCP tool. Narrow remote authority never becomes a local human or agent
principal.

| Operation | CLI | MCP | Authority/effect |
| --- | --- | --- | --- |
| `remote.list` | `remote list --host NAME` | `stateengine_remote_list` | Current machine session and admitted source; bounded discovery |
| `remote.atlas` | `remote atlas SUBCOMMAND --host NAME --project PROJECT-ID` | `stateengine_remote_atlas` | Current machine session with `list` verb and project in scope (never coordination home); strictly read-only Atlas queries, max 49152-byte budget |
| `remote.watch` | `remote watch --host NAME` | `stateengine_remote_watch` | Same authority; scoped bounded replay without inbox marks |
| `client.watch` | `watch --target PROJECT-ID/AGENT-ID` | None | Native human authority; same selected view, bounded replay and renderer |
| `remote.send` | `remote send --host NAME` | `stateengine_remote_send` | Exact target/session, stable origin and original request key; ordinary native mail |
| `remote.launch` | `remote launch --host NAME --target PROJECT-ID/AGENT-ID` | `stateengine_remote_launch` | Same authority; starts the destination agent with its saved profile and explicit owner consent, optional saved-conversation resume; sends no work |
| `remote.stop` | `remote stop --host NAME --target PROJECT-ID/AGENT-ID --session SESSION-ID` | `stateengine_remote_stop` | Current machine session; stops only a session this machine's remote launch recorded, through the destination's native stop path; other work is refused |
| `remote.delegate` | `remote delegate --host NAME --target PROJECT-ID/AGENT-ID --task TEXT` | `stateengine_remote_delegate` | Same consent as launching that agent, plus a pair in the destination's `[delegation].remote_allow` (empty by default); checked by both machines' `[delegation]` policy; one one-shot temporary worker in its project, no broader than its profile, never full bypass; temporary agents cannot delegate |
| `remote.prepare_send` | none — internal protected source IPC | None | source session only; read — nonsecret binding facts for the CLI's pending send; no public tool |
| Machine setup | `remote add DESTINATION --name NAME` | None | Native owner IPC; system SSH discovers, stages, authorizes and verifies the destination |
| Transport removal | `remote disconnect/forget --name NAME` | None | Native owner IPC; closes only source transport, preserving destination hosts and agents |
| Session administration | `remote disable/grants/revoke` | None | Native owner IPC; never exposed to agents or the remote wire |
| Remote approvals | `remote approvals --host NAME` | None | Owner outside every managed agent tree; read — what waits for approval there, with each full redacted request; refused for any agent by both machines |
| Remote decisions | `remote approve\|deny --host NAME APPROVAL-ID [--option ID] [--form JSON] [--reason TEXT]` | None | Same authority plus the grant's `send` verb; one answer to one exact pending approval, bound to its agent; stale, foreign and answered IDs refuse |

The remote design and its contract define the complete
boundary. The implementation's qualification status is
separate from these contracts. UI integration and its performance measurements
remain separate from the native CLI and MCP consumers.

Launch agents with ordinary `se launch AGENT` on each host. A lead agent on the
source uses its admitted remote MCP tools to list, watch and send to the
destination agents. A machine grant alone does not include launch: `remote.launch`
and `remote.delegate` also need the destination Owner's separate launch consent
for that agent, and `remote.delegate` needs the pair in the destination's
`[delegation].remote_allow`. When a delegated worker ends, the source host sends
the agent that started it one completion notice. `remote.stop` needs no extra consent: the recorded
launch is its authority.

For a matched terminal comparison, run `se watch --target PROJECT-ID/AGENT-ID`
on the destination and `se remote watch --host NAME --target PROJECT-ID/AGENT-ID`
on the source. Both render the same current view, durable changes and provisional
provider items; local inspection uses native human authority rather than a remote
grant. Native agents retain their ordinary admitted local read tools.

Add `--measure --json` to either watch to retain optional observation clocks and
per-page stdout-flush records on stderr. A monotonic request/host bracket includes
decode and buffered-stream delay without assuming synchronized machine clocks.
The terminal reports a producer-to-flush estimate, not a guaranteed upper bound:
clock-rate drift and independent machine suspend are unbounded. An inconsistent
clock interval is unavailable rather than zero. These records do not measure UI paint. Pending send records are also flushed before host submission;
they imply neither durable acceptance nor recipient delivery. Performance remains
unqualified until the matched terminal cohorts required for comparison are complete.

## Journeys and row conventions

| ID | Outcome, with Claude and Codex on Windows, macOS and Linux |
| --- | --- |
| J1 | Install from a real download; discover the installed version from a fresh terminal. |
| J2 | Adopt an existing repository; an agent does a real task while user files and Git history survive. |
| J3 | Come back after closing everything; resume the original conversation with demonstrated recall. |
| J4 | Two agents hand off through messages; the user observes the handoff and its result. |
| J5 | Remove and uninstall cleanly; stop owned instances, remove owned integration/credential exposure and restore managed PATH entries while preserving user work. |

`support Jn` means a recovery, inspection or privacy operation supports that journey; it does not add a sixth journey. `optional Jn` means useful to that journey but not an acceptance prerequisite. Atlas is optional and cannot hold up any journey. `planned` marks a design-only row that is not yet registered; the generated inventory lists planned rows separately.

* **Name** is the stable registry key, not a Rust symbol or an old command alias. CLI paths omit the leading `se`. Bracketed arguments are optional; alternatives in one cell are explicit typed variants of one operation.
* **MCP** names are exact and include `stateengine_`. `none` always gives a reason. All listed MCP operations also have an in-process typed entry point; transport-specific framing does not create a second implementation.
* **Auth** is `owner`, `session` or `either`. Owner means machine credential plus the OS user's verified authority; human-only approval, destructive removal and secret erasure additionally require an interactive terminal outside an agent process tree. A label or an `--actor` flag never supplies authority. Session means a verified, unrevoked bound capability on external transports, or a generation-bound in-process handle in embedded Grapt. Embedded binding issues no credential events. Either accepts either authority subject to the scope rules below. These checks guard mistakes/drift; they are not proof against a determined agent running as the same OS user (see [TRUST.md](TRUST.md)). The four public metadata operations (`meta.version`, `meta.help`, `meta.guide`, `meta.schema`) additionally permit anonymous access; they disclose no private state.
* **Effect** is `read`, `write` or `custody`. Read has no durable domain mutation. Write changes durable state or writes an explicitly requested owned artifact. Custody starts/stops/controls a runtime, agent or listener and records its effects. A combined effect lists each typed variant's behavior; it never licenses a read to mutate silently.
* Inputs name semantic fields, not arbitrary JSON. Every operation has a closed typed input, rejects unknown fields and carries bounded strings/pages. Authority is supplied by the host, never deserialized from input. IDs are opaque typed IDs; a friendly agent name resolves through the registry before dispatch. Optional input syntax here does not make required fields optional in generated schemas.
* Outputs below are named contract families. Each serializes with an explicit `schema` version. `Read<T>` distinguishes present, absent, unreadable and unknown; `Page<T>` includes window, completeness, omissions and continuation. `Receipt` carries event/idempotency and committed-state facts; delivery or read status is a separate fact. A command does not turn refusal into success because it returned JSON.

## Scope shared by every operation

Owner project selection is explicit `-p/--project`, then `SE_PROJECT`, then an exact lookup of the registered repository containing cwd, then configured default, then the sole registered project; otherwise refuse with the available choices. For nested registrations use the closest registered ancestor; unreadable/ambiguous registration refuses rather than falling through to an unrelated default. Lookup never registers or creates anything. Explicit selection remains available from outside a repository. Only `init --repo DIR` accepts a repository-root override, defaulting to cwd. `--home` selects the product state home, not a project or actor. Conflicting legacy root flags refuse.

A bound session's project and actor come exclusively from its capability: no cwd/default fallback and no MCP `project_id`, `agent_id` or authority override. A conflicting CLI `-p` refuses. Agent selectors shown below are owner-CLI selectors unless the row explicitly creates a new identity or permits creator control. On other session calls, self is implicit; granting a session a tool does not grant owner powers. Session reads cannot expose another agent's private continuity or inbox; authorized history remains readable. Message recipient names are destinations, not actor overrides. Agent creation requires the current `agent.<A>.can-create` grant for the authenticated agent A, and its new identity is never the caller's authority.

Creator and captain control are the only additional agent-target exceptions: an agent A currently holding `agent.<A>.can-create` may launch (fresh), wake and stop an agent whose immutable recorded `created_by` is A in the same project, and the project's current captain (set with `se captain set`, not retired) may launch (fresh), wake and stop any saved agent in its own project, including agents the Owner created. Temporary agents stay with their creator or the Owner: captain control refuses a direct stop or `delegate cancel` of another creator's temporary agent. Stopping a saved agent still runs the normal parent-ended cleanup for that saved agent's own temporary helpers, so they are not left orphaned. Captain control is read in the same store transaction as each launch or stop write, so `se captain clear` or `se captain set` removes it from the next call; wake checks it in its planning snapshot before arming delivery; it never crosses projects and never grants Owner settings, profiles, grants or captain changes. A launch always runs the target's saved profile. MCP uses optional `target_agent_id` for that target, distinct from the authenticated actor; CLI resolves its AGENT selector to the same typed target. Launch/stop without this field retain their existing self rules; wake requires an explicit target. Resuming a saved conversation (`--resume` / `resume`) is restricted to the project Owner, the target agent itself, or the project's current captain for a saved, unretired agent in its own project. A create grant never authorizes resuming another agent's saved conversation, even with `force: true`, and no captain resumes a temporary agent, its own included. A captain's resume reads only that agent's capture source and captured turns to verify the saved conversation, never its mail or notes, and the store checks captain control again in the transaction that records the resumed session, so `se captain clear` refuses a resume still in flight. For a non-captain, non-self targets not directly created by A are owner-only, including grandchildren, other coordinators' helpers and imported agents with unknown creators. Grant revocation removes creator control; rename/profile changes do not change creator. `--all` remains owner-only. Readback/status must not use this exception to expose another agent's private continuity or inbox.

Owner reads of an agent's inbox/history are inspection, not evidence that the recipient read a message. Read/ack/dismiss markers are attributable to the authenticated recipient; the owner cannot manufacture an agent's read witness. Self-service message disposition therefore refuses when the current owner identity is not that recipient. Owner-only all-project/all-agent flags do not appear in bound MCP schemas.

Request identity: the CLI generates/prints a key before first send and accepts
`--key` for retries; MCP requires `idempotency_key`, preserved by linked/IPC calls.
Keyed store replay precedes new preconditions; changed intent conflicts. Only
captured turns/hooks and recipient read/ack/dismiss use restricted natural keys.
File-only config/uninstall reconcile current state; the data model
owns restore replay. Shared DTO validation rejects
message bodies over 32 KiB and working state over 16 KiB before effects.

All list results, including mail, are labelled live keysets; the surface contract owns current mail windows/counts without historical membership or disposition. History search is a bounded streamed scan, without FTS. Ordinary refusals return structured errors without a history write.

Common CLI rendering flags are `--json`, `-q`, `--no-color`, `-h/--help` and `-V/--version`. Human output is readable by default; structured output does not share stdout with diagnostics. Bare `se` uses `project.status` plus its next-step renderer, with unconfigured onboarding when there is no project; it is not another mutating operation. Global flags are not accepted inertly by unrelated operations.

`--read-only` belongs to `project.status`: that status creates and writes no file in the home, starts no host, runs no migration and does not ask a running host. Unless it has the home to itself, it reads a private copy of the store in the user's temporary folder and then removes it. It adds `schema_version`, `supported_schema_version` and `schema_compatibility` (`current`, `migration-required`, `newer`, `unsupported` or `absent`), and still answers when a newer release wrote the store, naming what it could not read. Every other command that opens a home refuses the flag.

## Discovery, setup and configuration

| Name | CLI path | MCP tool or reason for none | Auth | Effect | Inputs | Output | Journey |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `meta.version` | `--version` | none — installer/CLI metadata, not an agent task | either | read | JSON rendering choice | `Version`: installed version/build and observed/unknown provenance | J1 |
| `meta.help` | `help [PATH]`; `PATH --help` | none — MCP descriptions come from its catalogue | either | read | registered command path | `Help`: generated usage and argument descriptions | J1–J5 |
| `meta.guide` | `guide [TOPIC]` | `stateengine_help` | either | read | optional exact topic name; no topic returns only the short index | `Guide`: topic names, titles and summaries, or one selected topic body; installed content without private state | support J1–J5 |
| `meta.schema` | `schema [OP]` | none — MCP tools/list already exposes generated schemas | either | read | optional registered operation name | `SchemaCatalogue`: operation metadata plus input/output schemas and API version | support J1–J5 |
| `identity.whoami` | `whoami --as SEAT` (the Owner acting as an external seat; without `--as` it needs a launched session) | `stateengine_whoami` | session | read | none | `Principal`: verified project/agent/session, authority scope and binding state; no credential | J2–J4 |
| `project.init` | `init [--repo DIR --name NAME --agent NAME --provider PROVIDER --harness HARNESS --model MODEL --preset PRESET --profile PROFILE --external --no-provider-mcp]` | none — managed registration is owner setup | owner | write | existing repository root, display names, initial provider/harness/model, safe permission preset or per-agent profile, external seat eligibility, and optional provider MCP setup skip | `InitResult`: registered/already-present facts, stable project/agent identities and the scoped first-launch command | J2 |
| `project.remove` | `remove [--project P \| --all] [--keep-integrations]` | none — owner-only removal, never an agent tool | owner | custody | explicit resolved project or all, keep-integrations choice | `RemoveResult`: exact stop/revocation/removal witnesses, preserved work/history, changed integration conflicts and remaining obligations | J5 |
| `project.status` | `status [--all [--limit N] [--cursor C]] [--read-only]`; bare root | `stateengine_status` | either | read | owner project/all selection, the latter in pages of at most 100 projects; bound session has no selector | `Status`: setup, agent/provider/session/runtime/capture facts, pending/unknown states and next step | J1–J5 |
| `project.move` | `project move ROOT` | none — owner terminal operation: re-attach the project to a moved repository folder after verifying its recorded git identity | owner | write | new repository root, verified against the git identity recorded at init; required request key | `MoveOutput`: write receipt, project identity, from/to roots and the proven HEAD/branch | J3 |
| `doctor.inspect` | `doctor` | none — local installation diagnostics are an owner support surface | owner | read | resolved project/home | `Diagnosis`: version/config/store/integration/custody checks, each measured or unknown, with remedies | support J1–J5 |
| `doctor.repair` | `doctor --fix CHECK-ID` | none — explicit owner consent for owned configuration repairs | owner | write | one currently diagnosed check; printed exact plan and human-presence check; required request key | `RepairResult`: applied/skipped/refused changes, independent readbacks and remaining diagnoses | support J1–J5 |
| `diagnostic.bundle` | `diagnostic-bundle` | none — home-wide owner observations must not leak into project sessions; ask the user to run the CLI and share the file | owner | read | selected home; bounded retained startup logs | `DiagnosticBundleOutput`: private local file path, byte count, SHA-256 readback and collection completeness; redacts credential-shaped text and home paths, excludes conversation/config/credential files, never uploads | support J1–J5 |
| `config.get` | `config get KEY [--origin]` | none — configuration is owner administration | owner | read | typed file-setting key or explicit saved agent field; origin choice | `Read<ConfigValue>`: redacted value and optional precedence/source | support J2–J5 |
| `config.set` | `config set KEY VALUE` | none — owner configuration; per-key human policy | owner; security keys require human presence | variant: hostless file custody for general keys; store write for agent records | typed key/value; required key; security metadata covers profiles/permissions, capture/privacy, listener/security, agent can-create and owner-only `agent.<AGENT>.external`; general config.toml writes never start a runtime | `ConfigReceipt`: changed/unchanged, validated value/origin and independent readback; file-only results invent no event/writer; unknown keys refuse | support J2–J5 |
| `config.delegation_set` | `config set delegation.allow\|remote_allow\|max_preset VALUE` | none — delegation policy decides which agents others may start; only the owner changes it | owner outside every managed agent tree, no session | write | home `config.toml`; allowlists take comma-separated `NAME` or `NAME:PROFILE` entries replacing the list, where `NAME` is a built-in provider, `acp` for every ACP harness, or one named ACP harness (`none` writes an explicit empty list, which `config.get` reports as `[]` and an unset list as `absent`); `max_preset` takes `locked`, `default`, `full` or `none`; the whole edited file validates before anything is written; a live host holding the home lease performs the edit and reloads it | `DelegationSetOutput`: resolved value, changed/unchanged and configuration path; comments and layout are preserved | support J2–J5 |
| `config.list` | `config list [--origin] [--limit N] [--cursor C]` | none — configuration is owner administration | owner | read | single config.toml settings and effective origins; bounded pages continue by cursor | `Page<ConfigValue>`: effective redacted settings and optional origins | support J2–J5 |

Plain `se init` (including `--repo DIR`) is managed setup and writes nothing inside the repository; it registers existing repositories idempotently. Its human output ends with the scoped first-launch command, which also appears as literal argv in JSON. Run that command to start the saved initial agent. Managed Claude/Codex launches receive their wiring through launch flags rather than repository/global integration edits. Preserve unrelated files and Git history. Provider is the closed `claude`/`codex` choice; default permissions preserve sandbox/approval behavior, and full bypass requires a saved opt-in profile by name. Diagnostic export writes a new owner-private JSON file in a unique OS temporary directory without starting the host or repairing the source home. It reports unavailable sections and omitted logs explicitly; review it before sharing and delete it when no longer needed. Inspection and repair are mutually exclusive; configuration repair never rotates credentials or restores history, and `--fix` is not an arbitrary filesystem writer, SQL console or grant to weaken those defaults. Remove preserves history; erasure is the separate explicit operation below.

## Runtime, agents and continuity

| Name | CLI path | MCP tool or reason for none | Auth | Effect | Inputs | Output | Journey |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `runtime.up` | `up [--foreground] [--no-migrate]` | none — starts the service hosting tools, not a tool in that service | owner | custody | foreground/background choice, selected home; `--no-migrate` refuses an older store with `needs-migration` before any file changes, naming both schema versions, the backup directory and the newest existing backup | `RuntimeStart`: whether this command started the host (`started`) or found it running, generation, endpoint, exact owner instance and readiness/pending/refusal facts | J2–J4 |
| `runtime.down` | `down [--expected-generation N] [--if-idle]` | none — runtime shutdown is owner administration | owner | custody | current runtime generation/owned instance resolved from protected state; optional conditions that refuse with `state-conflict` and stop nothing: another generation runs, or an agent, external seat, pending claim or unfinished request is live, each one named | `RuntimeStop`: drain/flush and outside stop witness; every owned agent scope stops on all OSes, achieved facts and original-conversation resume argv are printed; partial stop remains incomplete | J3, J5 |
| `mcp.serve` | `mcp [--stdio]` (CLI transport outside the registry) | none — transport lifecycle, not a recursively callable tool | owner | custody | stdio transport choice; per-call session credentials arrive through the protocol | `McpStream`: negotiated JSON-RPC connection, catalogue and typed results; explicit push-unavailable state without a host | J2–J4 |
| `mcp.token` | `mcp token` | none — native header-helper output must not enter model context | either | write | protected launch/session authority or verified owner credential; no secret argv | `AuthorizationHeaders`: renewable bearer returned only to the authenticated helper, never logged; expiry/scope are recorded privately | planned J2–J4 |
| `agent.list` | `agent list [--include-temp] [--only-temp] [--only-active]` | none — owner overview; bound agents use status for their own state | owner | read | project selection, page; retired temporary agents are left out without `include_temp`, `only_temp` keeps temporary agents, `only_active` keeps agents with an open session or a process not recorded as exited, and every filter applies before the page limit | `Page<AgentSummary>`: stable IDs, names, provider/session/resume facts | J2–J4 |
| `agent.create` | `agent add NAME [--provider PROVIDER --model MODEL --external --temporary --idle-ttl SECONDS --can-create]` | `stateengine_agent_create` | either | write | New display name, provider/model and saved safe profile. An Owner creates a permanent seat, or with `--external --temporary` one that is retired after `--idle-ttl` seconds (1–2592000, default 86400) without a live session; `--can-create` grants `agent.<A>.can-create` in the same transaction. Both are Owner-only, and a custom profile that bypasses the sandbox needs human presence. An agent needs its current `agent.<A>.can-create` grant and an allowed provider/harness/profile, and creates a temporary child bounded by `[delegation].ttl_seconds` | `AgentReceipt`: new or idempotently existing identity, immutable creator ID, profile and idle lifetime; no process-start claim | J2, J4 |
| `agent.show` | `agent show AGENT` | none — owner CLI read of saved agent metadata | either | read | owner agent selector; bound agent implicit | `Read<AgentStatus>`: identity/profile, current lifecycle, conversation, capture and resume facts | J2–J4 |
| `agent.rename` | `agent rename AGENT NAME` | none — owner controls identity labels | owner | write | agent selector, new display name | `AgentReceipt`: stable ID, prior/new name and readback; history remains attached | support J2–J4 |
| `agent.configure` | `agent configure AGENT [--harness NAME --model MODEL --reasoning-effort EFFORT --profile PROFILE --role TEXT --expected-harness NAME --expected-model MODEL --expected-profile PROFILE]` | none — owner configures saved agents | owner | write | agent selector, one or more saved settings, optional optimistic preconditions (`expected_harness`, `expected_model`, `expected_profile`); custom sandbox-bypassing profiles require a human terminal | `AgentReceipt`: stable ID, updated harness/provider/model/effort/profile/role; no process-start claim | support J2–J4 |
| `agent.export` | `agent export AGENT [--output FILE]` | none — only the owner carries an agent out of a data home | owner | read | saved agent selector; optional new file, never replaced | `AgentExportOutput`: a versioned bundle of at most 960 KiB with settings, note and newest history, its size and digest, every omitted turn counted by reason, and credentials removed; without `--output` the bundle itself is printed | J3 |
| `agent.move` | `agent export AGENT --output FILE --move-to HOME` | none — only the owner moves an agent to another data home | owner | write | saved agent selector, new file, the owner's own label for the other home; required request key | `AgentMoveOutput`: write receipt and the bundle written first; refuses a live agent, one that holds open assignments, or one that changed since the export; the closed agent keeps readable history and refuses launches, claims and changes | J3 |
| `agent.import` | `agent import FILE [--name NAME --profile PROFILE]` | none — only the owner brings an agent into a data home | owner | write | regular bundle file or `-` for standard input, optional name and permission profile; required request key; a custom profile that bypasses the sandbox needs human presence | `AgentImportOutput`: write receipt, new agent ID, imported counts, `unsupported` parts and `warnings`; a taken name refuses with nothing written, and the same key returns the agent it created | J3 |
| `agent.launch` | `launch AGENT [--resume [SESSION] --provider PROVIDER --model MODEL --task TEXT --detach]` | `stateengine_agent_launch` — bound self or explicit creator- or captain-authorized `target_agent_id`, never an actor override | either | custody | owner selector, implicit self, direct-created target with current create grant, or (as captain) a saved project agent; an agent caller's saved profile must be safe and listed in `[delegation].allow`, except that `[delegation].allow_captain_owner_profiles = true` lets the current captain launch an Owner-created permanent local seat with the profile the Owner saved; fresh conversation by default or explicit verified saved-conversation resume (Owner, self or captain only), optional provider/model/task/detach; existing-but-missing/unverifiable references refuse | `LaunchResult`: launch/session/lifecycle IDs, provider conversation, readiness/refusal, running vs finished facts and resume instruction | J2–J4 |
| `agent.stop` | `stop AGENT [--expected-session SESSION] [--if-idle] \| stop AGENT [--expected-session SESSION] --release \| stop --all` | `stateengine_agent_stop` — bound self or explicit creator- or captain-authorized `target_agent_id`; all is owner-only | either | custody | owner selector/all, implicit self, direct-created target with current create grant, or (as captain) a saved project agent, never another creator's temporary agent; optional `expected_session_id` and `if_idle` preconditions (single-agent only; `if_idle` fails closed with `state-conflict` and `committed: "no"` unless the target is proved idle); exact owned lifecycle resolved and rechecked | `StopReceipt`: per-agent exact-instance witness or unknown population with reason and original-conversation resume command; release relinquishes ownership of an uncontained group after a stop that could not be proved, without signalling or proving exit; `remaining_descendants` names temporary helpers the stop could not end | J3, J5 |
| `agent.wake` | `agent wake AGENT` | `stateengine_agent_wake` — explicit `target_agent_id` (never implicit) with self, creator or captain authorization for sessions | either | custody | explicit running agent target and observed lifecycle; owner, the agent itself, its direct creator with current create grant, or the active project captain (never another creator's temporary agent) | `WakeReceipt`: offered, pending or refused facts (delivered is reserved and never returned); never a spawn or a recipient-read claim | J4 |
| `delegate.start` | `delegate --task TEXT [--role ROLE --provider PROVIDER --harness HARNESS --model MODEL --profile PROFILE --handoff --handoff-from AGENT --handoff-budget BYTES --handoff-since CURSOR --ttl SECONDS --worktree]` | `stateengine_delegate` | either | custody | task, optional role/provider/harness/model/profile/handoff (`--handoff-from`, `--handoff-budget`, `--handoff-since`)/ttl/worktree; owner or agent with active `can-create` grant and `[delegation].allow` `(provider, harness, profile)` allowlist; an agent whose session has ended meanwhile starts nothing; a temporary agent may delegate too while its tree is under `[delegation].max_depth` (default 2, max 4) and its root (the Owner, or a saved agent still holding `can-create`) authorizes it; the child's TTL never outlasts a temporary ancestor, and `[delegation].max_active_per_parent` counts the whole tree; `--worktree` needs a Git project with a commit and refuses a profile with `git_write = true` | `DelegateStartOutput`: temporary agent ID, name, session ID, provider, model, profile, TTL, handoff state and, when requested, the worktree path, branch and base commit | J2–J4 |
| `delegate.cancel` | `delegate cancel AGENT [--expected-creator-session SESSION]` | `stateengine_delegate_cancel` | either | custody | temporary agent ID or name; owner or direct creator with active `can-create` grant; a temporary external agent is Owner-only, and its live seat and helpers end first; `expected_creator_session_id` refuses unless that session created the agent | `DelegateCancelOutput`: agent ID, name, retirement and lifecycle stop facts, and whether its worktree was removed or kept | J3, J4 |
| `continuity.resume` | `resume [--since CURSOR --budget BYTES --limit N] [--preview AGENT]` | `stateengine_resume` | either | read | opaque since cursor, bounded context budget; preview target only for owner | `Resume`: verified principal, continuity/working state, required reads, omissions/deferred retrieval, next cursor and integrity/readiness facts | J3, J4 |
| `handoff.export` | `handoff export [--from AGENT --budget BYTES --since CURSOR]` | `stateengine_handoff_export` | either | read | optional agent selector (required for owner; bound agents default to self), bounded UTF-8 byte budget (256..16384, default 8192), optional opaque since cursor | `HandoffOutput`: deterministic model-agnostic handoff text, byte count, cursor, honest completeness, agent and session | J3, J4 |
| `working_state.get` | `working-state [--agent AGENT]` | `stateengine_working_state_get` | either | read | owner selector or implicit self | `Read<WorkingState>`: text and revision/absence fact | J3 |
| `working_state.set` | `working-state set TEXT [--agent AGENT] --expect REV` | `stateengine_working_state_set` | either | write | text, expected revision or explicit absent sentinel; owner selector or implicit self | `WorkingStateReceipt`: new revision/readback; revision conflict uses the common error channel with expected/current revision and no event | J3 |
| `history.search` | `search QUERY` | `stateengine_search` | either | read | query, authorized record-kind/time filters, page/budget | `Page<SearchHit>`: pointers/snippets, scope/window and omissions; matches are not authority | J3, J4 |
| `history.list` | `history [--agent AGENT --position CURSOR]` | none — agents use search/resume and event_read for bounded retrieval | either | read | owner agent filter or implicit self, position/page | `Page<HistoryEvent>`: attributable turns/messages/decisions within authorized scope | J3, J4 |
| `history.event_read` | `history --event ID [--offset N] [--max-bytes N]` | `stateengine_event_read` | either | read | event ID in authorized project/history scope; a large text body is read in slices (CLI at most 128 KiB each), and a partial slice reports `next_offset` and prints the command that reads on | `Read<HistoryEvent>`: independent committed-event readback, checked source/window and provenance | J3, J4 |

Launch starts a fresh conversation with the durable agent's StateEngine context by default. Explicit `--resume` reopens the latest saved provider conversation; `--resume SESSION` selects an exact saved session ID. MCP accepts `resume: true` or `resume: "session-id"`, and remote launch uses the same selection. If a saved resume reference cannot be verified, refuse with its remedy instead of silently starting fresh. Codex resume prefers the saved thread; when that readable thread reports a system error or stays active through settling, it continues as a new thread forked from the saved one, and Codex must attest that lineage or the resume refuses. Launch auto-starts a standalone runtime when necessary. Provider/model overrides must be compatible with the chosen conversation; changing provider cannot pretend to resume a different provider's conversation. Capture and process facts remain separate from task completion. `--preview` never binds, launches, revokes or acknowledges a session. No polling, process-per-agent engine or legacy launch spelling is implied by these operations.

Resume defaults to 8,192 UTF-8 bytes for its ordinary CLI JSON or MCP reply, previewing up to three recent turns and one unread message within that budget; the linked session-context envelope retains its 32,768-byte default. `provider_summary` holds what Claude or Grapt wrote when it last shortened the conversation, whole or from its open tasks on; it shrinks, then gives way, before a turn does. What is left out of it is counted among the turns left out for Claude, which saves it as one, and as a `provider_summary` omission for Grapt. `--budget` accepts 1,024–1,048,576 and `--limit` accepts 1–100. `--since` accepts only the same admitted principal and target's resume cursor. Packet clipping or a refused source remains explicit, with a count or a named unavailable count and a legal retrieval command. Listing context never acknowledges issued packets or marks mail read.

## Messages

| Name | CLI path | MCP tool or reason for none | Auth | Effect | Inputs | Output | Journey |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `message.send` | `msg send [TO] BODY [--kind KIND --ref ID --reply-to ID]` | `stateengine_msg_send` | either | write | authorized recipient, body, kind, references, optional reply target; REQUIRED request identity; sender bound by authority | `MessageReceipt`: message/event ID, committed/deduplicated state; notification debt/offer distinct from read | J4 |
| `message.inbox` | `msg inbox [AGENT] [--full]` | none — msg_list supplies the bound recipient's unread view | either | read | owner inspection target or implicit self, full-body choice, page | `Page<Message>`: recipient unread window, body completeness and continuation; CLI exits 2 if incomplete | J4 |
| `message.list` | `msg list [--to TO --from FROM --kind KIND --full]` | `stateengine_msg_list` — `full: bool` selects complete bodies | either | read | authorized filters, unread/all view, page, body budget, full-body choice; owner may inspect any project message, session only messages it sent or received | `Page<Message>`: matching records with explicit disposition/body/window facts; full mode returns complete bodies within the byte-capped page and continuation | J4 |
| `message.read` | `msg read ID` | `stateengine_msg_read` | either | write | message ID addressed to the authenticated recipient | `MessageRead`: full bounded message and committed/idempotent read marker; truncated body explicitly incomplete | J4 |
| `message.ack` | `msg ack ID` | `stateengine_msg_ack` | either | write | message ID in self inbox, restricted recipient/message/marker natural identity | `DispositionReceipt`: durable read acknowledgment; no reply or task-completion claim | J4 |
| `message.dismiss` | `msg dismiss ID` | `stateengine_msg_dismiss` | either | write | message ID in self inbox, restricted recipient/message/marker natural identity | `DispositionReceipt`: dismissed/archived fact without claiming read; history remains listable | J4 |
| `external.mail_wait` | `msg wait [--as AGENT --after CURSOR --timeout SECS]` | none — dedicated blocking CLI transport; MCP stdio pipes must never park long-blocking tool calls | either | read | optional `--as AGENT` (Owner terminal targeting a pinned active external seat), optional cursor and bounded timeout (1–300s) | `ExternalMailWaitOutput`: `messages`/`busy`/`empty`, `session_id`, pending message IDs, cursor, `complete`; never marks read | J4 |
| `external.session_activity` | `msg activity busy\|idle [--as AGENT]` | none — reported by an external seat's runner, not by the agent mid-turn; managed seats' turns are observed by the host | either | write | `busy` or `idle`; the seat's own external capability, or an Owner terminal with `--as AGENT` naming an active external seat; managed sessions refuse | `ExternalSessionActivityOutput`: project, agent, session, state, `turn_ended`; in-memory on the seat's lease, so revocation, replacement or expiry clears it | J4 |
| `external.list` | `external list` | none — out-of-band Owner seat control outside StateEngine-managed agent trees (human terminal or the owner's own standalone agent; StateEngine child seats are refused) | owner | read | optional project filter | `ExternalListOutput`: pending claims and unexpired active external leases | J2 |
| `external.approve` | `external approve CLAIM_ID\|AGENT` | none — out-of-band Owner seat approval outside StateEngine-managed agent trees (human terminal or the owner's own standalone agent; StateEngine child seats are refused) | owner | write | pending claim ID from `se external list` or bridge stderr, or an agent name or ID with exactly one pending claim (zero or several refuse and list them) | `ExternalApproveOutput`: one-shot approval, atomic exclusivity check, capability delivered exclusively over waiting bridge's native IPC channel | J2 |
| `external.revoke` | `external revoke AGENT` | none — out-of-band Owner seat revocation outside StateEngine-managed agent trees (human terminal or the owner's own standalone agent; StateEngine child seats are refused) | owner | write | project and agent name or ID | `ExternalRevokeOutput`: durable `SessionRevoked` + `CredentialRevoked` fenced by `(session_id, lease_generation)`; the agent's temporary helpers stop before the reply | J2 |

Listing never creates or changes read/delivered markers, including `msg list --full` / MCP `full: true`; `message.read` remains the recipient-marking path. Full mode stops before a body that would exceed the page's byte cap and returns continuation instead of silently truncating that body; the explicit too-small-budget remedy applies when even the first full item cannot fit. Owner full-body inspection covers any message in the selected project; a session can list full bodies only for messages it sent or received. Delivered, read, dismissed, replied and task-completed are distinct; internal mail settlement records actual consumer observations rather than manufacturing a public completion verb. No PostgreSQL mirror retry flags or repair commands survive into these inputs. Working-state compare-and-set conflicts require a reread rather than an unconditional overwrite retry. Decision-ledger commands are retired; previously recorded events remain readable through `se history`.

`se msg list --follow` streams the owner's own inbox in chronological, bounded
pages over one authenticated connection. It includes read mail so another
terminal's read marks cannot hide a new arrival, and accepts the usual sender,
kind, body and page-size options. `--to` and `--box sent` are incompatible.
Following never marks a message read. Each page flushes immediately and prints a
`Follow cursor`; restart with `--cursor CURSOR` and the same filters to continue
after the last returned message. JSON output carries that cursor in
`window.to`. Preserve incomplete-page and body-preview facts as for an
ordinary list; a stale or invalid cursor fails explicitly.

The same command works over SSH: `ssh HOST se --project PROJECT msg list --follow`.
Idle connections send a cursor-only keepalive every ten seconds, without reading
the store. JSON keepalives have `type: "idle"` and `cursor`; human output repeats
only the cursor. A closed output pipe is detected on the next keepalive.
Interrupt, termination or terminal hangup uses the ordinary OS signal exit status
and closes the client and its subscription, including when stdout is stalled.
The last flushed page already contains the cursor needed to restart.

## Integration entry points

| Name | CLI path | MCP tool or reason for none | Auth | Effect | Inputs | Output | Journey |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `session.begin` | `session begin` (hidden) | none — trusted integrator establishes the capability before tools can act | owner | write | project/agent selection, provider-native session identity and capture consent, caller-proved integration binding | `SessionBegin`: binding/session ID, external capability through protected output or embedded in-process handle without credential issuance; explicit unbound/incognito result | planned J2, J3 |
| `session.context` | `session context` (hidden) | none — Grapt/harness context DTO; tools use resume | session | read | bound session, byte budget and since cursor; capability through protected stdin/per-call metadata | `SessionContext`: versioned Grapt context family, packet/identity/model input, truncation and warnings | J2, J3 |
| `session.turn` | `session turn` (hidden) | `stateengine_session_turn` | session | write | bounded canonical role/content/time/provider session/turn/source evidence via stdin or typed input; verified capture consent | `TurnReceipt`: captured/duplicate/suppressed/refused identity and committed event reference | planned J2–J4 |
| `session.publish_turn` | `session publish-turn TURN_JSON` | `stateengine_session_publish_turn` | either | write | bound self, or owner-selected `target_agent_id` and `session_id`; conversation, harness, model and harness turn identity, completion time, role; optional bounded body text with omitted byte count and SHA-256; reported usage (cost only when reported), diff counts and paths, decision, nesting. One prose body that `forget` erases | `SessionPublishTurnOutput`: agent, session, harness turn ID, store cursor, whether prose was stored and matched its digest, write receipt (committed or replayed) | J3 |
| `session.end` | `session end` (hidden) | none — integrator lifecycle; not model-controlled credential management | either | write | owner-selected session or bound self, expected generation, end reason | `SessionEnd`: flushed capture/cursor and durable revocation result; no implicit process-stop claim | planned J3, J5 |
| `hook.claude` | `hook claude EVENT` (hidden) | none — native versioned hook stdin/stdout protocol, not MCP | session | read for session-start; write for prompt/stop/stop-failure | event enum `session-start`, `prompt`, `stop`, `stop-failure`; native payload, bound launch/session capability and transcript evidence | `HookResult`: session-start context or capture/failure receipt; harness stdout protocol and explicit failed/suppressed capture facts | J2–J4 |

Integration secrets never travel in process-visible argv, logs or public receipts. A capability is verified per call, including a multiplexed connection; invalid/revoked credentials never fall back to the owner. Anonymous/incognito context is a neutral adapter result without private history, not a route into the authenticated context operation. `session.begin` and provider hooks cannot bind from a claimed session ID alone. The session-start hook is read-only because launch/begin establish the binding first; an unmanaged adoption must complete that binding before private context is returned. Hook failure may preserve the provider's startup availability, but exit 0 is never proof of capture.

Managed agent custody uses the host and exact native-instance rechecks; launch may auto-start through the private runtime bootstrap. There is no public daemon command or arbitrary process.start/control/list service. A hostless transport reports unavailable or uses its admitted bootstrap path before dispatch, retaining the request identity and any pending result.

Library lifecycle methods (`open`, capability verification, tool catalogue/call, mail subscribe/settle, drain/reopen) are typed service/transport seams, not extra user operations or generic dispatch backdoors. Mail delivery and capture catch-up are internal work under the admitted session authority. No public `msg deliver`, `mail wait`, arbitrary hook event, Codex hook fork, generation-restart command or remote-process verb is admitted here; managed Codex uses app-server and Grapt uses direct library calls.

## Data protection, import and optional code map

| Name | CLI path | MCP tool or reason for none | Auth | Effect | Inputs | Output | Journey |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `store.restore` | `restore` | none — separate human-only history recovery | owner | write; custody for affected agents | required key; printed newest verified valid automatic backup, exact agents/credentials affected and events lost; human-presence check | `RestoreResult`: preserved corrupt source, independently verified restored store, lost interval/count or explicit unknown/refusal; no salvage | support J3, J5 |
| `credential.recover` | `credential recover` | none — offline local owner recovery; no agent or MCP session may recover credentials | owner | custody | stopped, already initialized home whose credential file is missing; exact OS owner outside every agent tree; no terminal needed; `--read-only`, `--as` and session callers refuse | `CredentialRecoverOutput`: `recovered`, or `already_present` with the credential unchanged; a running host, or an unreadable or malformed credential, refuses; never credential bytes or a digest. A new credential signs out machines paired for remote access | support J3, J5 |
| `credential.rotate` | `credential rotate` | none — separate human-only credential replacement | owner | write; custody for affected sessions | required key, printed exact credential/session consequences, human-presence check | `CredentialRotation`: revoked sessions and new credential readback; never an implicit config repair | planned, support J3, J5 |
| `installation.uninstall` | `uninstall` | none — human-only installation removal | owner | custody | required key, printed owned install/integration/PATH plan and affected agents/credentials, human-presence check | `UninstallResult`: exact stops/revocations, removed owned files/integrations and restored managed PATH, independent fresh-shell readback; repositories/history preserved | J5 |
| `store.import_node` | `import --from-node PATH` (optional `import` build feature; not in the standard release archive) | none — explicit owner migration of historical data | owner | write | original Node state root, supported format versions, import identity; no executable callbacks | `ImportReceipt`: source provenance, imported/deduplicated/rejected counts, omissions and resume-binding results; originals retained | support J2–J4 |
| `store.forget` | `forget --event ID [--event ID...] [--plan DIGEST --yes]` | none — human-only irreversible secret erasure | owner | write | required key, explicit captured-record IDs/revisions, printed erase plan and its digest, which `--plan DIGEST --yes` confirms only while the plan still matches, and human-presence check; no typed-ID prompt; no broad text selector | `ErasureReceipt`: erased bodies and derived copies, preserved non-secret audit fact, backup/residual-copy limitations or honest refusal | support J3, J5 |
| `atlas.ask` | `atlas QUESTION...` (or `atlas ask QUESTION...`) | `stateengine_atlas`; `impact --diff [BASE]` as its query runs `atlas.impact` | either | read | one to eight questions, each a name, path, path:line, quoted text, regex or description, told apart by their form; one budget shared by all; a cursor continues one question | `AtlasAsk`: for each question how it was read and an inspect answer, a find answer, or its own refusal; an unknown name is searched for in the same call; exit status is success when any question was answered | optional J2–J4 |
| `atlas.find` | `atlas find QUERY` | none — agents ask `stateengine_atlas`; this command adds filters by kind, path and language, and pages | either | read | name/text query, scope, limit/budget; kind `all` searches symbols, paths and live text, and records only by their own kind | `Page<CodeHit>`: path/line/kind pointers, symbol/text method, coverage and index state | optional J2–J4 |
| `atlas.inspect` | `atlas inspect TARGET` | none — agents ask `stateengine_atlas`, which returns the same for a name, path or path:line | either | read | path, path:line or symbol name as a plain string, page size cap, budget | `AtlasInspect`: the defining file's outline (compact text counts a symbol's other declarations), refs, impact (dependents within two hops, possible tests, linked records) and its last seven days of changes with their witnessed authors, each with its own coverage; refs and changes continue alone with `--section NAME --cursor MORE` | optional J2–J4 |
| `atlas.refs` | `atlas refs SYMBOL` | none — agents ask `stateengine_atlas` with section refs; this command pages them by kind | either | read | typed symbol/path selector, page | `Page<Reference>`: import/call/type sites, enclosing symbol, resolved/name-only confidence and omissions | optional J2–J4 |
| `atlas.impact` | `atlas impact TARGET` or `atlas impact --diff [BASE]` | none — agents ask `stateengine_atlas`: `impact --diff [BASE]` for this report, section impact for one target. A diff combines what the working tree changed against its base, symbol by symbol where it can (an empty base is refused) | either | read | path, path:line, `path::name` or symbol selector, or a diff base revision; bounded depth at most 3, budget; one page, no cursor | `Impact`: bounded dependent graph, files whose code uses the name with no resolved import marked as possible callers, which definition a caller of a shared name reaches, per-hop confidence, test references (a complete walk that finds none, and no test naming the target, says so) and omitted frontier; a diff adds the changed paths it read (at most 32) and is incomplete past them. A diff walks only the symbols its changed lines touch (`diff.symbols`); a file is walked whole when a changed line is outside every symbol (an import or comment beside a touched symbol does not count), when it is new, deleted, binary, a test, over 512 KiB, not indexed as it is now or touches more than 12 symbols, or when not every file that may still name a symbol it lost could be read. `diff.names` lists what was renamed, moved, removed or declared differently, with each line that still uses it and full counts (`complete` is false when some file was not read); `diff.removed` keeps the plain list of lost names. `diff.changed_tests` lists changed tests, `diff.edits` up to five edits by other agents in the last day that StateEngine witnessed. `co_changed` lists up to eight more files that at least two of the last 1,000 first-parent commits changed together with the target; merges and commits over 40 files are left out, it is never a caller or test, and it is empty without Git history | optional J2–J4 |
| `atlas.changes` | `atlas changes [--since WHEN]` | none — agents ask `stateengine_atlas` with section changes for one target; this command reads the project's, and pages | either | read | duration, ISO time, commit SHA or prefix, cursor or Unix ms baseline, or bound agent's saved index cursor, page | `Page<CodeChange>`: added/removed/signature/body changes, dependent counts, author hints (`Witnessed` by an edit hook the change followed, `Captured` from a Claude Code or Codex transcript edit that completed when the change was seen, else `Unknown`: manual, shell, Git, ACP, Pi and disputed edits stay unattributed; a captured edit's own record is private and found with find kind `edit`) with the time each was observed and completeness | optional J3, J4 |
| `atlas.outline` | `atlas outline PATH` | none — agents ask `stateengine_atlas` with section outline; this command prints it alone | either | read | a file: its path, the end of it, or a name it declares; page size cap, budget; one page, no cursor | `Read<Outline>`: symbol tree, locations, supported/skipped/partial/index facts | optional J2–J4 |
| `atlas.map` | `atlas map` | none — an agent's resume context carries a map; this command prints it alone | either | read | budget only; no cursor or limit | `RepoMap`: largest areas by file count and most-imported files with their first declarations, trimmed to the budget, with completeness and currency | optional J2–J4 |
| `atlas.trace` | `atlas trace FROM TO` | none — agents ask `stateengine_atlas` how one function reaches another; this command sets the depth | either | read | function, `Type::method`, type, path or path:line for each end; depth at most 8; budget; one page, no cursor | `Trace`: at most three shortest ways, each call with its line, code and whether it is certain or possible; with none, how far each end was followed, the nearest pair and a way back if there is one. Where a language's imports are not followed, `complete` is false and its coverage lists `UnresolvedImport`: an empty answer is unknown, not none | optional J2–J4 |
| `atlas.callers` | `atlas callers TARGET` | none — agents ask `stateengine_atlas` who calls a function; this command sets the depth | either | read | the selectors of `atlas.refs`; depth at most 8, default 2; budget; one page, no cursor | `Trace`: a tree of callers with entry points marked, tests in one line, a cycle shown once, and counts of what was cut, not followed or unclear | optional J2–J4 |
| `atlas.calls` | `atlas calls TARGET` | none — agents ask `stateengine_atlas` what a function calls; this command sets the depth | either | read | the selectors of `atlas.refs`; depth at most 8, default 2; budget; one page, no cursor | `Trace`: what the function calls, where each is defined, and counts of what was cut, not followed or unclear | optional J2–J4 |
| `atlas.coverage` | `atlas coverage` | none — an owner's check that nothing was missed; every agent answer already says when the index is incomplete | either | read | budget only; no cursor or limit | `RepoCoverage`: files indexed in full out of all that belong, counted again from the folder and from Git's own list; then every file or folder that is not, by reason, with its size when it is known, and how many more names there are; `left_over` names what is in the index but no longer belongs. `full` is set only when nothing is missing or left over and nothing kept that from being checked | optional J2–J4 |
| `atlas.augment` | none — private native provider augmentation only | none — the provider hook uses authenticated native IPC, never a model tool | session | read | symbol or absolute native file target, optional root; bounded by an ingress deadline | `AtlasHookOutput`: at most 600 bytes of provider JSON; empty means no confident augmentation. An edit target also notes in host memory, for 30 seconds, which agent is about to edit the file; it names an author only if the file then changes | J3 |


Atlas is built after journeys and live handover and never holds a milestone. Atlas is compiled only into the standalone `se`; it is enabled by default and can be disabled with `atlas.enabled = false` in config.toml; a host without an installed Atlas controller reports it unavailable. The five read commands remain discoverable in help; a query needs an installed and enabled controller; status reports unavailable/disabled/absent/updating explicitly. `se config get/set` supports saved agent settings and the `[delegation]` allowlists and ceiling only. Edit the selected config.toml and restart with `se down` then `se up` using the same --home to apply Atlas changes. The native Atlas owner runs on Linux, Windows and macOS; a host composition without it reports the controller unavailable explicitly. `se atlas` lists the five query commands. Indexing runs inside the host on one writer thread per registered worktree; there is no separate indexing process. There is no project settings layer or second Atlas administration family. Reads never trigger an unbounded cold index, and optional resume enrichment is read-only and budgeted. Indexing owns a separate rebuildable code-only database; it is never the source of turns/messages/decisions. Disabled builds refuse explicit Atlas CLI invocations with an actionable feature-unavailable error and advertise no phantom tools.

Import keeps user identities, agents/profiles, messages/dispositions, decisions, working state, turns, conversation references and provenance, mapping legacy IDs to typed IDs without promoting dead process IDs or old credentials to live authority. Imported agent aliases may remain lookup data, but there is no alias-creation operation: stable IDs and rename cover new naming. Imported conversation references must remain usable by default launch or carry an explicit unsupported/missing-reference result. There is no rollback writer into Node formats or full fleet import. Forget is the plan's explicit privacy exception to append-only content preservation: a redaction marker alone is insufficient. It must account for projections, search, WAL/free pages and retained backups before claiming erasure; inaccessible copies are named, never silently treated as erased. Removal and import cannot invoke it implicitly.

`runtime.blocking_jobs` caps finite host work at 2–8 concurrent jobs. The default uses available native cores, bounded to 2–8; an explicit setting is also capped by that core budget. If only one core is available, or the core count cannot be observed, the host keeps the original one foreground slot plus one independent maintenance slot. Set `blocking_jobs = 4` in the `[runtime]` table of the owner's config.toml; it takes effect on the next host restart. General file-setting CLI commands are deferred beyond wave 1. The setting is owner configuration and carries human-only policy for the general-setting CLI; at most one job performs maintenance, and the SQLite writer remains single.

General configuration resolves flag > documented environment variable > config.toml > default; no cwd/project settings layer is read. Generic config get/set/list accepts no project override. The `agent.<AGENT>.profile`, `.model`, `.can-create` selectors are explicit canonical agent-record reads/updates, not a second configuration source; these alone use owner project resolution. Apply Atlas file settings by restarting the same data home; general file-setting CLI commands remain deferred, except the owner's `se config set delegation.allow|remote_allow|max_preset`, which applies to the next call. `se config get` also reads `delegation.max_active_per_parent`, `ttl_seconds`, `max_depth` and `allow_captain_owner_profiles`, which change only by editing config.toml. Profiles only opt into bypass by explicit saved name.

Every hazard prints a concrete plan before effects: targets, agents ended, credentials revoked/rotated, events lost and retained copies. Remove/forget/restore/rotate/uninstall/doctor-fix require owner human presence outside agent ancestry, with the same-user limitation printed; no typed-ID prompts. Import prints source/family/conflict plans and keeps originals read-only. Startup migration prints its supported additive/pre-backup plan automatically; unsupported paths refuse. NORMAL may lose multiple recent ordinary commits on power/OS loss, not application crash.

Default Grapt exit with live agents hands back to a detached `se up`, which exits ten minutes after its last live agent. This differs from ordinary `se down`, which stops its owned scope on every OS. Embedded binding returns an in-process session handle without credential commits. Done includes real Claude and Codex, all five journeys on Windows/Linux/macOS, standalone and embedded; Windows/Linux is intermediate and the macOS pass qualifies before alpha. Live handover remains before alpha.

### Windows installation.uninstall

On Windows, the installed `se uninstall` process exits **75 (deferred)** after
native helper authorization because its actual exit is required for image
removal. It retains the full achieved `se.uninstall/v1` report and original
request key, with post-exit effects pending; this is not a successful uninstall.
For a final caller-visible status, start with the matching archive's
`uninstall.ps1`: it keeps the human console, waits for the helper verdict and
independently checks its own installed image and record plus helper staging
absence before returning zero. Both `--home DIR` and `--home=DIR` override
`SE_HOME` when selecting that record, using the native command's precedence. PATH before/after and its witness come
from the native parent only; the script's final readback covers file cleanup. JSON is one
`se.uninstall-completion/v1` object with the original `se.uninstall/v1` snapshot
in `achieved`; its historical pending outcomes remain labelled pending. A direct
handoff prints the exact paths to inspect with PowerShell `Get-Item -LiteralPath`;
not-found proves absence, while access errors leave the outcome unresolved.
Do not retry a removed installed executable; use the matching archive for recovery.


## Generation, errors and execution boundaries

The rows become one `ops![...]` registry: operation metadata declares CLI path(s), MCP name or explicit reason, auth, effect, runtime requirement and API introduction version. Each operation has one closed input type, one versioned output type and one executor. CLI, MCP and direct library callers share its validation, authorization and behavior, including hook-event variants. CLI-only and MCP-only reasons are registry metadata, not hand-maintained allowlists. No arbitrary extension loader or `tools(call=...)` escape hatch expands this set.

`tools/list` and `Host::tools` return that session's available rows and generated input/output schemas, respecting authorization/features. Catalogue exposure policy can vary without adding callable names. Help, schema export, protocol initialize/ping and non-private liveness are transport/discovery behavior; they do not acquire history through anonymous metadata access. Endpoint routing/host migration details, cache sizes and FULL/NORMAL durability choice belong in host/store design; this allowlist does not settle them or authorize a second write implementation.

Reads may use direct store readers; writes share the canonical store transaction implementation whether reached through the host or an admitted hostless CLI path. Runtime ownership is distinct from owner authorization: a session-authorized launch still needs the runtime, while an owner read need not start it. Only the host migrates store schemas; newer stores refuse incompatible binaries with a remedy. Supported additive migrations apply automatically at sole-owner startup after verified pre-migration backup. An old running host refuses with `run se down first`; too-new/unsupported stores refuse. No approval token or manual migration step is required. Automatic backups run start-of-day and clean shutdown; the public manual backup and salvage operations are deferred. `se restore` is a separate human-only owner action selecting newest valid backup and preserving the corrupt source. `doctor --fix CHECK-ID` never rotates credentials or restores history and cannot claim unreadable data was repaired to zero.

All operations return structured errors with code, class, detail and remedy. Human rendering names a cause and legal next action; JSON goes to stdout, diagnostics to stderr, MCP reports the same structured error with `isError`. CLI exits are 0 complete (including measured absence/zero), 1 failed/refused, 2 incomplete, 3 unreadable, 4 unknown target and 64 usage. An owner `resume --preview` also exits 0 when its only omissions are recent turns dropped to fit the packet byte budget; the omission notices, recovery commands and `complete: false` remain. Source-page limits, other omissions, integrity failures and incomplete bound-agent resumes retain their nonzero exits. `Read<T>` state and list completeness remain in the payload even when a renderer selects a nonzero exit. Session context and Claude hook output retain their versioned consumer framing instead of ordinary command JSON.

The output families retain explicit decoder boundaries: setup's `stateengine-init/v1` profile, stop's `seat-stop/v1` receipt/resume reference, and Grapt's `secode.session-context-v1` contract remain recognizable to their supported consumers or require an explicitly negotiated new version. The Grapt context preserves packet/project/agent/session/provider identity, assembled model input, UTF-8 byte size, truncation, continuity and warnings; a generic resume object is not a substitute. Supporting a stored handle or DTO version does not execute an old CLI/MCP name.

## Old spellings: refuse with a static rename hint

This table is compatibility metadata, **not executable aliases**. Recognized old syntax returns a `renamed` usage refusal and a literal replacement template, without loading a handler, selecting an actor, modifying data or forwarding arguments. A replacement containing placeholders must be completed by the caller. Existing history/stop-handle payloads remain migration inputs; that does not make an old command executable. Newly valid subcommands of `agent`, `session`, `msg` and `hook` use the allowlist above.

| Old syntax | Replacement hint |
| --- | --- |
| `projects` | `status --all` |
| bare `stop` (only presentation flags may follow) | `down`; an agent target is never discarded |
| `floor-event` | `history --event ID` |
| `capture-status`; `context`; `init --status` | `status` |
| `working-state-show`; `working-state-set` | `working-state`; `working-state set TEXT --expect REV` |
| MCP `identity_whoami`, `project_status`, `context_packet`, `working_state_get`, `rawlog_search` / `memory_recall`, `floor_event`, `seat_launch`, `seat_stop`, `seat_launch_status`, `atlas_query` (all prefixed `stateengine_`) | corresponding `whoami`, `status`, `resume`, `resume`, `search`, `event_read`, `agent_launch`, `agent_stop`, `status`, `atlas_find` tool (no per-agent status tool is registered yet; owners use CLI `agent show AGENT`); corrected arguments required |
| MCP `stateengine_agent_rename`; `stateengine_tools` call proxy | owner CLI `agent rename AGENT NAME`; native tools/list and direct allowed tool calls, respectively |

The CLI retains replacement hints only for commands with a supported replacement above. Other obsolete inputs go through the current generated grammar and receive its ordinary unknown-command or unknown-flag refusal with current help, before opening state. No catalog of obsolete operator commands is compiled into the CLI. No old MCP tool is advertised, and no unlisted command/tool, legacy actor/root flag, environment switch or Node module name grants another operation.

## Assignments

A project captain or its owner can open work with `se assignment write --action open --assignee AGENT --body TEXT`. The assignee uses the same command with `--assignment EVENT_ID` and `--action accept`, `done`, `block`, or `hand-back`. Blocked work needs a reason; an assignee can accept it again after the blocker clears. Each change records a floor message. `se assignment list` shows open and blocked work; the assignment ID identifies the opening event for `se history --event EVENT_ID`. Use `--cursor` for the next page.

| Name | CLI path | MCP tool or reason for none | Auth | Effect | Inputs | Output | Journey |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `captain.set` | `captain set CAPTAIN` | none — only the owner can change the project captain; use se captain set from an owner terminal | owner | write | registered agent name or ID, or me; required request key | `CaptainSetOutput`: set captain, write receipt, previous captain and one-agent-project read | J3 |
| `captain.clear` | `captain clear` | none — only the owner can clear the project captain; use se captain clear from an owner terminal | owner | write | required request key | `CaptainClearOutput`: write receipt and remaining captain fact | J3 |
| `captain.show` | `captain show` | `stateengine_captain_show` | either | read | none | `CaptainShowOutput`: current captain or explicit absence | J3 |
| `assignment.write` | `assignment write --action ACTION --body TEXT [--assignee AGENT \| --assignment EVENT_ID]` | `stateengine_assignment_write` | either | write | action open/accept/done/block/hand-back; assignee for open, assignment ID for a transition; nonempty bounded body; required request key | `AssignmentWriteOutput`: assignment ID, new state and write receipt; each change records a floor message | J3 |
| `assignment.list` | `assignment list [--limit N --cursor C]` | `stateengine_assignment_list` | either | read | page limit 1–100 (default 20), cursor | `Page<AssignmentRow>`: open and blocked assignments with assignee, state, revision and latest event | J3 |

Crew can omit the recipient for a `question`, `blocker`, or `done` message to send it to the current captain. Explicit recipients and verified reply routes continue to work. A missing or changed captain produces a refusal rather than guessing a destination.

## Chief of Staff

The Owner can set up one Chief of Staff per data home with `se chief init`. It lives in its own coordination home, which holds its saved agent, profile and records without any repository; the coordination home never appears in project lists, pickers or `se status --all`, and cannot be selected with `-p`, except by its exact ID in the launch, resume and stop commands StateEngine prints for the Chief of Staff. The Chief of Staff may act only on projects their Owner attaches with `se chief attach PROJECT`; `se chief revoke PROJECT` ends that at once, because every Chief of Staff write and read checks the attachment in the same store transaction. Projects that are never attached see no change.

The Owner starts the Chief of Staff with `se chief launch` (Claude or Codex, `--detach` for headless), reopens its saved conversation with `se chief resume [SESSION]` and stops it with `se chief stop`. These run the ordinary launch, resume and stop in the coordination home, and the managed Chief of Staff works in a private `coordination` folder inside the data home. Instead of a managed launch, the Owner can connect the Chief of Staff from their own client with `se mcp --stdio --as <chief>` and no `-p`; naming a project for it is refused with that bare form. `se chief show` prints that command. `se chief status`, and `stateengine_chief_status` for the Chief of Staff itself, report every attached project's captain, open, working and blocked assignments, unread mail for the Chief of Staff there and alerts, read through that project's own attachment check; private mail, transcripts and capture sources stay hidden, and a revoked project drops out of the next report.

The Chief of Staff directs a project only through its active agent captain, never past it to the crew. `se chief send PROJECT TEXT`, `se chief assign PROJECT TEXT` and `se chief wake PROJECT` (MCP `stateengine_chief_send`, `stateengine_chief_assign` and `stateengine_chief_wake`, with the project as `target_project`) send the captain mail, open an assignment for it, or offer a running captain its pending mail; the Owner may run them too. Each names an attached project by name or ID and refuses with the step that works when the project is not attached, has no agent captain, or, for a wake, its captain is not running. The store re-checks the attachment and the captain inside every write, the Owner's included, so a revoke or a captain change that lands first leaves nothing written; a wake re-checks both just before it offers the mail.

A project's active captain escalates with `se chief escalate TEXT` (`stateengine_chief_escalate`, kind `blocker` unless `--kind` says otherwise); other crew, and projects that are not attached, are refused. The mail stays in the project, where `se chief status` counts it as unread, and StateEngine writes a short note in the coordination home naming it, which wakes the running Chief of Staff through its own inbox unless `--no-wake` was given. The Chief of Staff lists that mail with `se chief inbox [PROJECT]` (`stateengine_chief_inbox`), one page per attached project with complete bodies, and marks one read with `se chief read PROJECT MESSAGE` (`stateengine_chief_read`) or dismisses it with `se chief dismiss PROJECT MESSAGE` (`stateengine_chief_dismiss`); for the Owner, `chief read` is an inspection that leaves it unread.

With captain nudges on, an attached project's captain that sits idle on open assignments is nudged like crew, and once the attempts are spent the Chief of Staff gets one stuck alert, which wakes it the same way; so does crew left idle in an attached project with no agent captain. Attempts and the single alert are counted from stored mail, so a host restart neither repeats nor forgets them. Projects that are not attached keep the captain-only behaviour.

| Name | CLI path | MCP tool or reason for none | Auth | Effect | Inputs | Output | Journey |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `chief.init` | `chief init [--name NAME] [--provider claude\|codex]` | none — only the owner sets up the Chief of Staff; use se chief init from an owner terminal | owner | write | optional saved name (default `chief`), optional provider; required request key | `ChiefInitOutput`: whether this call created the home, the home and its Chief of Staff, and the write receipt when created | J3 |
| `chief.show` | `chief show` | none — only the owner inspects the Chief of Staff and its attached projects; use se chief show | owner | read | none | `ChiefShowOutput`: the coordination home and Chief of Staff or explicit absence, and every attachment with its project name read and state | J3 |
| `chief.attach` | `chief attach PROJECT` | none — only the project owner attaches a project to the Chief of Staff; use se chief attach from an owner terminal | owner | write | registered project name or ID (selects it like `-p`); required request key | `ChiefAttachOutput`: attached project and write receipt | J3 |
| `chief.revoke` | `chief revoke PROJECT` | none — only the project owner revokes a Chief of Staff attachment; use se chief revoke from an owner terminal | owner | write | registered project name or ID (selects it like `-p`); required request key | `ChiefRevokeOutput`: revoked project and write receipt | J3 |
| `chief.launch` | `chief launch [--task TEXT] [--detach] [--force]` | none — only the owner launches the Chief of Staff; use se chief launch from an owner terminal | owner | custody | optional task, surface and consent to replace a live session; required request key | `LaunchReply`, as `launch` reports it for the Chief of Staff in its coordination home | J3 |
| `chief.resume` | `chief resume [SESSION] [--detach] [--force]` | none — only the owner resumes the Chief of Staff; use se chief resume from an owner terminal | owner | custody | optional saved session (default the latest), surface and consent to replace a live session; required request key | `LaunchReply`, as `launch --resume` reports it | J3 |
| `chief.stop` | `chief stop [--release]` | none — only the owner stops the Chief of Staff; use se chief stop from an owner terminal | owner | custody | optional resource release; required request key | `StopResult`, as `stop` reports it | J3 |
| `chief.status` | `chief status` | `stateengine_chief_status` | owner or the Chief of Staff | read | none | `ChiefStatusOutput`: the Chief of Staff or explicit absence, and per attached project its name, roots, captain and session, assignment counts and oldest summaries, unread mail for the Chief of Staff, and alerts; one unreadable project is reported without hiding the rest | J3 |
| `chief.send` | `chief send PROJECT TEXT [--kind KIND] [--ref ID] [--reply-to ID] [--no-wake]` | `stateengine_chief_send` | owner or the Chief of Staff | write | attached project name or ID (`target_project` in MCP), message text, optional kind (default `note`), refs, reply-to and quiet; required request key | `MessageOutput` receipt for mail to the project's active captain | J3 |
| `chief.assign` | `chief assign PROJECT TEXT` | `stateengine_chief_assign` | owner or the Chief of Staff | write | attached project name or ID, assignment text; required request key | `AssignmentWriteOutput` for the assignment opened for the project's active captain | J3 |
| `chief.wake` | `chief wake PROJECT` | `stateengine_chief_wake` | owner or the Chief of Staff | custody | attached project name or ID | `WakeResult` for the project's running captain; refused when it has no agent captain or the captain is not running | J3 |
| `chief.inbox` | `chief inbox [PROJECT] [--all] [--limit N] [--cursor C]` | `stateengine_chief_inbox` | owner or the Chief of Staff | read | optional attached project, read mail too, per-project limit, and a cursor for one named project | `ChiefInboxOutput`: per attached project, its page of mail to the Chief of Staff with complete bodies, or why it is unreadable | J3 |
| `chief.read` | `chief read PROJECT MESSAGE [--budget BYTES]` | `stateengine_chief_read` | owner or the Chief of Staff | write | attached project name or ID, message ID, reply budget | `MessageReadOutput`: the complete message, marked read when it is addressed to the Chief of Staff, otherwise an inspection | J3 |
| `chief.dismiss` | `chief dismiss PROJECT MESSAGE` | `stateengine_chief_dismiss` | owner or the Chief of Staff | write | attached project name or ID, message ID | `DispositionReceipt` for mail addressed to the Chief of Staff | J3 |
| `chief.escalate` | `chief escalate TEXT [--kind KIND] [--ref ID] [--reply-to ID] [--no-wake]` | `stateengine_chief_escalate` | session (the project's active captain) | write | message text, optional kind (default `blocker`), refs, reply-to and quiet; required request key | `MessageOutput` receipt for mail to the Chief of Staff the project is attached to | J3 |

## Generated command inventory

This block is generated from the `ops!` registry in `crates/se-core/src/ops/mod.rs` and the design tables above; `cargo test` fails when it drifts from either source. Regenerate with `SE_OPS_INVENTORY_UPDATE=1 cargo test -p se-core --test ops_inventory_drift`.

<!-- BEGIN GENERATED: ops-inventory (do not edit between the markers) -->
Registered: 98 operations (85 core, 13 Atlas), 41 MCP tools (40 core, 1 Atlas). Planned: 5 operations, 1 MCP tool.

| Operation | CLI | MCP tool | Auth | Effect |
| --- | --- | --- | --- | --- |
| `atlas.augment` | none — Private native provider augmentation only. | none | session | read |
| `atlas.ask` | atlas ask | `stateengine_atlas` | either | read |
| `atlas.find` | atlas find | none | either | read |
| `atlas.inspect` | atlas inspect | none | either | read |
| `atlas.refs` | atlas refs | none | either | read |
| `atlas.impact` | atlas impact | none | either | read |
| `atlas.changes` | atlas changes | none | either | read |
| `atlas.map` | atlas map | none | either | read |
| `atlas.coverage` | atlas coverage | none | either | read |
| `atlas.outline` | atlas outline | none | either | read |
| `atlas.trace` | atlas trace | none | either | read |
| `atlas.callers` | atlas callers | none | either | read |
| `atlas.calls` | atlas calls | none | either | read |
| `client.watch` | watch | none | owner | read |
| `remote.prepare_send` | none — Internal protected source IPC prepares CLI pending output; no remote capability or public tool. | none | either | read |
| `remote.list` | remote list | `stateengine_remote_list` | either | read |
| `remote.atlas` | remote atlas | `stateengine_remote_atlas` | either | read |
| `remote.watch` | remote watch | `stateengine_remote_watch` | either | read |
| `remote.launch` | remote launch | `stateengine_remote_launch` | either | write |
| `remote.stop` | remote stop | `stateengine_remote_stop` | either | write |
| `remote.delegate` | remote delegate | `stateengine_remote_delegate` | either | write |
| `remote.send` | remote send | `stateengine_remote_send` | either | write |
| `meta.version` | --version | none | either | read |
| `meta.help` | help | none | either | read |
| `meta.guide` | guide | `stateengine_help` | either | read |
| `meta.schema` | schema | none | either | read |
| `identity.whoami` | whoami | `stateengine_whoami` | session | read |
| `store.import_node` | import | none | owner | custody |
| `project.init` | init | none | owner | write |
| `captain.set` | captain set | none | owner | write |
| `captain.clear` | captain clear | none | owner | write |
| `assignment.write` | assignment write | `stateengine_assignment_write` | either | write |
| `assignment.list` | assignment list | `stateengine_assignment_list` | either | read |
| `chief.init` | chief init | none | owner | write |
| `chief.show` | chief show | none | owner | read |
| `chief.attach` | chief attach | none | owner | write |
| `chief.revoke` | chief revoke | none | owner | write |
| `chief.status` | chief status | `stateengine_chief_status` | either | read |
| `chief.launch` | chief launch | none | owner | custody |
| `chief.resume` | chief resume | none | owner | custody |
| `chief.stop` | chief stop | none | owner | custody |
| `chief.send` | chief send | `stateengine_chief_send` | either | write |
| `chief.assign` | chief assign | `stateengine_chief_assign` | either | write |
| `chief.wake` | chief wake | `stateengine_chief_wake` | either | custody |
| `chief.inbox` | chief inbox | `stateengine_chief_inbox` | either | read |
| `chief.read` | chief read | `stateengine_chief_read` | either | write |
| `chief.dismiss` | chief dismiss | `stateengine_chief_dismiss` | either | write |
| `chief.escalate` | chief escalate | `stateengine_chief_escalate` | session | write |
| `captain.show` | captain show | `stateengine_captain_show` | either | read |
| `project.move` | project move | none | owner | write |
| `worktree.remove` | worktree remove | none | either | custody |
| `diagnostic.bundle` | diagnostic-bundle | none | owner | read |
| `doctor.inspect` | doctor | none | owner | read |
| `doctor.repair` | doctor --fix | none | owner | write |
| `project.status` | status | `stateengine_status` | either | read |
| `history.event_read` | history --event | `stateengine_event_read` | either | read |
| `history.list` | history | none | either | read |
| `history.search` | search | `stateengine_search` | either | read |
| `message.send` | msg send | `stateengine_msg_send` | either | write |
| `message.read` | msg read | `stateengine_msg_read` | either | write |
| `message.ack` | msg ack | `stateengine_msg_ack` | either | write |
| `message.dismiss` | msg dismiss | `stateengine_msg_dismiss` | either | write |
| `message.list` | msg list | `stateengine_msg_list` | either | read |
| `message.wait` | none — Use `se msg wait` on the CLI; MCP sessions use stateengine_msg_wait. | `stateengine_msg_wait` | session | read |
| `message.inbox` | msg inbox | none | either | read |
| `working_state.get` | working-state | `stateengine_working_state_get` | either | read |
| `session.publish_turn` | session publish-turn | `stateengine_session_publish_turn` | either | write |
| `working_state.set` | working-state set | `stateengine_working_state_set` | either | write |
| `hook.claude` | hook claude (hidden) | none | session | custody |
| `runtime.up` | up | none | owner | custody |
| `runtime.down` | down | none | owner | custody |
| `installation.uninstall` | uninstall | none | owner | custody |
| `agent.create` | agent add | `stateengine_agent_create` | either | write |
| `agent.rename` | agent rename | none | owner | write |
| `agent.configure` | agent configure | none | owner | write |
| `agent.export` | agent export | none | owner | read |
| `agent.move` | agent export --move-to | none | owner | write |
| `agent.import` | agent import | none | owner | write |
| `continuity.resume` | resume | `stateengine_resume` | either | read |
| `handoff.export` | handoff export | `stateengine_handoff_export` | either | read |
| `session.context` | session context (hidden) | none | session | read |
| `agent.list` | agent list | none | owner | read |
| `agent.launch` | launch | `stateengine_agent_launch` | either | custody |
| `agent.stop` | stop | `stateengine_agent_stop` | either | custody |
| `agent.wake` | agent wake | `stateengine_agent_wake` | either | custody |
| `delegate.start` | delegate | `stateengine_delegate` | either | custody |
| `delegate.cancel` | delegate cancel | `stateengine_delegate_cancel` | either | custody |
| `store.restore` | restore | none | owner | custody |
| `credential.recover` | credential recover | none | owner | custody |
| `store.forget` | forget | none | owner | custody |
| `project.remove` | remove | none | owner | custody |
| `agent.show` | agent show | none | owner | read |
| `config.get` | config get | none | owner | read |
| `config.set` | config set | none | either | write |
| `harness.add` | harness add | none | owner | write |
| `config.delegation_set` | none — Run `se config set delegation.allow`, `delegation.remote_allow`, or `delegation.max_preset`; the owner CLI edits config.toml. | none | owner | write |
| `harness.list` | harness list | none | owner | read |
| `config.list` | config list | none | owner | read |

`store.import_node` needs the optional `import` build feature; the standard release archive does not enable it.

Shipped as CLI transport commands outside the registry: `external.approve`, `external.list`, `external.mail_wait`, `external.revoke`, `external.session_activity`, `mcp.serve`

Planned operations (design tables, not yet registered): `credential.rotate`, `mcp.token`, `session.begin`, `session.end`, `session.turn`

Planned MCP tools: `stateengine_session_turn`

Registered without a design-table row: `worktree.remove` (CLI `worktree remove`), `message.wait` (MCP only), `harness.add` (CLI `harness add`), `harness.list` (CLI `harness list`)

Registered MCP tools not named in the design tables: `stateengine_msg_wait`
<!-- END GENERATED: ops-inventory -->
