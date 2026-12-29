# StateEngine Local IPC Wire Specification (v1)

This document specifies the local-IPC wire protocol (`api: { "major": 1, "minor": 0 }`) used by the `se` CLI and supported for external local clients (desktop applications, editors, and custom tools) without any Cargo crate coupling.

---

## 1. Endpoint Discovery (`endpoint.json`)

A running StateEngine host publishes its local transport address and process identity to `<state_home>/endpoint.json`:

- **Unix (Linux & macOS):** State directory permissions `0700`, `endpoint.json` permissions `0600`, Unix domain socket inside the protected state directory.
- **Windows:** State directory and `endpoint.json` protected by an owner-only DACL; local Named Pipe (`\\.\pipe\<name>`) created with an owner-only DACL.

### `endpoint.json` Schema (v1)

All fields are closed (`deny_unknown_fields`); `schema` must be `1` and `package_version` must be non-empty.

```json
{
  "schema": 1,
  "address": {
    "kind": "unix_socket",
    "path": { "encoding": "unix_bytes", "units": [47, 118, 97, 114, 47, 114, 117, 110, 47, 115, 101, 46, 115, 111, 99, 107] }
  },
  "epoch": {
    "owner": {
      "machine": "machine-id",
      "boot": "boot-id",
      "pid": 12345,
      "started": { "os": "linux", "start_ticks": 987654321 },
      "executable": { "encoding": "unix_bytes", "units": [47, 117, 115, 114, 47, 108, 111, 99, 97, 108, 47, 98, 105, 110, 47, 115, 101] },
      "argv_sha256": "<64-hex-chars>"
    },
    "generation": 1
  },
  "generation": 1,
  "kind": "standalone",
  "listener_port": 49152,
  "api": { "major": 1, "minor": 0 },
  "package_version": "0.1.3",
  "image_sha256": "<64-hex-chars>"
}
```

- `address.kind`:
  - `"unix_socket"` with `path` encoded as a `NativePath` (`{ "encoding": "unix_bytes", "units": [u8...] }`).
  - `"windows_pipe"` with `name` matching `\\.\pipe\<segment>` (`<segment>` non-empty, not `.` or `..`, no NUL or `/` / `\` separators; full `name` at most 1024 UTF-16 code units).
- `epoch.owner.started.os`:
  - `"linux"`: `{ "os": "linux", "start_ticks": u64 }`
  - `"macos"`: `{ "os": "macos", "start_seconds": u64, "start_micros": u32 }`
  - `"windows"`: `{ "os": "windows", "creation_filetime": u64 }`
- `kind`: `"standalone"` or `"embedded_secode"` (an embedded Grapt host; readers also accept `"embedded_grapt"`).
- `listener_port`: Loopback HTTP port for managed MCP sessions (`null` if absent; never `0`).

### Native Server Verification

Before sending credentials, a client SHOULD verify the connected OS peer matches `endpoint.json`:

1. Same OS user/principal as the client.
2. Connected server PID, process start time, and executable SHA-256 match `epoch.owner` and `image_sha256`.

---

## 2. Framing & Bounds

Every message on the local IPC stream is framed as:

```text
+-----------------------+-----------------------------------+
| length (4 bytes, BE)  | UTF-8 JSON payload (length bytes) |
+-----------------------+-----------------------------------+
```

- **Length prefix:** Unsigned 32-bit big-endian integer (`u32::to_be_bytes`).
- **Bounds:**
  - `MAX_FRAME_BYTES = 1,048,576` (1 MiB) — absolute upper bound for any frame.
  - `DEFAULT_REPLY_BYTES = 262,144` (256 KiB) — default negotiated `maximum_reply_bytes`.
  - `MAX_ENDPOINT_BYTES = 16,384` (16 KiB) — maximum size for `endpoint.json` and all handshake frames (`ServerChallenge`, `ClientHello`, `ServerHello`, and handshake refusals).
  - `MAX_JSON_DEPTH = 64` — maximum nesting depth for JSON objects/arrays.
- **Rejection before allocation:** Zero-length (`0`) and oversized (`> limit`) length prefixes are rejected immediately before allocating the payload buffer.
- **Strict parsing:** All wire envelopes use closed schemas (`deny_unknown_fields`). Unknown or duplicate keys are rejected.

---

## 3. Three-Step Mutual-Auth Handshake

Handshake peer executable proofs are bounded by a 20-second cold-disk budget (`PEER_PROOF_TIMEOUT`), and the subsequent `ClientHello` / `ServerHello` exchange is bounded by `MAX_ENDPOINT_BYTES` (16 KiB) and a 5-second handshake timeout (`HELLO_TIMEOUT`).

### Step 1: Host -> Client (`ServerChallenge`)

Immediately after accepting a connection and observing the client's native OS peer identity, the host sends either a `ServerChallenge` or a refusal (`{ "error": ErrorEnvelope }`):

```json
{
  "version": { "major": 1, "minor": 0 },
  "epoch": { "owner": { "...": "same HostEpoch as endpoint.json" }, "generation": 1 },
  "nonce": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31],
  "image_sha256": "<64-hex-chars>"
}
```

(`nonce` is a 32-byte random `u8` array.)

The client MUST verify that `version`, `epoch`, and `image_sha256` match the verified `endpoint.json` before proceeding.

### Owner control (`se.runtime.stop/v1`)

After verifying the challenge, the Owner can send one stop request in place of
`ClientHello`. A well-formed stop request receives one `StopReply` on that channel.
A malformed stop frame receives a hello refusal (`{"error": ErrorEnvelope}`)
because the host cannot establish the stop request's identity. Both use the
length prefix above. The request is limited to 16 KiB and the reply to 256 KiB.
This control protocol is independent of the operation API. The following closed
request and reply shapes are stable for v1. Incompatible changes require a new
protocol version.

| Request field | JSON value |
| --- | --- |
| `protocol` | Literal string `"se.runtime.stop/v1"` |
| `expected_epoch` | The complete verified `HostEpoch` object from the challenge |
| `generation` | Positive integer from the endpoint's top-level `generation` |
| `key` | The caller's idempotency key string |
| `deadline_at` | Absolute Unix time in microseconds as an integer, including time spent connecting |
| `nonce` | Fresh client nonce as an array of 32 byte integers |
| `mac` | Owner proof as an array of 32 byte integers |
| `if_idle` | Optional boolean, false when omitted. Send only when true so older hosts reject an unsupported condition. |

Compute HMAC-SHA-256 with the machine key. Prefix **each** field with its own
four-byte big-endian byte length, in this order.

1. The ASCII bytes of `se.runtime.stop/v1` (`ProofDomain::RuntimeStop`).
2. The challenge version, major then minor as two big-endian u16 values in one field.
3. The challenge epoch as compact UTF-8 JSON with recursively sorted object keys.
4. The raw challenge image SHA-256 digest.
5. The challenge nonce.
6. The client nonce.
7. The native binding of the verified client process.

The one-use proof is specific to the channel. The host also checks Owner
authority and refuses a different epoch or generation. With `if_idle: true`,
the host checks for live work and closes admission atomically. Managed agents
(including a running Chief of Staff), active seats, pending claims, seat changes,
unproved exits and outstanding custody requests cause a `state-conflict` refusal.
The host continues serving on refusal. An accepted stop uses the remaining
deadline for normal shutdown.

`StopReply` has exactly `protocol`, `epoch`, `generation`, `key` and `outcome`.
The first four echo the request's protocol, expected epoch, generation and key.
Reject any mismatch. The `outcome` object takes one of two shapes.

- `{"state":"refused","error":ErrorEnvelope}` carries the typed refusal.
- `{"state":"facts","achieved":[...],"retained_resume":[...],"pending":[...]}`
  reports observed shutdown results. Each `achieved` string is one of
  `agents_stopped`, `resume_saved`, `capture_flushed`, `debt_flushed`,
  `writer_joined`, `resources_closed` or `lease_released`. Each retained resume
  object has three string fields, `project`, `agent` and `conversation`.
  `outcome.pending` lists unresolved work as strings, including any agent whose
  stop remains unproved. A facts reply alone does not establish complete shutdown.

### Step 2: Client -> Host (`ClientHello`)

The client replies with a `ClientHello`:

```json
{
  "version": { "major": 1, "minor": 0 },
  "expected_generation": 1,
  "maximum_reply_bytes": 262144,
  "authority": {
    "kind": "owner_proof",
    "proof": {
      "nonce": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31],
      "mac": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]
    }
  },
  "client_capabilities": ["ipc.capabilities"]
}
```

- `expected_generation`: Optional `u64` (`null` to accept any live generation). If present and different from the host's current generation, the host refuses with a stale-generation error.
- `maximum_reply_bytes`: Non-zero `u32`, at most `1,048,576` (1 MiB).
- `authority`: Tagged union (`kind` + `proof`), supporting:
  - `owner_proof`: `{ "nonce": [u8; 32], "mac": [u8; 32] }` — HMAC-SHA256 using the owner's local machine credential (`<state_home>/credential`, exact 32 bytes) over the following `u32`-big-endian length-prefixed fields in order:
    1. Domain tag: `b"se.ipc.owner/v1"`
    2. API version: `major` (`u16` BE) concatenated with `minor` (`u16` BE) (4 bytes)
    3. Canonical `challenge.epoch` JSON with object keys sorted lexicographically and no extra whitespace
    4. `challenge.image_sha256` raw bytes (32 bytes)
    5. `challenge.nonce` (32 bytes)
    6. Client `nonce` (32 bytes)
    7. Canonical native OS peer binding bytes observed on the channel: the unprefixed header `b"se.native.peer/v1"` followed by these components, where **every component (including each platform tag and each value) is individually `u32`-big-endian length-prefixed**:
       - Principal tag: `b"unix"` or `b"windows"`
       - Principal value: `uid` (`u32` BE, 4 bytes) for Unix, or UTF-8 `sid` bytes for Windows
       - Process ID: `pid` (`u32` BE, 4 bytes)
       - Start-identity OS tag: `b"linux"`, `b"windows"`, or `b"macos"`
       - Start-identity value(s): `start_ticks` (`u64` BE, 8 bytes) on Linux; `creation_filetime` (`u64` BE, 8 bytes) on Windows; `start_seconds` (`u64` BE, 8 bytes) followed by a separate length-prefixed `start_micros` (`u32` BE, 4 bytes) on macOS
       - Executable digest: `image_sha256` raw bytes (32 bytes)
  - `external_session`: `[u8; N]` — UTF-8 bytes of an owner-approved external seat capability (`sext1.<hex>`), held in transport memory only. Every `external_session` admission (handshake, operations, `mail_wait`, `session_activity`, and `events.subscribe`) verifies the native channel's `PeerProof` matches both the host's OS principal and the exact `peer_image_sha256` pinned when the claim was approved; an observed digest mismatch refuses admission. On Linux (`/proc/<pid>/exe`) and Windows (`PROCESS_IMAGE_FILE_MAPPING`), `peer_image_sha256` is observed from the peer's live mapped executable at connection establishment; on macOS, the legacy pathname-based check hashes the file at the peer's reported path at connection establishment. In all cases, each new connection re-verifies peer identity at handshake, while an already-open connection reuses its handshake `PeerProof` across its requests/streams and fences immediately on lease revocation or disconnect.
  - `external_claim`: `ExternalClaimBootstrap` (`{ "project": ProjectId | null, "cwd": NativePath, "agent": String, "connection_nonce": [u8; 32] }`) — opens a pending external seat claim awaiting out-of-band `se external approve <claim_id>`. On Linux (`/proc/<pid>/exe`) and Windows (`PROCESS_IMAGE_FILE_MAPPING`), any local binary running as the same native OS principal as the host (whether `se` itself or a native external harness binary) may open a claim; the host records the peer's observed executable path and `peer_image_sha256` on the pending claim for Owner inspection. On macOS, because the legacy pathname-based check hashes the file at the peer's reported path rather than proving a live mapped image backing, claims whose observed digest differs from the host digest are refused; use the installed `se mcp --as <name>` bridge as the supported macOS workflow.
  - `session` / `launch` / `guest_bootstrap` / `session_bootstrap` / `lease`: Managed session and read-only guest bootstrap credentials used by `se` itself.
- `client_capabilities` *(optional, `Call` handshakes only)*: Array of ASCII capability names indicating that the client supports capability negotiation. Rejected on `Stop` and `Rebind` handshakes.
  - Semantics: omitted or `null` means no opt-in (legacy behavior); `[]` (empty array) opts in to receiving host metadata and capability lists.
  - Bounds: at most `32` entries, each `1..=64` ASCII bytes matching `[A-Za-z0-9._-]`.
  - **Rolling-upgrade rule:** Omit `client_capabilities` when connecting to a host that does not support capability negotiation (for example, `v0.1.2` hosts whose `ClientHello` decoder rejects unknown fields).

### Step 3: Host -> Client (`ServerHello`)

If authentication and admission succeed, the host replies with `ServerHello` (or `{ "error": ErrorEnvelope }` on refusal):

```json
{
  "version": { "major": 1, "minor": 0 },
  "epoch": { "owner": { "...": "same HostEpoch as endpoint.json" }, "generation": 1 },
  "generation": 1,
  "maximum_reply_bytes": 262144,
  "package_version": "0.1.3",
  "store_id": "store_01...",
  "capabilities": ["ipc.capabilities", "events.subscribe", "session.publish_turn", "session.activity", "tool_approvals", "tool_approvals.bound", "tool_approvals.acp_exact", "project.init_options", "agent.external_config", "session.preconditions", "agent.temporary_external", "external.parent_cascade", "session.provenance", "mcp.msg_wait", "delegation.harness_allow", "ipc.owner_queries", "events.live_updates", "agent.list_filters", "host.always_on", "acp.elicitation_form", "remote.approvals", "remote.helper_notice", "agent.change_harness", "agent.role", "agent.transfer", "errors.committed", "init.no_config_write", "mcp.no_role", "atlas.ask", "agent.stop_if_idle"]
}
```

- `maximum_reply_bytes`: `min(client.maximum_reply_bytes, server_cap, 1_048_576)`.
- `lease` *(optional)*: Present only for `guest_bootstrap` / `session_bootstrap` handshakes (`ConnectionTicket`).
- **Rolling-upgrade capability fields:** `package_version`, `store_id`, and `capabilities` are **only** serialized when the client sent a non-null `client_capabilities` array (`Some(...)`, including `[]`) in `ClientHello`. When a client omits `client_capabilities` (or sends `null`), the host omits all three fields so older clients enforcing `deny_unknown_fields` never reject the response.
  - `package_version`: The host's semantic version string (`1..=128` UTF-8 bytes, same as `endpoint.json`).
  - `store_id`: The host's persistent SQLite store identifier (`store_...`, `1..=128` UTF-8 bytes), stable across host restarts. Omitted if unavailable.
  - `capabilities`: Exact list of optional capabilities supported by this host binary. Hosts never advertise unimplemented capabilities.
    - `"ipc.capabilities"`: Capability negotiation handshake is supported.
    - `"events.subscribe"`: Cursor-resumable push event stream (`IpcRequest::Subscribe`) is supported.
    - `"session.publish_turn"`: The `session.publish_turn` operation is available (see [Publishing turns](#publishing-turns)).
    - `"session.activity"`: The `external` request `session_activity` is supported (see below). Hosts without it refuse that request as unknown.
    - `"tool_approvals"`: The `external` requests `tool_approval_list` and `tool_approval_decide` are supported, and every approval reports `summary_complete`, `request` and `request_complete` (see [Tool approvals](#tool-approvals)).
    - `"tool_approvals.bound"`: Decisions are safe to send from a program (see [Tool approvals](#tool-approvals)):
      - Each `approval_id` (`apr_` and 16 lowercase hex digits) stands for one parked request that never changes. If the harness withdraws or replaces the request, even under the same request ID, the old approval is refused and the new request gets a new ID. No ID is used twice while a host runs.
      - A request that arrives without the part that says what a yes allows (the command, the file changes, the permissions or the tool's input) has `request_complete: false` and `summary_complete: false`.
      - Every approval carries `grant`.
      - `request.terminal_escaped` tells escaped control characters from the same text sent literally.
      - `tool_approval_decide` accepts `exact_id`.
    - `"tool_approvals.acp_exact"`: A yes to an ACP request reaches exactly the call the user read, with the answer the user picked (see [Tool approvals](#tool-approvals)). Without it, give ACP requests only a denial:
      - What a request says about its call is never replaced by an earlier update. When the two differ, the request has `request_complete: false` and `omitted` says why.
      - An update that changes a waiting call ends its approval: the agent gets `cancelled`, the approval ID is gone and a late decision is refused.
      - `request.options` lists every answer the agent offers, and `tool_approval_decide` accepts `option_id`. None is picked among several, and a persistent answer is never sent.
      - `request.redacted_paths` says where something was replaced.
    - `"project.init_options"`: `project.init` resolves built-in harness names (`"claude"`, `"codex"`, `"acp"`) identically to `se init`, and accepts additive optional fields `profile` (per-agent permission profile without mutating home `[providers.*].profile` defaults), `external` (marks the initial agent eligible for owner-approved external seats), and `no_provider_mcp` (skips provider MCP setup in `se init`).
    - `"agent.external_config"`: `config.set` and `config.get` accept `agent.<AGENT>.external` (`"true"` / `"false"`, Owner-only).
    - `"session.preconditions"`: Optimistic-concurrency preconditions are enforced on `agent.stop` (`expected_session_id`), `agent.launch` (`expected_harness`, `expected_model`, `expected_profile`), and external `session_activity` and `mail_wait` (`session_id`), refusing mismatches with `code = "state-conflict"`.
    - `"agent.temporary_external"`: `agent.create` accepts `temporary`, `idle_ttl_seconds` and `can_create`, and `delegate.cancel` retires a temporary external agent (see [Temporary external agents](#temporary-external-agents-agenttemporary_external)).
    - `"external.parent_cascade"`: The temporary helpers of an external agent stop when its seat ends for good (see [Helpers of an external seat](#helpers-of-an-external-seat-externalparent_cascade)).
    - `"session.provenance"`: Agents and events name the session that made them, `delegate.cancel` accepts `expected_creator_session_id`, and a caller whose session ended starts nothing (see [Session provenance](#session-provenance-sessionprovenance)).
    - `"mcp.msg_wait"`: The long-poll exchange carries `message.wait`, so `stateengine_msg_wait` works for a seat connected through `se mcp --stdio`. The `se` binary that runs the bridge must have this too.
    - `"delegation.harness_allow"`: Delegation allowlists take named ACP harnesses, and `config.get` tells an unset list from an empty one (see [Delegation allowlists](#delegation-allowlists-delegationharness_allow)).
    - `"ipc.owner_queries"`: `project.status` pages through every project with `all`, `cursor` and `limit`, and `harness.list` answers over this connection with each harness's launch descriptor and whether this host can launch it (see [Owner queries](#owner-queries-ipcowner_queries)).
    - `"events.live_updates"`: `events.subscribe` accepts the kinds `project.changed`, `agent.changed`, `approval.requested` and `approval.decided`, and may send a `live_gap` control frame (see [Live updates](#live-updates-eventslive_updates)).
    - `"agent.list_filters"`: `agent.list` accepts `only_temp` and `only_active`, and external seats report a derived `state` (see [Agent list filters and seat states](#agent-list-filters-and-seat-states-agentlist_filters)).
    - `"host.always_on"`: The host can be stopped only if idle, waits for a launch in progress before it refuses an Owner's connection, names helpers that outlived `agent.stop`, and accepts published turns with unknown token counts (see [An always-on host](#an-always-on-host-hostalways_on)).
    - `"acp.elicitation_form"`: A form that an ACP agent asks its user to fill in waits as a tool approval whose `grant.kind` is `elicitation_form`, and `tool_approval_decide` accepts `form_response` (see [Forms](#forms-acpelicitation_form)).
    - `"remote.approvals"`: The `external` requests `remote_approval_list` and `remote_approval_decide` are supported, and the Owner's `remote.list` rows carry `pending_approvals` (see [Approvals on a paired machine](#approvals-on-a-paired-machine-remoteapprovals)).
    - `"remote.helper_notice"`: An agent that delegates to a paired machine receives a completion notice from its own host (see [Endings of remote helpers](#endings-of-remote-helpers-remotehelper_notice)).
    - `"agent.change_harness"`: The Owner can atomically update a saved agent's harness, model, reasoning effort, permission profile, and/or role with `agent.configure` (with optimistic preconditions `expected_harness`, `expected_model`, `expected_profile`), and conversation resume is isolated across harness switches (see [Saved-agent reconfiguration](#saved-agent-reconfiguration-agentchange_harness)).
    - `"agent.role"`: Saved agents support a first-class `role` on `agent.create`, `config.get`/`config.set agent.<AGENT>.role`, and `agent.configure`, preserved across renames, reported on receipts/status/list/context, and delivered in every managed start's instructions (see [Saved-agent roles](#saved-agent-roles-agentrole)).
    - `"agent.transfer"`: The Owner can carry one saved agent between data homes with `agent.export`, `agent.import` and `agent.move` (see [Carrying an agent between homes](#carrying-an-agent-between-homes-agenttransfer)).
    - `"errors.committed"`: Every `se.error/v1` error envelope carries `committed: "no" | "yes" | "unknown"` classifying whether a store write committed (`"yes"` only when a store commit is guaranteed, `"no"` only for pre-commit refusals, `"unknown"` for ambiguous/transport/timeout/partial failures; older hosts omit the field and clients should default it to `"unknown"`).
    - `"init.no_config_write"`: `project.init` accepts `no_config_write: true` to register a project and initial agent without creating or modifying home `config.toml` (refused if `preset` is also set or if an unconfigured catalog harness would require adding a `[harnesses.*]` entry).
    - `"mcp.no_role"`: `se mcp --stdio --as <agent>` accepts `--no-role` to omit the agent's saved role from MCP `initialize` instructions while keeping seat identity and project instructions intact.
    - `"atlas.ask"`: Host supports `atlas.ask` / `CliSelections.folder` routing and expanded `Language::Named` values on Atlas replies; older hosts omit this capability so newer CLIs omit `CliSelections.folder`, and newer hosts downgrade `Language::Named` to `null` for clients that do not advertise `"atlas.ask"`.
    - `"agent.stop_if_idle"`: `agent.stop` accepts `if_idle: true` to atomically refuse stopping an agent that is at work (or whose live activity cannot be proved idle), and conditional `agent.stop` `state-conflict` refusals include structured `detail.stop_conflict` (`reason: "at_work" | "another_session"` and optional current `session_id`).

---

## 4. Request / Response Exchange

After `ServerHello`, the connection enters a sequential request/response loop (one outstanding request per connection; idle connections time out after 300 seconds, except parked external bridge witnesses and streaming `mail_follow` connections).

### Request (`IpcEnvelope`)

```json
{
  "version": { "major": 1, "minor": 0 },
  "request_id": 1,
  "generation": 1,
  "authority": null,
  "request": {
    "kind": "operation",
    "input": {
      "name": "project.status",
      "arguments": {},
      "key": null
    }
  }
}
```

- `request_id`: Strictly positive `u64` (`>= 1`). Echoed back in `IpcResponse`.
- `generation`: Must equal `ServerHello.generation`.
- `authority`: Optional per-request authority override. `null` inherits the connection's authenticated authority for `owner_proof`, `session`, and `external_session` connections (external seat connections forbid per-request overrides). Bootstrapped guest connections (`guest_bootstrap` / `session_bootstrap`) MUST present their channel-bound `lease` ticket (`ConnectionTicket`) on each request.
- `presence` *(optional)*: Omitted when `null`. Owner terminal presence attestation for destructive or privilege-changing actions.
- `cli_selections` *(optional)*: Omitted when `null`. CLI routing metadata (never widens authority). `act_as` (`se --as SEAT`) narrows an `owner_proof` caller to one registered external seat: the host repeats the Owner check, resolves an external-eligible agent in the selected project and admits any operation an agent may run, as that agent. Operations on the seat's own mail, working state, history and Atlas act with no session; every other operation uses the seat's live lease session and is refused when the seat has none. Owner operations, `remote.*` (which need the seat's own connection credential) and provider hook frames refuse `act_as`.
- `request`: Tagged union (`kind` + `input`):
  - `"operation"`: `{ "name": "<op>", "arguments": { ... }, "key": "<idempotency-key>" | null }`
  - `"external"`: External seat lifecycle, blocking mail wait and turn state (`claim_open`, `claim_wait`, `list`, `approve`, `approve_target` (`{ "project": ProjectId | null, "target": String }`: an exact pending claim ID, else the one pending claim for that agent name or ID; zero or several refuse and list them), `revoke`, `mail_wait`, `session_activity`), the Owner's tool approvals (`tool_approval_list`, `tool_approval_decide`, see [Tool approvals](#tool-approvals)), and the same for a paired machine (`remote_approval_list`, `remote_approval_decide`, see [Approvals on a paired machine](#approvals-on-a-paired-machine-remoteapprovals)).
    - **Native external-harness binding flow (Linux and Windows):** A non-`se` external harness binary binds a registered `--external` seat with zero Owner privilege as follows:
      1. Connect with `authority` set to a valid `external_claim` object, for example `{ "kind": "external_claim", "proof": { "project": "prj_01000000-0000-7000-8000-000000000001", "cwd": { "encoding": "unix_bytes", "units": [47, 116, 109, 112] }, "agent": "worker", "connection_nonce": [1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] } }` (or `"project": null` to resolve from `cwd`). The host checks same native OS principal, current host generation, registered project, and external-eligible agent, and records the peer's observed executable path and `peer_image_sha256` (on macOS, non-`se` claims are refused until mapped-image proof is available).
      2. Send `claim_open` to read back `{ "claim_id", "project_id", "agent_id", "agent_name", "scope", "peer_executable", "peer_image_sha256", "expires_at_us" }`, then park on `claim_wait` with that `claim_id` on the same connection.
      3. Out of band, the Owner inspects pending claims with `se external list` (which shows `peer_executable` and `peer_image_sha256` hex) and runs `se external approve <claim_id>` (or the agent name). The installed `se mcp --as <name>` bridge sends this same Owner `approve` for its own claim on a separate `owner_proof` connection unless started with `--require-approval`, so it binds only when the host's Owner checks pass. Any approval first waits up to 5 seconds for the agent's current external seat to retire, so a restarted bridge supersedes its disconnecting predecessor; a seat that stays connected is refused, never replaced. Approval pins `peer_image_sha256` (and observed executable metadata) onto the active lease, returns them in `se.external-approve/v1`, and delivers the `sext1.<hex>` capability exclusively over the parked `claim_wait` connection. Keeping that witness connection open keeps the lease alive; closing it revokes the lease.
      4. The harness opens `external_session` connections presenting that capability for every operation a launched agent may run (Owner operations are refused, and each operation's own grant and control checks apply), `external.mail_wait`, `external.session_activity`, and `events.subscribe`. Every admission verifies same OS principal and exact `peer_image_sha256 == active_lease.peer_image_sha256` against the connection's handshake `PeerProof` (re-verified against the live mapped image on Linux/Windows—or the legacy pathname-based matching-digest check on macOS—on every new connection).
    - `session_activity`: `{ "op": "session_activity", "project": ProjectId | null, "agent": String | null, "session_id": SessionId | null, "state": "busy" | "idle" }`. An `external_session` connection reports for its own seat and must leave `agent` null; an `owner_proof` connection names an active external seat in `agent`. Managed `session` credentials are refused. When `session_id` is supplied (requires `session.preconditions`; omit on older hosts), the host verifies the active external lease's `session_id` matches. `owner_proof` callers pinning a mismatched or missing/ended lease receive `code = "state-conflict"`; `external_session` callers pinning a mismatched live lease receive `code = "state-conflict"`, while `external_session` callers whose lease already ended receive `code = "capability-invalid"` because credential admission runs first. Output schema `se.session-activity/v1`: `{ "project_id", "agent_id", "session_id", "state", "turn_ended" }`. The state lives on the seat's active lease and is cleared when that lease is revoked, replaced, disconnected or expires, or the host restarts.
    - `mail_wait` with a reported turn state: `{ "op": "mail_wait", "project": ProjectId | null, "agent": String | null, "session_id": SessionId | null, "after": String | null, "timeout_ms": u64 | null }`. While the seat is `busy`, the wait holds new mail; a timeout returns `status: "busy"` with the held IDs and the request's exact `after` cursor (the live cursor when `after` was omitted). After `idle` ends a busy turn, the next wait re-reads unread mail: if none remains it keeps waiting, otherwise it returns `status: "messages"` with up to 32 unread IDs (`complete: false` when more remain) even if the cursor equals `after`. The host checks `after` against this seat's mail scope and refuses, rather than replaces, a token that is malformed, bound to another store, incarnation, recipient, scope or purpose, or beyond the store head. The check binds the cursor's scope, not its position: an edited position inside the same scope still decodes, and only changes which of this seat's own messages count as fresh.
    - `mail_wait` with `session_id` (requires `session.preconditions`; omit on older hosts): verifies the bound `external_session` / `session` credential or the Owner-targeted active external lease matches `session_id`. When `session_id` is supplied by an `owner_proof` caller and no matching live external lease exists, the host refuses with `code = "state-conflict"` and never falls through to seat-only inbox waiting. For `external_session` callers whose lease has already ended, credential admission runs first and returns `code = "capability-invalid"`.
    - `mail_wait` from an `owner_proof` connection naming a seat in `agent` without `session_id` when no live lease exists waits on that seat's inbox directly: no turn state applies, it returns fresh unread mail like an untracked seat, and its output omits `session_id`.
  - `"subscribe"`: Cursor-resumable push event stream (`SubscribeRequest`, see Section 5).
  - `"adopt"` / `"hook"` / `"remote_owner"`: Specialized CLI/hook/remote control requests.

### Idempotency Keys

Every mutating operation requires a caller-supplied `key` (`IdempotencyKey`) in `request.input.key` (and/or inside `arguments` per the operation's schema). If a network/IPC failure leaves a commit outcome uncertain, retry with the **exact same `key`** and arguments after rediscovering the endpoint—never mint a new key for an uncertain write.

### Response (`IpcResponse`)

Success (`state: "output"`):

```json
{
  "version": { "major": 1, "minor": 0 },
  "request_id": 1,
  "generation": 1,
  "result": {
    "state": "output",
    "value": {
      "schema": "se.status/v1",
      "value": { "...": "operation output payload" },
      "window": null
    }
  }
}
```

Error (`state: "error"`):

```json
{
  "version": { "major": 1, "minor": 0 },
  "request_id": 1,
  "generation": 1,
  "result": {
    "state": "error",
    "value": {
      "schema": "se.error/v1",
      "code": "owner-required",
      "detail": { "op": "project.init" },
      "retry": { "kind": "never" },
      "class": "unauthorized",
      "exit": 1,
      "committed": "no",
      "message": "`project.init` is an owner command; agent sessions can't run it",
      "remedy": {
        "text": "Use an owner terminal; unsetting SE_SESSION alone does not establish authority",
        "command": null
      }
    }
  }
}
```

(`ErrorEnvelope` flattens `ErrorBody` into the envelope root, so `"code"`, `"detail"` (the typed per-code payload object), `"retry"`, and optional `"recovery"` / `"far"` appear alongside `"schema"`, `"class"`, `"exit"`, `"committed"` (`"no" | "yes" | "unknown"`), `"message"`, and `"remedy"`.)

---

## 5. Push Event Stream (`events.subscribe`)

When `ServerHello.capabilities` includes `"events.subscribe"`, an authenticated Owner, managed session, or external seat connection may open a long-lived, cursor-resumable push stream on a dedicated connection with `request.kind = "subscribe"`:

```json
{
  "version": { "major": 1, "minor": 0 },
  "request_id": 1,
  "generation": 1,
  "authority": null,
  "request": {
    "kind": "subscribe",
    "input": {
      "project_id": "prj_01...",
      "agent_id": null,
      "after_cursor": null,
      "filter": ["mail.notice", "agent.state"],
      "max_batch_bytes": 65536
    }
  }
}
```

- **Authorization & scope:** Owner connections may filter by `project_id` / `agent_id` or subscribe across all registered projects (`project_id: null`). Managed and external session connections are pinned to their authenticated `(project_id, agent_id, session_id)` and refuse cross-project or cross-agent selectors; session-owned events (`agent.state`, `session.hold`, `session.revoke`) are gated to that exact session/credential.
- **Effective byte cap:** `min(max_batch_bytes, ServerHello.maximum_reply_bytes)` must be at least `4096` bytes (`MIN_BATCH_BYTES`) and at most `1,048,576` bytes (`MAX_FRAME_BYTES`). Ordinary output frames and terminal error envelopes both stay within this effective cap: an oversized event emits a terminal `input-too-large` error carrying the exact serialized byte count, and an oversized terminal error envelope falls back to a short bounded `input-too-large` envelope preserving the original error code.
- **Streamed frames:** Each pushed output `IpcResponse` carries `result.state = "output"` with `schema = "se.event-stream/v1"` (terminal errors use `result.state = "error"` with `schema = "se.error/v1"`). Clients MUST verify `schema == "se.event-stream/v1"` before parsing output `value`, which is one of:
  - **Event frame:** `{ "cursor": "evcur_v1_...", "event_id": "ev_...", "kind": "<kind>", "occurred_at_us": i64, "payload": { ... } }`, where `kind` is one of `"mail.notice"`, `"agent.state"`, `"assignment"`, `"decision"`, `"session.hold"`, or `"session.revoke"`, or one of the four [live update](#live-updates-eventslive_updates) kinds when `filter` asks for them. `credential_id` on `session.revoke` is encoded as a canonical hyphenated UUID string.
    - **Erasure invariant:** `"mail.notice"` and `"decision"` payloads carry IDs, routing metadata, and body-free dedupe digests only—never message or decision text bodies.
  - **Heartbeat control frame:** `{ "kind": "heartbeat", "head_cursor": "evcur_v1_..." }` emitted immediately when subscribing without `after_cursor` and periodically (default 10s) for liveness, never advancing `head_cursor` ahead of covered/delivered replay.
  - **Lagged control frame (terminal):** `{ "kind": "lagged", "missed_through_cursor": "evcur_v1_..." }` reserved for unrecoverable retention/compaction gaps (backlog catch-up applies bounded channel backpressure instead of disconnecting).
- **Cursor verification & termination:** Cursors (`evcur_v1_...`) are bound to `(store_id, incarnation, event_seq)` and survive host restarts cleanly across the same store incarnation. Malformed, reset/restored, or ahead-of-head cursors refuse with `code = "cursor-invalid"`. Session/seat revocation fences queued frames and terminates with `code = "capability-invalid"` (or closes the connection cleanly if a frame write was interrupted mid-frame).

### Live updates (`events.live_updates`)

Check for `"events.live_updates"`, then name the kinds you want in `filter`. A subscription without a `filter` receives the six kinds above and never one of these, so an older client does not meet a kind it cannot read. Older hosts refuse a `filter` that names one.

| `kind` | Who may ask | Payload |
|---|---|---|
| `project.changed` | Owner | `project_id`, `action`, `name` |
| `agent.changed` | Owner; a session for its own agent | `project_id`, `agent_id`, `change`, and the fields of that change |
| `approval.requested` | Owner | `approval_id`, `project_id`, `agent_id`, `agent_name`, `provider`, `tool`, `requested_at_us`, `grant` |
| `approval.decided` | Owner | `approval_id`, `project_id`, `agent_id`, `outcome` |

A session that names an Owner-only kind is refused with `owner-required`. A session's `agent.changed` holds changes to its own agent and its own session only.

`project.changed` has the `action` `created`, `updated`, `moved`, `removed` or `captain_changed`. `name` is the project's name after the change. For `removed` and `captain_changed` it is the name the project was registered under, or `null` when that cannot be read. A project can only be moved while no host runs, so `moved` reaches a client when it resumes by cursor. The Chief of Staff's coordination home is not a project, so an all-projects stream leaves out its stored changes. An Owner's all-projects stream does carry the live approvals and `activity` of that home; no other agent's stream carries them.

`agent.changed` has one of these `change` values:

| `change` | Other fields | When |
|---|---|---|
| `created` | `name`, `temporary` | an agent was created |
| `renamed` | `name` | its display name changed |
| `config` | none | a saved setting, profile or grant changed; read the agent for the new values |
| `retired` | `reason`, `session_id` (may be `null`) | a temporary agent finished, was cancelled or expired |
| `seat_changed` | `session_id`, `state`: `connected`, `ended` or `revoked` | an external seat connected or ended. Revocations include the known `revocation_reason` and, for Owner actions, `revoked_by: "owner"` |
| `activity` | `session_id`, `state`: `busy` or `idle` | an external seat reported a new turn state |

The process of a managed agent is not reported here; follow `agent.state` for it.

`approval.requested` is a notice, not the request. `tool` is shortened to 200 bytes; call `tool_approval_list` for what is asked. `approval.decided` follows once for each requested approval. Its `outcome` is:

- `approved` or `denied`: the harness received that answer.
- `cancelled`: the harness withdrew or replaced the request, or it closed without a confirmed answer.
- `session_ended`: the agent's session ended first.

Approvals that were open before you subscribed are not announced. Subscribe, wait for the first `heartbeat`, then call `tool_approval_list`; an approval may appear in both, under one `approval_id`.

- **Two sources:** projects, agents and seats come from the store, so their events survive a host restart. Approvals and `activity` live in the running host, which keeps the newest 512 of them. Their `event_id` names the frame only; `history` has no such event. Order is kept within each source, not between them, so a resumed stream may bring all missed stored events first.
- **Resuming:** a cursor carries a position in both. When the live part cannot be resumed, because another host issued it or more than 512 changes followed, the host sends `{ "kind": "live_gap", "head_cursor": "evcur_v1_..." }` and the stream goes on. Read the open approvals and seat states again when you see it. Stored events are still replayed whole, and may come before the `live_gap`.
- **Shared cursors:** a frame's cursor may repeat the position before its event when that event has more frames to come. A client that stops there may receive the first of them again, so drop a frame whose `event_id` and `kind` you already hold.

---

## 6. Operation Schemas

Exact JSON Schemas for every registered operation's input and output are exported directly by the installed `se` binary (offline, without a running host):

```sh
se schema                          # list all registered operations and their schemas
se schema project.status --json    # exact input/output JSON schema for one operation
```

### Owner queries (`ipc.owner_queries`)

Both need an Owner's connection: an `owner_proof` caller outside every StateEngine-managed agent tree. Managed sessions, external seats and `act_as` are refused with `owner-required`, or with `capability-invalid` when a session asks for a scope wider than its project. Check for `"ipc.owner_queries"` first; older hosts refuse both and ask for the CLI.

**`project.status` for every project.** Send no project selection.

```json
{ "kind": "operation", "input": { "name": "project.status", "arguments": { "all": true, "limit": 50, "cursor": null }, "key": null } }
```

- `all` *(`bool`, default `false`)*: adds `projects`, one page of registered projects, to the output. Each row has `id`, `name`, `root`, `agents_running`, `agents_total`, `owner_unread` and `errors`. `agents_running` counts all running unretired agents (including active temporary helpers); `agents_total` counts lasting (non-temporary) agents, without any that moved to another home. A count that cannot be read is `null` and says why in `errors`; it is never `0`.
- `limit` *(`1..=100`, default `100`)*: the most projects in this page.
- `cursor`: the `next` of the previous page. `next` is `null` on the last page.
- `limit` outside its range, and `limit` or `cursor` without `all`, are refused with `usage-invalid-value`. A malformed cursor, or one from another read or data home, is refused with `cursor-invalid`; the list never silently starts over.
- `se status --all --limit N --cursor C` is the same read.

**`harness.list`** takes no arguments and returns built-in providers, configured harnesses and catalogue presets. Beside `name`, `title`, `kind`, `provider`, `configured`, `status`, `executable`, `command`, `arguments`, `reason` and `setup_url`, each row has:

- `host_supported` *(`bool`)*: whether a host of this build on this operating system can launch it at all, installed or not. `status` says whether it is installed. When `false`, `unsupported_reason` says why and what to use instead. Read both before you offer a harness.
- `driver`: the protocol StateEngine speaks to it. Absent for built-in providers, which have no descriptor, and so none of the fields below.
- `model_arguments`: arguments added when the agent has a saved model. Omitted when empty.
- `model_environment`: the variable that carries the saved model instead. Omitted when there is none.
- `environment_keys`: sorted names of the variables the harness may read from the Owner's environment. Omitted when empty.
- `permissions`: for each mapped permission profile, its `arguments`, `environment_keys` and the native `mode` the harness must report. Omitted when empty, as is each field in it.

Environment **values** are never returned, only names: a value written into a permission mapping may be a credential. Arguments are returned as configured, so keep credentials out of them. The CLI's own `se harness list` reads the configuration file itself, without a host, and shows the same fields.

### Recovery after a host restart

When an agent's `session.state` is `"recovery-pending"`, read `recovery_reason` and
`allowed_next_actions` on either `session` or `resume`. The same fields appear on
the corresponding `project.status` entry in `pending[]`, keyed by `session_id`,
and on a recovering Chief of Staff summary. They are omitted for other states.
The CLI and IPC share these fields in `project.status`, `agent.list` and
`agent.show` (the agent status result). The human text in `resume.reason` and
`pending[].detail` remains available for display.

```json
{
  "state": "recovery-pending",
  "recovery_reason": "provider_refused",
  "allowed_next_actions": ["stop", "forced_launch"]
}
```

| `recovery_reason` | What the host observed |
| --- | --- |
| `reviewer_not_person` | An approval policy that can prompt did not confirm a human reviewer. |
| `provider_refused` | The provider rejected the handshake or resume request. |
| `provider_silent` | The provider did not respond within the recovery window. |
| `provider_gone` | The original process, connection, endpoint or provider session was missing or closed. |
| `ownership_unproved` | The host could not prove native ownership, endpoint identity or a completed stop. |
| `unknown` | The failure is unclassified, including legacy records without a reason and unresolved final transcript capture. |

`allowed_next_actions` describes the current control inventory. `stop` selects
`agent.stop` for this session. Supply its ID as `expected_session_id` to guard
against a replacement. `forced_launch` selects `agent.launch` with `force: true`
(CLI `launch --force`). This explicitly authorizes replacing the selected work
and stopping managed jobs. An ordinary launch can return
`launch-confirmation-required`. A live external seat blocks forced takeover.

For the Chief of Staff, scope IPC requests to the coordination home and set
`target_agent_id` to the Chief's agent ID. The owner CLI translates
`se chief stop` to `agent.stop` and `se chief launch --force` to `agent.launch`
with `force: true`. Direct IPC calls to `chief.stop` and `chief.launch` are
rejected.

An empty list means neither recovery action is offered for this snapshot.
This includes a live external seat, a caller without control permission and
a session whose native ownership was released. After `stop --release`, another
stop can only replay the incomplete release receipt. Ordinary launch can
proceed without takeover when there is no live work. Retired agents and
temporary agents past their launch lifetime cannot be forcibly relaunched.

If the control inventory could not be read, `allowed_next_actions` is omitted
and `recovery_actions_error` describes the problem. The session's reason and
native liveness remain available. Refresh status before choosing an action.
Older hosts may omit both fields.

The host rechecks authority, delegation limits, selection, native custody and provider readiness
when executing a request. An offered action can still fail, for example if
the session changed or its original transcript remains unavailable. Refresh
status after a failure. Recovery reasons are saved with process transition
facts, while actions are computed on each read. No store migration is required.

### Agent list filters and seat states (`agent.list_filters`)

`agent.list` takes two more filters, and the CLI has `se agent list --only-temp` and `--only-active`. Both default to `false`, both may be set, and both apply before `limit`: a page counts only matching agents, and is short only when it is the last one or reaches its byte limit. A `cursor` belongs to the filters that made it; with others it is refused with `cursor-invalid`.

| `only_temp` | `include_temp` | Agents listed |
|---|---|---|
| `false` | `false` | all except retired temporary agents |
| `false` | `true` | all |
| `true` | `false` | temporary agents that are not retired |
| `true` | `true` | temporary agents, retired ones too |

`only_active` keeps agents with an open session or with a process that is not recorded as exited. An agent whose stop could not be proved therefore stays listed.

The last revoked external session reports `external_seat.revocation_reason` on agent rows.
The same code appears in the stored session and credential revocations and the
`seat_changed` event. A new seat has its own session ID and no revocation reason.

| Code | What happened |
|---|---|
| `bridge_ended` | The bridge disconnected or closed before delivery. |
| `lease_expired` | The lease reached its time limit. |
| `host_replaced` | The host shut down or its successor retired the old generation. |
| `taken_back` | The Owner revoked the seat or cancelled its temporary agent. |

The derived `state` of an external seat (`state.state` on a row of `agent.list`, `agent.show` or `project.status`) now says what the seat does. `external_seat` stays as it was and gains `activity`.

| `state.state` | The seat |
|---|---|
| `working` | is connected, and its client last reported `busy` |
| `idle` | is connected, and its client reported `idle` or nothing yet |
| `stopped` | was revoked, expired or ended |

Only the host that holds the connection knows that a seat is live. When no host runs, a seat that has no recorded end stays unverified (`unreachable`) and `activity` is absent; a running host that does not hold its connection reports it `stopped`.

### An always-on host (`host.always_on`)

- **Starting:** `se up --json` reports `started`: `true` when this command started the host, `false` when it found one running.
- **Connecting during a launch:** while any agent launch is recording its process, the host cannot yet tell every managed process from the Owner's. An `owner_proof` greeting now waits for that record, until two seconds before the greeting's own deadline, instead of refusing at once. The check that keeps managed agents out is unchanged and runs in full after the wait. If the launch takes longer, or one begins while a request is already being checked, the retryable `state-conflict` can still arrive, so keep handling it.
- **Stopping conditionally:** `se down` takes two conditions. If one fails, the command is refused with `state-conflict` and nothing is stopped.
  - `--expected-generation N` (`expected_generation`): stop only the host with this generation.
  - `--if-idle` (`if_idle`): stop only while nothing is live. A managed agent that starts, runs or is being cleaned up, a live external seat, a pending claim, a seat change in progress, the Chief of Staff, a process whose exit is not proved, and an unfinished stop, removal or delegation request each block it. The refusal names every one. From the moment the host finds nothing, it admits no new agent work or external claim.
  - When no host runs, both conditions hold and the command succeeds. If an earlier host left cleanup behind, a conditional `down` refuses instead of starting a host to finish it.
  - `--if-idle` against a host without `"host.always_on"` is refused with `feature-unavailable`, because that host would ignore the condition.
- **Helpers that outlive a stop:** when `agent.stop` ends an agent but cannot stop its temporary descendants within 15 seconds, the receipt lists those still running in `remaining_descendants` (`[{ "id", "name" }]`, omitted when empty) and says so in `witness.detail`. `result` still describes the agent you stopped. The helpers stay managed: stop them, or cancel them with `delegate.cancel`.
- **Unknown token counts:** see `usage` under [Publishing turns](#publishing-turns).

### Publishing turns

A harness that runs its own conversations records each completed turn with `session.publish_turn`. Check for the `session.publish_turn` host capability first; older hosts refuse the operation name. Put the same idempotency key in `arguments.idempotency_key` and in `input.key`.

```json
{
  "kind": "operation",
  "input": {
    "name": "session.publish_turn",
    "key": "turn-7f3a",
    "arguments": {
      "idempotency_key": "turn-7f3a",
      "conversation_id": "conv-1",
      "harness": "example-harness",
      "model": { "provider": "anthropic", "model": "example-model" },
      "vendor_turn_id": "turn-42",
      "occurred_at_us": 1795000000000000,
      "role": "assistant",
      "body_text": "Renamed the config loader.",
      "content_sha256": "<lowercase hex SHA-256 of the complete body>",
      "usage": { "input_tokens": 1200, "output_tokens": 300, "cache_read_tokens": 0, "cache_write_tokens": 0 },
      "diff_summary": { "files_changed": 1, "insertions": 4, "deletions": 2, "paths": ["src/config.rs"] },
      "decision": { "title": "Rename the loader", "rationale": "Clearer name", "scope": "config" }
    }
  }
}
```

- An agent session publishes only for its own agent and session, so it omits `target_agent_id` and `session_id`. An owner client names both.
- `body_text`, `usage`, `diff_summary`, `decision` and `nesting` are optional. A shortened body reports the bytes it left out in `body_omitted_bytes`. The serialized body, decision and paths together stay within 1 MiB, and the decision and paths alone within 64 KiB.
- With `host.always_on`, each count in `usage` (`input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`) is optional. Leave out a count the harness did not report; it is stored and shown as unknown, never as `0`. An agent whose latest turn lacks `input_tokens`, `cache_read_tokens` or `cache_write_tokens` shows an unknown context size that names them. Older hosts require `input_tokens` and `output_tokens`.
- `content_sha256` is checked when the whole body is supplied, and recorded as reported when it is not. It is kept only when prose is stored, so `se forget` erases the two together.
- `occurred_at_us` runs from 0 through 253402300799999999 (the end of year 9999).
- The key is bound to the resolved agent and session, so one key never replays across sessions. Replaying it returns the original `event_id` and `cursor`. Reusing a `vendor_turn_id` for the same session and harness under a new key is refused with `state-conflict`.
- When no prose is stored, the reported `content_sha256` is neither kept nor part of the key's request, so a replay may differ in that field alone.
- The receipt (`se.publish-turn-receipt/v1`) reports `cursor`, `body_stored`, `content_sha256_stored` and `content_verified`. `cursor` is the event's store sequence number, which orders events; it is not a history `--position` cursor. Read the event with `se history --event ID` for that.
- `se forget` erases the body, decision, paths and digest. Token usage and diff counts remain. The forget also drops the request digest kept for the key, so replaying that key afterwards is refused with `source-unreadable` (the fingerprint was erased); the turn stays published.

### Tool approvals

When a harness asks permission for a tool call that the saved profile does not allow on its own, the call pauses and waits for the Owner. Check for the `tool_approvals` host capability first. Older hosts may accept these requests, but they report neither completeness nor the full request, so treat their summaries as incomplete.

**Authorization:** both requests need a verified Owner: an `owner_proof` connection from a process outside every StateEngine-managed agent tree. The envelope must also carry `presence` with the client's own observation: `{ "stdin_console": false, "stdout_console": false, "os_owner": "<uid or SID>", "session_present": false, "provider_marker_present": false, "outside_agent_tree": true }`. The host checks `os_owner` against the connected peer, and a desktop client needs no console. Managed sessions, external seats and `act_as` are refused. Agents that list agents never receive approval IDs, summaries or requests.

#### `tool_approval_list`

```json
{ "kind": "external", "input": { "op": "tool_approval_list", "project": null } }
```

- `project`: `ProjectId | null`. `null` lists every project.

The output schema is `se.approval-list/v1`:

```json
{
  "approvals": [
    {
      "approval_id": "apr_0123456789abcdef",
      "project_id": "prj_01...",
      "agent_id": "ag_01...",
      "agent_name": "helper",
      "provider": "acp",
      "tool": "edit",
      "summary": "patch: /work/a.rs",
      "summary_complete": false,
      "grant": { "kind": "tool_call", "scope": "once" },
      "request": {
        "title": "Apply the patch",
        "kind": "edit",
        "cwd": "/work",
        "policy_reason": "The locked preset allows reading and searching only; this tool call was refused.",
        "raw_input": {
          "cwd": "/work",
          "patchText": "*** Begin Patch\n*** Update File: a.rs\n-old\n+new\n*** End Patch",
          "api_token": "[REDACTED]"
        },
        "options": [
          { "id": "yes", "name": "Allow once", "kind": "allow_once" },
          { "id": "no", "name": "Reject", "kind": "reject_once" }
        ],
        "metadata": { "toolCallId": "call-1" },
        "redacted": true,
        "redacted_paths": ["/raw_input/api_token"]
      },
      "request_complete": true,
      "requested_at": "2026-01-01T00:00:00Z",
      "requested_at_us": 1767225600000000
    }
  ],
  "omitted_requests": 0,
  "omitted_approvals": 0
}
```

- `approvals` runs oldest first.
- `summary` is one line of at most 1,024 bytes. `summary_complete` is `true` only when that line shows every non-empty field of the request whole. It is `false` when a value was shortened, a list was capped, line breaks were folded, two fields name paths the line does not label, or a field such as the working folder, a title or an edit's text is not in the line. When it is `false`, show the user `request` before asking for a decision.
- `request` holds what the harness sent. Empty fields are omitted.
  - `title`, `kind`, `name`: the harness's own labels.
  - `cwd`: the working folder the request names. Absent when it names none.
  - `policy_reason`: why the saved profile paused the call.
  - `prioritized_targets`: paths the workspace check flagged as outside the workspace or not verifiable. Absent when the policy ran no such check.
  - `raw_input`, `locations`, `content`: the tool's input, file locations and content blocks, with every field, path and line break.
  - `metadata`: every other field, under its original name. Fields of the permission request beside the tool call are prefixed `request.`, further fields of an option `request.options.<index>.`, and what an earlier update said about a disputed field `earlier.`.
  - `options`: the answers an ACP agent offers, in its order, each with `id`, `name` and `kind` (`allow_once`, `allow_always`, `reject_once` or `reject_always`). Absent for harnesses that take only a yes or a no. `summary` never shows them.
  - `from_earlier_update`: JSON pointers to fields that the request itself left empty, such as `/raw_input`. Their values come from the latest update for the same call. Absent when the request said everything itself.
  - `redacted`: `true` when a credential-shaped value was replaced by `[REDACTED]`. Field names, flags, headers, URL credentials, query parameters, private keys and known token shapes are checked. The value of `-u` or `--user` is replaced only for a program that takes a password there (such as `curl`, `wget`, `mysql` or `docker login`), or when no program is named, and only when it has the form `name:password`. No filter can prove arbitrary text free of secrets.
  - `redacted_paths`: JSON pointers into `request` to every value or field name that lost something, sorted. Present whenever `redacted` is `true`, so a program can tell a hidden part of the command from a hidden environment value. At most 32 pointers of at most 256 bytes; when they do not fit, a parent stands for everything it holds.
  - `terminal_escaped`: `true` when a value or field name held terminal control, bidirectional or invisible format characters (or a field name held a line break, a tab or a joiner) that were escaped as visible text. Absent otherwise, also when the harness itself sent text such as `\\u{1b}`, which reads the same. It does not change `request_complete`. A program that cannot show the difference should offer only a denial.
  - `omitted`: what was left out, as `{ "field": "<JSON pointer>", "bytes": n }`. `bytes` is absent when the harness itself did not send the value. A `reason` of `earlier_update_differs` means that nothing was cut: the field shows what the request says, but the harness's own earlier update for the same call says something else, kept in `metadata` as `earlier.<field>`. A `field` of `*` totals the omissions past the first 32. Absent when nothing was left out.
- `request_complete` is `true` only when `request` is present and `omitted` is empty. A redacted value does not make a request incomplete. With `tool_approvals.bound`, `omitted` also names an action the harness left out: `/raw_input/command`, `/raw_input/fileChanges` or `/raw_input/permissions` for Codex, and `/raw_input` (or `/name`, for a tool without a name) for the others. A title or name alone is not an action. Offer only a denial for these.
- `grant` says what a yes gives and for how long. Hosts without `tool_approvals.bound` omit it.
  - `kind`: `"tool_call"` for the call in `request`, `"permissions"` for the permissions in `request.raw_input.permissions`, or `"elicitation_form"` for a [form](#forms-acpelicitation_form), which grants nothing.
  - `scope`: `"once"` for this one request, or `"turn"` for every call until the agent's current turn ends. Codex permission requests are `permissions` for the `turn`; every other request is a `tool_call` allowed `once`.
- Terminal control, bidirectional and invisible format characters arrive escaped as visible text such as `\\u{1b}`. Line breaks and tabs in `request` stay as they are.
- **Bounds:** one `request` is at most 65,536 bytes of JSON and 32 levels deep. The longest values are cut first. The whole list is at most 229,376 bytes, so it fits the default `maximum_reply_bytes` of 262,144; do not negotiate less.
  - `omitted_requests` counts listed approvals whose `request` did not fit. Each has `request_complete: false` and no `request`. The oldest approval always carries its own.
  - `omitted_approvals` counts newer approvals left out of the reply. Decide older ones or name a `project`, then list again.

`agent.list`, `agent.show` and `project.status` rows carry the same entries in `pending_approvals` for the Owner, always without `request` and with `request_complete: false`. A row with many approvals shortens its summaries and sets `summary_complete: false`. Fetch `tool_approval_list` for the full request.

#### `tool_approval_decide`

```json
{
  "kind": "external",
  "input": {
    "op": "tool_approval_decide",
    "project": null,
    "target": "apr_0123456789abcdef",
    "approve": false,
    "reason": "Use the staging folder",
    "exact_id": true,
    "option_id": "no"
  }
}
```

- `target`: an exact approval ID, or an agent name or ID that has exactly one pending approval. Several matches refuse and list the IDs. Send the exact ID the user saw.
- `exact_id` *(optional, default `false`)*: `true` accepts only an exact approval ID in `target`. Anything else, an agent name included, is refused with `usage-invalid-value`. Programs should always set it. Send it only to a host that advertises `tool_approvals.bound`; older hosts refuse the unknown field.
- `option_id` *(optional)*: the `id` of one of the request's `options`, exactly as listed. Send it only to a host that advertises `tool_approvals.acp_exact`; older hosts refuse the unknown field. A refused one answers nothing and leaves the approval open.
  - With `approve: true` it must name an `allow_once` option, with `approve: false` a `reject_once` one. The persistent kinds are refused, because they also decide later calls.
  - Without it, a yes needs exactly one `allow_once` option and is refused when there are several. A no sends the only `reject_once` option. When there is none, or several, the agent gets `cancelled`; a `reject_always` is never sent in its place.
  - Harnesses other than ACP agents offer no options and refuse any `option_id` with `usage-invalid-value`.
- `form_response` *(optional)*: the answers to a [form](#forms-acpelicitation_form). Send it only to a host that advertises `acp.elicitation_form`; older hosts refuse the unknown field.
- `project`: `ProjectId | null`. When present, an approval in another project is refused.
- `approve`: `true` gives exactly what the approval's `grant` states: one `tool_call` `once`, or the requested `permissions` for the `turn`. It never changes the harness's own policy beyond that.
- `reason`: `String | null`, at most 512 bytes without control characters, recorded with the decision.

The output schema is `se.approval-decide/v1`: `{ "approval": { ... }, "decision": "approved" | "denied" }`. `approval` has the list entry's shape, `grant` included, without `request`.

**One decision per approval:** these requests take no idempotency key. The first decision claims the approval. A second one, while the first is being delivered or after it is settled, is refused with `usage-invalid-value` and never reaches the harness. So is a decision for a request the harness no longer holds exactly as it was shown. With `tool_approvals.acp_exact` that includes an ACP call whose `kind`, `title`, `name`, `rawInput`, `locations` or `content` a later update changed; updates that report only progress, or repeat the same details, change nothing. The turn's history records the cancelled approval. After an uncertain reply, list again: an approval that is gone was settled, or its session ended; one still listed can be decided again.

#### Forms (`acp.elicitation_form`)

An ACP agent may ask its user to fill in a form (`elicitation/create` with mode `form`). The form waits with the tool approvals, under an `approval_id` of its own, and is announced by the same `approval.requested` and `approval.decided`:

```json
{
  "approval_id": "apr_0123456789abcdef",
  "provider": "acp",
  "tool": "elicitation_form",
  "summary": "Which branch?",
  "summary_complete": false,
  "grant": { "kind": "elicitation_form", "scope": "once" },
  "request": {
    "kind": "elicitation_form",
    "raw_input": {
      "message": "Which branch?",
      "requestedSchema": {
        "type": "object",
        "properties": { "branch": { "type": "string" } },
        "required": ["branch"]
      }
    }
  },
  "request_complete": true
}
```

- The other fields of the entry are those of any approval, and `message` and `requestedSchema` are redacted, escaped and bounded as every `request` is. `summary` is the message alone, so `summary_complete` is always `false`: show the user the fields too. When `request_complete` is `false`, part of the form is missing. Offer only a denial.
- **Answering:** `tool_approval_decide` with `approve: true` needs `form_response`, a JSON object of at most 32,768 bytes with one entry per answered field: `{ "branch": "dev" }`.
  - Each entry must be a field of the form and match its schema: the type, `enum`, `oneOf` and `anyOf` choices, `minLength` and `maxLength`, `minimum` and `maximum`, `minItems`, `maxItems` and `uniqueItems`. Every `required` field needs an entry. `pattern`, `format` and `default` are shown and not checked. A field of a type this host does not know takes no answer, so a form that requires one can only be denied.
  - Answers that do not match, or `approve: true` without `form_response`, are refused with `usage-invalid-value`. Nothing is sent and the form keeps waiting.
  - `approve: false` declines the form and takes no `form_response`. `reason` goes to the agent and into the turn's history.
  - A form offers no `options` and refuses `option_id`. Any other approval refuses `form_response`.
  - The answers go to the agent as they are. The turn's history records that the Owner answered, not what. Tell the user not to enter secrets, because the agent reads them.
- **Never automatic:** no preset, `full` included, fills in a form. A session whose profile never asks the Owner does not announce form support to its agent, and declines a form that comes anyway. A form that names no session, arrives between turns or is the ninth to wait at once gets `cancel`.
- **Refused requests:** any other mode, such as `url`, gets the JSON-RPC error `-32602`. So does a form over 65,536 bytes, more than 32 levels deep, with more than 64 fields, or with a malformed schema. None of these reaches the queue.
- **One answer:** the agent gets exactly one. If the turn or session ends first, that one is `cancel` and the approval is gone.

### Approvals on a paired machine (`remote.approvals`)

The Owner can read and answer, from here, what waits for the Owner on a machine paired with `se remote add`. Both requests go to the local host, which asks the paired one over the saved SSH connection.

**Authorization:** both need the same verified Owner as [Tool approvals](#tool-approvals), `presence` included. The host checks that before it looks up `host`. Managed sessions and external seats are refused with `owner-required`, `act_as` with `usage-invalid-value`, and there is no MCP tool. The paired machine checks again: it refuses these requests from any connection that acts for an agent, reads its own current grant for this machine, and hides its Chief of Staff's coordination home. Listing needs the grant's `list` verb, deciding its `send` verb.

#### `remote_approval_list`

```json
{ "kind": "external", "input": { "op": "remote_approval_list", "host": "box", "request": { "targets": [], "compact": false } } }
```

- `host`: the name the machine was added under.
- `targets`: at most 64 `{ "project": ProjectId, "agent": AgentId }`. Empty selects every agent this machine may list there.
- `compact`: `true` leaves out each `request`.

The output schema is `se.remote-approval-list/v1`: `{ "approvals": [ ... ], "omitted_requests": 0, "omitted_approvals": 0 }`, with the entries and meanings of `se.approval-list/v1`. IDs, tools, summaries, completeness, grants and times are that machine's own. The list is at most 131,072 bytes, or 65,536 when `compact`. This host escapes all text in it once more. Names, options, pointers and the `title`, `kind`, `name` and `cwd` of a `request` must then fit on one line, so a line break, a tab or a joiner in one arrives escaped too and sets `terminal_escaped`.

#### `remote_approval_decide`

```json
{
  "kind": "external",
  "input": {
    "op": "remote_approval_decide",
    "host": "box",
    "request": {
      "target": { "project": "prj_01...", "agent": "ag_01..." },
      "approval_id": "apr_0123456789abcdef",
      "approve": true,
      "option_id": "yes"
    }
  }
}
```

- `target` and `approval_id`: from the listed entry. The ID is always exact; an agent name is refused, and so is the ID of another agent's approval.
- `approve`, `reason`, `option_id` and `form_response`: as in `tool_approval_decide`. The last three are optional.

The output schema is `se.remote-approval-decide/v1`: `{ "approval": { ... }, "decision": "approved" | "denied", "attribution": { ... } }`. `attribution` names the grant that machine admitted.

| `code` | When |
|---|---|
| `owner-required` | the caller is not the verified Owner |
| `usage-invalid-value` | the ID is malformed, unknown, already answered, withdrawn or another agent's; or the answer does not fit the request |
| `source-unreadable` | the grant is revoked or expired, or does not cover that agent or verb |
| `capability-invalid` | the paired machine does not support `remote.approvals`, or this machine's saved scope does not cover the agent |
| `commit-outcome-unknown` | the reply was lost after the answer was sent |

An approval takes one answer, so after `commit-outcome-unknown` the same ID is safe to send again: either it still waits, or it is refused as answered. List again to see which.

**Agent rows:** for the Owner, each `remote.list` row carries `pending_approvals`:

- `{ "state": "present", "value": { "waiting": [ ... ], "complete": true } }`: the entries without `request`. `complete: false` means the machine had more than fit, so this agent may have others.
- `{ "state": "unknown", "what": "..." }`: that machine's StateEngine does not report approvals. This never means that none wait.
- `{ "state": "unreadable", ... }`: the machine did not answer within 5 seconds or refused. The rest of the list is still good.

An agent's `remote.list` leaves the field out.

**Between the machines:** the paired host names its own support for `remote.approvals` and `remote.helper_notice` in the `x-stateengine-capabilities` header of its Upgrade reply. A host that sends no such header is never asked. `ServerHello.capabilities` describes the local host only.

### Endings of remote helpers (`remote.helper_notice`)

When an agent starts a temporary helper with `remote.delegate`, its own host records who asked and follows that helper. Once the paired machine has retired it, the agent receives one mail, as for a local `delegate.start`:

```text
[StateEngine automated notice] Temporary agent tmp-tester-1a2b3c4d (ag_01...) finished.
Machine: box (paired; any command below runs there)
...
```

- The mail comes from the Owner with the automated label, has the kind `done` and wakes the agent. The first two lines are written here from what this host recorded. What follows is the paired machine's own account, at most 8,192 bytes, with terminal controls escaped.
- **Once:** one commit sends the mail and ends the wait, under a key made from the helper's identity. A restart, a reconnect or a repeated delegation with the same key neither loses nor repeats it.
- **No known ending:** the kind is `note` and the text says why how it ended is unknown. That is the case when the machine has no such helper any more, when it is too old to report endings and the helper's lifetime ended 10 minutes ago, or when it has not answered for a day past that lifetime.
- **Nobody to tell:** a delegation by the Owner sends no mail. When the sending agent is retired, its waits end with it. While it has no running session the wait is kept, and goes on with its next one.

### Project initialization options & external agent config

Check for `"project.init_options"` before sending the additive `project.init` fields below, and `"agent.external_config"` before sending `agent.<AGENT>.external` to `config.set` / `config.get` (older hosts enforce `deny_unknown_fields` and reject unknown config keys).

- **`project.init` (`project.init_options`):**
  - `harness`: built-in names (`"claude"`, `"codex"`, `"acp"`) are normalized through harness selection before checking existing agents or creating the initial agent, matching `se init`. Conflicting `provider` and `harness` pairs refuse cleanly.
  - `profile` *(optional `String`)*: sets the initial agent's permission profile alone without changing `[providers.*].profile` defaults in `config.toml` or emitting warnings for other agents. Passing both `preset` and `profile` with different values refuses with `usage-invalid-value`. Custom non-preset bypass profiles still require verified human-terminal presence.
  - `external` *(optional `bool`, default `false`)*: marks a newly created initial agent eligible for owner-approved external seat leases. Re-running `project.init` with `external: true` against an existing non-external agent refuses with guidance to run `se config set agent.<name>.external true`.
  - `no_provider_mcp` *(optional `bool`, default `false`)*: instructs the `se init` CLI to skip `claude mcp add` / `codex mcp add`.
  - `no_config_write` *(optional `bool`, default `false`, requires `"init.no_config_write"`)*: registers the project and initial agent in the store without creating or modifying home `config.toml`. Refused when combined with `preset` or with an unconfigured catalog harness that would require adding a `[harnesses.*]` entry.
- **`config.set` / `config.get agent.<AGENT>.external` (`agent.external_config`):**
  - Owner-only (`OwnerRequired` for any managed agent, even on its own record).
  - `config.set` accepts `"true"` or `"false"`, updates `profile.external` atomically inside `ProfileSaved` while preserving all other profile fields, revision checks, and idempotent replay.
  - Setting `agent.<AGENT>.external` to `"false"` disables future external claims without revoking an already-active external seat (revoke active seats explicitly with `external.revoke`; Owner `session_activity` and `mail_wait` also require the agent to remain external-eligible).
  - `config.get` returns a JSON boolean (`true` or `false`).

### Optimistic-concurrency preconditions (`session.preconditions`)

Check for `"session.preconditions"` before sending any of the optional precondition fields below; omit them when talking to older hosts. Every precondition mismatch refuses with `code = "state-conflict"` without mutating state or stopping/launching processes.

- **`agent.stop` (`expected_session_id: SessionId | null`, `if_idle: bool`):**
  - Valid only for single-agent stops (`expected_session_id` is refused when `all: true`; `if_idle: true` requires `"agent.stop_if_idle"` and is refused when `all: true` or `release: true`; omit `if_idle` when `false` so older hosts enforcing `deny_unknown_fields` accept the request).
  - Enforced inside supervised host stop execution (after same-key idempotent receipt replay). Holding the host's per-agent launch, external-seat, and job locks serializes the check against concurrent host launches, takeovers, external seat changes, and host-offered mail delivery. For in-process harness bindings, live idle state, pending approvals, and pending mail are re-verified on a fresh snapshot immediately before submitting the fenced `StopRequested` CAS batch, and Codex latches conditional stop so `graceful_stop` does not send `turn/interrupt` to a turn that starts after stop admission. Unrelated concurrent store writes (such as `mail.send`) are not serialized against the `StopRequested` CAS batch, and for out-of-process HTTP services (such as Grapt), idle executions and pending permissions are verified against the service's HTTP endpoints with before/after binding identity checks prior to stop admission; unsolicited asynchronous provider- or service-side activity beginning after the final probe or after durable stop admission cannot be prevented at the protocol layer. When no host is running, `agent.stop` auto-starts the host under `HostAutoStart` before evaluating `if_idle`.
  - **`expected_session_id` mismatch:** Refuses with `code = "state-conflict"`, `committed = "no"`, and `detail.stop_conflict = { "reason": "another_session", "session_id": <current or latest SessionId if present> }` if any live session or process differs from `expected_session_id`, or if nothing is live and the agent's latest recorded session is absent or differs. If `expected_session_id` matches the agent's latest already-ended session with nothing newer live, returns the normal `already-stopped` receipt.
  - **`if_idle: true`:** Fails closed and refuses with `code = "state-conflict"`, `committed = "no"`, and `detail.stop_conflict = { "reason": "at_work", "session_id": <current SessionId if present> }` whenever the target cannot be proved idle—including any active/in-progress turn, pending tool approval or elicitation form, in-flight mail delivery, queued or in-flight launch or takeover, pending external claim or seat change, active external seat reporting `busy`, embedded/observed session, cold process without a retained harness binding, attended terminal session, or unreadable/failed live activity state. When `expected_session_id` is also supplied and differs from the live session, `another_session` takes precedence.
- **`agent.launch` (`expected_harness`, `expected_model`, `expected_profile` — all optional `String | null`):**
  - Checked against the saved agent profile inside the authoritative planning snapshot (covering both initial launch and takeover replan). With `force: true`, preconditions are checked before stopping the live session and re-checked on replan, so settings changed mid-takeover after the old session stops can refuse the replacement.
  - `expected_harness`: matches the saved `(provider, harness)` (for example `"claude"`, `"codex"`, `"acp"`, or a named ACP harness such as `"opencode"`).
  - `expected_model`: `""` (empty string) matches an unset saved model (`null`); any non-empty string matches the exact saved `profile.model`.
  - `expected_profile`: matches the exact saved `profile.named_profile`.
- **External `session_activity` and `mail_wait` (`session_id: SessionId | null`):**
  - Enforced as described under Section 4 above: `owner_proof` callers pinning a missing or ended lease receive `state-conflict`, while `external_session` credential callers whose lease ended receive `capability-invalid` (credential admission runs first).

### Temporary external agents (`agent.temporary_external`)

Check for `"agent.temporary_external"` before sending these `agent.create` fields; older hosts refuse them as unknown. All three are optional and Owner-only: an agent caller gets `code = "owner-required"`.

- `temporary` *(`bool`, default `false`)*: the agent is retired once it has been idle for its lifetime. It requires `external: true`; without it the call refuses with `usage-invalid-value`. Use `delegate.start` for a temporary agent that StateEngine runs itself.
- `idle_ttl_seconds` *(`u64`, `1..=2592000`, default `86400`)*: the idle lifetime. Refused with `usage-invalid-value` when `temporary` is not `true`.
- `can_create` *(`bool`, default `false`)*: grants `agent.<ID>.can-create` in the same transaction that creates the agent. It also works without `temporary`.

The receipt and every agent row carry `idle_ttl_seconds` for such an agent and omit it for all others. The same idempotency key returns the same agent.

- **Lifetime:** only time without a live session counts. It starts when the agent is created and again each time a session of it ends, using times recorded in the store, so a host restart does not reset or shorten it. A session that was live when its host crashed is recorded as ended when the next host starts. The host never retires an agent while a session of it is live, however long that is.
- **Delegation:** the agent is the root of its own tree, like a permanent agent. It does not count against anyone's `max_active_per_parent`, and its helpers start at depth 1.
- **Control:** until it is retired, the agent controls other agents the way a permanent agent does: those it created, while it holds its `can-create` grant, and every permanent agent in the project if the Owner makes it the captain. No captain controls it.
- **Retiring it by hand:** the Owner's `delegate.cancel` revokes its live seat, stops its helpers, and retires it. `stopped_lifecycle` is `true` when a seat or a process was ended. Every agent caller is refused, the captain and the agent itself included.
- **Afterwards:** a retired agent is left out of `agent.list` unless `include_temp` is `true`. Its history stays, and so does its name: a new agent with that name refuses with `agent-name-conflict`.
- `config.set agent.<AGENT>.external false` refuses for a temporary external agent; cancel it instead.

### Helpers of an external seat (`external.parent_cascade`)

When an external agent's seat ends, the temporary helpers below it stop too, at every level. They retire with the reason `parent_ended`, as they do under an agent that StateEngine runs.

- **At once** when the Owner revokes the seat, or when the agent is cancelled or expires. The reply to `external.revoke` and `delegate.cancel` comes after the helpers have stopped. If one does not stop in time, `external.revoke` still succeeds and the host keeps trying; `delegate.cancel` fails and leaves the agent unretired, so repeat it.
- **After 60 seconds** when the seat's connection drops or its lease expires, and 60 seconds after the next start when its host crashed. A new seat of the same agent within that time keeps the helpers running.

A normal host shutdown stops every managed agent itself, so it starts no such wait.

### Session provenance (`session.provenance`)

- `creator_session_id` *(`SessionId`, omitted when absent)* names the managed or external session that did it. It appears on `agent.list` and `agent.show` rows beside `created_by`, and in the payload of `principal.registered`, `message.sent` and `message.work_sent` events. It is absent when the Owner acted without a session. Events stored by older hosts show it as well, because the session was already part of each event's record.
- `delegate.cancel` takes `expected_creator_session_id` *(optional `SessionId | null`)*. The call refuses with `state-conflict`, and stops nothing, unless the temporary agent was created by exactly that session. An agent without a creating session never matches. The creating session never changes, so a repeated cancel gets the same answer.
- `delegate.start`, `agent.create` and `agent.launch` of another agent refuse with `state-conflict` when the calling session ended after the call was admitted. The host checks this in the transaction that creates or reserves the agent and once more just before the process starts. An agent that was already created is retired again. A call that arrives after the seat ended refuses with `capability-invalid`, as every call does.

### Delegation allowlists (`delegation.harness_allow`)

`delegation.allow` and `delegation.remote_allow` take entries of the form `NAME` or `NAME:PROFILE`.

| `NAME` | Allows |
|---|---|
| `claude`, `codex` or another built-in provider | that provider |
| `acp` | every ACP harness |
| a configured or catalog ACP harness, such as `opencode` | only that harness |

Without `PROFILE`, the entry uses the profile that provider or harness is configured with. An unknown harness or profile refuses with `configuration-invalid` and writes nothing. In `config.toml`, a table entry may carry `harness` beside `provider = "acp"`.

The same check runs for `agent.create`, `agent.launch` and `delegate.start` against `allow`, and for remote launches against `remote_allow`. An ACP agent saved without a harness name runs the `[acp]` command and matches only an `acp` entry. So does ACP work that an agent delegates to another machine, because the destination picks its own harness.

`config.get` returns the list as `NAME:PROFILE` strings and tells two empty states apart:

```json
{ "schema": "se.config-value/v1", "key": "delegation.allow", "value": { "state": "absent", "checked": "not set in the effective configuration" } }
{ "schema": "se.config-value/v1", "key": "delegation.allow", "value": { "state": "present", "value": [] } }
```

`absent` means the key is not in `config.toml`. `present` with `[]` means the Owner allowed nothing on purpose. Both refuse every delegation. Setting `none` writes `allow = []`: `changed` is `true` when the key was absent or held entries, and `false` when it was already `[]`.

### Saved-agent reconfiguration (`agent.change_harness`)

`agent.configure` is an Owner-only write operation that atomically updates one or more saved settings on an existing agent in a single SQLite batch:

- `agent` *(required)*: agent ID or registered name.
- `harness`, `model`, `reasoning_effort`, `profile`, `role` *(all optional; at least one must be supplied)*. Passing `""` clears `model`, `reasoning_effort`, or `role`.
- `expected_harness`, `expected_model` (`""` matches unset), `expected_profile` *(optional optimistic preconditions)*: checked against the saved profile before committing; any mismatch refuses with `code = "state-conflict"` without mutating state. Same-key idempotent retries check replay first so a lost-reply retry succeeds even after later edits: the replayed receipt returns the originally committed member(s), and for a single-member configure (profile-only or role-only) reads the untouched member from current state.
- A combined profile + role `agent.configure` commits `profile.saved` and `principal.role_updated` in one atomic batch and emits two `agent.changed` (`change: "config"`) frames (one per event).
- When `harness` resolves to a different `(provider, harness)`: `provider` and `harness` update, `external` stays unchanged, provider-specific settings (`model_provider`, `base_url`, `wire_api`, `context_window`) start fresh, `model` resets to the new harness's configured default when omitted, `reasoning_effort` clears when omitted, and `profile` is resolved and verified against the new harness (refusing without mutation when unsupported).
- When `harness` is omitted or resolves to the same `(provider, harness)`: untouched `provider_settings` stay intact and only supplied fields change.
- Selecting a custom non-preset sandbox-bypassing `profile` requires a verified human terminal outside every managed agent tree.
- Each `session.prepared` records the active `harness`. After an agent switches `(provider, harness)`, `agent.launch` starts a fresh conversation on the new harness, and explicit `resume` against an older harness's session refuses cleanly instead of reopening it.

### Saved-agent roles (`agent.role`)

- `agent.create` accepts optional `role` *(single-line UTF-8, up to 512 bytes, no control/BiDi/invisible characters)*.
- The Owner can read and update a saved agent's role via `config.get`/`config.set agent.<AGENT>.role` (`""` or `"null"` clears it) or atomically via `agent.configure`. Agent callers receive `owner-required`.
- Role updates are recorded as `principal.role_updated`, emit `agent.changed` (`change: "config"`), and are preserved across `agent.rename`.
- The latest saved role appears on `agent.create`, `agent.rename`, and `agent.configure` receipts, `agent.show`, `agent.list`, and `session.context`, and is included in the start instructions of every managed launch even when no `[projects.<name>].instructions_file` is configured.

### Carrying an agent between homes (`agent.transfer`)

Three Owner-only operations carry one saved agent from one data home to another. None of them starts a process.

- `agent.export` (`agent`) reads one saved agent and returns `se.agent-export/v1`: `bundle`, its `bytes` and `sha256` as a file, `sessions`, `turns`, `omitted`, `redacted`, `warnings`, and `through`, the position this copy had read. The reply holds the whole bundle, so negotiate a `maximum_reply_bytes` of 1,048,576: the default of 262,144 refuses the reply for a larger bundle.
- `agent.move` (`agent`, `to`, `through`, `idempotency_key`) closes that agent in this home. `to` is the Owner's own label for the other home, and `through` comes from the export the move is based on. It refuses with `state-conflict` and `committed: "no"` while the agent has a live session or process, while it holds open assignments, when it changed after `through`, and when it is already closed. Forgetting one of its turns is such a change. The same key for another agent or another `to` refuses with `idempotency-key-reused`. Write the bundle somewhere safe before you call it. The reply is `se.agent-move/v1`.
- `agent.import` (`bundle`, optional `name` and `profile`, `idempotency_key`) recreates the agent in the selected project under a new ID. Everything commits in one transaction or nothing does. A name that is taken refuses with `agent-name-conflict`, or `state-conflict` when a person has it, and `committed: "no"`. The same key with the same bundle, `name` and `profile` returns the agent it already created (`outcome: "existing"`); with anything else it refuses with `idempotency-key-reused`. The reply is `se.agent-import/v1`.

After a move, `agent.list`, `agent.show` and `project.status` report the agent with `moved: {to, moved_at}` and `resume.mode: "moved"`. Launches, external claims, messages and assignments to it, and changes to its settings, note, name or turns refuse with `committed: "no"` and name the other home. Its history stays readable. The change is recorded as `agent.moved` and sent as `agent.changed` with `change: "moved"`.

A bundle is one JSON object, `schema: "se.agent-bundle/v1"`, of at most 983,040 bytes, 2,000 turns and 200 conversations:

- `source`: project and agent IDs and names where it came from, and when it was exported. Labels only; they admit nothing.
- `agent`: name, role, provider, harness, model, effort, provider overrides, permission profile and what it allowed, `external` and `can_create`.
- `working_note`: the saved note and when it was saved.
- `history`: `sessions`, `turns` with their speaker and original time, and `omitted`, which counts the turns left behind as `older`, `oversized`, `erased` or `unreadable`. The newest turns are kept.

It never holds credentials, leases, process IDs, paths of this home, messages, assignments, or anything of another agent. Text shaped like a credential is removed from every field and counted in `redacted`. A setting that held one is left out, and a text the removal made too long is cut; `warnings` says so.

`agent.move` and `agent.import` need store schema 24. Until a host has upgraded the store they refuse with `state-conflict` and `committed: "no"`.

An import reports what it could not keep in `unsupported`, as `{path, reason, count}`: fields this version does not know, and conversations or turns of a provider or speaker it does not know. At most 64 are named; a last entry, `(more)`, counts the rest. Every object of the format has to be a JSON object: a list of bare values in its place refuses. It reports what the new home still needs in `warnings`, such as a harness that is not set up or a permission profile that is not defined there. Permissions always come from the profile as this home defines it; an undefined one is saved as read-only and refuses to launch until the Owner chooses another. A bundle of another major version, or for an unknown provider, refuses before anything is written.

See [docs/OPS.md](OPS.md) for the complete operation inventory and [docs/USING.md](USING.md) for external seat workflows (`se agent add <name> --external`, `se external approve`, `se msg wait`).
