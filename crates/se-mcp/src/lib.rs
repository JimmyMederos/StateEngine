//! The one MCP protocol consumer (section 40 §7.3, H18), shared by the host's
//! loopback HTTP route and the CLI's stdio bridge. Each transport supplies only
//! its capability source and an `McpBackend`; JSON-RPC handling, tool
//! discovery, argument decoding, result shape and the final budget live here.
//! POST JSON semantics: no batching, SSE or server-initiated requests.
use se_types::{Result, SeError, Secret};
use serde_json::{Value, json};
use std::{future::Future, sync::Arc};
mod arguments;
mod ask;
mod atlas;
pub mod client;
mod mark_budget;
pub mod presentation;
pub mod prompt;
mod resume;
pub mod wire;
pub use presentation::presented;

/// Protocol revisions spoken here, newest first. An unknown requested
/// revision is answered with the newest, as the MCP lifecycle prescribes.
const PROTOCOLS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
/// JSON-RPC server-defined code for a missing or refused session capability.
const SESSION_REQUIRED: i32 = -32001;

pub enum McpReply {
    /// A complete JSON-RPC response object.
    Json(Value),
    /// A notification, or a client's response to a request: no reply body.
    Accepted,
}

/// What a transport supplies. Both methods authenticate the capability
/// themselves on every call; the consumer never caches a grant.
#[derive(Clone)]
pub struct McpPrincipal {
    pub project: se_types::ProjectId,
    pub agent: Option<se_types::AgentId>,
}

/// Host-less initialization facts. Role and project failures are independent.
pub struct Initialization {
    pub atlas: bool,
    pub role: Result<Option<String>>,
    pub project: Result<Option<String>>,
}

pub trait McpBackend {
    /// A transport with a local seat can read all three facts on one pin.
    fn local_initialization(&mut self) -> Option<Initialization> {
        None
    }

    /// An authenticated transport can witness possession during initialization.
    /// Anonymous initialization stays read-only and grants no tool authority.
    fn witness_initialization(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> impl Future<Output = Result<()>> + Send {
        async { Ok(()) }
    }
    fn check_session(&mut self, capability: Arc<Secret>)
    -> impl Future<Output = Result<()>> + Send;
    /// Authenticate discovery and report this host's installed controller.
    /// Backends without an Atlas installation advertise only core tools.
    fn atlas_available(
        &mut self,
        capability: Arc<Secret>,
    ) -> impl Future<Output = Result<bool>> + Send {
        let checked = self.check_session(capability);
        async move {
            checked.await?;
            Ok(false)
        }
    }
    /// Execute one core-decoded operation as the capability's bound session and
    /// return its schema-tagged output value.
    fn call(
        &mut self,
        capability: Arc<Secret>,
        operation: se_core::ops::AnyOp,
    ) -> impl Future<Output = Result<Value>> + Send;
    /// A current authenticated principal, never selected by tool arguments.
    /// The stdio bridge memoizes one authenticated identity read per
    /// capability; HTTP returns the principal from its credential admission.
    fn bound_principal(
        &mut self,
        capability: Arc<Secret>,
    ) -> impl Future<Output = Result<McpPrincipal>> + Send {
        let read = self.call(
            capability,
            se_core::ops::AnyOp::ProjectStatus(Default::default()),
        );
        async move {
            let status = read.await?;
            let id = |path| {
                status.pointer(path).and_then(Value::as_str).ok_or_else(|| {
                    se_core::scope::unreadable(
                        "MCP bound principal",
                        "authenticated status did not supply an exact project and agent",
                    )
                })
            };
            Ok(McpPrincipal {
                project: id("/principal/project/id")?.parse()?,
                agent: Some(id("/principal/agent/id")?.parse()?),
            })
        }
    }
    /// The complete JSON-RPC response budget for this transport, in bytes.
    fn response_limit(&self) -> usize;
    /// Resolve the capability for a selected tool method, after lifecycle
    /// methods were answered. `metadata` is the request's `params._meta`. The
    /// default uses the transport-supplied capability (HTTP's bearer); a
    /// transport that reads metadata must refuse a malformed explicit value
    /// rather than fall back to another identity.
    fn capability(
        &mut self,
        metadata: Option<&Value>,
        supplied: Option<Arc<Secret>>,
    ) -> Result<Option<Arc<Secret>>> {
        let _ = metadata;
        Ok(supplied)
    }
    /// The configured Atlas setting, read without a running host, for guest
    /// discovery; `None` when this backend has no local configuration (HTTP).
    fn configured_atlas(&mut self) -> Option<Result<bool>> {
        None
    }
    /// Whether Atlas guidance should be included in the MCP `initialize`
    /// `instructions` field for the presented capability's seat; never for
    /// the coordination home. Must stay strictly host-less (local
    /// configuration or in-process state only; never start or attach a host).
    fn initialize_atlas(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> impl Future<Output = bool> + Send {
        let atlas = matches!(self.configured_atlas(), Some(Ok(true)));
        async move { atlas }
    }
    /// The Owner's private instructions for the presented seat's repository
    /// project, appended to MCP `initialize` `instructions`; never for the
    /// coordination home. Must stay host-less, like `initialize_atlas`.
    fn initialize_project_instructions(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> impl Future<Output = Result<Option<String>>> + Send {
        async { Ok(None) }
    }
    /// The bound agent's saved role, appended to MCP `initialize` `instructions`
    /// even when the project has no configured instructions file.
    fn initialize_agent_role(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> impl Future<Output = Result<Option<String>>> + Send {
        async { Ok(None) }
    }
    /// Optional bound seat identity prepended to MCP `initialize` `instructions`.
    /// Must stay strictly host-less (in-process state only; never start or
    /// attach a host).
    fn initialize_seat_identity(&self) -> Option<crate::prompt::SeatIdentityHeader> {
        None
    }
    /// Whether this transport allows anonymous stdio guest calls (`status`,
    /// `help`, etc.) without a capability. HTTP backends always return `false`.
    fn allows_anonymous_guest(&self) -> bool {
        false
    }
    /// Whether this transport is a dedicated external-seat bridge. It offers
    /// the same tools as a launched agent.
    fn is_external_seat(&self) -> bool {
        false
    }
    /// Whether this external seat's Owner approval has arrived, so it holds a
    /// capability. Reads state only; never opens or reopens a claim.
    fn external_seat_approved(&self) -> bool {
        false
    }
    /// Whether resolving this request's capability auto-started the host.
    fn request_started_host(&self) -> bool {
        false
    }
    /// Clear per-request host-autostart state when a request finishes.
    fn clear_request_started_host(&mut self) {}
}

pub async fn dispatch(
    body: &[u8],
    capability: Option<Arc<Secret>>,
    backend: &mut impl McpBackend,
) -> McpReply {
    let reply = match dispatch_inner(body, capability, backend).await {
        McpReply::Accepted => McpReply::Accepted,
        McpReply::Json(reply) => McpReply::Json(budgeted(reply, backend.response_limit())),
    };
    backend.clear_request_started_host();
    reply
}

fn after_autostart(started_host: bool, error: SeError) -> SeError {
    if started_host && error.committed() == se_types::ErrorCommitted::No {
        error.with_committed(se_types::ErrorCommitted::Unknown)
    } else {
        error
    }
}

async fn handle_initialize(
    id: Value,
    params: &Value,
    capability: Option<Arc<Secret>>,
    backend: &mut impl McpBackend,
) -> Value {
    let unbound_note = unbound_note(backend, capability.as_ref());
    match backend.witness_initialization(capability.clone()).await {
        Ok(()) => {
            let init = match backend.local_initialization() {
                Some(local) => local,
                None => Initialization {
                    atlas: backend.initialize_atlas(capability.clone()).await,
                    role: backend.initialize_agent_role(capability.clone()).await,
                    project: backend.initialize_project_instructions(capability).await,
                },
            };
            let identity = backend.initialize_seat_identity();
            let result = initialize(params, init, identity.as_ref(), unbound_note);
            success(id, result)
        }
        Err(error) => rpc_error(
            id,
            SESSION_REQUIRED,
            &format!(
                "{error}. Use the paired headers from one current StateEngine launch; stop and relaunch the affected agent in the same project if its configuration is stale."
            ),
        ),
    }
}

async fn dispatch_inner(
    body: &[u8],
    capability: Option<Arc<Secret>>,
    backend: &mut impl McpBackend,
) -> McpReply {
    // The common decoder refuses duplicate keys and excessive depth before any
    // field is interpreted. Batches were removed from MCP in 2025-06-18.
    let message: Value = match crate::wire::decode_json(body, crate::wire::MAX_FRAME_BYTES) {
        Ok(Value::Object(message)) => Value::Object(message),
        Ok(_) => {
            return McpReply::Json(rpc_error(
                Value::Null,
                -32600,
                "one JSON-RPC request object",
            ));
        }
        Err(_) => {
            return McpReply::Json(rpc_error(Value::Null, -32700, "unreadable JSON body"));
        }
    };
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return McpReply::Json(rpc_error(Value::Null, -32600, "jsonrpc 2.0 required"));
    }
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        // A client response to a server request; this server sends none.
        return McpReply::Accepted;
    };
    let id = match message.get("id") {
        // Only an absent id is a notification (initialized, cancelled).
        None => return McpReply::Accepted,
        Some(id) if valid_id(id) => id.clone(),
        Some(_) => {
            return McpReply::Json(rpc_error(
                Value::Null,
                -32600,
                "a request id must be a string or an integer",
            ));
        }
    };
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    // Ordinary lifecycle discovery stays anonymous. A transport may verify an
    // explicit first-use pair; every tool still checks its current capability.
    match method {
        "initialize" => {
            return McpReply::Json(handle_initialize(id, &params, capability, backend).await);
        }
        "ping" => return McpReply::Json(success(id, json!({}))),
        "tools/list" | "tools/call" => (),
        _ => return McpReply::Json(rpc_error(id, -32601, "method not found")),
    }
    if method == "tools/list"
        && let Some(reply) = unauthenticated_tools_list(backend, &params, &capability, &id)
    {
        return McpReply::Json(reply);
    }
    let capability = match backend.capability(params.get("_meta"), capability) {
        Ok(Some(capability)) => capability,
        Ok(None) => {
            return McpReply::Json(rpc_error(
                id,
                SESSION_REQUIRED,
                "session-required: tools need the launched session's capability",
            ));
        }
        // A previously approved external seat can end before caller
        // assertions run. Preserve its actionable tool refusal on this path.
        Err(error)
            if method == "tools/call"
                && backend.is_external_seat()
                && error.code() == se_types::Code::CapabilityInvalid =>
        {
            return McpReply::Json(resume::failure(id, &error));
        }
        Err(error) => {
            let message = if error.code() == se_types::Code::JobBreakawayRefused {
                match error.body.remedy(&se_types::RenderCx::default()) {
                    Ok(remedy) => format!("{error}. {}", remedy.text),
                    Err(_) => error.to_string(),
                }
            } else {
                error.to_string()
            };
            return McpReply::Json(rpc_error(id, SESSION_REQUIRED, &message));
        }
    };
    let response = if method == "tools/list" {
        match backend
            .atlas_available(Arc::clone(&capability))
            .await
            .and_then(|atlas| tools(atlas, Audience::Agent))
        {
            Ok(result) => success(id, result),
            Err(error) => rpc_error(id, SESSION_REQUIRED, &error.to_string()),
        }
    } else {
        call(backend, capability, id, &params).await
    };
    McpReply::Json(response)
}

fn valid_id(id: &Value) -> bool {
    matches!(id, Value::String(_)) || id.as_i64().is_some() || id.as_u64().is_some()
}

/// Guidance for an outside client with no session or seat, scoped to its transport.
fn unbound_note(
    backend: &impl McpBackend,
    capability: Option<&Arc<Secret>>,
) -> Option<&'static str> {
    if capability.is_some()
        || backend.is_external_seat()
        || std::env::var_os("SE_SESSION").is_some()
    {
        return None;
    }
    if backend.allows_anonymous_guest() {
        Some(crate::prompt::UNBOUND_STDIO_GUEST_NOTE)
    } else {
        Some(crate::prompt::UNBOUND_HTTP_NOTE)
    }
}

fn initialize(
    params: &Value,
    init: Initialization,
    identity: Option<&crate::prompt::SeatIdentityHeader>,
    unbound_note: Option<&'static str>,
) -> Value {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let version = requested
        .filter(|version| PROTOCOLS.contains(version))
        .unwrap_or(PROTOCOLS[0]);
    // Role and project instructions that cannot be loaded are named to the seat
    // with their cause (the role record, file, configuration or project read),
    // never silently dropped.
    let warning = |what: &str, error: SeError| {
        Some(format!(
            "This {what} could not be loaded: {}. Tell the Owner.",
            se_types::terminal::line(&error.to_string())
        ))
    };
    let role = init
        .role
        .unwrap_or_else(|e| warning("agent's saved role", e));
    let project = init
        .project
        .unwrap_or_else(|e| warning("project's instructions", e));
    let prompt = match unbound_note {
        Some(note) => crate::prompt::unbound_prompt(note, init.atlas),
        None => crate::prompt::seat_operating_prompt_with_identity(init.atlas, identity),
    };
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "stateengine", "version": env!("CARGO_PKG_VERSION")},
        "instructions": crate::prompt::with_start_instructions(
            prompt,
            role.as_deref(),
            project.as_deref(),
        ),
    })
}

fn unauthenticated_tools_list(
    backend: &mut impl McpBackend,
    params: &Value,
    capability: &Option<Arc<Secret>>,
    id: &Value,
) -> Option<Value> {
    let (atlas, audience) = if backend.is_external_seat() {
        if backend.external_seat_approved() {
            return None;
        }
        (
            backend.configured_atlas().unwrap_or(Ok(false)),
            Audience::Agent,
        )
    } else {
        let explicit = params.get("_meta").is_some_and(|meta| {
            !meta.is_object() || meta.get("stateengine.session-capability-v1").is_some()
        });
        if capability.is_some() || explicit || std::env::var_os("SE_SESSION").is_some() {
            return None;
        }
        (backend.configured_atlas()?, Audience::Guest)
    };
    Some(match atlas.and_then(|atlas| tools(atlas, audience)) {
        Ok(result) => success(id.clone(), result),
        Err(error) => rpc_error(id.clone(), -32603, &error.to_string()),
    })
}

/// Who a `tools/list` answers: a bound agent, or an unbound guest.
#[derive(Clone, Copy, PartialEq)]
enum Audience {
    Agent,
    Guest,
}

struct Tool {
    atlas: bool,
    guest: bool,
    value: Value,
}

/// Only the static catalogue is shared. Session admission and Atlas
/// availability are evaluated again for every discovery request.
fn catalogue() -> Result<&'static [Tool]> {
    static TOOLS: std::sync::OnceLock<Result<Vec<Tool>>> = std::sync::OnceLock::new();
    TOOLS.get_or_init(|| {
        se_core::ops::mcp_tools()?.into_iter().map(|tool| {
            let meta = se_core::ops::CATALOGUE.iter().find(|meta| {
                matches!(meta.mcp, se_core::registry::McpExposure::Tool { name, .. } if name == tool.name)
            }).copied();
            Ok(Tool {
                atlas: meta.is_some_and(|meta| meta.feature == se_core::registry::Feature::Atlas),
                guest: meta.is_some_and(se_core::admission::guest_callable),
                value: json!(tool),
            })
        }).collect()
    }).as_deref().map_err(|error| error.body.clone().into())
}

#[test]
fn sessions_share_the_static_tool_catalogue() -> Result<()> {
    assert!(std::ptr::eq(catalogue()?, catalogue()?));
    Ok(())
}

fn tools(atlas_available: bool, audience: Audience) -> Result<Value> {
    let tools = catalogue()?
        .iter()
        .filter(|tool| {
            (atlas_available || !tool.atlas) && (audience == Audience::Agent || tool.guest)
        })
        .map(|tool| tool.value.clone())
        .collect();
    Ok(std::iter::once(("tools", Value::Array(tools))).collect())
}

async fn call(
    backend: &mut impl McpBackend,
    capability: Arc<Secret>,
    id: Value,
    params: &Value,
) -> Value {
    let started_host = backend.request_started_host();
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, -32602, "tools/call requires a tool name");
    };
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(Value::Object(arguments)) => Value::Object(arguments.clone()),
        Some(_) => return rpc_error(id, -32602, "tools/call arguments must be an object"),
    };
    // A domain refusal, including a bad argument, is a typed tool result the
    // model can read and act on, never an empty success.
    let arguments = match arguments::bound(backend, Arc::clone(&capability), name, arguments).await
    {
        Ok(arguments) => arguments,
        Err(error) => return resume::failure(id, &after_autostart(started_host, error)),
    };
    let outcome = match se_core::ops::decode_tool(name, arguments) {
        Ok(mut operation) => {
            if operation.atlas_options().is_some() {
                return atlas::call(backend, capability, id, operation).await;
            }
            if let se_core::ops::AnyOp::Resume(input) = operation {
                return resume::call(backend, capability, id, input).await;
            }
            if operation.is_remote() {
                let id_bytes = terminal_encoded_len(&id).unwrap_or(usize::MAX);
                let available = backend
                    .response_limit()
                    .saturating_sub(id_bytes)
                    .saturating_sub(8192)
                    / 3;
                let budget = match &mut operation {
                    se_core::ops::AnyOp::RemoteList(input) => Some(&mut input.request.budget),
                    se_core::ops::AnyOp::RemoteWatch(input) => Some(&mut input.request.budget),
                    _ => None,
                };
                if let Some(budget) = budget {
                    if available < 1024 {
                        return rpc_error(
                            id,
                            -32603,
                            "MCP envelope leaves insufficient remote page budget",
                        );
                    }
                    *budget = (*budget).min(available.min(65536) as u32);
                }
            }
            let event_read_offset = if let se_core::ops::AnyOp::EventRead(input) = &mut operation {
                let cap = u32::try_from((backend.response_limit() / 3).min(256 * 1024))
                    .unwrap_or(u32::MAX)
                    .max(64);
                input.max_bytes = Some(input.max_bytes.map_or(cap, |requested| requested.min(cap)));
                Some(input.offset.unwrap_or(0))
            } else {
                None
            };
            // Every marking read fits its reply before the host marks it.
            if let Err(error) = mark_budget::clamp(&mut operation, &id, backend.response_limit()) {
                return rpc_error(id, -32603, &error.to_string());
            }
            let outcome = backend.call(capability, operation).await;
            match (outcome, event_read_offset) {
                (Ok(mut output), Some(offset)) => {
                    fit_event_read_envelope(
                        &id,
                        &mut output,
                        offset,
                        backend.response_limit().saturating_sub(1),
                    );
                    Ok(output)
                }
                (other, _) => other,
            }
        }
        Err(error) => Err(after_autostart(started_host, error)),
    };
    let result = match outcome {
        Ok(output) => tool_result(&output, false),
        Err(error) => match error_value(&error) {
            Ok(envelope) => tool_result(&envelope, true),
            Err(encoding) => return rpc_error(id, -32603, &encoding.to_string()),
        },
    };
    success(id, result)
}

fn terminal_encoded_len(value: &Value) -> std::io::Result<usize> {
    let mut encoded = Vec::new();
    se_types::terminal::write_json(&mut encoded, value)?;
    Ok(encoded.len())
}

/// If escaped metadata (such as BiDi paths on a published turn) pushes a
/// sliced `EventRead` reply past the transport limit, shrink its text slice in
/// place and advance `next_offset` so the full terminal-encoded MCP envelope
/// fits without losing bytes.
fn fit_event_read_envelope(id: &Value, output: &mut Value, start: u64, limit: usize) {
    let fits = |val: &Value| {
        let env = success(id.clone(), tool_result(val, false));
        terminal_encoded_len(&env).is_ok_and(|n| n <= limit)
    };
    if fits(output) {
        return;
    }
    let Some(key) = ["body", "prose"].into_iter().find(|k| {
        output
            .pointer(&format!("/payload/{k}/text"))
            .and_then(Value::as_str)
            .is_some()
    }) else {
        return;
    };
    let Some(chunk) = output
        .pointer(&format!("/payload/{key}/text"))
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return;
    };
    let total = output
        .pointer(&format!("/payload/{key}/bytes"))
        .and_then(Value::as_u64)
        .unwrap_or(start.saturating_add(chunk.len() as u64));
    let mut lo = 0usize;
    let mut hi = chunk.len();
    let apply = |val: &mut Value, len: usize| {
        if let Some(obj) = val
            .get_mut("payload")
            .and_then(Value::as_object_mut)
            .and_then(|p| p.get_mut(key))
            .and_then(Value::as_object_mut)
        {
            obj.insert("text".into(), Value::String(chunk[..len].to_owned()));
            obj.insert("bytes".into(), json!(total));
            obj.insert("offset".into(), json!(start));
            obj.insert("complete".into(), json!(false));
            obj.insert("next_offset".into(), json!(start + len as u64));
        }
    };
    while lo < hi {
        let mut mid = lo + (hi - lo).div_ceil(2);
        while mid > lo && !chunk.is_char_boundary(mid) {
            mid -= 1;
        }
        if mid == lo {
            let step = chunk[lo..].chars().next().map_or(0, char::len_utf8);
            if step == 0 || lo + step > hi {
                break;
            }
            mid = lo + step;
        }
        apply(output, mid);
        if fits(output) {
            lo = mid;
        } else {
            hi = mid - 1;
            while hi > lo && !chunk.is_char_boundary(hi) {
                hi -= 1;
            }
        }
    }
    if lo > 0 {
        apply(output, lo);
    } else {
        apply(output, chunk.len());
    }
}

/// Budget the complete final envelope, both copies included. An unfit result
/// is a precise refusal, never a silent truncation.
fn budgeted(response: Value, limit: usize) -> Value {
    match terminal_encoded_len(&response) {
        Ok(len) if len <= limit => response,
        Ok(len) => {
            let message = SeError::too_large("MCP response", limit, len).to_string();
            let refusal = rpc_error(
                response.get("id").cloned().unwrap_or(Value::Null),
                -32603,
                &message,
            );
            if terminal_encoded_len(&refusal).is_ok_and(|n| n <= limit) {
                refusal
            } else {
                rpc_error(Value::Null, -32603, &message)
            }
        }
        Err(error) => rpc_error(Value::Null, -32603, &error.to_string()),
    }
}

/// One typed outcome feeds both the text and the structured copy.
fn tool_result(structured: &Value, is_error: bool) -> Value {
    json!({
        "content": [{"type": "text", "text": structured.to_string()}],
        "structuredContent": structured,
        "isError": is_error,
    })
}

/// The same rendered envelope an IPC caller receives, as JSON.
pub(crate) fn error_value(error: &SeError) -> Result<Value> {
    let envelope =
        se_types::ErrorEnvelope::new(error.body.clone(), &se_types::RenderCx::default())?;
    serde_json::to_value(envelope)
        .map_err(|e| se_core::scope::unreadable("error envelope encoding", &e.to_string()))
}

fn success(id: Value, result: Value) -> Value {
    let mut reply = json!({"jsonrpc": "2.0", "id": id});
    reply["result"] = result;
    reply
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Said under a search that found nothing, where it may still be.
const UNSEARCHED: &str = "[ignored files and other folders were not searched]\n";

/// Compact Atlas text for one surface; `None` for a non-Atlas output.
pub fn compact(
    output: &se_core::ops::AnyOutput,
    max_bytes: usize,
    explain: bool,
    surface: se_atlas::render::Surface,
) -> se_atlas::errors::AtlasResult<Option<String>> {
    compact_checked(output, max_bytes, explain, surface).map(|opt| opt.map(|(text, _)| text))
}

/// Render compact Atlas text and report whether byte-budget truncation occurred.
pub fn compact_checked(
    output: &se_core::ops::AnyOutput,
    max_bytes: usize,
    explain: bool,
    surface: se_atlas::render::Surface,
) -> se_atlas::errors::AtlasResult<Option<(String, bool)>> {
    let write = || {
        let about = output.elsewhere().map(se_atlas::render::escape);
        let first = about.map_or_else(String::new, |about| format!("[{about}]\n"));
        let room = max_bytes.saturating_sub(first.len());
        let Some((mut text, truncated)) = compact_text(output, room, explain, surface)? else {
            return Ok(None);
        };
        let nothing =
            |line: &str| line.starts_with("no matches") || line.starts_with("closest matches");
        if first.is_empty() && text.lines().any(nothing) && text.len() + UNSEARCHED.len() <= room {
            text.push_str(UNSEARCHED);
        }
        Ok(Some((first + &text, truncated)))
    };
    se_atlas::contained::contained("this question", write, |_| ())
}

fn compact_text(
    output: &se_core::ops::AnyOutput,
    max_bytes: usize,
    explain: bool,
    surface: se_atlas::render::Surface,
) -> se_atlas::errors::AtlasResult<Option<(String, bool)>> {
    use se_atlas::render;
    use se_core::ops::AnyOutput;
    let (text, truncated) = match output {
        AnyOutput::AtlasAsk(value) => ask::text_checked(&value.value, max_bytes, explain, surface)?,
        AnyOutput::AtlasFind(value) => (
            render::search(&value.value.answer, max_bytes, explain, surface)?,
            false,
        ),
        AnyOutput::AtlasInspect(value) => (inspect(&value.value, max_bytes, surface)?, false),
        AnyOutput::AtlasRefs(value) => (
            render::refs(&value.value.answer, max_bytes, surface)?,
            false,
        ),
        AnyOutput::AtlasImpact(value) => {
            let found = &value.value;
            let beside = render::Beside {
                diff: found.diff.as_ref(),
                co_changed: found.co_changed.as_ref(),
            };
            (
                render::impact_report(&found.answer, beside, max_bytes, surface)?,
                false,
            )
        }
        AnyOutput::AtlasChanges(value) => (
            render::changes(&value.value.answer, max_bytes, surface)?,
            false,
        ),
        AnyOutput::AtlasOutline(value) => (
            render::outline(&value.value.answer, max_bytes, surface)?,
            false,
        ),
        AnyOutput::AtlasTrace(value) => {
            render::trace_checked(&value.value.answer, max_bytes, surface)?
        }
        AnyOutput::AtlasMap(value) => (render::map(&value.value.answer, max_bytes)?, false),
        AnyOutput::AtlasCoverage(value) => {
            (render::coverage(&value.value.answer, max_bytes)?, false)
        }
        AnyOutput::RemoteAtlas(value) => {
            let local = se_core::ops::remote::remote_atlas_local_output(&value.value);
            let Some((rendered, truncated)) = compact_text(&local, max_bytes, explain, surface)?
            else {
                return Ok(None);
            };
            (se_types::terminal::text(&rendered).into_owned(), truncated)
        }
        _ => return Ok(None),
    };
    // Every renderer keeps its own bound; the whole text is checked once more.
    if text.len() > max_bytes {
        return Err(se_types::SeError::new(
            se_types::Detail::AtlasResourceBudget(se_types::details::AtlasResourceBudget {
                resource: "Atlas compact answer bytes".into(),
                requested: text.len() as u64,
                available: max_bytes as u64,
            }),
        ));
    }
    Ok(Some((text, truncated)))
}

/// The definition block takes its room first; the sections share the rest.
fn inspect(
    value: &se_core::ops::AtlasInspectOutput,
    max_bytes: usize,
    surface: se_atlas::render::Surface,
) -> se_atlas::errors::AtlasResult<String> {
    use se_core::ops::AtlasInspect;
    let head = se_atlas::render::focus(
        value.focus.as_ref(),
        AtlasInspect::definition_room(max_bytes),
    );
    let definition = match &value.focus {
        Some(se_types::code::InspectFocus::Definition(definition)) => Some(&definition.candidate),
        Some(se_types::code::InspectFocus::Candidates { .. }) | None => None,
    };
    let sections = se_atlas::render::InspectSections {
        definition,
        outline: value.outline.as_ref(),
        refs: value.refs.as_ref(),
        impact: value.impact.as_ref(),
        changes: value.changes.as_ref(),
    };
    se_atlas::render::inspect(&head, &sections, max_bytes, surface)
}
