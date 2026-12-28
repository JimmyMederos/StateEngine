//! Shared blocking/async IPC codec. A transport supplies deadline-aware I/O;
//! this module never dispatches an operation or interprets a request key.
use super::auth::{AuthorityRef, AuthorityWire};
use super::endpoint::VersionWire;
use se_types::{Result, SeError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Write};
use std::num::NonZeroU64;
use zeroize::Zeroizing;

#[path = "wire/framing.rs"]
mod framing;
pub use framing::{frame_length, read_payload, write_frame};
pub(crate) use framing::{read_payload_bounded, write_frame_bounded};

pub use se_mcp::wire::{MAX_FRAME_BYTES, MAX_JSON_DEPTH};
pub const DEFAULT_REPLY_BYTES: u32 = 262_144;
pub const MAX_ENDPOINT_BYTES: usize = 16 * 1024;

fn invalid(expected: &str) -> SeError {
    SeError::invalid("IPC frame", expected)
}

/// Protected frame bytes deliberately omit Debug, Clone and Serialize.
/// Copies retained for channel I/O are erased when their buffer is dropped.
pub struct WireBytes(Zeroizing<Vec<u8>>);
impl WireBytes {
    #[cfg(feature = "listener")]
    pub(crate) fn from_owned(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

struct ByteCount {
    bytes: usize,
    limit: usize,
}
impl Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes) {
            return Err(io::Error::other("IPC JSON exceeds its byte budget"));
        }
        self.bytes += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Count the entire JSON envelope, including window/marker/error metadata.
/// A refusal writes no prefix or partial JSON to the channel.
pub fn encode_json<T: Serialize>(value: &T, limit: usize) -> Result<WireBytes> {
    encode_json_with(limit, false, |out| {
        serde_json::to_writer(out, value).map_err(io::Error::other)
    })
}

/// Encode terminal JSON, charging the byte budget for its emitted escapes.
pub fn encode_terminal_json<T: Serialize>(value: &T, limit: usize) -> Result<WireBytes> {
    encode_json_with(limit, false, |out| {
        se_types::terminal::write_json(out, value)
    })
}

fn encode_json_with(
    limit: usize,
    framed: bool,
    encode: impl Fn(&mut dyn Write) -> io::Result<()>,
) -> Result<WireBytes> {
    if limit == 0 || limit > MAX_FRAME_BYTES {
        return Err(invalid("a nonzero budget at most 1 MiB"));
    }
    let mut count = ByteCount { bytes: 0, limit };
    encode(&mut count).map_err(|_| invalid("complete JSON within the negotiated byte budget"))?;
    let prefix = if framed { 4 } else { 0 };
    let size = prefix + count.bytes;
    let mut output = Zeroizing::new(Vec::with_capacity(size));
    output.resize(size, 0);
    if framed {
        output[..4].copy_from_slice(&(count.bytes as u32).to_be_bytes());
    }
    let mut rest = &mut output[prefix..];
    encode(&mut rest).map_err(|_| invalid("complete JSON within the negotiated byte budget"))?;
    if !rest.is_empty() {
        return Err(invalid(
            "the same JSON byte count during sizing and encoding",
        ));
    }
    Ok(WireBytes(output))
}

pub use se_mcp::wire::decode_json;

/// Keep small replies on the stack until their exact size is known. Spill
/// to independent wiped blocks, never reallocating live bytes. Past the
/// limit only count, so stream refusals still report the exact size.
struct ReplyBuffer {
    head: Zeroizing<[u8; 1024]>,
    used: usize,
    blocks: Vec<Zeroizing<Vec<u8>>>,
    bytes: usize,
    limit: usize,
}
impl Write for ReplyBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let before = self.bytes;
        self.bytes = before.saturating_add(bytes.len());
        if self.bytes <= self.limit {
            if self.bytes <= self.head.len() {
                self.head[before..self.bytes].copy_from_slice(bytes);
                self.used = self.bytes;
            } else if let Some(last) = self.blocks.last_mut()
                && bytes.len() <= last.capacity() - last.len()
            {
                last.extend_from_slice(bytes);
            } else {
                // A large string may be followed by only one closing brace.
                let capacity = before.min(16_384).max(bytes.len()).min(self.limit - before);
                let mut block = Zeroizing::new(Vec::with_capacity(capacity));
                block.extend_from_slice(bytes);
                self.blocks.push(block);
            }
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_frame_checked<T: Serialize>(
    value: &T,
    limit: usize,
) -> Result<std::result::Result<WireBytes, usize>> {
    if limit == 0 || limit > MAX_FRAME_BYTES {
        return Err(invalid("a nonzero budget at most 1 MiB"));
    }
    let mut output = ReplyBuffer {
        head: Zeroizing::new([0; 1024]),
        used: 0,
        blocks: Vec::new(),
        bytes: 0,
        limit,
    };
    serde_json::to_writer(&mut output, value)
        .map_err(|_| invalid("serializable JSON for IPC frame"))?;
    if output.bytes > limit {
        return Ok(Err(output.bytes));
    }
    let length = u32::try_from(output.bytes).map_err(|_| invalid("a bounded frame length"))?;
    let mut frame = Zeroizing::new(Vec::with_capacity(output.bytes + 4));
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&output.head[..output.used]);
    for block in output.blocks {
        frame.extend_from_slice(&block);
    }
    Ok(Ok(WireBytes(frame)))
}

pub fn encode_frame<T: Serialize>(value: &T, limit: usize) -> Result<WireBytes> {
    encode_json_with(limit, true, |out| {
        serde_json::to_writer(out, value).map_err(io::Error::other)
    })
}

pub(crate) fn io_failure(stage: &str, error: io::Error) -> SeError {
    let detail = se_types::Detail::IpcUnavailable(se_types::details::IpcUnavailable {
        endpoint: "verified local IPC channel".into(),
        reason: format!("{stage}: {error}"),
    });
    SeError::new(detail).with_cause(error)
}

#[derive(Serialize)]
struct CallRef<'a> {
    version: VersionWire,
    request_id: NonZeroU64,
    generation: se_types::Generation,
    authority: Option<AuthorityRef<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    presence: &'a Option<super::presence::OwnerPresence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cli_selections: &'a Option<Value>,
    request: RequestRef<'a>,
}
#[derive(Serialize)]
#[serde(tag = "kind", content = "input", rename_all = "snake_case")]
enum RequestRef<'a> {
    Adopt(&'a crate::adoption::Input),
    #[cfg(feature = "remote")]
    RemoteOwner(&'a crate::remote::OwnerInput),
    External(&'a crate::external::ExternalRequest),
    Subscribe(&'a crate::events::SubscribeRequest),
    Operation(OperationRef<'a>),
    Hook(HookRef<'a>),
}
#[derive(Serialize)]
struct OperationRef<'a> {
    name: &'a str,
    arguments: &'a Value,
    key: &'a Option<se_types::IdempotencyKey>,
}
#[derive(Serialize)]
struct HookRef<'a> {
    kind: HookKind,
    conversation: &'a se_types::ProviderSessionId,
    claimed_transcript: &'a se_types::NativePath,
    payload: &'a Value,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HookKind {
    SessionStart,
    Prompt,
    Stop,
    StopFailure,
}
impl From<crate::ClaudeHookKind> for HookKind {
    fn from(kind: crate::ClaudeHookKind) -> Self {
        match kind {
            crate::ClaudeHookKind::SessionStart => Self::SessionStart,
            crate::ClaudeHookKind::Prompt => Self::Prompt,
            crate::ClaudeHookKind::Stop => Self::Stop,
            crate::ClaudeHookKind::StopFailure => Self::StopFailure,
        }
    }
}
impl From<HookKind> for crate::ClaudeHookKind {
    fn from(kind: HookKind) -> Self {
        match kind {
            HookKind::SessionStart => Self::SessionStart,
            HookKind::Prompt => Self::Prompt,
            HookKind::Stop => Self::Stop,
            HookKind::StopFailure => Self::StopFailure,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallWire {
    version: VersionWire,
    request_id: NonZeroU64,
    generation: se_types::Generation,
    authority: Option<AuthorityWire>,
    presence: Option<super::presence::OwnerPresence>,
    cli_selections: Option<Value>,
    request: RequestWire,
}
#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "input",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum RequestWire {
    Adopt(crate::adoption::Input),
    #[cfg(feature = "remote")]
    RemoteOwner(Box<crate::remote::OwnerInput>),
    External(Box<crate::external::ExternalRequest>),
    Subscribe(Box<crate::events::SubscribeRequest>),
    Operation(OperationWire),
    Hook(HookWire),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationWire {
    name: String,
    arguments: Value,
    key: Option<se_types::IdempotencyKey>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HookWire {
    kind: HookKind,
    conversation: se_types::ProviderSessionId,
    #[serde(deserialize_with = "super::endpoint::deserialize_path")]
    claimed_transcript: se_types::NativePath,
    payload: Value,
}

pub fn encode_call(call: &crate::IpcEnvelope) -> Result<WireBytes> {
    super::endpoint::validate_selections(
        &call.cli_selections,
        matches!(&call.request, crate::IpcRequest::Hook(_)),
    )?;
    let request_id =
        NonZeroU64::new(call.request_id).ok_or_else(|| invalid("a positive request ID"))?;
    let request = match &call.request {
        crate::IpcRequest::Adopt(input) => RequestRef::Adopt(input),
        #[cfg(feature = "remote")]
        crate::IpcRequest::RemoteOwner(input) => RequestRef::RemoteOwner(input),
        crate::IpcRequest::External(input) => RequestRef::External(input),
        crate::IpcRequest::Subscribe(input) => RequestRef::Subscribe(input),
        crate::IpcRequest::Operation(operation) => RequestRef::Operation(OperationRef {
            name: &operation.name,
            arguments: &operation.arguments,
            key: &operation.key,
        }),
        crate::IpcRequest::Hook(hook) => RequestRef::Hook(HookRef {
            kind: hook.kind.into(),
            conversation: &hook.conversation,
            claimed_transcript: &hook.claimed_transcript,
            payload: &hook.payload,
        }),
    };
    encode_frame(
        &CallRef {
            version: call.version.into(),
            request_id,
            generation: call.generation,
            authority: call.authority.as_ref().map(AuthorityRef::from),
            presence: &call.presence,
            cli_selections: &call.cli_selections,
            request,
        },
        MAX_FRAME_BYTES,
    )
}

/// Encode an IPC call for a negotiated host, stripping optional request fields
/// that an older host without the matching capability would reject.
pub fn encode_call_for_peer(
    capabilities: Option<&[String]>,
    call: &mut crate::IpcEnvelope,
) -> Result<WireBytes> {
    #[cfg(feature = "remote")]
    {
        // Rolling-upgrade compatibility: older running hosts use
        // `deny_unknown_fields` on `OwnerInput::Add` and reject `prepared_image`.
        let supports_prepared = capabilities.is_some_and(|caps| {
            caps.iter()
                .any(|cap| cap == crate::CAPABILITY_REMOTE_PREPARED_IMAGE)
        });
        if !supports_prepared
            && let crate::IpcRequest::RemoteOwner(owner) = &mut call.request
            && let crate::remote::OwnerInput::Add { prepared_image, .. } = owner.as_mut()
        {
            *prepared_image = None;
        }
    }
    #[cfg(not(feature = "remote"))]
    let _ = capabilities;
    encode_call(call)
}

pub fn decode_call(payload: &[u8]) -> Result<crate::IpcEnvelope> {
    let wire: CallWire = decode_json(payload, MAX_FRAME_BYTES)?;
    super::endpoint::validate_selections(
        &wire.cli_selections,
        matches!(&wire.request, RequestWire::Hook(_)),
    )?;
    let request = match wire.request {
        RequestWire::Adopt(input) => crate::IpcRequest::Adopt(input),
        #[cfg(feature = "remote")]
        RequestWire::RemoteOwner(input) => crate::IpcRequest::RemoteOwner(input),
        RequestWire::External(input) => crate::IpcRequest::External(input),
        RequestWire::Subscribe(input) => crate::IpcRequest::Subscribe(input),
        RequestWire::Operation(operation) => crate::IpcRequest::Operation(crate::RawOperation {
            name: operation.name,
            arguments: operation.arguments,
            key: operation.key,
        }),
        RequestWire::Hook(hook) => crate::IpcRequest::Hook(crate::ClaudeHookInput {
            kind: hook.kind.into(),
            conversation: hook.conversation,
            claimed_transcript: hook.claimed_transcript,
            payload: hook.payload,
        }),
    };
    Ok(crate::IpcEnvelope {
        version: wire.version.into(),
        request_id: wire.request_id.get(),
        generation: wire.generation,
        authority: wire.authority.map(Into::into),
        presence: wire.presence,
        cli_selections: wire.cli_selections,
        request,
    })
}

#[derive(Serialize)]
struct ResponseRef<'a> {
    version: VersionWire,
    request_id: NonZeroU64,
    generation: se_types::Generation,
    result: ResultRef<'a>,
}
#[derive(Serialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
enum ResultRef<'a> {
    Output(OutputRef<'a>),
    Error(&'a se_types::ErrorEnvelope),
}
#[derive(Serialize)]
#[serde(untagged)]
enum OutputValueRef<'a> {
    Json(&'a Value),
    #[cfg(feature = "remote")]
    Bootstrap(&'a crate::remote::BootstrapSession),
}
#[derive(Serialize)]
struct OutputRef<'a> {
    schema: &'a str,
    value: OutputValueRef<'a>,
    window: Option<&'a se_types::Window>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseWire<V = Value> {
    version: VersionWire,
    request_id: NonZeroU64,
    generation: se_types::Generation,
    result: ResultWire<V>,
}
#[derive(Deserialize)]
#[serde(
    tag = "state",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum ResultWire<V = Value> {
    Output(Box<OutputWire<V>>),
    Error(se_types::ErrorEnvelope),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutputWire<V = Value> {
    schema: String,
    value: V,
    window: Option<se_types::Window>,
}

fn result_ref(result: &crate::IpcResult) -> ResultRef<'_> {
    match result {
        crate::IpcResult::Output(output) => ResultRef::Output(OutputRef {
            schema: &output.schema,
            value: OutputValueRef::Json(&output.value),
            window: output.window.as_ref(),
        }),
        #[cfg(feature = "remote")]
        crate::IpcResult::Bootstrap(session) => ResultRef::Output(OutputRef {
            schema: "stateengine.remote-control/v1",
            value: OutputValueRef::Bootstrap(session),
            window: None,
        }),
        crate::IpcResult::Error(error) => ResultRef::Error(error),
    }
}

pub(crate) fn encode_response_checked(
    response: &crate::IpcResponse,
    limit: usize,
) -> Result<std::result::Result<WireBytes, usize>> {
    let request_id =
        NonZeroU64::new(response.request_id).ok_or_else(|| invalid("a positive request ID"))?;
    encode_frame_checked(
        &ResponseRef {
            version: response.version.into(),
            request_id,
            generation: response.generation,
            result: result_ref(&response.result),
        },
        limit,
    )
}

pub fn encode_response(response: &crate::IpcResponse, limit: usize) -> Result<WireBytes> {
    encode_response_checked(response, limit)?
        .map_err(|_| invalid("complete JSON within the negotiated byte budget"))
}

pub fn decode_response(
    payload: &[u8],
    version: se_types::ApiVersion,
    generation: se_types::Generation,
    request_id: u64,
    limit: usize,
) -> Result<crate::IpcResponse> {
    let wire: ResponseWire = decode_json(payload, limit)?;
    if se_types::ApiVersion::from(wire.version) != version
        || wire.generation != generation
        || wire.request_id.get() != request_id
    {
        return Err(invalid(
            "a reply matching the original request ID, exact API and generation",
        ));
    }
    let result = match wire.result {
        ResultWire::Output(output) => crate::IpcResult::Output(Box::new(crate::OperationOutput {
            schema: output.schema,
            value: output.value,
            window: output.window,
        })),
        ResultWire::Error(error) => crate::IpcResult::Error(error),
    };
    Ok(crate::IpcResponse {
        version: wire.version.into(),
        request_id: wire.request_id.get(),
        generation: wire.generation,
        result,
    })
}

/// Decodes a bootstrap IPC reply directly into the zeroized `BootstrapSession`
/// without materializing its `LinkSecret` inside an ordinary `serde_json::Value`.
/// Outer `Err` reports a malformed or mismatched wire reply (channel unusable);
/// inner `Err` reports an authoritative host error on a valid validated reply.
#[cfg(feature = "remote")]
pub fn decode_bootstrap_response(
    payload: &[u8],
    version: se_types::ApiVersion,
    generation: se_types::Generation,
    request_id: u64,
    limit: usize,
) -> Result<Result<crate::remote::BootstrapSession>> {
    let wire: ResponseWire<crate::remote::BootstrapSession> = decode_json(payload, limit)?;
    if se_types::ApiVersion::from(wire.version) != version
        || wire.generation != generation
        || wire.request_id.get() != request_id
    {
        return Err(invalid(
            "a reply matching the original request ID, exact API and generation",
        ));
    }
    match wire.result {
        ResultWire::Output(output) => {
            if output.schema != "stateengine.remote-control/v1" {
                return Err(invalid("the closed remote Owner control response"));
            }
            Ok(Ok(output.value))
        }
        ResultWire::Error(error) => Ok(Err(error.body().clone().into())),
    }
}
