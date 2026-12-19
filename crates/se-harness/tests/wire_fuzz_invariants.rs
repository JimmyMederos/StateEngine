//! Deterministic fuzz-style invariants for the ACP and Pi RPC stdout decoders,
//! driven through each production `Connection` over in-memory stdio. Seeded
//! NDJSON streams of valid frames, blank lines, malformed envelopes, control
//! characters, invalid UTF-8 and over-deep JSON are mutated, cut into random
//! read sizes and compared against a reference model of each wire contract:
//! the same messages arrive in order with their frame lengths, and a malformed
//! or truncated frame fails the connection closed, delivering nothing after it.
//! Frame ceilings are checked at their exact bound.
#![cfg(feature = "listener")]
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite, acp, pi_rpc,
};
use se_types::{Generation, Result};
use serde_json::{Map, Value, json};
use std::{num::NonZeroU32, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};

type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The inbound frame bound both decoders share: the eight-MiB turn bound plus
/// 64 KiB of envelope room.
const MAX_INBOUND_FRAME: usize = 8 * 1024 * 1024 + 64 * 1024;

/// SplitMix64: a fixed seed replays the exact same streams on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Stdout fed from a channel; stderr ends at once; nothing may be written.
struct ScriptIo {
    output: mpsc::UnboundedSender<StreamRead>,
    output_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
}

fn fault(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("synthetic wire fuzz I/O", reason)
}

impl ProviderIoPlatform for ScriptIo {
    fn open(&self, _: &se_proc::OwnedProcess, _: &SessionIdentity) -> Result<ProviderIo> {
        Err(fault("no native process in wire fuzzing"))
    }
    fn read<'a>(
        &'a self,
        _: &'a ProviderTransport,
        stream: ProviderStream,
        _: NonZeroU32,
        _: CallContext,
    ) -> HostFuture<'a, StreamRead> {
        Box::pin(async move {
            match stream {
                ProviderStream::Output => Ok(self
                    .output_read
                    .lock()
                    .await
                    .recv()
                    .await
                    .unwrap_or(StreamRead::Eof)),
                ProviderStream::Error => Ok(StreamRead::Eof),
                ProviderStream::Input => Err(fault("input cannot be read")),
            }
        })
    }
    fn write<'a>(
        &'a self,
        _: &'a ProviderTransport,
        _: Vec<u8>,
        _: CallContext,
    ) -> HostFuture<'a, StreamWrite> {
        Box::pin(async { Err(fault("decoding never writes")) })
    }
    fn finish_input<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async {
            self.output
                .send(StreamRead::Eof)
                .map_err(|_| fault("stdout reader already gone"))
        })
    }
}

/// One stream to feed: its reads in order, and whether EOF follows them.
struct Feed {
    reads: Vec<Vec<u8>>,
    eof: bool,
}

impl Feed {
    /// Cut `stream` into reads of 1 to `max_read` bytes, then end it.
    fn chunked(rng: &mut Rng, stream: &[u8], max_read: usize) -> Self {
        let mut reads = Vec::new();
        let mut rest = stream;
        while !rest.is_empty() {
            let take = (rng.below(max_read) + 1).min(rest.len());
            let (read, tail) = rest.split_at(take);
            reads.push(read.to_vec());
            rest = tail;
        }
        Self { reads, eof: true }
    }

    fn io(self) -> Check<Arc<ScriptIo>> {
        let (output, output_read) = mpsc::unbounded_channel();
        for read in self.reads {
            output.send(StreamRead::Bytes(read))?;
        }
        if self.eof {
            output.send(StreamRead::Eof)?;
        }
        Ok(Arc::new(ScriptIo {
            output,
            output_read: tokio::sync::Mutex::new(output_read),
        }))
    }
}

/// A delivered message in a form both the decoder and the model produce.
#[derive(Debug, PartialEq)]
enum Seen {
    Update(Value),
    Request(Value, String, Value),
    Event(String, Value),
    Ui(String, String, Value),
}

/// Messages delivered with their frame lengths, and whether the stream failed.
type Outcome = (Vec<(Seen, usize)>, bool);

fn cx() -> Result<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(5),
    ))
}

/// Gather messages until stdout settles: complete, or failed. A failure is
/// recorded just after the reader ends, so wait for one of the two verdicts.
async fn settle<M>(
    events: &mut mpsc::Receiver<M>,
    mut changed: watch::Receiver<u64>,
    diagnostics: impl Fn() -> Result<acp::Diagnostics>,
) -> Check<(Vec<M>, bool)> {
    let mut seen = Vec::new();
    let wait = async {
        loop {
            let now = diagnostics()?;
            if now.stdout_terminal && (now.stdout_complete || now.failure.is_some()) {
                while let Ok(message) = events.try_recv() {
                    seen.push(message);
                }
                return Ok::<bool, Box<dyn std::error::Error>>(now.failure.is_some());
            }
            tokio::select! {
                message = events.recv() => seen.extend(message),
                update = changed.changed() => update?,
            }
        }
    };
    let failed = tokio::time::timeout(Duration::from_secs(10), wait).await??;
    Ok((seen, failed))
}

async fn acp_outcome(feed: Feed) -> Check<Outcome> {
    let io = feed.io()?;
    let (connection, mut events) =
        acp::Connection::open(io, ProviderTransport::console(), Generation::new(1)?).await;
    let (seen, failed) = settle(&mut events, connection.subscribe(), || {
        connection.diagnostics()
    })
    .await?;
    connection.close(cx()?).await?;
    let mut out = Vec::new();
    for incoming in seen {
        let message = match incoming.message {
            acp::Message::Update(params) => Seen::Update(params),
            acp::Message::Request { id, method, params } => Seen::Request(id, method, params),
            acp::Message::Response { id, .. } => {
                return Err(format!("response {id} delivered with nothing pending").into());
            }
        };
        out.push((message, incoming.bytes));
    }
    Ok((out, failed))
}

async fn pi_outcome(feed: Feed) -> Check<Outcome> {
    let io = feed.io()?;
    let (connection, mut events) =
        pi_rpc::Connection::open(io, ProviderTransport::console(), Generation::new(1)?).await;
    let (seen, failed) = settle(&mut events, connection.subscribe(), || {
        connection.diagnostics()
    })
    .await?;
    connection.close(cx()?).await?;
    let mut out = Vec::new();
    for incoming in seen {
        let message = match incoming.message {
            pi_rpc::Message::Event { kind, payload } => Seen::Event(kind, payload),
            pi_rpc::Message::ExtensionUiRequest {
                id,
                method,
                payload,
            } => Seen::Ui(id, method, payload),
            pi_rpc::Message::Response { id, .. } => {
                return Err(format!("response {id} delivered with nothing pending").into());
            }
        };
        out.push((message, incoming.bytes));
    }
    Ok((out, failed))
}

/// The verdict of a reference model on one complete, non-blank line.
enum Line {
    Emit(Seen),
    Skip,
    Fail,
}

fn bounded(value: Option<&Value>, max: usize) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && text.len() <= max)
        .map(str::to_owned)
}

/// ACP v1 envelopes as documented: JSON-RPC 2.0 objects; a bounded method
/// with a string or integer id is a request, without one a notification; a
/// response with nothing pending is an unknown identity.
fn acp_line(line: &[u8]) -> Line {
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return Line::Fail;
    };
    let Some(object) = value.as_object() else {
        return Line::Fail;
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Line::Fail;
    }
    let Some(raw_method) = object.get("method") else {
        return Line::Fail;
    };
    let Some(method) = bounded(Some(raw_method), 256) else {
        return Line::Fail;
    };
    let error = object.get("error").filter(|error| !error.is_null());
    if object.contains_key("result") || error.is_some() {
        return Line::Fail;
    }
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    match object.get("id") {
        Some(id) if bounded(Some(id), 512).is_some() || id.is_i64() || id.is_u64() => {
            Line::Emit(Seen::Request(id.clone(), method, params))
        }
        Some(_) => Line::Fail,
        None if method == "session/update" => Line::Emit(Seen::Update(params)),
        None => Line::Skip,
    }
}

/// Pi RPC envelopes as documented: one object with a bounded `type`; a
/// response with nothing pending is an unknown identity; a UI request needs a
/// bounded id and method; any other type is an event.
fn pi_line(line: &[u8]) -> Line {
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return Line::Fail;
    };
    let Some(object) = value.as_object() else {
        return Line::Fail;
    };
    let Some(kind) = bounded(object.get("type"), 128) else {
        return Line::Fail;
    };
    match kind.as_str() {
        "response" => Line::Fail,
        "extension_ui_request" => match (
            bounded(object.get("id"), 512),
            bounded(object.get("method"), 128),
        ) {
            (Some(id), Some(method)) => Line::Emit(Seen::Ui(id, method, value)),
            _ => Line::Fail,
        },
        _ => Line::Emit(Seen::Event(kind, value)),
    }
}

/// Run a line model over a whole stream, as the decoders frame it: LF ends a
/// frame, blank lines carry none, a failure ends the stream, and bytes left
/// without a newline at EOF fail unless blank.
fn reference(stream: &[u8], strip_cr: bool, model: fn(&[u8]) -> Line) -> Outcome {
    let mut out = Vec::new();
    let mut rest = stream;
    while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
        let mut line = &rest[..end];
        rest = &rest[end + 1..];
        if strip_cr {
            line = line.strip_suffix(b"\r").unwrap_or(line);
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match model(line) {
            Line::Emit(seen) => out.push((seen, line.len())),
            Line::Skip => {}
            Line::Fail => return (out, true),
        }
    }
    let failed = !rest.iter().all(u8::is_ascii_whitespace);
    (out, failed)
}

const TEXT: &[&str] = &[
    "",
    "plain",
    "caf\u{e9}",
    "\u{65e5}\u{672c}",
    "\u{1f600}",
    "\u{202e}rtl",
    "ctl\u{1}\u{7f}\u{9b}",
    "nul\u{0}",
    "quote\"back\\slash",
    "line\nbreak\r",
    "type",
    "session/update",
];

fn text(rng: &mut Rng) -> String {
    (0..rng.below(3) + 1).map(|_| *rng.pick(TEXT)).collect()
}

fn value(rng: &mut Rng, depth: usize) -> Value {
    match rng.below(if depth == 0 { 5 } else { 7 }) {
        0 => Value::Null,
        1 => Value::Bool(rng.chance(2)),
        2 => json!(rng.next()),
        3 => json!(*rng.pick(&[-1i64, i64::MIN, 0, 7, 0x7FFF_FFFF])),
        4 => Value::String(text(rng)),
        5 => (0..rng.below(4)).map(|_| value(rng, depth - 1)).collect(),
        _ => {
            let mut object = Map::new();
            for _ in 0..rng.below(4) {
                object.insert(text(rng), value(rng, depth - 1));
            }
            Value::Object(object)
        }
    }
}

fn request_id(rng: &mut Rng) -> Value {
    match rng.below(4) {
        0 => json!(rng.next()),
        1 => json!(-1 - i64::try_from(rng.below(1000)).unwrap_or(0)),
        2 => Value::String("r".repeat(rng.below(512) + 1)),
        _ => Value::String(text(rng) + "id"),
    }
}

/// A frame the ACP contract accepts or deliberately drops.
fn acp_frame(rng: &mut Rng) -> Value {
    match rng.below(4) {
        0 | 1 => json!({"jsonrpc":"2.0","method":"session/update","params":value(rng, 4)}),
        2 => {
            let method = "m".repeat(rng.below(250)) + &text(rng);
            let mut frame = json!({"jsonrpc":"2.0","id":request_id(rng),"method":method});
            if rng.chance(2) {
                frame["params"] = value(rng, 3);
            }
            if rng.chance(4) {
                frame["error"] = Value::Null;
            }
            frame
        }
        _ => json!({"jsonrpc":"2.0","method":"_vendor/notice","params":value(rng, 2)}),
    }
}

/// A frame the Pi contract delivers as an event or a UI request.
fn pi_frame(rng: &mut Rng) -> Value {
    let mut frame = match value(rng, 3) {
        Value::Object(object) => object,
        _ => Map::new(),
    };
    if rng.chance(3) {
        frame.insert("type".into(), json!("extension_ui_request"));
        frame.insert("id".into(), json!(text(rng) + "ui"));
        frame.insert("method".into(), json!(text(rng) + "confirm"));
    } else {
        let kind = *rng.pick(&["agent_start", "message_update", "turn_end", "custom\u{e9}"]);
        frame.insert("type".into(), json!(kind));
    }
    Value::Object(frame)
}

/// Lines each decoder must refuse, wherever they appear.
const HOSTILE: &[&[u8]] = &[
    b"{",
    b"[]",
    b"42",
    b"\"text\"",
    b"null",
    b"{\"jsonrpc\":\"1.0\",\"method\":\"session/update\"}",
    b"{\"jsonrpc\":\"2.0\",\"method\":\"\"}",
    b"{\"jsonrpc\":\"2.0\",\"method\":7}",
    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"result\":{}}",
    b"{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"m\"}",
    b"{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"m\"}",
    b"{\"jsonrpc\":\"2.0\",\"id\":\"\",\"method\":\"m\"}",
    b"{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":null}",
    b"{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{\"code\":-32000,\"message\":\"x\"}}",
    b"{\"type\":\"response\",\"id\":\"se-1\",\"command\":\"prompt\",\"success\":true}",
    b"{\"type\":\"\"}",
    b"{\"type\":\"extension_ui_request\",\"method\":\"m\"}",
    b"{\"type\":\"a\",\"s\":\"raw\x01control\"}",
    b"{\"type\":\"a\",\"s\":\"bad \xff utf8\"}",
    b"{\"type\":\"a\"} trailing",
];

/// Bytes a mutation splices into a stream.
const SPLICE: &[&[u8]] = &[
    b"\n",
    b"\r\n",
    b"\r",
    b" ",
    b"{",
    b"}",
    b"[",
    b"]",
    b"\"",
    b",",
    b":",
    b"\\",
    b"\0",
    b"\x01",
    b"\x80",
    b"\xff",
    b"\xe6\x97",
    b"\\u0000",
    b"\\ud800",
    b"null",
];

fn deep(depth: usize, kind: &str) -> Vec<u8> {
    let mut frame = format!(
        "{{\"jsonrpc\":\"2.0\",\"type\":\"{kind}\",\"method\":\"session/update\",\"params\":"
    );
    frame.push_str(&"[".repeat(depth));
    frame.push_str(&"]".repeat(depth));
    frame.push('}');
    frame.into_bytes()
}

fn stream(rng: &mut Rng, frame: fn(&mut Rng) -> Value, crlf: bool) -> Check<Vec<u8>> {
    let mut bytes = Vec::new();
    for _ in 0..rng.below(12) + 1 {
        match rng.below(10) {
            0 => bytes.extend_from_slice(rng.pick(&[&b""[..], b"   ", b"\t", b"\r"])),
            1 => bytes.extend_from_slice(rng.pick(HOSTILE)),
            2 => bytes.extend(deep(*rng.pick(&[1usize, 100, 127, 128, 129, 400]), "deep")),
            _ => {
                if rng.chance(4) {
                    bytes.extend_from_slice(b"  ");
                }
                bytes.extend(serde_json::to_vec(&frame(rng))?);
            }
        }
        bytes.extend_from_slice(if crlf && rng.chance(2) {
            b"\r\n"
        } else {
            b"\n"
        });
    }
    Ok(bytes)
}

fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    for _ in 0..rng.below(4) {
        let at = rng.below(bytes.len() + 1);
        match rng.below(5) {
            0 => bytes.truncate(at),
            1 => {
                let splice = rng.pick(SPLICE);
                bytes.splice(at..at, splice.iter().copied());
            }
            2 => {
                let end = (at + rng.below(32)).min(bytes.len());
                bytes.drain(at..end);
            }
            3 => {
                let end = (at + rng.below(128)).min(bytes.len());
                let copy = bytes[at..end].to_vec();
                bytes.splice(at..at, copy);
            }
            _ => {
                if let Some(byte) = bytes.get_mut(at) {
                    *byte ^= 1 << rng.below(8);
                }
            }
        }
    }
}

/// Feed one stream to a decoder under random read sizes and compare it with
/// the reference model; return whether it failed, for coverage accounting.
async fn agree(
    rng: &mut Rng,
    case: usize,
    bytes: &[u8],
    expected: &Outcome,
    run: impl AsyncFn(Feed) -> Check<Outcome>,
) -> Check<bool> {
    let max_read = *rng.pick(&[1usize, 3, 17, 512, bytes.len().max(1)]);
    let got = run(Feed::chunked(rng, bytes, max_read)).await?;
    if &got != expected {
        return Err(format!(
            "case {case} (reads of up to {max_read}): {:?}\n decoded {got:?}\n expected {expected:?}",
            String::from_utf8_lossy(bytes)
        )
        .into());
    }
    Ok(got.1)
}

#[tokio::test]
async fn acp_streams_decode_like_the_reference_under_any_read_split() -> Check {
    let mut rng = Rng(0x5EED_AC90_0000_0001);
    let (mut failed, mut delivered) = (0, 0);
    for case in 0..260 {
        let mut bytes = stream(&mut rng, acp_frame, false)?;
        if rng.chance(2) {
            mutate(&mut rng, &mut bytes);
        }
        let expected = reference(&bytes, false, acp_line);
        delivered += expected.0.len();
        failed += usize::from(agree(&mut rng, case, &bytes, &expected, acp_outcome).await?);
    }
    assert!(
        failed > 50 && delivered > 300,
        "{failed} failed, {delivered} delivered"
    );
    Ok(())
}

#[tokio::test]
async fn pi_streams_decode_like_the_reference_under_any_read_split() -> Check {
    let mut rng = Rng(0x5EED_9190_0000_0001);
    let (mut failed, mut delivered) = (0, 0);
    for case in 0..260 {
        let mut bytes = stream(&mut rng, pi_frame, true)?;
        if rng.chance(2) {
            mutate(&mut rng, &mut bytes);
        }
        let expected = reference(&bytes, true, pi_line);
        delivered += expected.0.len();
        failed += usize::from(agree(&mut rng, case, &bytes, &expected, pi_outcome).await?);
    }
    assert!(
        failed > 50 && delivered > 300,
        "{failed} failed, {delivered} delivered"
    );
    Ok(())
}

fn update_line(marker: &str) -> Check<Vec<u8>> {
    let mut line = serde_json::to_vec(&json!({
        "jsonrpc":"2.0","method":"session/update","params":{"marker":marker}
    }))?;
    line.push(b'\n');
    Ok(line)
}

fn reads_of(stream: &[u8]) -> Vec<Vec<u8>> {
    stream.chunks(64 * 1024).map(<[u8]>::to_vec).collect()
}

#[tokio::test]
async fn acp_frame_at_the_bound_passes_and_one_byte_more_fails_before_its_newline() -> Check {
    let mut at_bound = br#"{"jsonrpc":"2.0","method":"x"}"#.to_vec();
    at_bound.resize(MAX_INBOUND_FRAME, b' ');
    at_bound.push(b'\n');
    at_bound.extend(update_line("after")?);
    let (seen, failed) = acp_outcome(Feed {
        reads: reads_of(&at_bound),
        eof: true,
    })
    .await?;
    let after = Seen::Update(json!({"marker":"after"}));
    assert!(!failed && seen.len() == 1 && seen[0].0 == after, "{seen:?}");

    // One byte over, with no newline and the stream still open: the decoder
    // must refuse while reading, not buffer until the frame ends.
    let mut over = update_line("before")?;
    over.extend(std::iter::repeat_n(b' ', MAX_INBOUND_FRAME + 1));
    let mut reads = reads_of(&over);
    reads.push(update_line("never")?);
    let (seen, failed) = acp_outcome(Feed { reads, eof: false }).await?;
    let before = Seen::Update(json!({"marker":"before"}));
    assert!(failed && seen.len() == 1 && seen[0].0 == before, "{seen:?}");
    Ok(())
}

fn oversized_pi(head: &str) -> Vec<u8> {
    let mut frame = head.as_bytes().to_vec();
    frame.extend(std::iter::repeat_n(b'a', MAX_INBOUND_FRAME));
    frame.extend_from_slice(b"\"}\n");
    frame.extend_from_slice(b"{\"type\":\"after\"}\n");
    frame
}

#[tokio::test]
async fn pi_oversized_frames_skip_only_bulk_events_by_their_top_level_type() -> Check {
    let after = Seen::Event("after".into(), json!({"type":"after"}));
    let cases = [
        (r#"{"type":"message_update","pad":""#, false),
        (
            r#"{"message":{"role":"toolResult"},"type":"message_end","pad":""#,
            false,
        ),
        (r#"{"type":"prompt_echo","pad":""#, true),
        (
            r#"{"payload":{"type":"agent_end"},"type":"custom","pad":""#,
            true,
        ),
        (
            r#"{"type":"message_end","message":{"x":{"role":"toolResult"}},"pad":""#,
            true,
        ),
    ];
    for (head, must_fail) in cases {
        let stream = oversized_pi(head);
        let (seen, failed) = pi_outcome(Feed {
            reads: reads_of(&stream),
            eof: true,
        })
        .await?;
        if must_fail {
            assert!(failed && seen.is_empty(), "{head}: {seen:?}");
        } else {
            assert!(
                !failed && seen.len() == 1 && seen[0].0 == after,
                "{head}: {seen:?}"
            );
        }
    }
    Ok(())
}
