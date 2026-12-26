//! Validate the protected binding in a finite snapshot, close it, then read
//! only the retained native pin. No SQL read lease survives native file work.
use super::*;
use se_core::{admission::read_scope, scope, store_error::store_error};
use se_store::{Consent, EventBody, Snapshot};
use sha2::{Digest, Sha256};
mod codex;
pub(super) mod queue;
mod scan;
mod tools;
mod verification;
pub(super) use verification::unresolved_at_eof;
const CHUNK: usize = 256 * 1024;
const LINE: usize = 4 * 1024 * 1024;
/// Hard ceiling for a Claude JSONL line carrying embedded base64 image/document payloads.
const MEDIA_LINE_MAX: usize = 32 * 1024 * 1024;
/// Prefix kept inside a base64 `"data"` string before streaming-elision starts.
const MEDIA_DATA_KEEP: usize = 64 * 1024;

#[derive(Clone, Copy, Default)]
enum ScanMode {
    #[default]
    Outside,
    AfterDataKey,
    ExpectDataValue,
    InString {
        escaped: bool,
    },
    InDataValue {
        escaped: bool,
        len: usize,
        base64: bool,
    },
}

/// Bounded streaming JSONL line accumulator that elides large base64 `"data"`
/// payloads in Claude `image`/`document` blocks so >4 MiB screenshots advance
/// capture cleanly without exceeding `LINE` in memory or storing image bytes.
#[derive(Default)]
pub(super) struct LineBuffer {
    buf: Vec<u8>,
    raw_len: usize,
    key_buf: Vec<u8>,
    mode: ScanMode,
    stripped_media: bool,
}

impl LineBuffer {
    pub(super) fn clear(&mut self) {
        self.buf.clear();
        self.raw_len = 0;
        self.key_buf.clear();
        self.mode = ScanMode::Outside;
        self.stripped_media = false;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.raw_len == 0
    }

    pub(super) fn raw_len(&self) -> usize {
        self.raw_len
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Push one raw byte. Returns `Ok(true)` when a complete `\n`-terminated line
    /// has been buffered and validated against size bounds.
    pub(super) fn push(&mut self, byte: u8, label: &str) -> Result<bool> {
        self.raw_len = self
            .raw_len
            .checked_add(1)
            .ok_or_else(|| SeError::too_large(label, MEDIA_LINE_MAX, usize::MAX))?;
        if self.raw_len > MEDIA_LINE_MAX {
            return Err(SeError::too_large(label, MEDIA_LINE_MAX, self.raw_len));
        }
        match self.mode {
            ScanMode::InDataValue {
                escaped,
                len,
                base64,
            } => {
                if !escaped && byte == b'"' {
                    self.mode = ScanMode::Outside;
                    self.push_buf(byte, label)?;
                } else {
                    let next_escaped = !escaped && byte == b'\\';
                    let next_len = len + 1;
                    let is_b64 = byte.is_ascii_alphanumeric()
                        || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_');
                    let next_base64 = base64 && is_b64;
                    self.mode = ScanMode::InDataValue {
                        escaped: next_escaped,
                        len: next_len,
                        base64: next_base64,
                    };
                    if next_len > MEDIA_DATA_KEEP && next_base64 {
                        self.stripped_media = true;
                    } else {
                        self.push_buf(byte, label)?;
                    }
                }
            }
            ScanMode::InString { escaped } => {
                self.push_buf(byte, label)?;
                if escaped {
                    self.mode = ScanMode::InString { escaped: false };
                } else if byte == b'\\' {
                    self.mode = ScanMode::InString { escaped: true };
                } else if byte == b'"' {
                    self.mode = if self.key_buf == b"data" {
                        ScanMode::AfterDataKey
                    } else {
                        ScanMode::Outside
                    };
                } else if self.key_buf.len() < 16 {
                    self.key_buf.push(byte);
                }
            }
            ScanMode::Outside => {
                self.push_buf(byte, label)?;
                if byte == b'"' {
                    self.key_buf.clear();
                    self.mode = ScanMode::InString { escaped: false };
                }
            }
            ScanMode::AfterDataKey => {
                self.push_buf(byte, label)?;
                if byte == b':' {
                    self.mode = ScanMode::ExpectDataValue;
                } else if byte == b'"' {
                    self.key_buf.clear();
                    self.mode = ScanMode::InString { escaped: false };
                } else if !byte.is_ascii_whitespace() {
                    self.mode = ScanMode::Outside;
                }
            }
            ScanMode::ExpectDataValue => {
                self.push_buf(byte, label)?;
                if byte == b'"' {
                    self.mode = ScanMode::InDataValue {
                        escaped: false,
                        len: 0,
                        base64: true,
                    };
                } else if !byte.is_ascii_whitespace() {
                    self.mode = ScanMode::Outside;
                }
            }
        }
        if byte != b'\n' {
            return Ok(false);
        }
        if self.raw_len > LINE && !(self.stripped_media && has_claude_base64_media(&self.buf)) {
            return Err(SeError::too_large(label, LINE, self.raw_len));
        }
        Ok(true)
    }

    fn push_buf(&mut self, byte: u8, label: &str) -> Result<()> {
        self.buf.push(byte);
        if self.buf.len() > LINE {
            return Err(SeError::too_large(label, LINE, self.raw_len));
        }
        Ok(())
    }
}

fn is_base64_media_block(block: &serde_json::Value) -> bool {
    matches!(
        block.get("type").and_then(serde_json::Value::as_str),
        Some("image" | "document")
    ) && block
        .get("source")
        .and_then(|s| s.get("type"))
        .and_then(serde_json::Value::as_str)
        == Some("base64")
}

fn has_claude_base64_media(buf: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(buf) else {
        return false;
    };
    if value.get("type").and_then(serde_json::Value::as_str) != Some("user") {
        return false;
    }
    let Some(blocks) = value
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    blocks.iter().any(|block| {
        if is_base64_media_block(block) {
            return true;
        }
        block.get("type").and_then(serde_json::Value::as_str) == Some("tool_result")
            && block
                .get("content")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|parts| parts.iter().any(is_base64_media_block))
    })
}
struct Cursor {
    provider: se_store::Provider,
    revision: se_store::Revision,
    offset: u64,
    previous: Option<(u64, u64)>,
    evidence: Option<se_store::SourceEvidence>,
}
pub fn next(
    context: &ExecutionContext,
    admission: &se_store::Admission,
    source: &mut BoundTranscript,
    hook: &crate::ClaudeHookInput,
    deadline: &Deadline,
    replay: bool,
    final_capture: bool,
) -> Result<Option<(TrustedCapture, bool)>> {
    deadline.remaining()?;
    check_scope(admission, &source.binding)?;
    if hook.conversation != source.binding.conversation {
        return Err(SeError::invalid(
            "hook conversation",
            "the previously bound provider conversation",
        ));
    }
    let claimed = hook.claimed_transcript.to_local()?;
    if claimed != source.pin.path() {
        return Err(SeError::invalid(
            "claimed transcript",
            "the exact previously bound source path",
        ));
    }
    source.pin.validate_path(&claimed).map_err(native_error)?;
    let cursor = cursor(context, admission, source, final_capture)?;
    verify_prefix(source, cursor.evidence.as_ref(), deadline)?;
    if matches!(hook.kind, crate::ClaudeHookKind::SessionStart) {
        return Ok(None);
    }
    if let Some(request) = scan::next(
        source,
        cursor.revision,
        cursor.offset,
        cursor.provider,
        deadline,
        final_capture,
    )? {
        return Ok(Some((request, false)));
    }
    if replay && let Some((from, to)) = cursor.previous {
        let request = scan::next(
            source,
            cursor.revision,
            from,
            cursor.provider,
            deadline,
            final_capture,
        )?
        .ok_or_else(|| {
            scope::unreadable(
                "captured source range",
                "the original captured text record no longer decodes",
            )
        })?;
        if request.request.new_offset != to {
            return Err(scope::unreadable(
                "captured source range",
                "the original committed range differs; preserve its cursor",
            ));
        }
        return Ok(Some((request, true)));
    }
    Ok(None)
}
fn check_scope(admission: &se_store::Admission, pin: &crate::TranscriptPin) -> Result<()> {
    if admission.scope != se_store::Scope::Project(pin.identity.project.clone())
        || admission.actor != se_store::Actor::Agent(pin.identity.agent.clone())
        || admission.session.as_ref() != Some(&pin.identity.session)
    {
        return Err(SeError::invalid(
            "transcript binding",
            "this exact admitted project, agent and session",
        ));
    }
    Ok(())
}
struct ProgressRange {
    offset: u64,
    previous: Option<(u64, u64)>,
    evidence: Option<se_store::SourceEvidence>,
}

fn verify_capture_session<S: Snapshot>(
    read: &mut S,
    source: &BoundTranscript,
    allow_ended: bool,
) -> Result<se_store::Provider> {
    let session = scope::require_present(
        read.session(source.binding.identity.session.clone())
            .map_err(|error| store_error(&error))?,
        "capture session",
        "Restore access to the original active session binding before repeating capture with the same session/provider/turn identities; preserve the saved cursor.",
    )?;
    if !matches!(session.current.body, EventBody::SessionActivated { .. })
        && !(allow_ended && matches!(session.current.body, EventBody::SessionEnded { .. }))
    {
        return Err(scope::unreadable(
            "capture session",
            "the admitted session is not active",
        ));
    }
    if matches!(
        session.original.as_ref().map(|event| &event.body),
        Some(EventBody::SessionPrepared {
            consent: Consent::Suppressed,
            ..
        })
    ) {
        return Err(SeError::new(se_types::Detail::CaptureConsentMissing(
            se_types::details::CaptureConsentMissing {
                session: source.binding.identity.session.clone(),
            },
        )));
    }
    let reference = se_core::ops::session_reference::read(read, &session)?;
    let provider = match session.original.as_ref().map(|event| &event.body) {
        Some(EventBody::SessionPrepared { provider, .. }) => *provider,
        _ => {
            return Err(scope::unreadable(
                "capture provider",
                "original session is unavailable",
            ));
        }
    };
    if !matches!(session.original.as_ref().map(|event| &event.body),
        Some(EventBody::SessionPrepared {session,agent,consent:Consent::Capture,..})
        if session==&source.binding.identity.session && agent==&source.binding.identity.agent)
        || !matches!(reference, Read::Present { value } if value == source.binding.conversation)
        || !matches!(
            provider,
            se_store::Provider::Claude | se_store::Provider::Codex
        )
    {
        return Err(scope::unreadable(
            "capture session",
            "provider, conversation or capture consent differs from the trusted binding",
        ));
    }
    Ok(provider)
}

fn verify_capture_source_record(
    record: &se_store::ProjectionRecord,
    source: &BoundTranscript,
) -> Result<()> {
    let original = record.original.as_deref().unwrap_or(&record.current);
    if matches!(
        &original.body,
        EventBody::CaptureSource {
            consent: Consent::Suppressed,
            ..
        }
    ) {
        return Err(SeError::new(se_types::Detail::CaptureConsentMissing(
            se_types::details::CaptureConsentMissing {
                session: source.binding.identity.session.clone(),
            },
        )));
    }
    if !matches!(&original.body, EventBody::CaptureSource {source:id,session,consent:Consent::Capture,incarnation,..}
        if id==&source.source && session==&source.binding.identity.session && incarnation.as_slice()==source.pin.identity())
    {
        return Err(scope::unreadable(
            "capture source",
            "source/session/consent/native identity binding differs",
        ));
    }
    Ok(())
}

fn verify_capture_progress<S: Snapshot>(
    read: &mut S,
    record: &se_store::ProjectionRecord,
    source: &BoundTranscript,
) -> Result<ProgressRange> {
    match &record.current.body {
        EventBody::CaptureSource { .. } => Ok(ProgressRange {
            offset: 0,
            previous: None,
            evidence: None,
        }),
        EventBody::CaptureProgress {
            source: id,
            incarnation,
            old_offset,
            new_offset,
            last_turn,
            replay_evidence,
            ..
        } if id == &source.source && incarnation.as_slice() == source.pin.identity() => {
            let mut evidence = None;
            let turn = scope::require_present(
                read.turn(*last_turn).map_err(|error| store_error(&error))?,
                "last committed capture turn",
                "Read the last committed turn for this original capture source; preserve its session/provider/turn identities and saved cursor.",
            )?;
            if let Some(range) = replay_evidence {
                let EventBody::SessionTurn {
                    provider: backend @ (se_store::Provider::Claude | se_store::Provider::Codex),
                    vendor_ref,
                    ..
                } = &turn.body
                else {
                    return Err(scope::unreadable(
                        "capture replay",
                        "only a bound Claude/Codex item can retain an earlier session's turn",
                    ));
                };
                let original = scope::require_present(
                    read.native_turn(
                        source.binding.identity.session.clone(),
                        *backend,
                        vendor_ref,
                    )
                    .map_err(|error| store_error(&error))?,
                    "resumed native item",
                    scope::COMMITTED_READ_RECOVERY,
                )?;
                if original.header.event != turn.header.event {
                    return Err(scope::unreadable(
                        "capture replay",
                        "last turn differs from the current native conversation",
                    ));
                }
                evidence = Some(range.clone());
            }
            match turn.body {
                EventBody::SessionTurn {
                    turn: id,
                    agent,
                    session,
                    evidence: prior,
                    text: se_store::StoredText::Present(_),
                    ..
                } if id == *last_turn
                    && agent == source.binding.identity.agent
                    && (session == source.binding.identity.session
                        || replay_evidence.is_some()) =>
                {
                    let prior = evidence.take().unwrap_or(prior);
                    if prior.path.as_ref() == Some(&source.binding.path)
                        && prior.incarnation.as_slice() == source.pin.identity()
                        && prior.offset == *old_offset
                        && prior.offset.checked_add(prior.length) == Some(*new_offset)
                        && prior.sha256.is_some()
                    {
                        evidence = Some(prior);
                    } else {
                        return Err(scope::unreadable(
                            "committed capture prefix",
                            "the current source range differs from its saved cursor",
                        ));
                    }
                }
                _ => {
                    return Err(scope::unreadable(
                        "committed capture prefix",
                        "last turn is erased, unreadable or differs from the exact cursor/source/session binding",
                    ));
                }
            }
            Ok(ProgressRange {
                offset: *new_offset,
                previous: Some((*old_offset, *new_offset)),
                evidence,
            })
        }
        _ => Err(scope::unreadable(
            "capture cursor",
            "no exact current progress observation is available",
        )),
    }
}

fn cursor(
    context: &ExecutionContext,
    admission: &se_store::Admission,
    source: &BoundTranscript,
    allow_ended: bool,
) -> Result<Cursor> {
    // Generation and the cursor belong to one fresh read pin. Close it before
    // checking the committed prefix or scanning any new transcript bytes.
    let mut read =
        super::super::executor::checked_pooled_phase(&context.reads, context.generation)?
            .into_snapshot(read_scope(admission))
            .map_err(|error| store_error(&error))?;
    let result = (|| {
        let provider = verify_capture_session(&mut read, source, allow_ended)?;
        let record = scope::require_present(
            read.capture_source(source.source)
                .map_err(|error| store_error(&error))?,
            "capture source",
            "Restore access to the original trusted capture source binding before repeating capture with the same session/provider/turn identities; preserve the saved cursor.",
        )?;
        verify_capture_source_record(&record, source)?;
        let progress = verify_capture_progress(&mut read, &record, source)?;
        Ok(Cursor {
            provider,
            revision: record.revision,
            offset: progress.offset,
            previous: progress.previous,
            evidence: progress.evidence,
        })
    })();
    super::super::executor::close_read(result, read.close())
}
fn facts() -> Result<se_core::ops::hook::CaptureFacts> {
    use se_store::RecordIdentity;
    let first = super::super::start::allocate_facts()?;
    let second = super::super::start::allocate_facts()?;
    let mut random = [0; 10];
    se_proc::fill_entropy(&mut random)
        .map_err(|error| scope::unreadable("capture entropy", &error.to_string()))?;
    Ok(se_core::ops::hook::CaptureFacts {
        turn: se_store::RecordId::from_parts(first.occurred_at_us as u64 / 1000, random)
            .map_err(|error| store_error(&error))?,
        turn_event: first.event,
        progress_event: second.event,
        occurred_at_us: first.occurred_at_us,
    })
}

pub(super) fn validate(
    context: &ExecutionContext,
    source: &mut BoundTranscript,
    deadline: &Deadline,
) -> Result<()> {
    let admission = se_store::Admission {
        scope: se_store::Scope::Project(source.binding.identity.project.clone()),
        actor: se_store::Actor::Agent(source.binding.identity.agent.clone()),
        session: Some(source.binding.identity.session.clone()),
        generation: context.generation.get(),
    };
    let current = cursor(context, &admission, source, true)?;
    if current.provider == se_store::Provider::Codex {
        crate::codex_capture::validate_header(&mut source.pin, &source.binding.conversation)?;
    }
    verify_prefix(source, current.evidence.as_ref(), deadline)
}
/// All SQL reads are closed before these bounded native reads. Verify the last
/// committed raw range before scanning beyond it, including after cold reopen.
fn verify_prefix(
    source: &mut BoundTranscript,
    evidence: Option<&se_store::SourceEvidence>,
    deadline: &Deadline,
) -> Result<()> {
    let Some(evidence) = evidence else {
        return Ok(());
    };
    let end = evidence
        .offset
        .checked_add(evidence.length)
        .ok_or_else(|| SeError::invalid("capture range", "a representable committed end"))?;
    let mut position = evidence.offset;
    let mut digest = Sha256::new();
    while position < end {
        deadline.remaining()?;
        let chunk = source
            .pin
            .read_at(position, ((end - position) as usize).min(CHUNK))
            .map_err(native_error)?;
        if chunk.bytes.is_empty() || chunk.next_offset > end {
            return Err(scope::unreadable(
                "committed capture prefix",
                "source truncated or changed within the committed range",
            ));
        }
        digest.update(&chunk.bytes);
        position = chunk.next_offset;
    }
    if Some(digest.finalize().into()) != evidence.sha256 {
        return Err(scope::unreadable(
            "committed capture prefix",
            "the previously captured byte range changed; preserve its cursor and require a trusted new incarnation",
        ));
    }
    Ok(())
}
