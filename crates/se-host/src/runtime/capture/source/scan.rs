//! Count frequent bookkeeping while scanning one raw range, then publish it
//! atomically with its next chat/continuity record. Live tails remain pending.
use super::super::claude::{self, TextRecord};
use super::*;
#[cfg(test)]
use crate::test_directory as cleanup_directory;
use se_core::ops::{
    hook::{CaptureMetadata, CaptureRequest},
    transcript::{Position, Record},
};
use std::collections::BTreeMap;

// Commit counted progress even without a following turn once either bound is
// reached. An ordinary short live tail still waits for the next real record.
const TAIL_RECORDS: usize = 1024;
const TAIL_BYTES: u64 = 4 * 1024 * 1024;

struct ScanState {
    revision: se_store::Revision,
    offset: u64,
    consumed: u64,
    complete: u64,
    digest: Sha256,
    noise: BTreeMap<String, Record>,
    noise_records: usize,
    tracker: super::queue::Tracker,
    tool_tracker: crate::harness::tool_capture::claude::Tracker,
}

enum LineDecision {
    Continue,
    Emit {
        end: u64,
        main: Option<TextRecord>,
        queued: Vec<Record>,
    },
}

impl ScanState {
    fn process_line(
        &mut self,
        source: &BoundTranscript,
        line: &[u8],
        raw_len: usize,
        next_digest: Sha256,
    ) -> Result<LineDecision> {
        let decoded = claude::decode(line, &source.binding.conversation)?;
        let native = if decoded
            .as_ref()
            .is_some_and(|r| r.role == se_store::Role::System)
            || line.iter().all(u8::is_ascii_whitespace)
        {
            None
        } else {
            Some(
                serde_json::from_slice::<serde_json::Value>(line)
                    .map_err(|_| SeError::invalid("native tool record", "complete JSON"))?,
            )
        };
        let tool_count = native
            .as_ref()
            .map_or(0, crate::harness::tool_capture::claude::Tracker::count);
        if tool_count + self.noise.len() > 32 {
            return Ok(LineDecision::Emit {
                end: self.complete,
                main: None,
                queued: Vec::new(),
            });
        }
        self.digest = next_digest;
        self.complete = self.consumed;
        let line_position = Position {
            offset: self.consumed - raw_len as u64,
            length: raw_len as u64,
        };
        let mut queued = self.tracker.observe(line, line_position.clone())?;
        if let Some(value) = native {
            for fact in self.tool_tracker.observe(&value)? {
                queued.push(fact.record(
                    source.binding.identity.session_agent(),
                    se_store::Provider::Claude,
                    source.source,
                    line_position.clone(),
                )?);
            }
        }
        if queued.len() + self.noise.len() > 32 {
            return Err(SeError::invalid(
                "native metadata per record",
                "at most 32 metadata facts; preserve the source cursor",
            ));
        }
        if let Some(mut record) = decoded {
            if record.role == se_store::Role::System {
                let mut notice = if queued.is_empty() {
                    Record::decode(record.text.as_str())?
                } else {
                    queued.remove(0)
                };
                notice.position = line_position;
                if notice.queued_input.is_none() && claude::noise_kind(&notice.kind) {
                    count(&mut self.noise, notice)?;
                    self.noise_records += 1;
                    if self.noise_records >= TAIL_RECORDS
                        || self.consumed - self.offset >= TAIL_BYTES
                    {
                        return Ok(LineDecision::Emit {
                            end: self.consumed,
                            main: None,
                            queued,
                        });
                    }
                    return Ok(LineDecision::Continue);
                }
                record.vendor_turn = identity(
                    source,
                    if notice.is_compaction() {
                        "compact"
                    } else {
                        "record"
                    },
                    notice.position.offset,
                    "",
                );
                record.text = notice.body()?;
            }
            return Ok(LineDecision::Emit {
                end: self.consumed,
                main: Some(record),
                queued,
            });
        }
        if !queued.is_empty() {
            return Ok(LineDecision::Emit {
                end: self.consumed,
                main: None,
                queued,
            });
        }
        Ok(LineDecision::Continue)
    }

    fn finish(
        self,
        source: &mut BoundTranscript,
        end: u64,
        main: Option<TextRecord>,
        queued: Vec<Record>,
    ) -> Result<TrustedCapture> {
        finish(
            source,
            self.revision,
            self.offset,
            end,
            self.digest,
            main,
            Pending {
                noise: self.noise,
                queued,
                tracker: self.tracker,
                tool_tracker: self.tool_tracker,
            },
        )
    }
}

pub(super) fn next(
    source: &mut BoundTranscript,
    revision: se_store::Revision,
    offset: u64,
    provider: se_store::Provider,
    deadline: &Deadline,
    final_capture: bool,
) -> Result<Option<TrustedCapture>> {
    if provider == se_store::Provider::Codex {
        return super::codex::next(source, revision, offset, deadline, final_capture);
    }
    let mut state = ScanState {
        revision,
        offset,
        consumed: offset,
        complete: offset,
        digest: Sha256::new(),
        noise: BTreeMap::new(),
        noise_records: 0,
        tracker: super::queue::restore(source, offset, deadline)?,
        tool_tracker: super::tools::restore(source, offset, deadline)?,
    };
    let mut position = offset;
    let mut line = LineBuffer::default();
    let mut line_digest = state.digest.clone();
    loop {
        deadline.remaining()?;
        let chunk = source.pin.read_at(position, CHUNK).map_err(native_error)?;
        for byte in chunk.bytes {
            state.consumed = state.consumed.checked_add(1).ok_or_else(|| {
                SeError::invalid("capture offset", "a representable source range")
            })?;
            line_digest.update([byte]);
            if !line.push(byte, "provider transcript line")? {
                continue;
            }
            let raw_len = line.raw_len();
            let next_digest = line_digest.clone();
            match state.process_line(source, line.bytes(), raw_len, next_digest)? {
                LineDecision::Continue => line.clear(),
                LineDecision::Emit { end, main, queued } => {
                    return state.finish(source, end, main, queued).map(Some);
                }
            }
        }
        position = chunk.next_offset;
        if chunk.end_of_file || position == state.consumed && position == offset {
            if final_capture && !line.is_empty() {
                return Err(SeError::invalid(
                    "pinned Claude transcript framing",
                    "a newline-terminated final record after the native writer has exited; preserve the source and committed cursor",
                ));
            }
            if final_capture && !state.noise.is_empty() {
                let end = state.complete;
                return state.finish(source, end, None, Vec::new()).map(Some);
            }
            return Ok(None);
        }
    }
}
fn count(noise: &mut BTreeMap<String, Record>, mut notice: Record) -> Result<()> {
    if let Some(prior) = noise.get_mut(&notice.kind) {
        prior.count = Some(
            prior
                .count
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| SeError::invalid("metadata count", "a representable count"))?,
        );
        prior.position = notice.position.clone();
        prior.last_position = Some(notice.position);
    } else {
        notice.count = Some(1);
        notice.first_position = Some(notice.position.clone());
        notice.last_position = Some(notice.position.clone());
        notice.subtype = None;
        notice.subtype_truncated = false;
        noise.insert(notice.kind.clone(), notice);
    }
    Ok(())
}
fn identity(source: &BoundTranscript, category: &str, offset: u64, kind: &str) -> String {
    se_store::transcript_notice_identity(category, offset, kind, &source.pin.identity())
}
struct Pending {
    noise: BTreeMap<String, Record>,
    queued: Vec<Record>,
    tracker: super::queue::Tracker,
    tool_tracker: crate::harness::tool_capture::claude::Tracker,
}
fn finish(
    source: &mut BoundTranscript,
    revision: se_store::Revision,
    offset: u64,
    end: u64,
    digest: Sha256,
    main: Option<TextRecord>,
    pending: Pending,
) -> Result<TrustedCapture> {
    let Pending {
        mut noise,
        mut queued,
        tracker,
        tool_tracker,
    } = pending;
    let main = match main {
        Some(main) => main,
        None => {
            let record = if !noise.is_empty() {
                noise
                    .pop_first()
                    .ok_or_else(|| SeError::invalid("final metadata", "the counted record"))?
                    .1
            } else if !queued.is_empty() {
                queued.remove(0)
            } else {
                return Err(SeError::invalid(
                    "final metadata",
                    "at least one complete native metadata record",
                ));
            };
            TextRecord {
                vendor_turn: identity(source, "noise", offset, &record.kind),
                role: se_store::Role::System,
                text: record.body()?,
            }
        }
    };
    let mut metadata = Vec::with_capacity(noise.len() + queued.len());
    for (index, record) in noise.into_values().chain(queued).enumerate() {
        let allocated = facts()?;
        metadata.push(CaptureMetadata {
            vendor_turn: identity(
                source,
                "notice",
                record.position.offset,
                &if record.captured_tool.is_some() {
                    format!("captured-tool:{index}")
                } else {
                    format!(
                        "{}:{}",
                        record.kind,
                        record
                            .queued_input
                            .as_ref()
                            .and_then(|q| q.enqueue.as_ref())
                            .map_or(0, |p| p.offset)
                    )
                },
            ),
            record,
            turn: allocated.turn,
            event: allocated.turn_event,
        });
    }
    super::tools::retain(source, end, tool_tracker);
    if let Some((_, cached)) = source.queue.iter_mut().find(|(at, _)| *at == end) {
        *cached = tracker;
    } else {
        source.queue.push_back((end, tracker));
        if source.queue.len() > 2 {
            source.queue.pop_front();
        }
    }
    Ok(TrustedCapture {
        request: CaptureRequest {
            recovery_owner: None,
            source: source.source,
            expected: revision,
            conversation: source.binding.conversation.clone(),
            provider: se_store::Provider::Claude,
            vendor_turn: main.vendor_turn,
            role: main.role,
            text: main.text,
            metadata,
            evidence: se_store::SourceEvidence {
                path: Some(source.binding.path.clone()),
                incarnation: source.pin.identity().to_vec(),
                offset,
                length: end - offset,
                sha256: Some(digest.finalize().into()),
            },
            new_offset: end,
        },
        facts: facts()?,
    })
}

#[cfg(test)]
mod tool_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use se_store::RecordIdentity;

    #[test]
    fn long_live_noise_tail_commits_a_bounded_prefix()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = std::env::temp_dir().join(format!("se-noise-unit-{}", std::process::id()));
        std::fs::create_dir(&directory)?;
        let _root_owner = cleanup_directory::PrivateDirectory::for_case(directory.clone());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        }
        let path = directory.join("transcript.jsonl");
        let line = b"{\"type\":\"file-history-snapshot\",\"snapshot\":{}}\n";
        std::fs::write(&path, line.repeat(TAIL_RECORDS + 1))?;
        let pin = se_proc::NativeSourcePin::open(&path)?.ok_or("missing unit source")?;
        let mut source = BoundTranscript {
            binding: crate::TranscriptPin {
                forked_from: None,
                identity: crate::SessionIdentity {
                    project: se_types::ProjectId::from_parts(1_700_000_000_000, [3; 10])?,
                    agent: se_types::AgentId::from_parts(1_700_000_000_000, [4; 10])?,
                    session: se_types::SessionId::from_parts(1_700_000_000_000, [1; 10])?,
                },
                conversation: "noise-unit".parse()?,
                path: se_types::NativePath::from_local(path.clone())?,
                file_identity: se_types::Sha256::from_bytes(pin.identity()),
            },
            queue: Default::default(),
            tools: Default::default(),
            source: se_store::RecordId::from_parts(1_700_000_000_000, [2; 10])?,
            pin,
        };
        let revision = se_store::Revision {
            value: std::num::NonZeroU64::new(1).ok_or("zero revision")?,
        };
        let deadline = Deadline::idle()?.stage(std::time::Duration::from_secs(10))?;
        let batch = next(
            &mut source,
            revision,
            0,
            se_store::Provider::Claude,
            &deadline,
            false,
        )?
        .ok_or("no bounded progress")?;
        let end = (TAIL_RECORDS * line.len()) as u64;
        assert_eq!(batch.request.new_offset, end);
        let record = Record::decode(batch.request.text.as_str())?;
        assert_eq!(record.count, Some(TAIL_RECORDS as u64));
        assert!(
            next(
                &mut source,
                revision,
                end,
                se_store::Provider::Claude,
                &deadline,
                false
            )?
            .is_none()
        );
        let final_batch = next(
            &mut source,
            revision,
            end,
            se_store::Provider::Claude,
            &deadline,
            true,
        )?
        .ok_or("final tail lost")?;
        assert_eq!(
            Record::decode(final_batch.request.text.as_str())?.count,
            Some(1)
        );
        next(
            &mut source,
            revision,
            end,
            se_store::Provider::Claude,
            &deadline,
            true,
        )?
        .ok_or("final retry lost")?;
        assert_eq!(source.queue.len(), 2);
        assert!(source.queue.iter().any(|(at, _)| *at == end));
        drop(source);
        std::fs::remove_file(path)?;

        _root_owner.finish(Ok(()))
    }

    fn screenshot_lines() -> (String, String) {
        let big_b64 = "A".repeat(LINE + 128 * 1024);
        let screenshot_line = format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": "shot-unit",
                "uuid": "u-shot",
                "message": {
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": "t1",
                        "content": [{
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": "image/png",
                                "data": big_b64
                            }
                        }]
                    }]
                }
            })
        );
        let followup_line = format!(
            "{}\n",
            serde_json::json!({
                "type": "assistant",
                "sessionId": "shot-unit",
                "uuid": "u-next",
                "message": {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "Screenshot inspected."}]
                }
            })
        );
        (screenshot_line, followup_line)
    }

    #[test]
    fn oversized_base64_screenshot_advances_capture_and_rejects_non_media()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory =
            std::env::temp_dir().join(format!("se-capture-screenshot-{}", std::process::id()));
        std::fs::create_dir(&directory)?;
        let _root_owner = cleanup_directory::PrivateDirectory::for_case(directory.clone());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        }
        let path = directory.join("claude-screenshot.jsonl");
        let (screenshot_line, followup_line) = screenshot_lines();
        assert!(screenshot_line.len() > LINE);
        let mut raw = Vec::with_capacity(screenshot_line.len() + followup_line.len());
        raw.extend_from_slice(screenshot_line.as_bytes());
        // What a power cut leaves of a record it kept from being written.
        raw.extend_from_slice(&[0; 2817]);
        raw.push(b'\n');
        assert!(!never_written(b"\0{}\n"), "a damaged record is refused");
        raw.extend_from_slice(followup_line.as_bytes());
        std::fs::write(&path, &raw)?;

        let pin = se_proc::NativeSourcePin::open(&path)?.ok_or("missing screenshot source")?;
        let mut source = BoundTranscript {
            binding: crate::TranscriptPin {
                forked_from: None,
                identity: crate::SessionIdentity {
                    project: se_types::ProjectId::from_parts(1_700_000_000_000, [7; 10])?,
                    agent: se_types::AgentId::from_parts(1_700_000_000_000, [8; 10])?,
                    session: se_types::SessionId::from_parts(1_700_000_000_000, [9; 10])?,
                },
                conversation: "shot-unit".parse()?,
                path: se_types::NativePath::from_local(path.clone())?,
                file_identity: se_types::Sha256::from_bytes(pin.identity()),
            },
            queue: Default::default(),
            tools: Default::default(),
            source: se_store::RecordId::from_parts(1_700_000_000_000, [6; 10])?,
            pin,
        };
        let revision = se_store::Revision {
            value: std::num::NonZeroU64::new(1).ok_or("zero revision")?,
        };
        let deadline = Deadline::idle()?.stage(std::time::Duration::from_secs(10))?;
        let first = next(
            &mut source,
            revision,
            0,
            se_store::Provider::Claude,
            &deadline,
            false,
        )?
        .ok_or("expected screenshot tool_result record to advance cursor")?;
        assert_eq!(first.request.new_offset, screenshot_line.len() as u64);
        let shot_sha: [u8; 32] = Sha256::digest(screenshot_line.as_bytes()).into();
        assert_eq!(first.request.evidence.sha256, Some(shot_sha));
        assert!(first.request.text.len() < 4096);

        let followup = next(
            &mut source,
            revision,
            first.request.new_offset,
            se_store::Provider::Claude,
            &deadline,
            false,
        )?
        .ok_or("expected follow-up turn after screenshot")?;
        assert_eq!(followup.request.new_offset, raw.len() as u64);
        assert_eq!(followup.request.text.as_str(), "Screenshot inspected.");
        assert_eq!(followup.request.vendor_turn, "u-next");
        let follow_sha: [u8; 32] = Sha256::digest(&raw[screenshot_line.len()..]).into();
        assert_eq!(followup.request.evidence.sha256, Some(follow_sha));

        source.tools.clear();
        source.queue.clear();
        let _ = super::tools::restore(&mut source, raw.len() as u64, &deadline)?;
        let _ = super::queue::restore(&mut source, raw.len() as u64, &deadline)?;

        drop(source);
        std::fs::remove_file(path)?;
        _root_owner.finish(Ok(()))
    }

    #[test]
    fn oversized_non_media_line_is_still_rejected() {
        let big_b64 = "A".repeat(LINE + 128 * 1024);
        let mut non_media = LineBuffer::default();
        let bad = format!(
            "{}\n",
            serde_json::json!({
                "type": "assistant",
                "sessionId": "shot-unit",
                "uuid": "u-bad",
                "data": big_b64
            })
        );
        let mut rejected = false;
        for byte in bad.bytes() {
            if non_media.push(byte, "test").is_err() {
                rejected = true;
                break;
            }
        }
        assert!(rejected, "non-media >4 MiB line must still fail too_large");
    }

    #[test]
    fn assistant_tool_use_base64_data_under_4mib_is_preserved_verbatim()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let payload_a = format!("{}AAA", "B".repeat(96 * 1024));
        let payload_b = format!("{}BBB", "B".repeat(96 * 1024));
        let make_line = |payload: &str, id: &str| {
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "assistant",
                    "sessionId": "shot-unit",
                    "uuid": id,
                    "message": {
                        "role": "assistant",
                        "content": [{
                            "type": "tool_use",
                            "id": id,
                            "name": "upload_blob",
                            "input": { "data": payload }
                        }]
                    }
                })
            )
        };
        let line_a = make_line(&payload_a, "tu-1");
        let line_b = make_line(&payload_b, "tu-2");
        assert!(line_a.len() < LINE);
        let feed = |raw: &str| -> Result<Vec<u8>> {
            let mut buf = LineBuffer::default();
            let mut done = false;
            for byte in raw.bytes() {
                done = buf.push(byte, "test")?;
            }
            assert!(done);
            Ok(buf.bytes().to_vec())
        };
        let kept_a = feed(&line_a)?;
        let kept_b = feed(&line_b)?;
        assert_eq!(kept_a, line_a.as_bytes());
        assert_eq!(kept_b, line_b.as_bytes());
        assert_ne!(kept_a, kept_b);
        Ok(())
    }

    /// What a tool was given is no screenshot, whatever shape it has. Two calls
    /// that differ only far into it are told apart by their fingerprints.
    #[test]
    fn a_tool_input_shaped_like_media_keeps_every_byte()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::harness::tool_capture::{Fact, claude::Tracker};
        use se_core::ops::transcript::tool::{ToolName, UnknownReason};
        let start = r"AB\/".repeat(24 * 1024);
        let call = |kind: &str, end: &str| {
            format!(
                r#"{{"type":"assistant","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"tu-1","name":"upload","source":{{"type":"{kind}","data":"{start}{end}"}},"input":{{}}}}]}}}}"#
            ) + "\n"
        };
        let see = |state: &mut Tracker, line: &str| -> Result<Vec<Fact>> {
            let mut buf = LineBuffer::default();
            let mut done = false;
            for byte in line.bytes() {
                done = buf.push(byte, "test")?;
            }
            assert!(done && buf.bytes() == line.as_bytes(), "bytes were lost");
            super::tools::observe(state, buf.bytes())
        };
        for kind in ["base64", "blob"] {
            let mut state = Tracker::default();
            for _ in 0..2 {
                let same = see(&mut state, &call(kind, "A"))?;
                assert!(matches!(&same[0].tool, ToolName::Known(name) if name == "upload"));
            }
            let changed = see(&mut state, &call(kind, "B"))?;
            assert!(
                matches!(
                    changed[0].tool,
                    ToolName::Unknown(UnknownReason::ConflictingEvidence)
                ),
                "{kind}: two different calls have one fingerprint"
            );
        }
        Ok(())
    }

    #[test]
    fn oversized_screenshot_with_escaped_slashes_elides_cleanly()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut payload = String::with_capacity(LINE + 256 * 1024);
        while payload.len() < LINE + 128 * 1024 {
            payload.push_str(r"ABCD\/EFGH\/1234\/");
        }
        let raw = format!(
            "{{\"type\":\"user\",\"sessionId\":\"shot-unit\",\"uuid\":\"u-slash\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"tu-1\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{payload}\"}}}}]}}]}}}}\n"
        );
        assert!(raw.len() > LINE);
        let mut buf = LineBuffer::default();
        let mut done = false;
        for byte in raw.bytes() {
            done = buf.push(byte, "test")?;
        }
        assert!(done);
        assert_eq!(buf.raw_len(), raw.len());
        assert!(buf.bytes().len() < 128 * 1024);
        let parsed: serde_json::Value = serde_json::from_slice(buf.bytes())?;
        assert_eq!(parsed["uuid"], "u-slash");
        Ok(())
    }

    #[test]
    fn oversized_non_media_data_alongside_valid_media_block_is_rejected() {
        let big_b64 = "A".repeat(LINE + 128 * 1024);
        let raw = format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": "shot-unit",
                "uuid": "u-smuggle",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": "image/png",
                                "data": "iVBORw0KGgo="
                            }
                        },
                        {
                            "type": "text",
                            "data": big_b64
                        }
                    ]
                }
            })
        );
        let mut buf = LineBuffer::default();
        let mut rejected = false;
        for byte in raw.bytes() {
            if buf.push(byte, "test").is_err() {
                rejected = true;
                break;
            }
        }
        assert!(
            rejected,
            "oversized non-media data field alongside tiny valid media block must be rejected"
        );
    }

    #[test]
    fn oversized_media_with_trailing_null_type_is_rejected() {
        let big_b64 = "A".repeat(LINE + 128 * 1024);
        let raw = format!(
            "{{\"type\":\"user\",\"sessionId\":\"shot-unit\",\"uuid\":\"u-null\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{big_b64}\",\"type\":null}}}}]}}}}\n"
        );
        let mut buf = LineBuffer::default();
        let mut rejected = false;
        for byte in raw.bytes() {
            if buf.push(byte, "test").is_err() {
                rejected = true;
                break;
            }
        }
        assert!(
            rejected,
            "trailing non-string type:null must invalidate earlier type:base64"
        );
    }

    #[test]
    fn oversized_media_with_escaped_type_key_is_rejected() {
        let big_b64 = "A".repeat(LINE + 128 * 1024);
        let raw = format!(
            "{{\"type\":\"user\",\"sessionId\":\"shot-unit\",\"uuid\":\"u-esc\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"\\u0074ype\":\"url\",\"media_type\":\"image/png\",\"data\":\"{big_b64}\"}}}}]}}}}\n"
        );
        let mut buf = LineBuffer::default();
        let mut rejected = false;
        for byte in raw.bytes() {
            if buf.push(byte, "test").is_err() {
                rejected = true;
                break;
            }
        }
        assert!(
            rejected,
            "escaped duplicate key in source object must disable media elision"
        );
    }

    /// Claude also logs the request a screenshot went out with. That line is
    /// no user record, and refusing it stops the capture for good.
    #[test]
    fn a_logged_request_with_a_screenshot_never_stops_the_capture()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        // In the order Claude writes the fields, which decides what is cut.
        let line = |kind: &str, image: usize| {
            let image = "A".repeat(image);
            format!(
                r#"{{"type":"{kind}","sessionId":"shot-unit","message":{{"role":"user","content":[{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"{image}"}}}},{{"type":"text","text":"look"}}]}}}}"#
            ) + "\n"
        };
        let exact = LINE - line("api-request-blob", 0).len();
        let mut buf = LineBuffer::default();
        for (kind, image) in [
            ("api-request-blob", 96 * 1024),
            ("a-later-kind", 96 * 1024),
            ("user", 96 * 1024),
            ("api-request-blob", exact),
            ("api-request-blob", exact + 1),
            ("api-request-blob", LINE + 1),
        ] {
            buf.clear();
            let raw = line(kind, image);
            let mut done = false;
            for byte in raw.bytes() {
                done = buf.push(byte, "test")?;
            }
            assert!(done, "{kind}");
            assert_eq!(buf.raw_len(), raw.len());
            if raw.len() <= LINE {
                assert!(
                    buf.bytes() == raw.as_bytes(),
                    "{kind} changed within the limit"
                );
            } else {
                assert!(buf.bytes().len() < LINE);
            }
            let kept: serde_json::Value = serde_json::from_slice(buf.bytes())?;
            assert_eq!(kept["type"], kind);
            assert_eq!(kept["message"]["content"][1]["text"], "look");
        }
        Ok(())
    }
}
