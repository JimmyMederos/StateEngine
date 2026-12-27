//! Incremental canonical completions from the already validated Codex rollout.
use super::*;
use crate::codex_capture as capture;
use se_core::ops::{hook::CaptureRequest, transcript::Position};

pub(super) fn next(
    source: &mut BoundTranscript,
    revision: se_store::Revision,
    offset: u64,
    deadline: &Deadline,
    final_capture: bool,
) -> Result<Option<TrustedCapture>> {
    let conversation = &source.binding.conversation;
    let incarnation = source.pin.identity();
    let mut consumed = offset;
    let mut line = Vec::new();
    let mut digest = Sha256::new();
    let mut lineage = capture::Lineage::at(offset, source.binding.forked_from.as_ref());
    loop {
        deadline.remaining()?;
        let chunk = source.pin.read_at(consumed, CHUNK).map_err(native_error)?;
        for byte in chunk.bytes {
            consumed = consumed.checked_add(1).ok_or_else(|| {
                SeError::invalid("Codex capture offset", "a representable native range")
            })?;
            line.push(byte);
            if line.len() > LINE {
                return Err(SeError::too_large("Codex rollout line", LINE, line.len()));
            }
            if byte != b'\n' {
                continue;
            }
            digest.update(&line);
            let start = consumed - line.len() as u64;
            if never_written(&line) || lineage.skip(&line, conversation)? {
                line.clear();
                continue;
            }
            let tool = crate::harness::tool_capture::codex::decode(&line, conversation)?;
            let completed = match tool {
                Some(fact) => Some(capture::Completed {
                    vendor: fact.vendor(&source.binding.identity.session),
                    role: se_store::Role::System,
                    text: fact
                        .record(
                            source.binding.identity.session_agent(),
                            se_store::Provider::Codex,
                            source.source,
                            Position {
                                offset: start,
                                length: consumed - start,
                            },
                        )?
                        .body()?,
                }),
                None => capture::decode(&line, conversation, start, &incarnation)?,
            };
            if let Some(record) = completed {
                let mut allocated = facts()?;
                allocated.turn =
                    capture::turn_id(&source.binding.identity.session, &record.vendor)?;
                return Ok(Some(TrustedCapture {
                    request: CaptureRequest {
                        recovery_owner: None,
                        source: source.source,
                        expected: revision,
                        conversation: conversation.clone(),
                        provider: se_store::Provider::Codex,
                        vendor_turn: record.vendor,
                        role: record.role,
                        text: record.text,
                        metadata: Vec::new(),
                        evidence: se_store::SourceEvidence {
                            path: Some(source.binding.path.clone()),
                            incarnation: incarnation.to_vec(),
                            offset,
                            length: consumed - offset,
                            sha256: Some(digest.finalize().into()),
                        },
                        new_offset: consumed,
                    },
                    facts: allocated,
                }));
            }
            line.clear();
        }
        if chunk.end_of_file {
            if final_capture && !line.is_empty() {
                return Err(SeError::invalid(
                    "Codex rollout framing",
                    "a complete final newline after native exit; preserve the cursor",
                ));
            }
            return Ok(None);
        }
    }
}
