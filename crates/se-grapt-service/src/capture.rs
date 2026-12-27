//! Canonical authenticated messages, not JSONL, feed the existing capture
//! cursor and immutable native-turn deduplication. No transcript file is made.
use super::*;
use se_core::commit::OpStep;
use se_core::ops::hook;
use se_core::store_error::store_error;
use se_harness::grapt_process::{CanonicalMessage, CaptureRow};
use se_store::{EventBody, Snapshot};
use se_types::Read;
use serde_json::Value;
use sha2::{Digest, Sha256};

struct CaptureTarget<'a> {
    admission: &'a se_store::Admission,
    source: se_store::RecordId,
    session: &'a se_types::SessionId,
    managed: &'a Prepared,
    recovery_owner: Option<se_types::HumanId>,
}

impl<H: HostPort> Coordinator<'_, H> {
    pub async fn capture_grapt(&self, work: Capture<'_>, deadline: &Deadline) -> Result<()> {
        let client = work.client;
        if self
            .observe_grapt_service_loss(client, work.lost, deadline)
            .await?
        {
            return Err(self.grapt_loss_error(client));
        }
        let managed = work.prepared.cloned().ok_or_else(|| {
            error(
                "Grapt capture",
                "original authenticated service binding absent",
            )
        })?;
        // Transport may change; the immutable source below still verifies the
        // original service/process and every previously captured message.
        let qualified = managed.current()?;
        qualified.binding(&managed.session, deadline).await?;
        let source = work
            .source
            .ok_or_else(|| error("Grapt capture", "original capture source absent"))?;
        let admission = se_store::Admission {
            scope: se_store::Scope::Project(client.project.clone()),
            actor: se_store::Actor::Agent(client.agent.clone()),
            session: Some(client.session.clone()),
            generation: self.generation.get(),
        };
        let retired = work.recovery_owner.is_some();
        let session = client.session.clone();
        let target = CaptureTarget {
            admission: &admission,
            source,
            session: &session,
            managed: &managed,
            recovery_owner: work.recovery_owner.cloned(),
        };
        let mut cursor = None;
        let mut cursors = std::collections::BTreeSet::new();
        let mut offset = 0_u64;
        let mut rows = 0_u64;
        loop {
            let page = qualified
                .control
                .messages(&managed.session, cursor.as_deref(), deadline)
                .await?;
            qualified.binding(&managed.session, deadline).await?;
            let data = page["data"]
                .as_array()
                .ok_or_else(|| error("Grapt canonical messages", "data array absent"))?;
            if data.len() > 100 {
                return Err(error(
                    "Grapt canonical messages",
                    "page exceeds requested row bound",
                ));
            }
            for row in data {
                rows += 1;
                if rows > 10000 {
                    return Err(error(
                        "Grapt capture",
                        "ten-thousand message read bound reached; original cursor remains retained",
                    ));
                }
                let message = match CaptureRow::read(row, offset)? {
                    CaptureRow::Ready(message) => message,
                    CaptureRow::Pending { kind } => {
                        if retired {
                            return Err(error(
                                "Grapt final capture",
                                format!(
                                    "a {kind} message remains incomplete after client exit and execution settlement"
                                ),
                            ));
                        }
                        return Ok(());
                    }
                };
                let end = message.end;
                if let Some(event) = self
                    .commit_grapt_message(&target, offset, message, deadline)
                    .await?
                {
                    *work.last = Some(event);
                }
                offset = end;
            }
            let Some(next) = next_page_cursor(&page, &mut cursors)? else {
                qualified.binding(&managed.session, deadline).await?;
                self.verify_captured_end(admission.clone(), source, offset, deadline)
                    .await?;
                return Ok(());
            };
            cursor = Some(next);
        }
    }
    /// A complete canonical read must cover the durable capture cursor.
    async fn verify_captured_end(
        &self,
        admission: se_store::Admission,
        source: se_store::RecordId,
        end: u64,
        deadline: &Deadline,
    ) -> Result<()> {
        self.host
            .store_read(admission, deadline, move |cx| {
                let source = se_core::scope::require_present(
                    cx.read
                        .capture_source(source)
                        .map_err(|e| store_error(&e))?,
                    "captured prefix",
                    "Preserve the original source and cursor.",
                )?;
                let saved = match &source.current.body {
                    EventBody::CaptureSource { .. } => 0,
                    EventBody::CaptureProgress { new_offset, .. } => *new_offset,
                    _ => return Err(error("captured prefix", "cursor unavailable")),
                };
                if saved != end {
                    return Err(error(
                        "captured prefix",
                        "canonical history ended before covering the saved cursor",
                    ));
                }
                Ok(())
            })
            .await
    }
    async fn commit_grapt_message(
        &self,
        target: &CaptureTarget<'_>,
        offset: u64,
        message: CanonicalMessage,
        deadline: &Deadline,
    ) -> Result<Option<se_types::EventId>> {
        let session = target.session.clone();
        let conversation = se_types::ProviderSessionId::new(target.managed.session.clone())?;
        let expected = target.managed.clone();
        let recovery_owner = target.recovery_owner.clone();
        let source = target.source;
        self.host
            .commit_step(
                target.admission.clone(),
                deadline,
                move |_, cx| {
                    let source_row = se_core::scope::require_present(
                        cx.read
                            .capture_source(source)
                            .map_err(|e| store_error(&e))?,
                        "Grapt capture source",
                        "Preserve the original source and cursor.",
                    )?;
                    let original = source_row
                        .original
                        .as_deref()
                        .unwrap_or(&source_row.current);
                    let (incarnation, saved) = verify_grapt_capture_source(
                        &original.body,
                        &source_row.current.body,
                        &session,
                        &expected,
                    )?;
                    let read = MessageRead {
                        session,
                        conversation,
                        recovery_owner,
                        source,
                        revision: source_row.revision,
                        incarnation,
                        saved,
                        offset,
                        message,
                    };
                    match read.plan(allocate_capture_facts::<H>, cx)? {
                        OpStep::Complete(()) => Ok(OpStep::Complete(None)),
                        OpStep::Commit { batch, then } => Ok(OpStep::Commit { batch, then }),
                        OpStep::Custody(never) => match never {},
                    }
                },
                |kernel, cx, then, receipt| {
                    let output = kernel.committed(then, receipt, cx)?;
                    let se_core::ops::AnyOutput::HookClaude(output) = output else {
                        return Err(error("Grapt capture commit", "unexpected output family"));
                    };
                    match output.value.captured {
                        Read::Present { value } => Ok(Some(value)),
                        Read::Absent { .. } => Ok(None),
                        Read::Unknown { what } => Err(error("Grapt capture readback", what)),
                        Read::Unreadable { reason, .. } => {
                            Err(error("Grapt capture readback", reason))
                        }
                    }
                },
            )
            .await
    }
}

/// One canonical message, against what its verified capture source has saved.
pub struct MessageRead {
    pub session: se_types::SessionId,
    pub conversation: se_types::ProviderSessionId,
    pub recovery_owner: Option<se_types::HumanId>,
    pub source: se_store::RecordId,
    pub revision: se_store::Revision,
    pub incarnation: Vec<u8>,
    /// Where the saved messages end, and where this one starts.
    pub saved: u64,
    pub offset: u64,
    pub message: CanonicalMessage,
}

impl MessageRead {
    /// Prefixes are reread to verify immutable native items: a saved message
    /// needs nothing more, the next one is committed. Hook replay
    /// deduplication preserves the original turn.
    pub fn plan<R: Snapshot>(
        self,
        facts: impl FnOnce() -> Result<hook::CaptureFacts>,
        cx: &mut se_core::commit::Cx<'_, R>,
    ) -> Result<OpStep<(), se_core::ports::Then>> {
        let CanonicalMessage {
            bytes,
            end,
            role,
            text,
            vendor,
            earlier,
        } = self.message;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if end <= self.saved {
            verify_grapt_captured_prefix(&self.session, role, (text, vendor), earlier, digest, cx)?;
            return Ok(OpStep::Complete(()));
        }
        if self.saved != self.offset {
            return Err(error(
                "Grapt capture cursor",
                "history no longer aligns with the original canonical prefix",
            ));
        }
        let input = hook::CaptureRequest {
            recovery_owner: self.recovery_owner,
            source: self.source,
            expected: self.revision,
            conversation: self.conversation,
            provider: se_store::Provider::Grapt,
            vendor_turn: vendor,
            role,
            text,
            evidence: se_store::SourceEvidence {
                path: None,
                incarnation: self.incarnation,
                offset: self.offset,
                length: bytes.len() as u64,
                sha256: Some(digest),
            },
            new_offset: end,
            metadata: Vec::new(),
        };
        match hook::plan(input, facts()?, cx)? {
            OpStep::Complete(_) => Ok(OpStep::Complete(())),
            OpStep::Commit { batch, then } => Ok(OpStep::Commit { batch, then }),
            OpStep::Custody(never) => match never {},
        }
    }
}

fn verify_grapt_capture_source(
    original: &EventBody<se_store::StoredText>,
    current: &EventBody<se_store::StoredText>,
    session: &se_types::SessionId,
    expected: &Prepared,
) -> Result<(Vec<u8>, u64)> {
    let incarnation = match original {
        EventBody::CaptureSource {
            session: found,
            native_ref,
            incarnation,
            ..
        } if found == session && native_ref == &expected.session => {
            let binding: se_core::ops::GraptBindingView = serde_json::from_slice(incarnation)
                .map_err(|e| error("Grapt capture source", e))?;
            if binding.schema != "se.secode-binding/v1"
                || binding.service_profile != expected.profile
                || binding.session_id != expected.session
                || binding.initial_input_id != expected.initial_input
                || binding.service_process != expected.process
                || binding.incarnation != expected.service.incarnation
                || binding.service_instance != expected.service.service_instance
                || binding.generation != expected.service.generation
                || binding.registration_version != expected.service.registration_version
            {
                return Err(error(
                    "Grapt capture source",
                    "original authenticated service binding differs",
                ));
            }
            incarnation.clone()
        }
        _ => return Err(error("Grapt capture source", "original session differs")),
    };
    let saved = match current {
        EventBody::CaptureSource { .. } => 0,
        EventBody::CaptureProgress { new_offset, .. } => *new_offset,
        _ => return Err(error("Grapt capture cursor", "cursor unavailable")),
    };
    Ok((incarnation, saved))
}

/// The message is saved as it is read now, or as an earlier version read it.
fn verify_grapt_captured_prefix<R: Snapshot>(
    session: &se_types::SessionId,
    role: se_store::Role,
    (text, vendor): (se_types::Body, String),
    earlier: Option<(se_types::Body, String)>,
    digest: [u8; 32],
    cx: &mut se_core::commit::Cx<'_, R>,
) -> Result<()> {
    let mut find = |vendor: &str| {
        cx.read
            .native_turn(session.clone(), se_store::Provider::Grapt, vendor)
            .map_err(|e| store_error(&e))
    };
    let (mut prior, mut text) = (find(&vendor)?, text);
    if let (Read::Absent { .. }, Some((body, vendor))) = (&prior, earlier) {
        (prior, text) = (find(&vendor)?, body);
    }
    let prior = se_core::scope::require_present(
        prior,
        "Grapt captured prefix",
        "Restore the original immutable native item.",
    )?;
    if !same_message(&prior.body, role, text.as_str(), digest) {
        return Err(error(
            "Grapt captured prefix",
            "canonical message changed after capture; preserve its cursor",
        ));
    }
    Ok(())
}

/// Whether a saved turn is this message. Erasing one clears its digest with its
/// text, so its native identity and role are all that is left to know it by.
fn same_message(
    saved: &EventBody<se_store::StoredText>,
    role: se_store::Role,
    text: &str,
    digest: [u8; 32],
) -> bool {
    let EventBody::SessionTurn {
        role: was,
        text: saved,
        evidence,
        ..
    } = saved
    else {
        return false;
    };
    let same = match (saved, evidence.sha256) {
        (se_store::StoredText::Present(saved), Some(known)) => {
            // A launch's first turn is saved without what its header quoted.
            let kept = match role {
                se_store::Role::User => se_core::ops::continuity::recorded(text),
                se_store::Role::Assistant | se_store::Role::System | se_store::Role::Tool => None,
            };
            saved == kept.as_deref().unwrap_or(text) && known == digest
        }
        (se_store::StoredText::Erased { .. }, known) => known.is_none_or(|known| known == digest),
        (se_store::StoredText::Present(_), None) => false,
    };
    *was == role && same
}

fn allocate_capture_facts<H: HostPort>() -> Result<hook::CaptureFacts> {
    use se_store::RecordIdentity;
    let first = H::allocate_facts()?;
    let second = H::allocate_facts()?;
    let mut entropy = [0; 10];
    se_proc::fill_entropy(&mut entropy).map_err(|e| error("Grapt capture identity", e))?;
    Ok(hook::CaptureFacts {
        turn: se_store::RecordId::from_parts(first.occurred_at_us as u64 / 1000, entropy)
            .map_err(|e| store_error(&e))?,
        turn_event: first.event,
        progress_event: second.event,
        occurred_at_us: first.occurred_at_us,
    })
}

fn next_page_cursor(
    page: &Value,
    cursors: &mut std::collections::BTreeSet<String>,
) -> Result<Option<String>> {
    let page_cursor = page
        .get("cursor")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            error(
                "Grapt message page",
                "required cursor object absent or malformed",
            )
        })?;
    let next = page_cursor.get("next");
    // The supported page writer omits next at EOF; older readers
    // also accept its explicit nullable form. Missing page metadata
    // above remains unreadable instead of becoming an empty history.
    if next.is_none_or(Value::is_null) {
        return Ok(None);
    }
    let next = next
        .and_then(Value::as_str)
        .filter(|next| !next.is_empty() && next.len() <= 1024)
        .ok_or_else(|| error("Grapt message page", "next cursor malformed"))?
        .to_owned();
    if !cursors.insert(next.clone()) || cursors.len() > 100 {
        return Err(error(
            "Grapt message pagination",
            "repeated or oversized page traversal",
        ));
    }
    Ok(Some(next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_store::{Role, StoredText};

    #[test]
    fn only_an_erased_message_is_known_without_its_digest() -> Result<()> {
        use se_store::RecordIdentity;
        let id = se_store::RecordId::from_parts(1_700_000_000_000, [1; 10])
            .map_err(|e| store_error(&e))?;
        let saved = |text, sha256| -> Result<EventBody<StoredText>> {
            Ok(EventBody::SessionTurn {
                turn: id,
                agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
                session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
                provider: se_store::Provider::Grapt,
                vendor_ref: "msg_1".into(),
                role: Role::User,
                text,
                evidence: se_store::SourceEvidence {
                    path: None,
                    incarnation: Vec::new(),
                    offset: 0,
                    length: 10,
                    sha256,
                },
            })
        };
        let present = saved(StoredText::Present("Fix it".into()), Some([4; 32]))?;
        assert!(same_message(&present, Role::User, "Fix it", [4; 32]));
        assert!(!same_message(&present, Role::User, "Fix that", [4; 32]));
        assert!(!same_message(&present, Role::User, "Fix it", [5; 32]));
        let unproved = saved(StoredText::Present("Fix it".into()), None)?;
        assert!(!same_message(&unproved, Role::User, "Fix it", [4; 32]));
        // As the store leaves a turn it erased.
        let erased = saved(StoredText::Erased { erasure: id }, None)?;
        assert!(same_message(&erased, Role::User, "Fix it", [4; 32]));
        assert!(!same_message(&erased, Role::Assistant, "Fix it", [4; 32]));
        Ok(())
    }
}
