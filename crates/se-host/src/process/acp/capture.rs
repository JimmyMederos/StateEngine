//! Complete turns and explicitly interrupted prefixes enter immutable capture.
use super::*;
use crate::{client::lease::Deadline, harness::acp::bound};
use se_core::{
    commit::OpStep,
    ops::{hook, transcript::Position},
};
use se_store::{EventBody, RecordIdentity, Snapshot, StoredText};
use se_types::Read;
use sha2::{Digest, Sha256};

enum CaptureGroup {
    Completed(u64),
    Active(String, usize),
    Interrupted,
}
struct CaptureTarget<'a> {
    conversation: &'a se_types::ProviderSessionId,
    incarnation: &'a [u8],
    transcript_path: Option<se_types::NativePath>,
    source: se_store::RecordId,
    admission: &'a se_store::Admission,
    final_capture: bool,
}
fn collect_acp_groups(
    phase: usize,
    completed: &[u64],
    binding: &crate::harness::acp::Binding,
    ended: &str,
    incomplete: &mut bool,
) -> Result<Vec<(CaptureGroup, Vec<crate::harness::acp::Item>)>> {
    if phase == 0 {
        let mut groups: Vec<(CaptureGroup, Vec<crate::harness::acp::Item>)> = completed
            .iter()
            .map(|request| Ok((CaptureGroup::Completed(*request), binding.items(*request)?)))
            .collect::<Result<Vec<_>>>()?;
        if let Some((input_key, flushed_to, items)) = binding.active_items()? {
            groups.push((CaptureGroup::Active(input_key, flushed_to), items));
        }
        Ok(groups)
    } else if let Some(items) = binding.interrupted_items(ended)? {
        *incomplete = true;
        Ok(vec![(CaptureGroup::Interrupted, items)])
    } else {
        Ok(Vec::new())
    }
}
fn identity() -> Result<(se_store::RecordId, se_types::EventId, i64)> {
    let facts = crate::runtime::start::allocate_facts()?;
    let mut entropy = [0; 10];
    se_proc::fill_entropy(&mut entropy).map_err(|e| error("ACP capture identity", e))?;
    let id = se_store::RecordId::from_parts(facts.occurred_at_us as u64 / 1000, entropy)
        .map_err(store_error)?;
    Ok((id, facts.event, facts.occurred_at_us))
}
impl LaunchCoordinator {
    pub(in crate::process) async fn capture_acp(
        &self,
        work: &mut owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        let binding = bound(work.binding.as_ref().ok_or_else(|| {
            let reason = if work.custody.releasing() || work.custody.released() {
                "ownership released without an exit witness; live protocol source unavailable"
            } else if work.custody.witness().is_none() {
                "the host restarted while the provider was still running; live protocol source unavailable without an exit witness"
            } else {
                se_types::ACP_LIVE_SOURCE_UNAVAILABLE
            };
            se_core::scope::unreadable("ACP capture", reason)
        })?)?
        .clone();
        // A released scope's survivors may hold its output open forever, so its
        // interrupted prompt is captured now or never.
        let interrupted =
            work.custody.releasing() && binding.session.observe()?.active_input.is_some();
        let final_capture = work.retirement.process_retired
            || work.custody.reconciled()
            || work.retirement.session_retired
            || interrupted;
        if final_capture {
            self.drain_final_acp(work, &binding, deadline).await?;
        } else {
            binding.session.flush_autonomous()?;
        }
        let ended = match work.custody.witness() {
            Some(_) => "The native provider exited",
            None => "The owner released this session, whose native provider may still be running,",
        };
        let observation = binding.session.observe()?;
        let Some(conv) = observation.conversation else {
            return Err(error("ACP capture", "conversation absent"));
        };
        let conversation = se_types::ProviderSessionId::new(conv)?;
        let Some(source) = work.capture.source else {
            return Err(error("ACP capture", "original source absent"));
        };
        let incarnation = binding.source()?;
        let admission = self.session_admission(work);
        let mut incomplete = false;
        let target = CaptureTarget {
            conversation: &conversation,
            incarnation: &incarnation,
            transcript_path: observation.transcript_path.clone(),
            source,
            admission: &admission,
            final_capture,
        };
        // Phase 0 commits completed turns and permanently sealed active-turn
        // items before phase 1 reads any interrupted prefix.
        for phase in 0..=usize::from(final_capture) {
            let groups = collect_acp_groups(
                phase,
                &observation.completed,
                &binding,
                ended,
                &mut incomplete,
            )?;
            for (group, items) in groups {
                self.commit_acp_group(work, &binding, &target, group, items, deadline)
                    .await?;
            }
        }
        if let Some(failure) = observation.failure {
            binding.mark_failure_reported();
            return Err(failure.into());
        }
        if final_capture {
            require_settled(
                ended,
                incomplete,
                observation.active_input.is_some() || observation.cancelling,
            )?;
        }
        Ok(())
    }
    async fn commit_acp_group(
        &self,
        work: &mut owned::Work,
        binding: &crate::harness::acp::Binding,
        target: &CaptureTarget<'_>,
        group: CaptureGroup,
        items: Vec<crate::harness::acp::Item>,
        deadline: &Deadline,
    ) -> Result<()> {
        let mut offset = binding.offset();
        for item in items {
            let length = item.bytes.len() as u64;
            let end = offset
                .checked_add(length)
                .ok_or_else(|| error("ACP capture", "source range overflow"))?;
            let position = Position { offset, length };
            let capture = ItemCapture {
                text: item.body(position.clone())?,
                digest: Sha256::digest(&item.bytes).into(),
                session: work.meta.session.clone(),
                native_identity: binding.identity.clone(),
                conversation: target.conversation.clone(),
                incarnation: target.incarnation.to_vec(),
                transcript_path: target.transcript_path.clone(),
                recovery_owner: target.final_capture.then(|| work.meta.owner.clone()),
                source: target.source,
                position,
                end,
                vendor: item.vendor,
                role: item.role,
                facts: item.facts,
            };
            let result = super::super::mail::commit::step(
                &self.store,
                target.admission.clone(),
                deadline,
                move |_, cx| capture.plan(cx),
                read_captured,
            )
            .await?;
            if let Some(event) = result {
                work.capture.last_event = Some(event);
            }
            offset = end;
        }
        // The canonical writer continuation has read back every exact item.
        match group {
            CaptureGroup::Completed(request) => binding.acknowledge(request, offset)?,
            CaptureGroup::Active(input_key, flushed_to) => {
                binding.acknowledge_active(input_key, flushed_to, offset)?
            }
            CaptureGroup::Interrupted => binding.acknowledge_interrupted(offset),
        }
        Ok(())
    }
    /// A final capture reads only after the native exit is witnessed, or this
    /// host closed its own end of a released scope's stream, and what arrived
    /// has drained.
    async fn drain_final_acp(
        &self,
        work: &owned::Work,
        binding: &crate::harness::acp::Binding,
        deadline: &Deadline,
    ) -> Result<()> {
        let call = || super::super::launch_util::call(self.store.generation, deadline);
        if work.custody.witness().is_none() {
            if !work.custody.releasing() {
                return Err(error(
                    "ACP final capture",
                    "original native exit witness is absent",
                ));
            }
            binding.session.close(call()?).await?;
        }
        binding.session.drain_stream(&call()?).await
    }
}

/// A prompt cut short, or input left unsettled, is never reported as a
/// completed turn. `ended` states what is proved to have cut it short.
fn require_settled(ended: &str, incomplete: bool, unsettled: bool) -> Result<()> {
    let reason = if incomplete {
        "before the original prompt completed. Observed partial input, replies and tool updates are saved as incomplete diagnostics, not a completed turn or proof of input acceptance. Preserve this history and use se launch <agent> to start a separate conversation without replaying the interrupted input."
    } else if unsettled {
        "with original protocol input or cancellation unsettled; no completion is claimed."
    } else {
        return Ok(());
    };
    Err(error("ACP final capture", format!("{ended} {reason}")))
}

/// One structured item bound to its exact source range, planned inside the
/// writer's snapshot against the saved cursor.
struct ItemCapture {
    session: se_types::SessionId,
    native_identity: crate::SessionIdentity,
    conversation: se_types::ProviderSessionId,
    incarnation: Vec<u8>,
    transcript_path: Option<se_types::NativePath>,
    recovery_owner: Option<se_types::HumanId>,
    source: se_store::RecordId,
    position: Position,
    end: u64,
    vendor: String,
    role: se_store::Role,
    facts: Vec<crate::harness::tool_capture::Fact>,
    text: se_types::Body,
    digest: [u8; 32],
}
impl ItemCapture {
    fn plan<R: Snapshot>(
        self,
        cx: &mut se_core::commit::Cx<'_, R>,
    ) -> Result<OpStep<Option<se_types::EventId>, se_core::ports::Then>> {
        let row = se_core::scope::require_present(
            cx.read.capture_source(self.source).map_err(store_error)?,
            "ACP capture source",
            "Preserve the original native binding and cursor.",
        )?;
        let saved = bound_cursor(&row, &self.session, &self.conversation, &self.incarnation)?;
        let metadata = self.metadata(saved, cx)?;
        let evidence = self.evidence();
        let offset = self.position.offset;
        if self.end <= saved {
            let prior = se_core::scope::require_present(
                cx.read
                    .native_turn(self.session, se_store::Provider::Acp, &self.vendor)
                    .map_err(store_error)?,
                "ACP captured prefix",
                "Restore the original immutable item.",
            )?;
            verify_prefix(&prior.body, self.role, self.text.as_str(), &evidence)?;
            return Ok(OpStep::Complete(None));
        }
        if saved != offset {
            return Err(error(
                "ACP capture",
                "original structured source prefix no longer aligns",
            ));
        }
        let (turn, turn_event, occurred_at_us) = identity()?;
        let (_, progress_event, _) = identity()?;
        let facts = hook::CaptureFacts {
            turn,
            turn_event,
            progress_event,
            occurred_at_us,
        };
        let input = hook::CaptureRequest {
            recovery_owner: self.recovery_owner,
            source: self.source,
            expected: row.revision,
            conversation: self.conversation,
            provider: se_store::Provider::Acp,
            vendor_turn: self.vendor,
            role: self.role,
            text: self.text,
            evidence,
            new_offset: self.end,
            metadata,
        };
        match hook::plan(input, facts, cx)? {
            OpStep::Complete(_) => Ok(OpStep::Complete(None)),
            OpStep::Commit { batch, then } => Ok(OpStep::Commit { batch, then }),
            OpStep::Custody(never) => match never {},
        }
    }
    /// Tool facts for this item; one already behind the cursor must match its
    /// immutable record.
    fn metadata<R: Snapshot>(
        &self,
        saved: u64,
        cx: &mut se_core::commit::Cx<'_, R>,
    ) -> Result<Vec<hook::CaptureMetadata>> {
        let mut metadata = Vec::new();
        for fact in &self.facts {
            let record = fact.record(
                self.native_identity.session_agent(),
                se_store::Provider::Acp,
                self.source,
                self.position.clone(),
            )?;
            let vendor = fact.vendor(&self.session);
            if self.end <= saved {
                let prior = se_core::scope::require_present(
                    cx.read
                        .native_turn(self.session.clone(), se_store::Provider::Acp, &vendor)
                        .map_err(store_error)?,
                    "ACP captured tool",
                    "Restore the original immutable tool fact.",
                )?;
                verify_tool(&prior, record.body()?.as_str())?;
            }
            let (turn, event, _) = identity()?;
            metadata.push(hook::CaptureMetadata {
                record,
                vendor_turn: vendor,
                turn,
                event,
            });
        }
        Ok(metadata)
    }
    fn evidence(&self) -> se_store::SourceEvidence {
        se_store::SourceEvidence {
            path: self.transcript_path.clone(),
            incarnation: self.incarnation.clone(),
            offset: self.position.offset,
            length: self.position.length,
            sha256: Some(self.digest),
        }
    }
}
fn read_captured<R: Snapshot>(
    kernel: &se_core::dispatch::Kernel,
    cx: &mut se_core::commit::Cx<'_, R>,
    then: se_core::ports::Then,
    receipt: se_store::CommitReceipt,
) -> Result<Option<se_types::EventId>> {
    let se_core::ops::AnyOutput::HookClaude(output) = kernel.committed(then, receipt, cx)? else {
        return Err(error("ACP capture", "unexpected writer result"));
    };
    match output.value.captured {
        Read::Present { value } => Ok(Some(value)),
        Read::Absent { .. } => Ok(None),
        Read::Unreadable { reason, .. } => Err(error("ACP capture readback", reason)),
        Read::Unknown { what } => Err(error("ACP capture readback", what)),
    }
}

fn bound_cursor(
    row: &se_store::ProjectionRecord,
    session: &se_types::SessionId,
    conversation: &se_types::ProviderSessionId,
    expected_incarnation: &[u8],
) -> Result<u64> {
    let original = row.original.as_deref().unwrap_or(&row.current);
    let EventBody::CaptureSource {
        session: found,
        native_ref,
        incarnation,
        ..
    } = &original.body
    else {
        return Err(error("ACP capture", "original source unavailable"));
    };
    if found != session
        || native_ref != conversation.as_str()
        || incarnation != expected_incarnation
    {
        return Err(error(
            "ACP capture",
            "original native conversation binding differs",
        ));
    }
    match &row.current.body {
        EventBody::CaptureSource { .. } => Ok(0),
        EventBody::CaptureProgress { new_offset, .. } => Ok(*new_offset),
        _ => Err(error("ACP capture", "original cursor unavailable")),
    }
}
fn verify_tool(prior: &se_store::StoredEvent, expected: &str) -> Result<()> {
    match &prior.body {
        EventBody::SessionTurn {
            role: se_store::Role::System,
            text: StoredText::Present(found),
            ..
        } if found == expected => Ok(()),
        _ => Err(error("ACP capture", "captured tool differs or was erased")),
    }
}
fn verify_prefix(
    prior: &EventBody<StoredText>,
    role: se_store::Role,
    text: &str,
    evidence: &se_store::SourceEvidence,
) -> Result<()> {
    match prior {
        EventBody::SessionTurn {
            role: found_role,
            text: StoredText::Present(found_text),
            evidence: found,
            ..
        } if *found_role == role
            && *found_text == se_core::ops::continuity::recorded_for(role, text)
            && found.sha256 == evidence.sha256
            && found.offset == evidence.offset
            && found.length == evidence.length
            && found.incarnation == evidence.incarnation =>
        {
            Ok(())
        }
        _ => Err(error(
            "ACP capture",
            "captured facts differ or were erased; preserve the source cursor",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_store::{Role, SourceEvidence};

    /// Bug: a launch's first message is saved without the earlier conversation
    /// its header quotes, and a retried capture took it for another message.
    #[test]
    fn a_retried_capture_knows_the_launch_message_it_saved() -> Result<()> {
        let sent = "StateEngine seat: lead (ag_1)\nYour earlier conversation stopped at noon. Last request: \"Buy zinc\" Call stateengine_resume if your task continues it.\n\nFix it";
        let evidence = SourceEvidence {
            path: None,
            incarnation: vec![1],
            offset: 0,
            length: 9,
            sha256: Some([7; 32]),
        };
        let (turn, ..) = identity()?;
        let saved = |role, text: &str| -> Result<EventBody<StoredText>> {
            Ok(EventBody::SessionTurn {
                turn,
                agent: se_types::AgentId::from_parts(1_700_000_000_000, [1; 10])?,
                session: se_types::SessionId::from_parts(1_700_000_000_000, [2; 10])?,
                provider: se_store::Provider::Acp,
                vendor_ref: "input".into(),
                role,
                text: StoredText::Present(text.into()),
                evidence: evidence.clone(),
            })
        };
        let user = saved(Role::User, "StateEngine seat: lead (ag_1)\n\nFix it")?;
        verify_prefix(&user, Role::User, sent, &evidence)?;
        assert!(verify_prefix(&user, Role::User, &sent.replace("Fix", "Mix"), &evidence).is_err());
        // Nobody else's text is saved shorter than it is.
        let reply = saved(Role::Assistant, sent)?;
        verify_prefix(&reply, Role::Assistant, sent, &evidence)?;
        Ok(())
    }
}
