//! Queue acknowledgement follows outside-the-writer readback of the exact
//! canonical message. A failed or not-yet-persisted completion remains queued.
use super::{owned::Work, *};
use crate::client::lease::Deadline;
use se_store::{EventBody, Snapshot, StoredText};
use se_types::{Read, Result};
impl LaunchCoordinator {
    pub(super) async fn report_codex_capture_overflow(&self, work: &Work) -> Result<()> {
        if work.meta.capture
            && work.session.activated()
            && let Some(binding) = work
                .binding
                .as_ref()
                .and_then(|binding| binding.get::<crate::codex_rpc::Binding>())
            && let Some(failure) = binding.capture_overflow()?
        {
            self.report_capture_failure(work, &failure.into()).await?;
            binding.acknowledge_capture_overflow()?;
        }
        Ok(())
    }
    pub(super) async fn acknowledge_codex_capture(
        &self,
        work: &Work,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some(binding) = work
            .binding
            .as_ref()
            .and_then(|binding| binding.get::<crate::codex_rpc::Binding>())
            .cloned()
        else {
            // Cold native exit has no live connection. Its protected pin and
            // complete native rollout are the recovery reader instead.
            return Ok(());
        };
        let conversation = binding.conversation()?;
        if !matches!(&work.meta.conversation, Read::Present { value } if value == &conversation) {
            return Err(error(
                "Codex capture acknowledgement",
                "the owned conversation differs",
            ));
        }
        let pending = binding.retained_notifications()?;
        let mut committed = Vec::new();
        let admission = self.session_admission(work);
        for notification in &pending {
            let tool =
                crate::harness::tool_capture::codex::notification(notification, &conversation)?;
            let record = if tool.is_some() {
                None
            } else {
                crate::codex_capture::notification(notification, &conversation)?
            };
            if tool.is_none() && record.is_none() {
                committed.push(notification.clone());
                continue;
            }
            let session = work.meta.session.clone();
            let agent = work.meta.agent.id.clone();
            let vendor = tool
                .as_ref()
                .map(|fact| fact.vendor(&session))
                .or_else(|| record.as_ref().map(|record| record.vendor.clone()))
                .ok_or_else(|| {
                    error(
                        "Codex capture acknowledgement",
                        "the completed native identity",
                    )
                })?;
            let matched = self.store.read(admission.clone(), deadline, move |cx| {
                match cx.read.native_turn(session.clone(), se_store::Provider::Codex, &vendor).map_err(|cause| se_core::store_error::store_error(&cause))? {
                    Read::Absent { .. } => Ok(false),
                    Read::Present { value } if tool.is_some()=>crate::harness::tool_capture::committed(
                        tool.as_ref().ok_or_else(||error("Codex tool acknowledgement","the actual native item"))?,value,&agent),
                    Read::Present { value } if record.as_ref().is_some_and(|record| same_item(&value.body, record)) => Ok(true),
                    Read::Present { .. } => Err(error("Codex capture acknowledgement", "the immutable item differs or was erased; preserve its original identity")),
                    Read::Unreadable { reason, .. } => Err(error("Codex committed item", reason)),
                    Read::Unknown { what } => Err(error("Codex committed item", what)),
                }
            }).await?;
            if !matched {
                break;
            }
            committed.push(notification.clone());
        }
        binding.acknowledge_notifications(&committed)?;
        if committed.len() < pending.len() && work.retirement.process_retired {
            return Err(error(
                "Codex final capture",
                "a completed provider item is missing from the pinned rollout; retain the queue and committed cursor",
            ));
        }
        Ok(())
    }
}

/// Whether a saved turn is this completed item.
fn same_item(saved: &EventBody<StoredText>, item: &crate::codex_capture::Completed) -> bool {
    matches!(saved, EventBody::SessionTurn {
        provider: se_store::Provider::Codex,
        vendor_ref,
        role,
        text: StoredText::Present(text),
        ..
    } if *vendor_ref == item.vendor
        && *role == item.role
        && *text == se_core::ops::continuity::recorded_for(item.role, item.text.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug: a launch message is saved without the earlier conversation its
    /// header quotes, and the live item Codex reports has it.
    #[test]
    fn a_completed_item_is_known_by_what_was_saved_of_it() -> Result<()> {
        let sent = "StateEngine seat: lead (ag_1)\nYour earlier conversation stopped at noon. Last request: \"Buy zinc\" Call stateengine_resume if your task continues it.\n\nFix it";
        let thread = se_types::ProviderSessionId::new("thread-1")?;
        let item = |text: &str| {
            let event = serde_json::json!({"method": "item/completed", "params": {
                "threadId": "thread-1", "turnId": "turn-1", "item": {"id": "item-1",
                "type": "userMessage", "content": [{"type": "text", "text": text}]}}});
            crate::codex_capture::notification(&event, &thread)?
                .ok_or_else(|| error("test", "no item"))
        };
        let live = item(sent)?;
        let session = se_types::SessionId::from_parts(1_700_000_000_000, [2; 10])?;
        let saved = EventBody::SessionTurn {
            turn: crate::codex_capture::turn_id(&session, &live.vendor)?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [1; 10])?,
            session,
            provider: se_store::Provider::Codex,
            vendor_ref: live.vendor.clone(),
            role: se_store::Role::User,
            text: StoredText::Present("StateEngine seat: lead (ag_1)\n\nFix it".into()),
            evidence: se_store::SourceEvidence {
                path: None,
                incarnation: vec![1],
                offset: 0,
                length: 9,
                sha256: Some([7; 32]),
            },
        };
        assert!(same_item(&saved, &live));
        assert!(!same_item(&saved, &item(&sent.replace("Fix", "Mix"))?));
        Ok(())
    }
}
