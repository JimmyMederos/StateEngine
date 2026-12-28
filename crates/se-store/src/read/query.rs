use super::*;
use crate::sql_value::value;
impl SqliteSnapshot {
    pub(super) fn list_heads(
        &mut self,
        table: &str,
        first: &str,
        filter: &str,
        keys: Vec<rusqlite::types::Value>,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>> {
        let deadline = deadline(&budget)?;
        let binding = format!(
            "live:{table}:{filter}:{}:{:?}",
            codec::encode(&self.scope.admission.scope)?,
            keys
        );
        let (h, after) = self.window(&budget, &binding, true)?;
        let mut params = keys;
        params.push(rusqlite::types::Value::Integer(
            i64::try_from(after).map_err(invalid)?,
        ));
        params.push(rusqlite::types::Value::Integer(
            i64::from(budget.page.limit.get()) + 1,
        ));
        let sql = format!(
            "SELECT revision,last_seq,{first} FROM {table} WHERE {filter} AND {first}>? ORDER BY {first} LIMIT ?"
        );
        let rows = self.query_seqs_before(&sql, params, deadline)?;
        self.collect_page(
            rows,
            page::PageCollect {
                budget: &budget,
                binding: &binding,
                h,
                after,
                deadline,
                oversize_cause: "first head exceeds page bytes",
            },
            |(revision, seq, sort)| {
                let current = if table == "principals" {
                    self.principal_metadata(seq)?
                } else {
                    self.record(seq)?
                };
                let original = if matches!(first, "first_seq" | "requested_seq" | "opened_seq")
                    && sort != seq as u64
                {
                    Some(Box::new(if table == "principals" {
                        self.principal_metadata(sort as i64)?
                    } else {
                        self.record(sort as i64)?
                    }))
                } else {
                    None
                };
                let cost = event_size(&current)?
                    + original
                        .as_ref()
                        .map(|e| event_size(e))
                        .transpose()?
                        .unwrap_or(0);
                Ok((
                    ProjectionRecord {
                        revision: codec::revision(revision)?,
                        original,
                        current,
                    },
                    cost,
                    sort,
                ))
            },
        )
    }
    pub(super) fn query_seqs_before(
        &mut self,
        sql: &str,
        params: Vec<rusqlite::types::Value>,
        deadline: Instant,
    ) -> StoreResult<Vec<(u64, i64, u64)>> {
        check_deadline(deadline)?;
        self.db
            .progress_handler(1000, Some(move || Instant::now() >= deadline))
            .map_err(|error| self.read_sql(error))?;
        let result = (|| {
            let mut q = self.db.prepare(sql).map_err(|error| self.read_sql(error))?;
            q.query_map(rusqlite::params_from_iter(params), |r| {
                Ok((value(r, 0)?, value(r, 1)?, value(r, 2)?))
            })
            .map_err(|error| self.read_sql(error))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error| self.read_sql(error))
        })();
        self.db
            .progress_handler(0, None::<fn() -> bool>)
            .map_err(|error| self.read_sql(error))?;
        let rows = result?;
        check_deadline(deadline)?;
        Ok(rows)
    }
}

pub(super) fn event_size(e: &StoredEvent) -> StoreResult<u64> {
    let body = crate::transaction::descriptor(&e.body, |t| match t {
        StoredText::Present(s) => Ok(s.clone()),
        StoredText::Erased { .. } => Ok(String::new()),
    })?;
    let h = &e.header;
    let header = codec::encode(&(
        &h.event,
        &h.scope,
        &h.actor,
        &h.session,
        &h.origin,
        h.door,
        h.occurred_at_us,
        &h.cause,
        &h.supersedes,
    ))?;
    Ok((body.len() + header.len()) as u64 + 512)
}

fn valid_bounded_turn(e: &StoredEvent) -> bool {
    match &e.body {
        EventBody::SessionTurn {
            text: StoredText::Present(text),
            ..
        }
        | EventBody::SessionTurnPublished {
            body: Some(StoredText::Present(text)),
            ..
        } => text.len() <= se_types::SESSION_TURN_MAX_TEXT_BYTES,
        _ => false,
    }
}

/// Charge JSON-escaped `event_size`, except when the caller already requested
/// the store's full 2 MiB maximum page budget and a valid stored turn (raw
/// UTF-8 <= `SESSION_TURN_MAX_TEXT_BYTES`) exceeds 2 MiB solely due to JSON
/// escaping: cap its cost at 2 MiB so it reads as the sole row of the page.
pub(super) fn turn_page_cost(e: &StoredEvent, max_bytes: u32) -> StoreResult<u64> {
    let cost = event_size(e)?;
    let max = u64::from(max_bytes);
    if cost > max && max_bytes == 2 * 1024 * 1024 && valid_bounded_turn(e) {
        Ok(max)
    } else {
        Ok(cost)
    }
}
pub(super) fn kind_name(k: EventKind) -> &'static str {
    match k {
        EventKind::RemoteSecurity => "remote.security",
        EventKind::RemoteLaunchAttributed => "remote.launch_attributed",
        EventKind::RemoteDelegateAttributed => "remote.delegate_attributed",
        EventKind::RemoteMailboxRecorded => "remote.mailbox_recorded",
        EventKind::RemoteMessageAttributed => "remote.message_attributed",
        EventKind::ProjectCaptainChanged => "project.captain_changed",
        EventKind::CoordinationHomeCreated => "coordination.home_created",
        EventKind::ChiefDesignated => "chief.designated",
        EventKind::ProjectAttached => "project.attached",
        EventKind::ProjectAttachmentRevoked => "project.attachment_revoked",
        EventKind::ChiefDirectiveRouted => "chief.directive_routed",
        EventKind::CaptainMessageRouted => "captain.message_routed",
        EventKind::AssignmentOpened => "assignment.opened",
        EventKind::AssignmentTransitioned => "assignment.transitioned",
        EventKind::ProjectRegistered => "project.registered",
        EventKind::ProjectUpdated => "project.updated",
        EventKind::ProjectMoved => "project.moved",
        EventKind::ProjectRemoved => "project.removed",
        EventKind::PrincipalRegistered => "principal.registered",
        EventKind::PrincipalRenamed => "principal.renamed",
        EventKind::PrincipalRoleUpdated => "principal.role_updated",
        EventKind::AgentRetired => "agent.retired",
        EventKind::AgentMoved => "agent.moved",
        EventKind::AliasImported => "alias.imported",
        EventKind::ProfileSaved => "profile.saved",
        EventKind::GrantRecorded => "grant.recorded",
        EventKind::SessionPrepared => "session.prepared",
        EventKind::SessionActivated => "session.activated",
        EventKind::SessionEnded => "session.ended",
        EventKind::SessionRevoked => "session.revoked",
        EventKind::CredentialIssued => "credential.issued",
        EventKind::CredentialActivated => "credential.activated",
        EventKind::CredentialRevoked => "credential.revoked",
        EventKind::CredentialRotated => "credential.rotated",
        EventKind::MessageSent => "message.sent",
        EventKind::WorkMessageSent => "message.work_sent",
        EventKind::MessageDelivered => "message.delivered",
        EventKind::MessageRead => "message.read",
        EventKind::MessageDismissed => "message.dismissed",
        EventKind::MessageSuperseded => "message.superseded",
        EventKind::DecisionProposed => "decision.proposed",
        EventKind::DecisionRatified => "decision.ratified",
        EventKind::DecisionRejected => "decision.rejected",
        EventKind::DecisionRetracted => "decision.retracted",
        EventKind::DecisionSuperseded => "decision.superseded",
        EventKind::SessionTurn => "session.turn",
        EventKind::SessionTurnPublished => "session.turn_published",
        EventKind::CaptureSource => "capture.source",
        EventKind::CaptureProgress => "capture.progress",
        EventKind::CaptureFailed => "capture.failed",
        EventKind::CaptureVerified => "capture.verified",
        EventKind::CaptureSuppressed => "capture.suppressed",
        EventKind::ProcessRegistered => "process.registered",
        EventKind::ProcessTransition => "process.transition",
        EventKind::WorkingStateSet => "working_state.set",
        EventKind::CursorRecorded => "cursor.recorded",
        EventKind::CursorAcknowledged => "cursor.acknowledged",
        EventKind::EffectRequested => "effect.requested",
        EventKind::EffectOffered => "effect.offered",
        EventKind::EffectSettled => "effect.settled",
        EventKind::IntegrationRecorded => "integration.recorded",
        EventKind::ChannelRecorded => "channel.recorded",
        EventKind::RuntimeOwnerEstablished => "runtime.owner",
        EventKind::RuntimeHandoverRecorded => "runtime.handover",
        EventKind::BackupRecorded => "backup.recorded",
        EventKind::ImportStarted => "import.started",
        EventKind::ImportProgress => "import.progress",
        EventKind::ImportFinished => "import.finished",
        EventKind::ImportUnreadable => "import.unreadable",
        EventKind::LegacyRetained => "legacy.retained",
        EventKind::TurnErased => "turn.erased",
        EventKind::MessageErased => "message.erased",
        EventKind::ErasureRequested => "erasure.requested",
        EventKind::ErasureCompleted => "erasure.completed",
        EventKind::RecoveryRecorded => "recovery.recorded",
    }
}

pub(super) fn check_deadline(deadline: Instant) -> StoreResult<()> {
    if Instant::now() >= deadline {
        return Err(fail(
            StoreErrorCode::ReadIncomplete,
            "read deadline elapsed",
        ));
    }
    Ok(())
}

pub(super) fn deadline(budget: &ReadBudget) -> StoreResult<Instant> {
    if budget.deadline.is_zero() || budget.deadline > std::time::Duration::from_secs(5) {
        return Err(fail(
            StoreErrorCode::EventInvalid,
            "read deadline must be positive and at most 5 seconds",
        ));
    }
    Ok(Instant::now() + budget.deadline)
}

pub(super) fn budget_failure(budget: &ReadBudget, required: u64, cause: &str) -> Box<StoreError> {
    let mut error = fail(StoreErrorCode::ReadBudgetTooSmall, cause);
    error.detail = StoreDetail::Budget {
        allowed: u64::from(budget.page.max_bytes.get()),
        required: Some(required),
    };
    error
}
