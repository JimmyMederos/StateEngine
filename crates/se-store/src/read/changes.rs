//! The home-wide stream of facts a live client mirrors: which projects and
//! agents exist, how they are set up, and who holds an agent's seat.
use super::*;
use rusqlite::types::Value;
use std::time::Duration;

/// The coordination home came with this schema.
const COORDINATION_SCHEMA: u32 = 20;

/// Which stored changes to read, oldest first: after `after`, up to `through`.
#[derive(Clone, Copy, Debug)]
pub struct ChangesQuery<'a> {
    /// One project, or every repository project of this home, removed ones too.
    pub project: Option<&'a ProjectId>,
    pub kinds: &'a [EventKind],
    pub after: u64,
    pub through: u64,
    pub limit: u32,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct StoredChange {
    pub event: StoredEvent,
    /// The event that opened the session or project this one is about, when
    /// this one does not repeat its facts.
    pub origin: Option<StoredEvent>,
}

#[derive(Clone)]
pub struct Changes {
    pub items: Vec<StoredChange>,
    /// More matching events follow the last item.
    pub more: bool,
}

impl SqliteSnapshot {
    /// Read changes across projects. Only the Owner's own home-wide admission
    /// may: whoever asks on behalf of a narrower reader filters by subject.
    pub fn changes(&mut self, query: ChangesQuery<'_>) -> StoreResult<Changes> {
        self.require_local_port()?;
        if self.scope.admission.scope != Scope::Registry
            || !matches!(self.scope.visibility, Visibility::Owner)
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "home-wide changes need the owner's home scope",
            ));
        }
        if query.kinds.is_empty() {
            return Ok(Changes {
                items: Vec::new(),
                more: false,
            });
        }
        let limit = query.limit.max(1);
        let (sql, params) = self.changes_sql(&query, limit)?;
        let mut rows = self.query_seqs_before(&sql, params, Instant::now() + query.timeout)?;
        let more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        let items = rows
            .into_iter()
            .map(|(_, seq, _)| {
                let event = self.record(seq)?;
                let origin = self.change_origin(&event)?;
                Ok(StoredChange { event, origin })
            })
            .collect::<StoreResult<_>>()?;
        Ok(Changes { items, more })
    }

    fn changes_sql(
        &self,
        query: &ChangesQuery<'_>,
        limit: u32,
    ) -> StoreResult<(String, Vec<Value>)> {
        let mut sql = format!(
            "SELECT e.entity_revision,e.seq,e.seq FROM events e WHERE e.seq>? AND e.seq<=? AND e.kind IN ({})",
            vec!["?"; query.kinds.len()].join(",")
        );
        let bound = |seq: u64| {
            i64::try_from(seq).map(Value::Integer).map_err(|_| {
                fail(
                    StoreErrorCode::CursorInvalid,
                    "change position is beyond any stored event",
                )
            })
        };
        let mut params = vec![bound(query.after)?, bound(query.through)?];
        params.extend(
            query
                .kinds
                .iter()
                .map(|kind| Value::Text(query::kind_name(*kind).into())),
        );
        match query.project {
            // A registration is stored in the home's own scope and names its
            // project in the body, so it stays a candidate here.
            Some(project) => {
                sql.push_str(" AND (e.project_id=? OR e.project_id IS NULL)");
                let project = key(&self.db, "project", project.as_str(), &[0], false)?;
                params.push(Value::Blob(project));
            }
            None if self.info.schema_version >= COORDINATION_SCHEMA => sql.push_str(
                " AND (e.project_id IS NULL OR e.project_id NOT IN (SELECT project_id FROM coordination_home))",
            ),
            None => {}
        }
        sql.push_str(" ORDER BY e.seq LIMIT ?");
        params.push(Value::Integer(i64::from(limit) + 1));
        Ok((sql, params))
    }

    fn change_origin(&self, event: &StoredEvent) -> StoreResult<Option<StoredEvent>> {
        let sql = match &event.body {
            EventBody::SessionActivated { .. }
            | EventBody::SessionEnded { .. }
            | EventBody::SessionRevoked { .. } => {
                "SELECT s.first_seq FROM events e JOIN session_data d ON d.event_seq=e.seq
                 JOIN sessions s ON s.project_id=e.project_id AND s.session_id=d.session_id
                 WHERE e.seq=?"
            }
            EventBody::ProjectRemoved { .. } | EventBody::ProjectCaptainChanged { .. } => {
                "SELECT p.first_seq FROM events e JOIN projects p ON p.project_id=e.project_id
                 WHERE e.seq=?"
            }
            // These repeat the facts a reader needs, or are about neither.
            EventBody::ChannelRecorded { .. }
            | EventBody::RemoteSecurity { .. }
            | EventBody::RemoteMessageAttributed { .. }
            | EventBody::RemoteLaunchAttributed { .. }
            | EventBody::RemoteDelegateAttributed { .. }
            | EventBody::RemoteMailboxRecorded { .. }
            | EventBody::CaptainMessageRouted { .. }
            | EventBody::CoordinationHomeCreated { .. }
            | EventBody::ChiefDesignated { .. }
            | EventBody::ProjectAttached { .. }
            | EventBody::ProjectAttachmentRevoked { .. }
            | EventBody::ChiefDirectiveRouted { .. }
            | EventBody::AssignmentOpened { .. }
            | EventBody::AssignmentTransitioned { .. }
            | EventBody::ProjectRegistered { .. }
            | EventBody::ProjectUpdated { .. }
            | EventBody::ProjectMoved { .. }
            | EventBody::PrincipalRegistered { .. }
            | EventBody::PrincipalRenamed { .. }
            | EventBody::PrincipalRoleUpdated { .. }
            | EventBody::AgentRetired { .. }
            | EventBody::AgentMoved { .. }
            | EventBody::AliasImported { .. }
            | EventBody::ProfileSaved { .. }
            | EventBody::GrantRecorded { .. }
            | EventBody::SessionPrepared { .. }
            | EventBody::CredentialIssued { .. }
            | EventBody::CredentialActivated { .. }
            | EventBody::CredentialRotated { .. }
            | EventBody::CredentialRevoked { .. }
            | EventBody::MessageSent { .. }
            | EventBody::WorkMessageSent { .. }
            | EventBody::MessageDelivered { .. }
            | EventBody::MessageRead { .. }
            | EventBody::MessageDismissed { .. }
            | EventBody::MessageSuperseded { .. }
            | EventBody::DecisionProposed { .. }
            | EventBody::DecisionRatified { .. }
            | EventBody::DecisionRejected { .. }
            | EventBody::DecisionRetracted { .. }
            | EventBody::DecisionSuperseded { .. }
            | EventBody::SessionTurn { .. }
            | EventBody::SessionTurnPublished { .. }
            | EventBody::CaptureSource { .. }
            | EventBody::CaptureProgress { .. }
            | EventBody::CaptureVerified { .. }
            | EventBody::CaptureFailed { .. }
            | EventBody::CaptureSuppressed { .. }
            | EventBody::ProcessRegistered { .. }
            | EventBody::ProcessTransition { .. }
            | EventBody::WorkingStateSet { .. }
            | EventBody::CursorRecorded { .. }
            | EventBody::CursorAcknowledged { .. }
            | EventBody::EffectRequested { .. }
            | EventBody::EffectOffered { .. }
            | EventBody::EffectSettled { .. }
            | EventBody::IntegrationRecorded { .. }
            | EventBody::RuntimeOwnerEstablished { .. }
            | EventBody::RuntimeHandoverRecorded { .. }
            | EventBody::BackupRecorded { .. }
            | EventBody::ImportStarted { .. }
            | EventBody::ImportProgress { .. }
            | EventBody::ImportFinished { .. }
            | EventBody::ImportUnreadable { .. }
            | EventBody::LegacyRetained { .. }
            | EventBody::TurnErased { .. }
            | EventBody::MessageErased { .. }
            | EventBody::ErasureRequested { .. }
            | EventBody::ErasureCompleted { .. }
            | EventBody::RecoveryRecorded { .. } => return Ok(None),
        };
        let seq = event.position.sequence();
        let first: Option<i64> = self
            .db
            .query_row(sql, crate::sql_value::sql_params![seq], |row| {
                crate::sql_value::value(row, 0)
            })
            .optional()
            .map_err(|error| self.read_sql(error))?;
        first.map(|seq| self.record(seq)).transpose()
    }
}
