//! Private snapshot access, visibility and projection decoding.
use super::*;

impl SqliteSnapshot {
    pub(super) fn read_sql(&self, error: rusqlite::Error) -> Box<StoreError> {
        let interrupted =
            error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted);
        let mut mapped = sql(error);
        if interrupted {
            mapped.code = StoreErrorCode::ReadIncomplete;
            mapped.cause = "SQLite read deadline/step budget exhausted".into();
        }
        context(mapped, &self.path, StoreIoStage::ReadSnapshot)
    }
    /// One optional row of a statement that listings repeat for every agent.
    /// The connection keeps the compiled statement, never the row it returned.
    pub(super) fn cached_row<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        read: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> StoreResult<Option<T>> {
        self.db
            .prepare_cached(sql)
            .and_then(|mut statement| statement.query_row(params, read))
            .optional()
            .map_err(|error| self.read_sql(error))
    }
    pub(super) fn event_seq(&self, id: &EventId) -> StoreResult<Option<i64>> {
        let s = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let key = key(&self.db, "event", id.as_str(), &s, false)?;
        let p = match self.scope.admission.scope {
            Scope::Registry => None,
            Scope::Project(_) => Some(connection::project_id(
                &self.db,
                &self.scope.admission.scope,
                false,
            )?),
        };
        self.db
            .query_row(
                "SELECT seq FROM events WHERE event_id=? AND project_id IS ?",
                rusqlite::params![key, p],
                |r| crate::sql_value::value(r, 0),
            )
            .optional()
            .map_err(|error| self.read_sql(error))
    }

    pub(super) fn visible(&self, e: &StoredEvent) -> StoreResult<bool> {
        if self.remote_launch_grant.is_some() {
            return self.remote_launch_visible(e);
        }
        if matches!(
            e.body,
            EventBody::ChannelRecorded { .. }
                | EventBody::RemoteLaunchAttributed { .. }
                | EventBody::RemoteDelegateAttributed { .. }
                | EventBody::RemoteMailboxRecorded { .. }
        ) {
            return Ok(matches!(self.scope.visibility, Visibility::Owner)
                && matches!(self.scope.admission.actor, Actor::Human(_))
                && self.scope.admission.session.is_none());
        }
        Ok(match &self.scope.visibility {
            Visibility::None => {
                return Err(fail(
                    StoreErrorCode::ScopeMismatch,
                    "no local read authority",
                ));
            }
            Visibility::Owner | Visibility::SharedProject(_) => true,
            Visibility::Guest => self.scope.guest_event_visible(e),
            // Its own writes, mail addressed to it, and the project facts
            // that bound it; nothing private to the project's agents.
            Visibility::Chief(chief) => {
                let own = Actor::Chief(chief.clone());
                e.header.actor == own
                    || matches!(&e.body, EventBody::MessageSent { recipient, .. } if *recipient == own)
                    || matches!(
                        e.body,
                        EventBody::ProjectCaptainChanged { .. }
                            | EventBody::ProjectAttached { .. }
                            | EventBody::ProjectAttachmentRevoked { .. }
                    )
            }
            Visibility::SelfOnly(a) => {
                let who = Actor::Agent(a.clone());
                if e.header.actor == who {
                    return Ok(true);
                }
                if let Some(about) = self.agent_fact(&e.body, a)? {
                    return Ok(about);
                }
                if self.resume_fact(&e.body)? {
                    return Ok(true);
                }
                match &e.body {
                    EventBody::ProjectCaptainChanged { .. } => true,
                    EventBody::AssignmentOpened { assignment, .. }
                    | EventBody::AssignmentTransitioned { assignment, .. } => {
                        self.assignment_visible(assignment, a)?
                    }
                    EventBody::MessageSent { recipient, .. } => *recipient == who,
                    EventBody::WorkMessageSent { work, .. } => {
                        work.addressees.contains(a)
                            || self.assignment_floor_visible(&e.header.event, a)?
                    }
                    // Its own launch profile, which its provider already
                    // receives, so it can change its own safe settings.
                    EventBody::WorkingStateSet { agent, .. }
                    | EventBody::ProfileSaved { agent, .. }
                    | EventBody::SessionTurn { agent, .. } => agent == a,
                    EventBody::SessionTurnPublished { turn, .. } => &turn.agent == a,
                    EventBody::CaptureSource { session, .. }
                    | EventBody::CaptureFailed { session, .. }
                    | EventBody::CaptureVerified { session, .. }
                    | EventBody::CaptureSuppressed { session, .. } => {
                        self.session_visible(session, a)?
                    }
                    EventBody::CaptureProgress { source, .. } => self.source_visible(source, a)?,
                    EventBody::EffectRequested { principal, .. } => {
                        principal.as_ref() == Some(&who)
                    }
                    EventBody::EffectOffered { principal, .. } => *principal == who,
                    EventBody::EffectSettled { effect, .. } => self.effect_visible(effect, a)?,
                    EventBody::CursorRecorded { cursor } => cursor.agent == *a,
                    EventBody::CursorAcknowledged { cursor, .. } => {
                        self.cursor_visible(cursor, a)?
                    }
                    _ => false,
                }
            }
        })
    }
    /// Whether a principal, session or process fact concerns `agent`; None for
    /// every other kind. The one allow-list shared by self visibility and the
    /// creator-control port.
    pub(super) fn agent_fact(
        &self,
        body: &EventBody<StoredText>,
        agent: &AgentId,
    ) -> StoreResult<Option<bool>> {
        let who = Actor::Agent(agent.clone());
        Ok(Some(match body {
            EventBody::PrincipalRegistered { principal, .. } => *principal == who,
            EventBody::AgentRetired { agent: target, .. }
            | EventBody::AgentMoved { agent: target, .. } => target == agent,
            EventBody::SessionPrepared { agent: owner, .. } => owner == agent,
            EventBody::SessionActivated { session, .. }
            | EventBody::SessionEnded { session, .. }
            | EventBody::SessionRevoked { session, .. } => self.session_of(session, agent)?,
            EventBody::ProcessRegistered { identity, .. }
            | EventBody::ProcessTransition { identity, .. } => identity.principal == who,
            _ => return Ok(None),
        }))
    }
    pub(super) fn record(&self, seq: i64) -> StoreResult<StoredEvent> {
        let e = load_event(&self.db, seq, &self.info)
            .map_err(|error| context(error, &self.path, StoreIoStage::ReadSnapshot))?;
        if matches!(
            e.body,
            EventBody::RuntimeOwnerEstablished { .. } | EventBody::RuntimeHandoverRecorded { .. }
        ) {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "runtime ownership facts are private maintenance data",
            ));
        }
        if !self.visible(&e)? {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "event is outside admitted visibility",
            ));
        }
        Ok(e)
    }
    pub(super) fn project_metadata(&self, seq: i64) -> StoreResult<StoredEvent> {
        // Project registration is registry-scoped; the closed native launch
        // pin still needs this exact project's metadata to plan its saved launch.
        if !self.scope.visibility.project_metadata_is_scoped() && self.remote_launch_grant.is_none()
        {
            return self.record(seq);
        }
        let event = load_event(&self.db, seq, &self.info)
            .map_err(|error| context(error, &self.path, StoreIoStage::ReadSnapshot))?;
        let project = match &event.body {
            EventBody::ProjectRegistered { project, .. }
            | EventBody::ProjectUpdated { project, .. }
            | EventBody::ProjectMoved { project, .. }
            | EventBody::ProjectRemoved { project, .. } => project,
            // The coordination home's own row: its creation and designation.
            EventBody::CoordinationHomeCreated { home, .. }
            | EventBody::ChiefDesignated { home, .. } => home,
            _ => {
                return Err(fail(
                    StoreErrorCode::ScopeMismatch,
                    "public project metadata has a different event kind",
                ));
            }
        };
        if self.scope.admission.scope != Scope::Project(project.clone()) {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "public project metadata is outside the admitted project",
            ));
        }
        Ok(event)
    }
    pub(super) fn principal_metadata(&self, seq: i64) -> StoreResult<StoredEvent> {
        let event = load_event(&self.db, seq, &self.info)
            .map_err(|error| context(error, &self.path, StoreIoStage::ReadSnapshot))?;
        if event.header.scope != self.scope.admission.scope
            || !matches!(
                event.body,
                EventBody::PrincipalRegistered { .. }
                    | EventBody::PrincipalRenamed { .. }
                    | EventBody::PrincipalRoleUpdated { .. }
            )
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "public principal metadata is outside the admitted project or kind",
            ));
        }
        Ok(event)
    }
    /// Who a lookup of one private record by its ID may answer. Readers that
    /// see every record get an honest Absent. Guests and readers without a
    /// port are refused before any lookup. A self-only reader, and the remote
    /// launch port, may name only records of agents it reads for: another
    /// principal's record and a missing one refuse alike, so the answer never
    /// reveals whether a record exists.
    pub(super) fn point_reader(&self, what: &str) -> StoreResult<PointReader> {
        match &self.scope.visibility {
            Visibility::Owner | Visibility::SharedProject(_) => Ok(PointReader::All),
            Visibility::SelfOnly(_) => Ok(PointReader::Agents),
            Visibility::None if self.remote_launch_grant.is_some() => Ok(PointReader::Agents),
            Visibility::None | Visibility::Guest | Visibility::Chief(_) => Err(hidden(what)),
        }
    }
    /// [`Self::point_reader`] for one event by ID. The Chief of Staff may
    /// name the events visible to it, its own writes and mail addressed to
    /// it; any other event refuses exactly like a missing one.
    pub(super) fn event_reader(&self) -> StoreResult<PointReader> {
        match &self.scope.visibility {
            Visibility::Chief(_) => Ok(PointReader::Agents),
            _ => self.point_reader("event"),
        }
    }
    /// One point lookup's answer, as the reader may see it.
    pub(super) fn settle_point<T>(
        &self,
        reader: PointReader,
        what: &str,
        read: StoreResult<Read<T>>,
    ) -> StoreResult<Read<T>> {
        match (reader, read) {
            (PointReader::All, read) => read,
            (PointReader::Agents, Ok(Read::Absent { .. })) => Err(hidden(what)),
            (PointReader::Agents, Err(error)) if error.code == StoreErrorCode::ScopeMismatch => {
                Err(hidden(what))
            }
            (PointReader::Agents, read) => read,
        }
    }
    /// Whether this reader reads records of `agent`: every agent for readers
    /// that see everything, itself or its admitted resume target for a
    /// self-only reader, the approved targets for the remote launch port.
    pub(super) fn reads_agent(&self, agent: &AgentId) -> StoreResult<bool> {
        Ok(match &self.scope.visibility {
            Visibility::Owner | Visibility::SharedProject(_) => true,
            Visibility::SelfOnly(own) => own == agent || self.resume_target.as_ref() == Some(agent),
            Visibility::None if self.remote_launch_grant.is_some() => {
                match self.require_remote_target(agent) {
                    Ok(()) => true,
                    Err(error) if error.code == StoreErrorCode::ScopeMismatch => false,
                    Err(error) => return Err(error),
                }
            }
            Visibility::None | Visibility::Guest | Visibility::Chief(_) => false,
        })
    }
    /// The one agent a scoped reader reads for: a self-only agent, or the
    /// Chief of Staff's own agent on an attached project, where it is never
    /// a principal and so owns no records. Owner and guest readers have none.
    pub(super) fn self_agent(&self) -> Option<AgentId> {
        match &self.scope.visibility {
            Visibility::SelfOnly(agent) => Some(agent.clone()),
            Visibility::Chief(chief) => Some(chief.agent.clone()),
            Visibility::Owner
            | Visibility::SharedProject(_)
            | Visibility::Guest
            | Visibility::None => None,
        }
    }
    pub(super) fn absent<T>(&self, what: &str) -> Read<T> {
        Read::Absent {
            checked: format!(
                "{what}; store {} incarnation {} finite snapshot",
                self.info.id, self.info.incarnation
            ),
        }
    }
    pub(super) fn head(
        &self,
        table: &str,
        filter: &str,
        keys: &[&dyn rusqlite::ToSql],
        original: Option<&str>,
    ) -> StoreResult<Read<ProjectionRecord>> {
        self.head_with(table, filter, keys, original, &|seq| {
            if table == "principals" {
                self.principal_metadata(seq)
            } else if table == "projects" {
                self.project_metadata(seq)
            } else {
                self.record(seq)
            }
        })
    }
    /// One current profile head plus its original `profile.saved` event when
    /// updated past revision 1, so legacy session checks can compare against
    /// the agent's initial harness without a schema change.
    pub(super) fn profile_head(
        &self,
        p: &[u8],
        a: &[u8],
        agent: &AgentId,
        load: &dyn Fn(i64) -> StoreResult<StoredEvent>,
    ) -> StoreResult<Read<ProjectionRecord>> {
        let row: Option<(u64, i64)> = self.cached_row(
            "SELECT revision,last_seq FROM profiles WHERE project_id=? AND agent_id=?",
            rusqlite::params![p, a],
            |r| {
                Ok((
                    crate::sql_value::value(r, 0)?,
                    crate::sql_value::value(r, 1)?,
                ))
            },
        )?;
        let Some((revision, seq)) = row else {
            return Ok(self.absent("profiles"));
        };
        let original = if revision > 1 {
            let first = self
                .cached_row(
                    "SELECT e.seq FROM events e INDEXED BY events_scope_seq JOIN aux_data a ON a.event_seq=e.seq WHERE e.project_id=?1 AND e.seq>=COALESCE((SELECT first_seq FROM principals WHERE project_id=?1 AND principal_id=?3),0) AND e.seq<?4 AND e.kind='profile.saved' AND e.entity_revision=1 AND json_extract(a.facts,'$.agent')=?2 ORDER BY e.seq ASC LIMIT 1",
                    rusqlite::params![p, agent.as_str(), a, seq],
                    |r| r.get::<_, i64>(0),
                )?;
            let Some(first_seq) = first else {
                return Err(fail(
                    StoreErrorCode::Unreadable,
                    "edited agent profile is missing its initial profile.saved event",
                ));
            };
            Some(Box::new(load(first_seq)?))
        } else {
            None
        };
        Ok(Read::Present {
            value: ProjectionRecord {
                revision: codec::revision(revision)?,
                current: load(seq)?,
                original,
            },
        })
    }
    /// One current head plus its original event, each loaded by `load`, which
    /// owns the visibility decision for that event.
    pub(super) fn head_with(
        &self,
        table: &str,
        filter: &str,
        keys: &[&dyn rusqlite::ToSql],
        original: Option<&str>,
        load: &dyn Fn(i64) -> StoreResult<StoredEvent>,
    ) -> StoreResult<Read<ProjectionRecord>> {
        let row: Option<(u64, i64, Option<i64>)> = self.cached_row(
            &format!(
                "SELECT revision,last_seq,{} FROM {table} WHERE {filter}",
                original.unwrap_or("NULL")
            ),
            keys,
            |r| {
                Ok((
                    crate::sql_value::value(r, 0)?,
                    crate::sql_value::value(r, 1)?,
                    crate::sql_value::value(r, 2)?,
                ))
            },
        )?;
        match row {
            None => Ok(self.absent(table)),
            Some((revision, seq, first)) => Ok(Read::Present {
                value: ProjectionRecord {
                    revision: codec::revision(revision)?,
                    current: load(seq)?,
                    original: first
                        .filter(|s| *s != seq)
                        .map(|s| load(s).map(Box::new))
                        .transpose()?,
                },
            }),
        }
    }
    pub(super) fn project_bytes(&self) -> StoreResult<Vec<u8>> {
        connection::project_id(&self.db, &self.scope.admission.scope, false)
    }
    pub(super) fn agent_bytes(&self, a: &AgentId) -> StoreResult<Vec<u8>> {
        if let Some(own) = self.self_agent()
            && own != *a
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "private agent read refused",
            ));
        }
        key(
            &self.db,
            "agent",
            a.as_str(),
            &scope_key(&self.db, &self.scope.admission.scope, false)?,
            false,
        )
    }
    /// The recipient a work message is read for: the selected delivery row's
    /// recipient, else the viewing addressee, else the first addressee.
    fn work_recipient(
        &self,
        scope: &Scope,
        work: &se_types::WorkAddressing,
        selected_recipient: Option<&[u8]>,
    ) -> StoreResult<AgentId> {
        if let Some(selected) = selected_recipient {
            let agent = typed_wire(
                &self.db,
                "agent",
                selected,
                &scope_key(&self.db, scope, false)?,
            )?;
            if !work.addressees.contains(&agent) {
                return Err(invalid("work delivery names an unaddressed recipient"));
            }
            return Ok(agent);
        }
        match &self.scope.visibility {
            Visibility::SelfOnly(agent) if work.addressees.contains(agent) => Ok(agent.clone()),
            _ => work
                .addressees
                .first()
                .cloned()
                .ok_or_else(|| invalid("work message has no addressees")),
        }
    }
    pub(super) fn message_at(
        &self,
        sent: i64,
        revision: u64,
        delivered: Option<u64>,
        read: Option<u64>,
        dismissed: Option<u64>,
        selected_recipient: Option<&[u8]>,
    ) -> StoreResult<MessageRecord> {
        let e = self.record(sent)?;
        let (message, recipient, work, kind, body, refs, reply_to, quiet) = match e.body {
            EventBody::MessageSent {
                message,
                recipient,
                kind,
                body,
                refs,
                reply_to,
                quiet,
            } => (message, recipient, None, kind, body, refs, reply_to, quiet),
            EventBody::WorkMessageSent {
                message,
                work,
                kind,
                body,
                refs,
                reply_to,
                quiet,
            } => {
                let agent = self.work_recipient(&e.header.scope, &work, selected_recipient)?;
                (
                    message,
                    Actor::Agent(agent),
                    Some(work),
                    kind,
                    body,
                    refs,
                    reply_to,
                    quiet,
                )
            }
            _ => return Err(invalid("message head points to another event kind")),
        };
        let (delivered, read, dismissed) = if work.is_some() {
            let id = key(
                &self.db,
                recipient.kind(),
                recipient.wire(),
                &scope_key(&self.db, &e.header.scope, false)?,
                false,
            )?;
            self.db.query_row("SELECT delivered_seq,read_seq,dismissed_seq FROM message_deliveries WHERE sent_seq=? AND recipient_id=?",rusqlite::params![sent,id],|r|Ok((crate::sql_value::value(r,0)?,crate::sql_value::value(r,1)?,crate::sql_value::value(r,2)?))).map_err(sql)?
        } else {
            (delivered, read, dismissed)
        };
        let pos = |s| StorePosition::new_internal(self.info.id.clone(), self.info.incarnation, s);
        let replacement: Option<Vec<u8>> = self
            .db
            .query_row(
                if self.info.schema_version >= 3 {
                    "SELECT superseded_by FROM message_deliveries WHERE sent_seq=? LIMIT 1"
                } else {
                    "SELECT superseded_by FROM messages WHERE sent_seq=?"
                },
                [sent],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let scope = scope_key(&self.db, &e.header.scope, false)?;
        let superseded_by = replacement
            .map(|bytes| typed_wire(&self.db, "message", &bytes, &scope))
            .transpose()?;
        let notifications =
            self.notification_rows(sent, &e.header.actor, &recipient, work.as_ref(), quiet)?;
        Ok(MessageRecord {
            message,
            event: e.header.event,
            revision: codec::revision(revision)?,
            sent: e.position,
            sender: e.header.actor,
            recipient,
            work,
            kind,
            body,
            refs,
            reply_to,
            delivered: delivered.map(pos).transpose()?,
            read: read.map(pos).transpose()?,
            dismissed: dismissed.map(pos).transpose()?,
            superseded_by,
            body_complete: true,
            quiet,
            notifications,
        })
    }
}

/// See [`SqliteSnapshot::point_reader`].
#[derive(Clone, Copy)]
pub(super) enum PointReader {
    All,
    Agents,
}

/// The one refusal a limited reader gets for a record it may not see,
/// whether that record belongs to another principal or does not exist.
pub(super) fn hidden(what: &str) -> Box<StoreError> {
    fail(
        StoreErrorCode::ScopeMismatch,
        format!("{what} belongs to another principal or is absent"),
    )
}
