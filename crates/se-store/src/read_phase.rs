//! One read pin owned by a finite synchronous host phase.
use crate::{
    connection,
    error::*,
    open::{SqliteReader, StoreFiles},
    read_phase_pool::Recycle,
    *,
};
use rusqlite::{Connection, OptionalExtension};
use se_types::Read;
use std::{marker::PhantomData, path::PathBuf, rc::Rc};

/// A fresh SQLite read transaction and one shared reader-capacity reservation.
/// Query generation and authority again on every new phase. A finite auth
/// phase may include protected file reads and bounded native process-tree
/// observations on the same synchronous job; these reads retain the pin.
/// Close before a network wait, commit or externally mutating effect, or consume
/// this phase into its scoped snapshot and close that snapshot before leaving
/// the synchronous job. The pin covers these bounded native reads as well as SQL.
///
/// A phase cannot escape a blocking job through its `Send` result:
/// ```compile_fail
/// fn blocking_result<T: Send>() {}
/// blocking_result::<se_store::ReadPhase>();
/// ```
#[must_use = "close the read phase or consume it into a scoped snapshot"]
pub struct ReadPhase {
    pub(crate) db: Connection,
    pub(crate) info: StoreInfo,
    pub(crate) path: PathBuf,
    pub(crate) slot: crate::read_slots::ReadSlot,
    pub(crate) local: PhantomData<Rc<()>>,
    pub(crate) recycle: Option<Recycle>,
}

/// A bounded startup inventory. An empty target list can still advance.
#[derive(Default)]
pub struct ExternalSeatPage {
    pub last: Option<i64>,
    pub targets: Vec<(se_types::ProjectId, se_types::AgentId)>,
}

impl SqliteReader {
    /// Begin one fresh read pin for a finite synchronous phase. Clones share
    /// the same capacity budget with ordinary snapshots and private lookups.
    pub fn read_phase(&self) -> StoreResult<ReadPhase> {
        let slot = self.slots.acquire()?;
        let before = self.observe_files();
        let db = self.connect()?;
        self.read_phase_on(slot, db, before)
    }
    /// Begin a read on `db`. `before` holds the store's files as they were
    /// before `db` opened them, if the connection may be kept afterwards.
    // Parameters drop in reverse order on BEGIN/header failure: SQLite must
    // close before its shared reader reservation is returned.
    pub(crate) fn read_phase_on(
        &self,
        slot: crate::read_slots::ReadSlot,
        db: Connection,
        before: Option<StoreFiles>,
    ) -> StoreResult<ReadPhase> {
        let path = self.store_path();
        connection::begin_snapshot(&db, path)?;
        let info = connection::info_at(&db, path)?;
        self.validate_identity()?;
        // SQLite opened the log and its index by now. Only files that stayed
        // the same all along are known to be the ones it opened.
        let files = before.filter(|before| self.observe_files().as_ref() == Some(before));
        Ok(ReadPhase {
            db,
            info,
            path: path.to_owned(),
            slot,
            local: PhantomData,
            recycle: files.map(Recycle::Close),
        })
    }
}

pub(crate) fn runtime_owner_at(
    db: &Connection,
    info: &StoreInfo,
) -> StoreResult<Read<RuntimeOwnerHead>> {
    let row: Option<(String, u64, u64, i64)> = db
        .query_row(
            "SELECT owner_epoch,owner_generation,revision,last_seq FROM runtime_owner WHERE singleton=1",
            [],
            |r| {
                Ok((
                    crate::sql_value::value(r, 0)?,
                    crate::sql_value::value(r, 1)?,
                    crate::sql_value::value(r, 2)?,
                    crate::sql_value::value(r, 3)?,
                ))
            },
        )
        .optional()
        .map_err(sql)?;
    match row {
        None => Ok(Read::Absent {
            checked: "runtime_owner singleton absent".into(),
        }),
        Some((epoch, generation, revision, seq)) => Ok(Read::Present {
            value: RuntimeOwnerHead {
                epoch: serde_json::from_str(&epoch).map_err(invalid)?,
                generation: se_types::Generation::new(generation).map_err(invalid)?,
                revision: crate::codec::revision(revision)?,
                event: crate::read::load_event(db, seq, info)?.header.event,
                handover: None,
            },
        }),
    }
}

impl ReadPhase {
    /// Read the current phase's generation fact; no authority is cached for a
    /// later pin or request.
    pub fn runtime_owner(&self) -> StoreResult<Read<RuntimeOwnerHead>> {
        runtime_owner_at(&self.db, &self.info)
    }

    /// Read a complete protected owner inventory on this same pin. Native
    /// file custody and the supplied finite inventory budget are still checked.
    pub fn owner_guard(
        &mut self,
        files: &dyn StateFiles,
        budget: ReadBudget,
    ) -> StoreResult<OwnerGuardInventory> {
        crate::owner_guard::read_at(self, files, budget)
    }

    /// Re-read the presented credential on this pin, retaining the ordinary
    /// active-session and expiry checks in the host admission layer.
    pub fn credential(&self, hash: [u8; 32]) -> StoreResult<Read<CredentialRecord>> {
        crate::credential::read_at(&self.db, &self.info, hash)
    }

    /// On this pin: whether the agent prepared a later launch after this
    /// credential's session, so a still-prepared credential is superseded.
    pub fn credential_superseded(&self, hash: [u8; 32]) -> StoreResult<bool> {
        crate::credential::superseded_at(&self.db, &self.info, hash)
    }

    /// On this pin: whether this credential's agent has an unreleased
    /// StopUnproved process in any session, which fences all its operations.
    pub fn credential_stop_unproved(&self, hash: [u8; 32]) -> StoreResult<bool> {
        crate::credential::stop_unproved_at(&self.db, &self.info, hash)
    }

    /// Advance through the active-session index at startup. Return only seats
    /// prepared by an older host. The caller rechecks each target under its
    /// agent lock before writing, after this read pin has closed.
    pub fn prior_external_seats(
        &self,
        after: i64,
        generation: se_types::Generation,
    ) -> StoreResult<ExternalSeatPage> {
        if self.info.state != StoreState::Ready {
            return Err(fail(StoreErrorCode::NotReady, "store is in maintenance"));
        }
        let mut query = self
            .db
            .prepare(
                "SELECT s.first_seq FROM sessions s INDEXED BY sessions_one_active
                 JOIN session_data d ON d.event_seq=s.last_seq
                 WHERE s.state='active' AND d.process_id IS NULL AND s.first_seq>?
                 ORDER BY s.first_seq LIMIT 128",
            )
            .map_err(sql)?;
        let mut page = ExternalSeatPage::default();
        for row in query
            .query_map([after], |row| row.get::<_, i64>(0))
            .map_err(sql)?
        {
            let seq = row.map_err(sql)?;
            page.last = Some(seq);
            let event = crate::read::load_event(&self.db, seq, &self.info)?;
            if let EventBody::SessionPrepared {
                agent,
                surface: Some(SessionSurface::External),
                generation: prior,
                ..
            } = event.body
                && prior < generation.get()
            {
                let Scope::Project(project) = event.header.scope else {
                    return Err(invalid("external session outside a project"));
                };
                page.targets.push((project, agent));
            }
        }
        Ok(page)
    }

    /// Read the original and current events for one named agent's session on
    /// this pin, before the caller consumes it into a scoped snapshot.
    pub fn agent_session(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        session: &se_types::SessionId,
    ) -> StoreResult<Read<ProjectionRecord>> {
        if self.info.state != StoreState::Ready {
            return Err(fail(StoreErrorCode::NotReady, "store is in maintenance"));
        }
        let project_scope = Scope::Project(project.clone());
        let project = connection::project_id(&self.db, &project_scope, false)?;
        let scope = crate::identity::scope_key(&self.db, &project_scope, false)?;
        let agent_key = crate::identity::key(&self.db, "agent", agent.as_str(), &scope, false)?;
        let session_key =
            crate::identity::key(&self.db, "session", session.as_str(), &scope, false)?;
        let row: Option<(u64, i64, i64)> = self
            .db
            .query_row(
                "SELECT revision, first_seq, last_seq FROM sessions
             WHERE project_id=? AND agent_id=? AND session_id=?",
                rusqlite::params![project, agent_key, session_key],
                |row| Ok((crate::sql_value::value(row, 0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sql)?;
        let Some((revision, first, last)) = row else {
            return Ok(Read::Absent {
                checked: "session in the named project and agent's read phase".into(),
            });
        };
        let load = |seq| {
            let event = crate::read::load_event(&self.db, seq, &self.info)?;
            let matches_session = matches!(
                &event.body,
                EventBody::SessionPrepared { session: found, agent: owner, .. }
                    if found == session && owner == agent
            ) || matches!(
                &event.body,
                EventBody::SessionActivated { session: found, .. }
                    | EventBody::SessionEnded { session: found, .. }
                    | EventBody::SessionRevoked { session: found, .. }
                    if found == session
            );
            if event.header.scope != project_scope || !matches_session {
                return Err(fail(
                    StoreErrorCode::ProjectionInconsistent,
                    "session head points outside its named session",
                ));
            }
            Ok(event)
        };
        Ok(Read::Present {
            value: ProjectionRecord {
                revision: crate::codec::revision(revision)?,
                current: load(last)?,
                original: (first != last)
                    .then(|| load(first).map(Box::new))
                    .transpose()?,
            },
        })
    }

    /// Run a scoped read on this transaction, then return the same pin for
    /// further admission checks or a snapshot under a narrower scope.
    pub fn with_snapshot<T>(
        self,
        scope: ReadScope,
        read: impl FnOnce(&mut SqliteSnapshot) -> T,
    ) -> StoreResult<(Self, T)> {
        let mut snapshot = self.into_snapshot(scope)?;
        let result = read(&mut snapshot);
        Ok((snapshot.into_read_phase(), result))
    }

    /// Transfer this exact pin and its reservation to the admitted snapshot.
    /// This consumes the pre-admission phase; it cannot be reused afterward.
    pub fn into_snapshot(self, scope: ReadScope) -> StoreResult<SqliteSnapshot> {
        SqliteSnapshot::from_phase(self, scope)
    }

    /// End the read pin before returning its capacity. Ordinary phases close
    /// physically; a host admission phase may return its idle connection to its
    /// pool, and a command may keep its own for its next snapshot.
    /// Early errors and unwinding also drop the connection and its transaction.
    pub fn close(self) -> StoreResult<()> {
        self.db
            .execute_batch("ROLLBACK")
            .map_err(|e| context(sql(e), &self.path, StoreIoStage::ReadSnapshot))?;
        match self.recycle {
            Some(recycle) => recycle.release(self.db, &self.path),
            None => connection::close_read(self.db, &self.path),
        }
    }

    pub(crate) fn finish<T>(self, result: StoreResult<T>) -> StoreResult<T> {
        match (result, self.close()) {
            (result, Ok(())) => result,
            (Ok(_), Err(error)) => Err(error),
            (Err(mut original), Err(error)) => {
                original.cause = format!("{}; closing read phase: {error}", original.cause);
                Err(original)
            }
        }
    }
}
