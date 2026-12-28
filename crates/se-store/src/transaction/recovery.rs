use super::*;
use std::{path::Path, time::Duration};
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Uncertain {
    scope: Scope,
    actor: Actor,
    operation: PendingOperation,
}
impl Uncertain {
    pub(super) fn annotate(&self, error: &mut StoreError) {
        error.cause.push_str(&format!(
            "; unresolved {:?} for {:?} / {:?}",
            self.operation, self.scope, self.actor
        ));
        if let PendingOperation::CallerKey(key) = &self.operation {
            error.detail = StoreDetail::Request {
                scope: self.scope.clone(),
                actor: self.actor.clone(),
                key: key.clone(),
                original_event: None,
            };
        }
    }
    pub(super) fn from_batch(batch: &AtomicBatch) -> Self {
        Self {
            scope: batch.admission.scope.clone(),
            actor: batch.admission.actor.clone(),
            operation: match &batch.request {
                Some(request) => PendingOperation::CallerKey(request.key.clone()),
                None => PendingOperation::NaturalEvents(
                    batch
                        .events
                        .iter()
                        .map(|e| e.header.event.clone())
                        .collect(),
                ),
            },
        }
    }
}
impl Engine {
    pub(crate) fn indeterminate(&self) -> Vec<PendingOperation> {
        self.pending.iter().map(|p| p.operation.clone()).collect()
    }
    pub(crate) fn require_resolved(&self) -> StoreResult<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        Err(fail(
            StoreErrorCode::CommitOutcomeUnknown,
            format!(
                "unresolved commit acknowledgements: {:?}; retry these original caller keys or natural event IDs before clean close",
                self.indeterminate()
            ),
        ))
    }
    pub(super) fn rollback_confirmed(&mut self) -> StoreResult<()> {
        if !self.db.is_autocommit()
            && let Err(error) = self.db.execute_batch("ROLLBACK")
        {
            self.poisoned = true;
            return Err(context(sql(error), &self.path, StoreIoStage::Commit));
        }
        if !self.db.is_autocommit() {
            self.poisoned = true;
            return Err(fail(
                StoreErrorCode::WriterClosed,
                "whole-group rollback is not confirmed",
            ));
        }
        Ok(())
    }
    /// Replace the failed connection with a fresh, configured one; a host
    /// writer's also answers the erasure triggers from its permit again.
    fn reconnect(
        &mut self,
        path: &Path,
        timeout: Duration,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<()> {
        let next = connection::open(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if self.identity.mode == LeaseMode::Host {
            connection::explicit_checkpoints(&next)?;
            if !lease
                .checkpoint_allowed()
                .map_err(|e| fail(StoreErrorCode::Unreadable, e.to_string()))?
            {
                return Err(fail(
                    StoreErrorCode::SourceChanged,
                    "state home changed before writer recovery",
                ));
            }
            let (store, state) = connection::lease_state(&next)?;
            connection::validate_lease_state(&store, state, &lease.identity()?, LeaseMode::Host)?;
        }
        // Opening a handle does not acquire a write lock. Close the failed
        // connection before setting pragmas or attempting journal recovery.
        let old = std::mem::replace(&mut self.db, next);
        drop(old);
        connection::configure(&self.db, path, true, timeout)?;
        self.temp_store_memory = false;
        if self.identity.mode == LeaseMode::Host {
            crate::erasure::permit::install(&self.db)?;
        }
        Ok(())
    }
    /// Reconnect only under the same native custody, with a bounded independent
    /// readback of the header, identity and pending receipt members.
    pub(crate) fn reopen(
        &mut self,
        path: &Path,
        timeout: Duration,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<()> {
        if !self.poisoned {
            return Ok(());
        }
        if !matches!(
            lease.files().inspect_metadata(path)?,
            se_types::Read::Present { .. }
        ) {
            return Err(fail(
                StoreErrorCode::Unreadable,
                "writer reopen has no protected state-file readback",
            ));
        }
        self.reconnect(path, timeout, lease)?;
        let start = Instant::now();
        let limit = timeout
            .max(Duration::from_millis(100))
            .min(Duration::from_secs(5));
        self.db
            .progress_handler(1000, Some(move || start.elapsed() >= limit))
            .map_err(sql)?;
        let checked = (|| {
            connection::begin_snapshot(&self.db, path)?;
            let info = connection::info_at(&self.db, path)?;
            let identity = crate::open::validate_lease(&info, lease, self.identity.mode)?;
            if identity.store != self.identity.store
                || identity.generation != self.identity.generation
                || identity.mode != self.identity.mode
                || info.state != StoreState::Ready
            {
                return Err(fail(
                    StoreErrorCode::GenerationChanged,
                    "writer reopen identity/readiness differs",
                ));
            }
            let mut committed = Vec::new();
            for pending in &self.pending {
                match &pending.operation {
                    PendingOperation::CallerKey(key) => {
                        let scope = scope_key(&self.db, &pending.scope, false)?;
                        let actor = key_bytes(&self.db, &pending.actor, &scope)?;
                        let op:Option<Vec<u8>>=self.db.query_row(
                            "SELECT operation_id FROM operations WHERE scope_key=? AND actor_id=? AND request_key=? AND erased=0",
                            rusqlite::params![scope,actor,key.as_str()],|r|r.get(0)).optional().map_err(sql)?;
                        if let Some(op) = op {
                            receipt(&self.db, &op, &info, Some(key.clone()))?;
                            committed.push(pending.clone());
                        }
                    }
                    PendingOperation::NaturalEvents(events) => {
                        let scope = scope_key(&self.db, &pending.scope, false)?;
                        let mut present = 0;
                        for event in events {
                            let id = key(&self.db, "event", event.as_str(), &scope, false)?;
                            let seq: Option<i64> = self
                                .db
                                .query_row("SELECT seq FROM events WHERE event_id=?", [id], |r| {
                                    r.get(0)
                                })
                                .optional()
                                .map_err(sql)?;
                            if let Some(seq) = seq {
                                crate::read::load_event(&self.db, seq, &info)?;
                                present += 1;
                            }
                        }
                        if present == events.len() {
                            committed.push(pending.clone());
                        }
                    }
                }
            }
            Ok(committed)
        })();
        let rollback = self.db.execute_batch("ROLLBACK").map_err(sql);
        self.db
            .progress_handler(0, None::<fn() -> bool>)
            .map_err(sql)?;
        let committed = checked?;
        rollback?;
        connection::set_temp_store(&self.db, path, true)?;
        self.temp_store_memory = true;
        if !matches!(
            lease.files().inspect_metadata(path)?,
            se_types::Read::Present { .. }
        ) {
            return Err(fail(
                StoreErrorCode::Unreadable,
                "protected state-file readback changed during writer reopen",
            ));
        }
        // A fully verified durable receipt resolves its pending outcome.
        // Remaining identities stay named until their callers retry them.
        self.pending.retain(|pending| !committed.contains(pending));
        self.poisoned = false;
        Ok(())
    }
}
fn key_bytes(c: &Connection, actor: &Actor, scope: &[u8]) -> StoreResult<Vec<u8>> {
    key(
        c,
        actor.kind(),
        actor.wire(),
        if actor.kind() == "human" { &[0] } else { scope },
        false,
    )
}
