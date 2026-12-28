use crate::{apply, codec, connection, error::*, identity::*, *};
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
pub(crate) mod checkpoint;
mod first_binding;
pub(crate) mod idempotency;
mod input;
use idempotency::fingerprint;
mod receipt;
mod recovery;
pub(crate) use input::{batch_sizes, natural_kind};
pub(crate) use receipt::receipt;
use receipt::{door, receipt_members, stamp};
use recovery::Uncertain;
pub(crate) struct Engine {
    pub db: Connection,
    pub path: PathBuf,
    /// This connection's configured busy timeout, stamped onto the BUSY
    /// refusals it produces (the store's honest wait, not an ambient guess).
    pub timeout: Duration,
    pub identity: LeaseIdentity,
    pub poisoned: bool,
    pub pending: Vec<Uncertain>,
    pub maintenance: Option<Box<StoreError>>,
    pub backup: Option<BackupContext>,
    pub(crate) checkpoints: checkpoint::Schedule,
    pub(crate) temp_store_memory: bool,
}
#[derive(Default, Clone, Debug)]
pub(crate) struct Phases {
    pub full: bool,
    pub transaction: Duration,
    pub sync: Option<Duration>,
    pub checkpoint: Option<Duration>,
}
type StopAuthority = Option<std::sync::Arc<crate::remote::RemoteStopAuthority>>;
type PreparedBatch = (StoreResult<AtomicBatch>, StopAuthority);
type GroupResult = StoreResult<(Vec<StoreResult<CommitReceipt>>, Phases)>;

impl Engine {
    pub(crate) fn new(
        db: Connection,
        path: PathBuf,
        timeout: Duration,
        identity: LeaseIdentity,
    ) -> Self {
        Self {
            db,
            path,
            timeout,
            identity,
            poisoned: false,
            pending: Vec::new(),
            maintenance: None,
            backup: None,
            checkpoints: Default::default(),
            temp_store_memory: false,
        }
    }
    pub(crate) fn ensure_memory_temp_store(&mut self) {
        if !self.temp_store_memory && connection::set_temp_store(&self.db, &self.path, true).is_ok()
        {
            self.temp_store_memory = true;
        }
    }
    pub(crate) fn group(
        &mut self,
        batches: Vec<(AtomicBatch, StopAuthority)>,
        maintenance: bool,
    ) -> GroupResult {
        if !maintenance {
            self.ensure_memory_temp_store();
        }
        self.commit(batches, maintenance, false)
    }
    fn commit(
        &mut self,
        batches: Vec<(AtomicBatch, StopAuthority)>,
        maintenance: bool,
        coupled: bool,
    ) -> GroupResult {
        let attempted = batches
            .iter()
            .map(|(batch, _)| Uncertain::from_batch(batch))
            .collect::<Vec<_>>();
        let info = connection::info(&self.db)?;
        let batches = batches
            .into_iter()
            .map(|(batch, stop)| {
                let prepared = batch_sizes(&batch)
                    .and_then(|_| crate::staging::prepare(batch, &info, &self.identity));
                (prepared, stop)
            })
            .collect();
        let mut result = self.group_inner(batches, maintenance, coupled);
        if let Err(error) = &mut result {
            stamp_busy_wait(error, self.timeout);
        }
        if let Ok((results, _)) = &mut result {
            for (operation, outcome) in attempted.into_iter().zip(results) {
                if let Err(error) = outcome {
                    stamp_busy_wait(error, self.timeout);
                }
                match outcome {
                    Err(error) if error.code == StoreErrorCode::CommitOutcomeUnknown => {
                        operation.annotate(error);
                        if !self.pending.contains(&operation) {
                            self.pending.push(operation);
                        }
                    }
                    Ok(_) => self.pending.retain(|old| old != &operation),
                    _ => {}
                }
            }
        }
        if result.is_err() {
            self.rollback();
        }
        result
    }
    fn group_inner(
        &mut self,
        batches: Vec<PreparedBatch>,
        maintenance: bool,
        coupled: bool,
    ) -> GroupResult {
        if self.poisoned {
            return Err(fail(
                StoreErrorCode::WriterClosed,
                "writer closed after an indeterminate transaction",
            ));
        }
        if batches.is_empty() {
            return Ok((Vec::new(), Phases::default()));
        }
        let pressure_checkpoint = self.require_wal_capacity()?;
        let full = batches
            .iter()
            .filter_map(|(batch, _)| batch.as_ref().ok())
            .flat_map(|b| &b.events)
            .any(|e| security(&e.body));
        self.db
            .pragma_update(None, "synchronous", if full { "FULL" } else { "NORMAL" })
            .map_err(sql)?;
        let setting: i64 = self
            .db
            .query_row("PRAGMA synchronous", [], |r| crate::sql_value::value(r, 0))
            .map_err(sql)?;
        if setting != if full { 2 } else { 1 } {
            self.poisoned = true;
            return Err(fail(
                StoreErrorCode::PragmaRefused,
                "synchronous readback differs",
            ));
        }
        let started = Instant::now();
        let (recorded, info) = self.open_writer(maintenance)?;
        let mut results = Vec::with_capacity(batches.len());
        if coupled {
            first_binding::check_pair(&self.db, &batches, &info)?;
        }
        for (batch, stop) in batches {
            let batch = match batch {
                Ok(batch) => batch,
                Err(error) if coupled => {
                    self.rollback_confirmed()?;
                    return Err(error);
                }
                Err(error) => {
                    results.push(Err(error));
                    continue;
                }
            };
            if let Some(stop) = stop
                && let Err(error) =
                    crate::remote::validate_stop_write(&self.db, &batch, &info, &stop)
            {
                results.push(Err(error));
                continue;
            }
            let result = self.run_operation(batch, coupled, &info, recorded, full, maintenance)?;
            results.push(result);
        }
        self.finish_group(results, full, started.elapsed(), pressure_checkpoint)
    }
    fn open_writer(&mut self, maintenance: bool) -> StoreResult<(i64, StoreInfo)> {
        self.db.execute_batch("BEGIN IMMEDIATE").map_err(sql)?;
        let (recorded, info) = match (connection::now(), connection::info(&self.db)) {
            (Ok(recorded), Ok(info)) => (recorded, info),
            (Err(e), _) | (_, Err(e)) => {
                self.rollback();
                return Err(e);
            }
        };
        if !maintenance {
            let fence: Option<(u64, Option<String>)> = self
                .db
                .query_row(
                    "SELECT owner_generation,phase FROM runtime_owner WHERE singleton=1",
                    [],
                    |r| {
                        Ok((
                            crate::sql_value::value(r, 0)?,
                            crate::sql_value::value(r, 1)?,
                        ))
                    },
                )
                .optional()
                .map_err(sql)?;
            let valid = match (self.identity.mode, fence) {
                (LeaseMode::Host, Some((g, phase))) => {
                    g == self.identity.generation
                        && !matches!(phase.as_deref(), Some("Prepared" | "Claimed"))
                }
                (LeaseMode::DirectClient, Some((_, phase))) => {
                    !matches!(phase.as_deref(), Some("Prepared" | "Claimed"))
                }
                (LeaseMode::DirectClient, None) => true,
                _ => false,
            };
            if !valid {
                self.rollback();
                return Err(fail(
                    StoreErrorCode::GenerationChanged,
                    "runtime owner generation/fence does not permit ordinary writes",
                ));
            }
        }
        Ok((recorded, info))
    }
    fn run_operation(
        &mut self,
        batch: AtomicBatch,
        coupled: bool,
        info: &StoreInfo,
        recorded: i64,
        full: bool,
        maintenance: bool,
    ) -> StoreResult<StoreResult<CommitReceipt>> {
        if let Err(e) = self.db.execute_batch("SAVEPOINT operation") {
            self.rollback();
            return Err(sql(e));
        }
        let result = if self.pending.len() >= 1024
            && !self.pending.contains(&Uncertain::from_batch(&batch))
        {
            Err(fail(
                StoreErrorCode::Backpressure,
                "resolve outstanding indeterminate operations before admitting more writes",
            ))
        } else {
            self.append(batch, info, recorded, full, maintenance)
        };
        if result
            .as_ref()
            .is_err_and(|e| e.code == StoreErrorCode::DiskFull)
        {
            self.rollback_confirmed()?;
            return Err(context(
                fail(
                    StoreErrorCode::DiskFull,
                    "disk full before COMMIT; the entire group was rolled back",
                ),
                &self.path,
                StoreIoStage::Commit,
            ));
        }
        if result.is_err() {
            if coupled {
                self.rollback_confirmed()?;
                return Err(result
                    .err()
                    .ok_or_else(|| invalid("missing first binding error"))?);
            }
            if let Err(e) = self
                .db
                .execute_batch("ROLLBACK TO operation; RELEASE operation")
            {
                self.poisoned = true;
                self.rollback();
                return Err(sql(e));
            }
        } else if let Err(e) = self.db.execute_batch("RELEASE operation") {
            self.rollback();
            return Err(sql(e));
        }
        Ok(result)
    }
    fn finish_group(
        &mut self,
        mut results: Vec<StoreResult<CommitReceipt>>,
        full: bool,
        transaction: Duration,
        pressure_checkpoint: Option<Duration>,
    ) -> StoreResult<(Vec<StoreResult<CommitReceipt>>, Phases)> {
        let commit = Instant::now();
        if let Err(e) = self.db.execute_batch("COMMIT") {
            let mapped = sql(e);
            let unknown = mapped.code != StoreErrorCode::Busy;
            self.rollback();
            self.poisoned = true;
            let code = if unknown {
                StoreErrorCode::CommitOutcomeUnknown
            } else {
                mapped.code
            };
            for r in &mut results {
                if r.is_ok() {
                    *r = Err(fail(
                        code,
                        format!("COMMIT not acknowledged: {}", mapped.cause),
                    ))
                }
            }
            return Ok((
                results,
                Phases {
                    full,
                    transaction,
                    sync: None,
                    checkpoint: None,
                },
            ));
        }
        let sync = commit.elapsed();
        // Post-commit accounting names the debt (or the hard-pressure
        // recovery) on this group's receipts; the background task owns the
        // idle retry, never the receipt.
        let checkpoint = match (pressure_checkpoint, self.checkpoint_due()) {
            (Some(before), Some(after)) => Some(before + after),
            (before, after) => before.or(after),
        };
        for receipt in results.iter_mut().filter_map(|r| r.as_mut().ok()) {
            receipt.maintenance_pending = self.maintenance.is_some() || self.checkpoint_pending();
            receipt.maintenance_failed = self.maintenance.is_some();
        }
        Ok((
            results,
            Phases {
                full,
                transaction,
                sync: Some(sync),
                checkpoint,
            },
        ))
    }
    fn validate_admission(
        &self,
        batch: &AtomicBatch,
        info: &StoreInfo,
        recorded: i64,
        maintenance: bool,
    ) -> StoreResult<(Option<crate::remote::LaunchAuthority>, Vec<u8>, Vec<u8>)> {
        let importing = crate::import::validate_batch(&self.db, batch)?;
        if batch.request.is_none()
            && !maintenance
            && !importing
            && !batch
                .events
                .iter()
                .all(|event| input::natural_kind(&event.body))
        {
            return Err(invalid(
                "keyless writes are restricted to natural capture and recipient marks",
            ));
        }
        let scope = scope_key(&self.db, &batch.admission.scope, true)?;
        let actor = self.actor_key(&batch.admission.actor, &scope)?;
        for e in &batch.events {
            if e.header.scope != batch.admission.scope
                || !importing && e.header.actor != batch.admission.actor
                || !importing && e.header.session != batch.admission.session
                || e.header.origin != info.id
            {
                return Err(fail(
                    StoreErrorCode::ScopeMismatch,
                    "event scope/actor/session/origin differs from admitted batch",
                ));
            }
        }
        let remote_launch = crate::remote::validate_batch(&self.db, batch, info, recorded)?;
        Ok((remote_launch, scope, actor))
    }
    fn validate_post_admission(
        &self,
        batch: &mut AtomicBatch,
        info: &StoreInfo,
        recorded: i64,
    ) -> StoreResult<()> {
        crate::remote::validate_new_batch(&self.db, batch, recorded)?;
        if batch.expected_incarnation != info.incarnation
            || batch.admission.generation != self.identity.generation
        {
            return Err(fail(
                StoreErrorCode::GenerationChanged,
                "batch incarnation/generation differs",
            ));
        }
        crate::mail::validate_offer_batch(batch)?;
        crate::assignment_batch::validate_batch(batch)?;
        crate::import::validate_checkpoint(batch)?;
        apply::capture::canonicalize(&self.db, batch)?;
        Ok(())
    }
    fn describe_batch(&self, batch: &AtomicBatch, maintenance: bool) -> StoreResult<Vec<String>> {
        let mut descriptors = Vec::new();
        for e in &batch.events {
            let d = descriptor(&e.body, |t| match t {
                InputText::Inline(s) => Ok(text_fingerprint(s)),
                InputText::Staged(_) => {
                    Err(invalid("staged payload was not prepared before BEGIN"))
                }
            })?;
            descriptors.push(d);
            if input::maintenance_only(&e.body) && !maintenance {
                return Err(fail(
                    StoreErrorCode::InvalidTransition,
                    "runtime and erasure facts require exclusive drained maintenance",
                ));
            }
        }
        Ok(descriptors)
    }
    fn actor_key(&self, actor: &Actor, scope: &[u8]) -> StoreResult<Vec<u8>> {
        crate::apply::actor_key(&self.db, actor, scope, true)
    }
    fn optional_key(
        &self,
        kind: &str,
        value: Option<&str>,
        scope: &[u8],
        resolve: bool,
    ) -> StoreResult<Option<Vec<u8>>> {
        value
            .map(|v| key(&self.db, kind, v, scope, resolve))
            .transpose()
    }
    fn open_operation(
        &self,
        batch: &AtomicBatch,
        scope: &[u8],
        actor: &[u8],
        info: &StoreInfo,
        full: bool,
    ) -> StoreResult<Vec<u8>> {
        let mut op_hash = Sha256::new();
        op_hash.update(scope);
        op_hash.update(actor);
        op_hash.update(batch.events[0].header.event.as_str());
        if let Some(k) = &batch.request {
            op_hash.update(k.key.as_str())
        }
        let op = op_hash.finalize()[..16].to_vec();
        let writer = WriterMode::from_lease(&self.identity);
        let (mode, generation) = stamp(&writer);
        let intent_fingerprint = batch
            .request
            .as_ref()
            .map(|request| {
                fingerprint(scope, actor, batch.admission.actor.kind(), &request.intent)
                    .map(|value| value.to_vec())
            })
            .transpose()?;
        self.db.execute(
            "INSERT INTO operations(operation_id,scope_key,actor_id,request_key,
             fingerprint_codec,fingerprint,recorded_incarnation,writer_mode,host_generation,durability)
             VALUES(?,?,?,?,?,?,?,?,?,?)",
            crate::sql_value::sql_params![
                op, scope, actor, batch.request.as_ref().map(|r| r.key.as_str()),
                batch.request.as_ref().map(|r| r.intent.codec_version).unwrap_or(1),
                intent_fingerprint, info.incarnation, mode, generation,
                if full { "full" } else { "normal" }
            ],
        ).map_err(sql)?;
        Ok(op)
    }
    fn insert_new_event(
        &self,
        e: NewEvent,
        op: &[u8],
        full: bool,
        recorded: i64,
        authority: &apply::ApplyAuthority<'_>,
    ) -> StoreResult<i64> {
        let scope = scope_key(&self.db, &e.header.scope, true)?;
        let info = authority.info;
        let revision = apply::revision_for(&self.db, &e, info)?;
        let (kind, facts) = codec::metadata(&e.body)?;
        let event = key(&self.db, "event", e.header.event.as_str(), &scope, true)?;
        let p = match &e.header.scope {
            Scope::Registry => None,
            Scope::Project(_) => Some(connection::project_id(&self.db, &e.header.scope, true)?),
        };
        let session = self.optional_key(
            "session",
            e.header.session.as_ref().map(|v| v.as_str()),
            &scope,
            true,
        )?;
        let cause = self.optional_key(
            "event",
            e.header.cause.as_ref().map(|v| v.as_str()),
            &scope,
            false,
        )?;
        let supersedes = self.optional_key(
            "event",
            e.header.supersedes.as_ref().map(|v| v.as_str()),
            &scope,
            false,
        )?;
        let event_actor = self.actor_key(&e.header.actor, &scope)?;
        // Profiles with explicit harnesses or provider overrides, and
        // handshake-activated credentials without a first request, refuse
        // older readers instead of failing mid-decode or losing settings.
        let schema_version = match &e.body {
            EventBody::ProfileSaved { profile, .. } if profile.external => 4,
            EventBody::ProfileSaved { profile, .. } if !profile.provider_settings.is_empty() => 3,
            EventBody::ProfileSaved { profile, .. } if profile.harness.is_some() => 2,
            EventBody::CredentialActivated {
                first_request: None,
                ..
            } => 2,
            _ => 1,
        };
        let writer = WriterMode::from_lease(&self.identity);
        let (mode, generation) = stamp(&writer);
        self.db.execute(
                "INSERT INTO events(event_id,project_id,actor_id,session_id,origin_id,door,kind,
                 schema_version,recorded_incarnation,entity_revision,writer_mode,host_generation,
                 durability,operation_id,occurred_at_us,recorded_at_us,cause_event_id,supersedes_event_id)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                crate::sql_value::sql_params![
                    event, p, event_actor, session,
                    canonical(info.id.as_str()).ok_or_else(|| invalid("canonical StoreId required"))?,
                    door(e.header.door), kind, schema_version, info.incarnation, revision, mode, generation,
                    if full { "full" } else { "normal" }, op,
                    e.header.occurred_at_us, recorded, cause, supersedes
                ],
            ).map_err(sql)?;
        let seq = self.db.last_insert_rowid();
        apply::apply(&self.db, &e.header, e.body, seq, revision, facts, authority)?;
        Ok(seq)
    }
    fn append(
        &self,
        mut batch: AtomicBatch,
        info: &StoreInfo,
        recorded: i64,
        full: bool,
        maintenance: bool,
    ) -> StoreResult<CommitReceipt> {
        let (limit, _) = input::batch_limits(&batch);
        if batch.events.is_empty() || batch.events.len() > limit {
            return Err(invalid(format!("atomic batch needs 1..{limit} events")));
        }
        let (remote_launch, scope, actor) =
            self.validate_admission(&batch, info, recorded, maintenance)?;
        if let Some(retained) = idempotency::lookup(&self.db, &batch, info)? {
            return Ok(retained);
        }
        self.validate_post_admission(&mut batch, info, recorded)?;
        let local_creation = crate::delegation::validate(&self.db, &batch, info, recorded)?;
        let transition_floors: Vec<se_types::EventId> = batch
            .events
            .iter()
            .filter_map(|event| match &event.body {
                EventBody::AssignmentTransitioned { floor_event, .. } => Some(floor_event.clone()),
                _ => None,
            })
            .collect();
        let authority = apply::ApplyAuthority {
            info,
            lease: &self.identity,
            remote_launch: remote_launch.as_ref(),
            local_creation,
            transition_floors: &transition_floors,
        };
        let descriptors = self.describe_batch(&batch, maintenance)?;
        if batch.request.is_none() {
            let prior = batch
                .events
                .iter()
                .map(|e| apply::natural(&self.db, e, info))
                .collect::<StoreResult<Vec<_>>>()?;
            if prior.iter().all(Option::is_some) {
                let mut seqs = Vec::new();
                for ((e, description), seq) in batch.events.iter().zip(&descriptors).zip(prior) {
                    let seq = seq.ok_or_else(|| invalid("natural membership disappeared"))?;
                    self.compare_natural(e, description, seq, info)?;
                    seqs.push(seq);
                }
                let mut retained = receipt_members(&self.db, &seqs, info, None)?;
                retained.state = CommitState::NaturalKeyReplay;
                return Ok(retained);
            }
        }
        apply::capture::validate_batch(&self.db, &batch)?;
        let op = self.open_operation(&batch, &scope, &actor, info, full)?;
        let mut session_agents: Vec<(Scope, se_types::AgentId)> = Vec::new();
        for (ordinal, (e, description)) in batch.events.into_iter().zip(descriptors).enumerate() {
            if e.header.door != Door::Import
                && let EventBody::SessionPrepared { agent, .. } = &e.body
            {
                let pair = (e.header.scope.clone(), agent.clone());
                if !session_agents.contains(&pair) {
                    session_agents.push(pair);
                }
            }
            let prior = apply::natural(&self.db, &e, info)?;
            let seq = if let Some(seq) = prior {
                self.compare_natural(&e, &description, seq, info)?;
                seq
            } else {
                self.insert_new_event(e, &op, full, recorded, &authority)?
            };
            self.db.execute("INSERT INTO operation_events(operation_id,ordinal,event_seq,newly_appended) VALUES(?,?,?,?)",crate::sql_value::sql_params![op,ordinal,seq,prior.is_none()]).map_err(sql)?;
        }
        apply::session::verify_exclusivity(&self.db, &session_agents, recorded)?;
        receipt(&self.db, &op, info, batch.request.map(|r| r.key))
    }
    fn rollback(&mut self) {
        if !self.db.is_autocommit() && self.db.execute_batch("ROLLBACK").is_err() {
            self.poisoned = true
        }
    }
    fn compare_natural(
        &self,
        event: &NewEvent,
        description: &str,
        seq: i64,
        info: &StoreInfo,
    ) -> StoreResult<()> {
        let old = crate::read::load_event(&self.db, seq, info)?;
        let retained = descriptor(&old.body, |text| match text {
            StoredText::Present(value) => Ok(text_fingerprint(value)),
            StoredText::Erased { .. } => {
                Err(fail(StoreErrorCode::ContentErased, "event content erased"))
            }
        })?;
        if (description != retained && !codec::capture::native::resumed(event, &old))
            || event.header.actor != old.header.actor
            || event.header.scope != old.header.scope
        {
            return Err(fail(
                StoreErrorCode::NaturalKeyConflict,
                "natural identity differs from its retained fact",
            ));
        }
        Ok(())
    }
}
fn security<T>(b: &EventBody<T>) -> bool {
    use EventBody::*;
    matches!(
        b,
        ChannelRecorded { .. }
            | RemoteSecurity { .. }
            | RemoteLaunchAttributed { .. }
            | RemoteDelegateAttributed { .. }
            | RemoteMailboxRecorded { .. }
            | CredentialIssued { .. }
            | CredentialActivated { .. }
            | CredentialRevoked { .. }
            | CredentialRotated { .. }
            | DecisionRatified { .. }
            | DecisionRejected { .. }
            | DecisionRetracted { .. }
            | DecisionSuperseded { .. }
            | SessionActivated { .. }
            | SessionEnded { .. }
            | SessionRevoked { .. }
            | ProcessTransition {
                from: ProcessState::Lost,
                ..
            }
            | RuntimeOwnerEstablished { .. }
            | RuntimeHandoverRecorded { .. }
            | ProjectCaptainChanged { .. }
            | CoordinationHomeCreated { .. }
            | ChiefDesignated { .. }
            | ProjectAttached { .. }
            | ProjectAttachmentRevoked { .. }
            | CaptainMessageRouted { .. }
            | ChiefDirectiveRouted { .. }
            | AssignmentOpened { .. }
            | AssignmentTransitioned { .. }
            | ProjectRegistered { .. }
            | ProjectUpdated { .. }
            | ProjectMoved { .. }
            | ProjectRemoved { .. }
            | PrincipalRegistered { .. }
            | AgentMoved { .. }
            | GrantRecorded { .. }
            | ProfileSaved { .. }
            | ErasureRequested { .. }
            | TurnErased { .. }
            | MessageErased { .. }
            | ErasureCompleted { .. }
            | RecoveryRecorded { .. }
    )
}
pub(crate) use crate::codec::facts::descriptor;
fn text_fingerprint(text: &str) -> serde_json::Value {
    serde_json::json!({"bytes":text.len(),"sha256":se_types::hex_lower(&Sha256::digest(text.as_bytes()))})
}
