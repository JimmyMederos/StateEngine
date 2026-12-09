//! Forgetting: a read-only plan, then erasure on the host writer. Erasure
//! removes the bodies and their content digests, rewrites the database and
//! its write-ahead log, and replaces every backup generation taken before it.
//! Copies outside the store's custody are named, never treated as erased.
pub(crate) mod apply;
pub(crate) mod permit;
mod residuals;
mod resume;
use crate::{connection, error::*, open::SqliteHost, *};
use residuals::{atlas, inventory, recipient_transcripts, residual, same_inventory};
use resume::{committed_generations, open_manifest, pinned_generations, replanned};
use rusqlite::{Connection, OptionalExtension};
use se_types::{EventId, HumanId};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const MAX_TARGETS: usize = 60;
/// The most copies one erasure manifest names; the plan refuses past it.
pub(crate) const MAX_RESIDUALS: usize = 64;
/// A forgettable body, as the plan observed it.
struct Body {
    target: EraseTarget,
    bytes: u64,
    turn: bool,
}
struct Observed {
    scope: Scope,
    bodies: Vec<Body>,
    residuals: Vec<ResidualCopy>,
}
fn event_key(c: &Connection, event: &EventId) -> StoreResult<Vec<u8>> {
    if let Some(bytes) = crate::identity::canonical(event.as_str()) {
        return Ok(bytes);
    }
    let keys: Vec<Vec<u8>> = c
        .prepare("SELECT storage_key FROM identities WHERE kind='event' AND wire_id=? LIMIT 2")
        .map_err(sql)?
        .query_map([event.as_str()], |r| crate::sql_value::value(r, 0))
        .map_err(sql)?
        .collect::<Result<_, _>>()
        .map_err(sql)?;
    match keys.as_slice() {
        [key] => Ok(key.clone()),
        [] => Err(fail(
            StoreErrorCode::ReferenceMissing,
            format!("event {} is absent", event.as_str()),
        )),
        _ => Err(fail(
            StoreErrorCode::ScopeMismatch,
            format!("event {} is ambiguous across projects", event.as_str()),
        )),
    }
}
fn observe_one(
    c: &Connection,
    target: &EraseTarget,
    home: &std::path::Path,
) -> StoreResult<(Vec<u8>, Body, Vec<ResidualCopy>)> {
    let row: Option<(i64, String, u64, Option<Vec<u8>>)> = c
        .query_row(
            "SELECT seq,kind,entity_revision,project_id FROM events WHERE event_id=?",
            [event_key(c, &target.event)?],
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
    let Some((seq, kind, revision, project)) = row else {
        return Err(fail(
            StoreErrorCode::ReferenceMissing,
            format!("event {} is absent", target.event.as_str()),
        ));
    };
    let project = project.ok_or_else(|| {
        fail(
            StoreErrorCode::InvalidTransition,
            "only project messages and captured or published turns can be forgotten",
        )
    })?;
    if revision != target.expected.value.get() {
        return Err(fail(
            StoreErrorCode::RevisionConflict,
            format!(
                "event {} is at revision {revision}, not the planned one",
                target.event.as_str()
            ),
        ));
    }
    let erased: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM erased_fields WHERE event_seq=?)",
            [seq],
            |r| crate::sql_value::value(r, 0),
        )
        .map_err(sql)?;
    if erased {
        let mut error = fail(
            StoreErrorCode::ContentErased,
            format!("event {} was already forgotten", target.event.as_str()),
        );
        error.remedy.text =
            "Nothing is left to erase for this event; leave it out of the request.".into();
        return Err(error);
    }
    let (turn, sql_text) = body_query(&kind, &target.event)?;
    let (bytes, source): (u64, Option<Vec<u8>>) = c
        .query_row(sql_text, [seq], |r| {
            Ok((crate::sql_value::value(r, 0)?, r.get(1)?))
        })
        .optional()
        .map_err(sql)?
        .ok_or_else(|| {
            fail(
                StoreErrorCode::ContentErased,
                format!("event {} has no stored body", target.event.as_str()),
            )
        })?;
    let body = Body {
        target: target.clone(),
        bytes,
        turn,
    };
    let mut residuals: Vec<ResidualCopy> = residual(source, turn, home)?.into_iter().collect();
    if !turn {
        residuals.extend(recipient_transcripts(c, seq, &kind)?);
    }
    if kind == "session.turn_published" {
        residuals.push(atlas(home)?);
    }
    Ok((project, body, residuals))
}
/// Which forgettable body an event kind stores, and the query that sizes it.
fn body_query(kind: &str, event: &EventId) -> StoreResult<(bool, &'static str)> {
    Ok(match kind {
        "session.turn" => (
            true,
            "SELECT length(p.content),s.value FROM turn_data d JOIN payloads p ON p.payload_id=d.text_payload LEFT JOIN symbols s ON s.id=d.source_path WHERE d.event_seq=?",
        ),
        // Every published prose field lives in the one body payload.
        "session.turn_published" => (
            true,
            "SELECT length(p.content),NULL FROM published_turns d JOIN payloads p ON p.payload_id=d.body_payload WHERE d.event_seq=?",
        ),
        "message.sent" => (
            false,
            "SELECT length(p.content),NULL FROM message_data d JOIN payloads p ON p.payload_id=d.body_payload WHERE d.event_seq=?",
        ),
        // Shared work mail keeps one body payload per event and no message_data row.
        "message.work_sent" => (
            false,
            "SELECT length(p.content),NULL FROM payloads p WHERE p.event_seq=? AND p.field='body'",
        ),
        _ => {
            return Err(fail(
                StoreErrorCode::InvalidTransition,
                format!(
                    "event {} is a {kind}; only message bodies and captured or published turns can be forgotten",
                    event.as_str()
                ),
            ));
        }
    })
}
fn observe(
    c: &Connection,
    targets: &[EraseTarget],
    home: &std::path::Path,
) -> StoreResult<Observed> {
    if targets.is_empty() || targets.len() > MAX_TARGETS {
        return Err(invalid("forget needs 1..60 events"));
    }
    let mut project = None;
    let mut bodies = Vec::new();
    let mut residuals: Vec<ResidualCopy> = Vec::new();
    for target in targets {
        if bodies.iter().any(|b: &Body| b.target.event == target.event) {
            return Err(invalid(format!(
                "event {} is named twice",
                target.event.as_str()
            )));
        }
        let (p, body, found) = observe_one(c, target, home)?;
        if project.as_ref().is_some_and(|known| known != &p) {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "one forget request covers one project's events",
            ));
        }
        project = Some(p);
        bodies.push(body);
        for r in found {
            if !residuals
                .iter()
                .any(|known| known.location == r.location && known.custodian == r.custodian)
            {
                residuals.push(r);
            }
        }
    }
    let project = project.ok_or_else(|| invalid("forget needs at least one event"))?;
    Ok(Observed {
        scope: Scope::Project(crate::identity::project_from_key(c, &project)?),
        bodies,
        residuals,
    })
}
/// A read-only connection bound to this store, for planning.
fn planning_reader(options: &StoreOptions) -> StoreResult<(crate::open::SqliteReader, Connection)> {
    let slots = std::num::NonZeroU32::new(2).ok_or_else(|| invalid("reader capacity"))?;
    let mut reader =
        crate::open::SqliteReader::with_slots(options, crate::read_slots::ReadSlots::new(slots)?)?;
    reader.bind_identity()?;
    let c = reader.connect()?;
    Ok((reader, c))
}
/// How long one backup step may take: a call bound plus the time a copy, a
/// validation or a digest of a store this size needs.
fn backup_bound(options: &StoreOptions) -> Duration {
    let size = crate::backup_allowance::backup_allowance(&options.state_directory);
    options.busy_timeout.max(BACKUP_WAIT).saturating_add(size)
}
fn deadline(timeout: Duration) -> StoreResult<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| invalid("erasure deadline overflow"))
}
pub(crate) fn plan(
    options: &StoreOptions,
    targets: Vec<EraseTarget>,
    lease: &dyn RuntimeLease,
) -> StoreResult<ErasurePlan> {
    let (reader, c) = planning_reader(options)?;
    let info = connection::info_at(&c, &reader.path)?;
    crate::open::validate_lease(&info, lease, LeaseMode::Host)?;
    let se_types::Read::Present { value: database } =
        lease.files().inspect_metadata(&reader.path)?
    else {
        return Err(fail(
            StoreErrorCode::Unreadable,
            "state database size is not readable",
        ));
    };
    // Rebuilding the database and each replaced backup each needs a full copy,
    // for a resumed erasure as much as a fresh one.
    let required =
        |generations: &[RecordId]| database.len().saturating_mul(1 + generations.len() as u64);
    // A committed erasure is planned from its own record before any live inventory.
    if let Some((resumed, pinned)) = replanned(&c, &targets)? {
        let owned_generations =
            committed_generations(&c, &resumed.id, pinned, lease, options, &info)?;
        return Ok(ErasurePlan {
            required_bytes: required(&owned_generations),
            owned_generations,
            ..resumed
        });
    }
    let owned_generations = generations(lease, options, &info)?;
    let required_bytes = required(&owned_generations);
    let observed = observe(&c, &targets, &options.state_directory)?;
    let mut random = [0u8; 10];
    random.copy_from_slice(&se_proc::random_secret().map_err(invalid)?.expose()[..10]);
    let now = u64::try_from(connection::now()? / 1000).map_err(invalid)?;
    Ok(ErasurePlan {
        id: RecordId::from_parts(now, random).map_err(invalid)?,
        targets: observed.bodies.into_iter().map(|b| b.target).collect(),
        required_bytes,
        owned_generations,
        residuals: inventory(lease.files(), &options.state_directory, observed.residuals)?,
    })
}
/// Names the committed revision of each event, for a caller that holds only IDs.
pub(crate) fn plan_events(
    options: &StoreOptions,
    events: Vec<EventId>,
    lease: &dyn RuntimeLease,
) -> StoreResult<ErasurePlan> {
    let (_reader, c) = planning_reader(options)?;
    let mut targets = Vec::with_capacity(events.len());
    for event in events {
        let revision: Option<u64> = c
            .query_row(
                "SELECT entity_revision FROM events WHERE event_id=?",
                [event_key(&c, &event)?],
                |r| crate::sql_value::value(r, 0),
            )
            .optional()
            .map_err(sql)?;
        let revision = revision.ok_or_else(|| {
            fail(
                StoreErrorCode::ReferenceMissing,
                format!("event {} is absent", event.as_str()),
            )
        })?;
        targets.push(EraseTarget {
            event,
            expected: Revision {
                value: std::num::NonZeroU64::new(revision)
                    .ok_or_else(|| invalid("event revision is zero"))?,
            },
        });
    }
    drop(c);
    plan(options, targets, lease)
}
fn derived_event(erasure: &RecordId, part: &str, at_us: i64) -> StoreResult<EventId> {
    let digest = Sha256::new()
        .chain_update(erasure.as_bytes())
        .chain_update([0])
        .chain_update(part)
        .finalize();
    let mut random = [0u8; 10];
    random.copy_from_slice(&digest[..10]);
    EventId::from_parts(u64::try_from(at_us / 1000).map_err(invalid)?, random).map_err(invalid)
}
/// The request each erasure commit records: its key is derived from the
/// erasure and the step, and its intent digests the step's manifest, so a
/// retried commit replays its retained receipt instead of committing twice.
fn step_request(erasure: &RecordId, step: &str, manifest: &[u8]) -> StoreResult<RequestIdentity> {
    let id = uuid::Uuid::from_bytes(*erasure.as_bytes());
    Ok(RequestIdentity {
        key: se_types::IdempotencyKey::new(format!("erasure-{id}-{step}")).map_err(invalid)?,
        intent: IntentDigest {
            operation: "store.erasure",
            codec_version: 1,
            sha256: Sha256::new()
                .chain_update(step)
                .chain_update([0])
                .chain_update(manifest)
                .finalize()
                .into(),
        },
    })
}
fn batch(
    host: &SqliteHost,
    info: &StoreInfo,
    scope: &Scope,
    owner: &HumanId,
    bodies: Vec<(EventId, EventBody<InputText>)>,
    request: RequestIdentity,
) -> StoreResult<AtomicBatch> {
    let at = connection::now()?;
    let actor = Actor::Human(owner.clone());
    Ok(AtomicBatch {
        expected_incarnation: info.incarnation,
        admission: Admission {
            scope: scope.clone(),
            actor: actor.clone(),
            session: None,
            generation: host.engine.identity.generation,
        },
        request: Some(request),
        events: bodies
            .into_iter()
            .map(|(event, body)| NewEvent {
                header: EventHeader {
                    event,
                    scope: scope.clone(),
                    actor: actor.clone(),
                    session: None,
                    origin: info.id.clone(),
                    door: Door::Cli,
                    occurred_at_us: at,
                    cause: None,
                    supersedes: None,
                },
                body,
            })
            .collect(),
        import_checkpoint: None,
        delegated: None,
    })
}
fn commit(host: &mut SqliteHost, batch: AtomicBatch) -> StoreResult<CommitReceipt> {
    let (mut results, _) = host.engine.group(vec![(batch, None)], true)?;
    results
        .pop()
        .ok_or_else(|| invalid("erasure commit returned no receipt"))?
}
/// Whether the erasure's request committed, and its completion event once it
/// completed. Completion events are derived, so their IDs are canonical.
fn recorded(host: &SqliteHost, erasure: &RecordId) -> StoreResult<Option<Option<EventId>>> {
    let db = &host.engine.db;
    let row: Option<Option<Vec<u8>>> = db
        .query_row(
            "SELECT e.event_id FROM erasures x LEFT JOIN events e ON e.seq=x.completed_seq WHERE x.erasure_id=?",
            [erasure.as_bytes().to_vec()],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    let event = |id: Vec<u8>| -> StoreResult<EventId> {
        let wire = crate::identity::wire(db, "event", &id, &[0])?;
        wire.parse().map_err(invalid)
    };
    row.map(|id| id.map(event).transpose()).transpose()
}
/// Rewrites the database without free pages, then empties the write-ahead log.
/// The rewrite copies only live rows, with the erased bodies already gone, and
/// its temporary copy is as large as the store, so it goes to a file, not memory.
fn rewrite(host: &mut SqliteHost, lease: &dyn RuntimeLease) -> StoreResult<()> {
    let (db, path) = (&host.engine.db, &host.reader.path);
    connection::set_temp_store(db, path, false)?;
    host.engine.temp_store_memory = false;
    let vacuumed = db.execute_batch("VACUUM");
    let restored = connection::set_temp_store(db, path, true);
    host.engine.temp_store_memory = restored.is_ok();
    vacuumed.map_err(|error| {
        let mut error = sql(error);
        error.code = StoreErrorCode::ErasurePhysicalGuaranteeUnavailable;
        error
    })?;
    restored?;
    // The rewrite went through the log, so emptying it copies the whole store
    // back: allow the busy timeout plus the time a copy of this size needs.
    let size = crate::backup_allowance::backup_allowance(&host.reader.options()?.state_directory);
    let wait = host.engine.timeout.saturating_add(size);
    let until = deadline(wait)?;
    let mut pause = Duration::from_millis(20);
    loop {
        let report = host.checkpoint(CheckpointMode::Truncate, lease)?;
        if !report.busy && report.checkpointed_frames >= report.wal_frames {
            return Ok(());
        }
        let now = Instant::now();
        if now >= until {
            return Err(fail(
                StoreErrorCode::Busy,
                format!(
                    "a reader kept the write-ahead log from emptying for {} ms after the database rewrite; the erased bodies are gone from the live tables, and running the same forget again finishes emptying the write-ahead log",
                    wait.as_millis()
                ),
            ));
        }
        std::thread::sleep(pause.min(until - now));
        pause = pause.saturating_mul(2).min(Duration::from_millis(500));
    }
}
/// Commits the request and every body removal as one transaction, with freed
/// pages zeroed as they are released.
fn request(
    host: &mut SqliteHost,
    info: &StoreInfo,
    plan: &ErasurePlan,
    owner: &HumanId,
    observed: Observed,
    generations: &[RecordId],
) -> StoreResult<()> {
    let mut events = vec![(
        derived_event(&plan.id, "requested", connection::now()?)?,
        EventBody::ErasureRequested {
            erasure: plan.id,
            targets: plan.targets.clone(),
            residuals: plan.residuals.clone(),
            generations: Some(generations.to_vec()),
        },
    )];
    for body in observed.bodies {
        let (target, erasure, original_bytes, by) =
            (body.target.event, plan.id, body.bytes, owner.clone());
        let event = derived_event(&plan.id, target.as_str(), connection::now()?)?;
        let erased = if body.turn {
            EventBody::TurnErased {
                target,
                erasure,
                original_bytes,
                by,
            }
        } else {
            EventBody::MessageErased {
                target,
                erasure,
                original_bytes,
                by,
            }
        };
        events.push((event, erased));
    }
    let manifest = apply::manifest(&plan.id, &plan.targets, &plan.residuals, Some(generations));
    let request = step_request(&plan.id, "requested", manifest.as_bytes())?;
    let batch = batch(host, info, &observed.scope, owner, events, request)?;
    host.engine
        .db
        .execute_batch("PRAGMA secure_delete=ON")
        .map_err(sql)?;
    let committed = commit(host, batch);
    let restored = host
        .engine
        .db
        .execute_batch("PRAGMA secure_delete=OFF")
        .map_err(sql);
    // The commit's own failure is the one to report; restoring the pragma comes second.
    committed?;
    restored
}
/// How long erasure waits for one backup copy to finish.
const BACKUP_WAIT: Duration = Duration::from_secs(60);
/// Each new backup retires the oldest of at most two, so two fresh copies, each
/// taken under the erasure's own fence, replace every generation taken before
/// the erasure. `retired` counts the pinned generations witnessed gone, removed
/// by these backups or absent on disk, as each is confirmed, so a later failure
/// keeps the count so far.
fn replace_backups(
    host: &SqliteHost,
    cleanup: &Cleanup<'_>,
    retired: &mut usize,
) -> StoreResult<()> {
    let (lease, options, owned, fence) =
        (cleanup.lease, cleanup.options, cleanup.owned, cleanup.fence);
    let mut witnessed: Vec<RecordId> = Vec::new();
    let mut witness = |removed: &[RecordId], retired: &mut usize| -> StoreResult<()> {
        for id in owned {
            if !witnessed.contains(id)
                && (removed.contains(id)
                    || crate::backup::generation_absent(
                        lease.files(),
                        &options.state_directory,
                        *id,
                    )?)
            {
                witnessed.push(*id);
                *retired = witnessed.len();
            }
        }
        Ok(())
    };
    // Any copy outside the index, set aside or left by a failed publication,
    // may still hold the erased bodies; this approved erasure removes them all,
    // before the backups below and after each one sets another aside.
    let (files, home) = (lease.files(), &options.state_directory);
    let sweep = || {
        let bound = deadline(backup_bound(options))?;
        crate::backup::remove_unindexed(files, home, &cleanup.info.id, bound)
    };
    sweep()?;
    witness(&[], retired)?;
    for _ in 0..2 {
        if *retired == owned.len() {
            break;
        }
        let (context, bound) = (host.context.clone(), backup_bound(options));
        let report = crate::backup::run(options, lease, context, bound, Some(fence))?;
        sweep()?;
        witness(&report.removed, retired)?;
    }
    Ok(())
}
pub(crate) fn erase(
    host: &mut SqliteHost,
    plan: ErasurePlan,
    approval: ErasureApproval,
    lease: &dyn RuntimeLease,
) -> StoreResult<ErasureReport> {
    host.engine
        .reopen(&host.reader.path, host.reader.timeout, lease)?;
    // While bodies are removed, temporary tables and indices stay in memory, read
    // back as such, so no page holding an erased body spills to a file.
    connection::set_temp_store(&host.engine.db, &host.reader.path, true)?;
    host.engine.temp_store_memory = true;
    let info = connection::info(&host.engine.db)?;
    crate::open::validate_lease(&info, lease, LeaseMode::Host)?;
    if approval.erasure != plan.id || approval.expected_incarnation != info.incarnation {
        return Err(fail(
            StoreErrorCode::GenerationChanged,
            "the approval names another erasure or store incarnation",
        ));
    }
    if !plan.residuals.is_empty() && !approval.accept_named_residuals {
        return Err(fail(
            StoreErrorCode::ErasureExternalCopies,
            "copies outside StateEngine's custody remain; review them and confirm to forget anyway",
        ));
    }
    let options = host.reader.options()?;
    let recorded = recorded(host, &plan.id)?;
    let mut report = ErasureReport {
        erasure: plan.id,
        completed_event: None,
        cleanup_complete: false,
        incarnation: info.incarnation,
        erased_fields: plan.targets.clone(),
        residuals: plan.residuals.clone(),
        backups_replaced: 0,
        cleanup_failure: None,
    };
    // A replayed request reports its completed erasure again; nothing runs twice.
    if let Some(Some(event)) = recorded {
        report.cleanup_complete = true;
        report.completed_event = Some(event);
        report.backups_replaced = plan.owned_generations.len();
        return Ok(report);
    }
    // No other backup copies or publishes while this is held: one already running
    // finishes first, and none starts until the rewrite and the replacement copies,
    // which borrow it, are done. The final residual check and the generations to
    // replace are both read under it, before anything commits. A committed erasure
    // that cannot take it yet still reports its bodies as gone.
    let committed = recorded.is_some();
    let fence = match deadline(backup_bound(&options)).and_then(|until| host.context.fence(until)) {
        Ok(fence) => fence,
        Err(error) if committed => {
            report.cleanup_failure = Some(error.cause);
            return Ok(report);
        }
        // Nothing has committed yet, so a fresh request refuses with the bodies intact.
        Err(mut error) => {
            error.cause = format!("{}; nothing was forgotten", error.cause);
            return Err(error);
        }
    };
    let owned = if !committed {
        let observed = observe(&host.engine.db, &plan.targets, &options.state_directory)?;
        let residuals = inventory(
            lease.files(),
            &options.state_directory,
            observed.residuals.clone(),
        )?;
        if !same_inventory(&residuals, &plan.residuals) {
            return Err(fail(
                StoreErrorCode::ErasurePlanChanged,
                "copies outside StateEngine's custody changed after planning; nothing was erased",
            ));
        }
        let owned = generations(lease, &options, &info)?;
        request(host, &info, &plan, &approval.owner, observed, &owned)?;
        Ok(owned)
    } else {
        // An interrupted erasure resumes its physical cleanup against the generations
        // its request pinned; nothing is re-planned.
        resumed_generations(host, lease, &options, &info, &plan.id)
    };
    // The bodies are gone from here on: a later failure leaves cleanup incomplete and
    // says why, rather than reading as if nothing happened.
    let outcome = owned.and_then(|owned| {
        Cleanup {
            lease,
            options: &options,
            info: &info,
            plan: &plan,
            approval: &approval,
            owned: &owned,
            fence: &fence,
        }
        .run(host, &mut report)
    });
    drop(fence);
    if let Err(error) = outcome {
        report.cleanup_complete = false;
        report.completed_event = None;
        report.cleanup_failure = Some(error.cause);
    }
    Ok(report)
}
/// The backup generations taken before now, which this erasure must replace.
fn generations(
    lease: &dyn RuntimeLease,
    options: &StoreOptions,
    info: &StoreInfo,
) -> StoreResult<Vec<RecordId>> {
    crate::backup::generation_ids(lease.files(), &options.state_directory, &info.id)
}
/// The generations a committed request replaces, read under the backup fence.
fn resumed_generations(
    host: &SqliteHost,
    lease: &dyn RuntimeLease,
    options: &StoreOptions,
    info: &StoreInfo,
    erasure: &RecordId,
) -> StoreResult<Vec<RecordId>> {
    let (_, manifest) = open_manifest(&host.engine.db, erasure.as_bytes())?
        .ok_or_else(|| invalid("the unfinished erasure has no manifest"))?;
    let pinned = pinned_generations(&manifest)?;
    committed_generations(&host.engine.db, erasure, pinned, lease, options, info)
}
/// Physical cleanup after the request committed: rewrite, replace the pinned backups,
/// then record completion.
struct Cleanup<'a> {
    lease: &'a dyn RuntimeLease,
    options: &'a StoreOptions,
    info: &'a StoreInfo,
    plan: &'a ErasurePlan,
    approval: &'a ErasureApproval,
    owned: &'a [RecordId],
    fence: &'a crate::backup_context::Fence,
}
impl Cleanup<'_> {
    fn run(&self, host: &mut SqliteHost, report: &mut ErasureReport) -> StoreResult<()> {
        let Self {
            lease,
            info,
            plan,
            approval,
            owned,
            ..
        } = *self;
        apply::scrub_erased_replays(&host.engine.db)?;
        rewrite(host, lease)?;
        let replaced = &mut report.backups_replaced;
        replace_backups(host, self, replaced)?;
        if report.backups_replaced != owned.len() {
            return Err(fail(
                StoreErrorCode::BackupFailed,
                format!(
                    "{} of {} backup copies taken before the erasure were replaced",
                    report.backups_replaced,
                    owned.len()
                ),
            ));
        }
        // The digest covers the manifest exactly as its request committed it.
        let (manifest, _) = open_manifest(&host.engine.db, plan.id.as_bytes())?
            .ok_or_else(|| invalid("the unfinished erasure has no manifest"))?;
        let scope = event_scope(host, plan)?;
        let event = derived_event(&plan.id, "completed", connection::now()?)?;
        let body = EventBody::ErasureCompleted {
            erasure: plan.id,
            manifest_sha256: Sha256::digest(&manifest).into(),
            incarnation: info.incarnation,
            witnesses: approval.buffer_witnesses.clone(),
        };
        let request = step_request(&plan.id, "completed", &manifest)?;
        let bodies = vec![(event, body)];
        let batch = batch(host, info, &scope, &approval.owner, bodies, request)?;
        // A replayed commit names the completion event it first recorded.
        let receipt = commit(host, batch)?;
        report.cleanup_complete = true;
        report.completed_event = Some(receipt.primary_event);
        Ok(())
    }
}
/// The completion is recorded in the project scope its request used.
fn event_scope(host: &SqliteHost, plan: &ErasurePlan) -> StoreResult<Scope> {
    let target = plan
        .targets
        .first()
        .ok_or_else(|| invalid("erasure has no targets"))?;
    let project: Vec<u8> = host
        .engine
        .db
        .query_row(
            "SELECT project_id FROM events WHERE event_id=?",
            [event_key(&host.engine.db, &target.event)?],
            |r| crate::sql_value::value(r, 0),
        )
        .map_err(sql)?;
    let id = crate::identity::project_from_key(&host.engine.db, &project)?;
    Ok(Scope::Project(id))
}
