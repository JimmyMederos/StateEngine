//! The requests an erasure's commits record. The owner's key admits the targets it
//! was first used for; completion is keyed by the erasure itself.
use super::resume::open_manifest;
use crate::{error::*, open::SqliteHost, *};
use rusqlite::{Connection, OptionalExtension};
use se_types::{HumanId, IdempotencyKey};
use sha2::{Digest, Sha256};

/// The owner's request, fingerprinted by its targets in a canonical order, so
/// the writer's own replay check refuses the key for any other intent.
pub(super) fn owner_request(key: &IdempotencyKey, targets: &[EraseTarget]) -> RequestIdentity {
    let mut canonical: Vec<_> = targets
        .iter()
        .map(|t| (t.event.as_str(), t.expected.value.get()))
        .collect();
    canonical.sort_unstable();
    let mut hash = Sha256::new();
    for (event, revision) in canonical {
        hash.update(format!("{event}\0{revision}\0"));
    }
    RequestIdentity {
        key: key.clone(),
        intent: IntentDigest {
            operation: "store.forget",
            codec_version: 1,
            sha256: hash.finalize().into(),
        },
    }
}
/// The completion's request: its key is derived from the erasure and its intent
/// digests the manifest, so a retried commit replays its retained receipt.
pub(super) fn completed_request(
    erasure: &RecordId,
    manifest: &[u8],
) -> StoreResult<RequestIdentity> {
    let id = uuid::Uuid::from_bytes(*erasure.as_bytes());
    Ok(RequestIdentity {
        key: IdempotencyKey::new(format!("erasure-{id}-completed")).map_err(invalid)?,
        intent: IntentDigest {
            operation: "store.erasure",
            codec_version: 1,
            sha256: Sha256::new()
                .chain_update("completed\0")
                .chain_update(manifest)
                .finalize()
                .into(),
        },
    })
}
/// Refuses an owner key already used for anything but these targets: the owner's
/// other operations in this project, and erasures in every project.
pub(crate) fn admit(
    host: &SqliteHost,
    owner: &HumanId,
    key: &IdempotencyKey,
    plan: &ErasurePlan,
) -> StoreResult<()> {
    let db = &host.engine.db;
    check_key(db, owner, key, plan)?;
    let info = crate::connection::info(db)?;
    let scope = super::event_scope(host, plan)?;
    let request = owner_request(key, &plan.targets);
    let batch = super::batch(host, &info, &scope, owner, Vec::new(), request)?;
    crate::transaction::idempotency::lookup(db, &batch, &info)?;
    Ok(())
}
/// Binds the owner's key to an erasure that already committed, before its replay
/// or resumed cleanup reports anything: the key joins the request the erasure
/// recorded, so it can never admit other targets later.
pub(super) fn bind(
    host: &mut SqliteHost,
    info: &StoreInfo,
    erasure: &RecordId,
    approval: &ErasureApproval,
) -> StoreResult<()> {
    let db = &host.engine.db;
    let seq: i64 = db
        .query_row(
            "SELECT requested_seq FROM erasures WHERE erasure_id=?",
            [erasure.as_bytes().to_vec()],
            |r| r.get(0),
        )
        .map_err(sql)?;
    let recorded = crate::read::load_event(db, seq, info)?;
    let EventBody::ErasureRequested {
        erasure,
        targets,
        residuals,
        generations,
    } = recorded.body
    else {
        return Err(invalid("the recorded erasure names no request"));
    };
    let request = owner_request(&approval.request_key, &targets);
    let body = EventBody::ErasureRequested {
        erasure,
        targets,
        residuals,
        generations,
    };
    let (scope, owner) = (&recorded.header.scope, &approval.owner);
    let events = vec![(recorded.header.event, body)];
    let batch = super::batch(host, info, scope, owner, events, request)?;
    super::commit(host, batch)?;
    Ok(())
}
/// Refuses an owner key that already admitted an erasure of other targets, in
/// any project, before anything is erased or reported.
fn check_key(
    c: &Connection,
    owner: &HumanId,
    key: &IdempotencyKey,
    plan: &ErasurePlan,
) -> StoreResult<()> {
    let actor = crate::identity::key(c, "human", owner.as_str(), &[0], false)?;
    let prior: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = c
        .query_row(
            "SELECT x.erasure_id,e.event_id,e.project_id FROM erasures x JOIN events e ON e.seq=x.requested_seq JOIN operation_events m ON m.event_seq=x.requested_seq JOIN operations o ON o.operation_id=m.operation_id WHERE o.actor_id=? AND o.request_key=? AND x.erasure_id<>? LIMIT 1",
            rusqlite::params![actor, key.as_str(), plan.id.as_bytes().to_vec()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(sql)?;
    let Some((erasure, event, project)) = prior else {
        return Ok(());
    };
    let (_, manifest) = open_manifest(c, &erasure)?
        .ok_or_else(|| invalid("the recorded erasure has no manifest"))?;
    let mut admitted: Vec<&str> = manifest["targets"]
        .as_array()
        .ok_or_else(|| invalid("erasure manifest targets"))?
        .iter()
        .filter_map(|target| target["event"].as_str())
        .collect();
    let mut requested: Vec<&str> = plan.targets.iter().map(|t| t.event.as_str()).collect();
    admitted.sort_unstable();
    requested.sort_unstable();
    if admitted == requested {
        return Ok(());
    }
    let mut error = fail(
        StoreErrorCode::IdempotencyKeyReused,
        "this key already forgot different events; nothing was erased",
    );
    error.detail = StoreDetail::Request {
        scope: Scope::Project(crate::identity::project_from_key(c, &project)?),
        actor: Actor::Human(owner.clone()),
        key: key.clone(),
        original_event: Some(
            crate::identity::wire(c, "event", &event, &[0])?
                .parse()
                .map_err(invalid)?,
        ),
    };
    Err(error)
}
