//! User-history accounting on the common atomic append path. Native source
//! custody and owner admission belong to the caller, never to imported bytes.
pub use crate::contract::imports::LegacyTarget;
use crate::{apply::expected, codec, connection::project_id, error::*, identity::*, *};
use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;
mod apply;
mod transfer;
mod wire;
pub(crate) use apply::apply;
pub(crate) use transfer::is_transfer;
pub use transfer::{AGENT_IMPORT_MAX_BYTES, AGENT_IMPORT_MAX_EVENTS, AGENT_IMPORT_OPERATION};
pub(crate) use wire::decode;

fn target_key(
    c: &Connection,
    target: &LegacyTarget,
    scope: &Scope,
    source: &SourceEvidence,
) -> StoreResult<Vec<u8>> {
    let s = scope_key(c, scope, true)?;
    if let LegacyTarget::Principal(Actor::Agent(agent)) = target
        && se_types::AgentId::from_legacy(agent.to_string()).is_err()
    {
        return exception_key(c, agent, &s, source);
    }
    let (kind, wire, registry) = match target {
        LegacyTarget::Project(id) => ("project", id.as_str(), true),
        LegacyTarget::Principal(actor) => {
            (actor.kind(), actor.wire(), matches!(actor, Actor::Human(_)))
        }
        LegacyTarget::Session(id) => ("session", id.as_str(), false),
        LegacyTarget::Message(id) => ("message", id.as_str(), false),
        LegacyTarget::Decision(id) => ("decision", id.as_str(), false),
        LegacyTarget::Event(id) => ("event", id.as_str(), false),
        LegacyTarget::Record(id) => return Ok(id.as_bytes().to_vec()),
    };
    key(c, kind, wire, if registry { &[0] } else { &s }, true)
}

/// The dictionary is immutable: source-bound exceptions must be inserted with
/// their encoding/provenance, never upgraded after a legacy-shaped allocation.
fn exception_key(
    c: &Connection,
    agent: &se_types::AgentId,
    scope: &[u8],
    source: &SourceEvidence,
) -> StoreResult<Vec<u8>> {
    let id = key(c, "agent", agent.as_str(), scope, false)?;
    let existing: Option<bool> = c
        .query_row(
            "SELECT kind='agent' AND wire_id=? AND scope_key=? AND encoding='registered-exception' AND registration_source IS NOT NULL FROM identities WHERE storage_key=?",
            rusqlite::params![agent.as_str(),scope,id],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    if let Some(valid) = existing {
        if !valid {
            return Err(fail(
                StoreErrorCode::NaturalKeyConflict,
                "source-registered agent collides with an existing scoped identity",
            ));
        }
    } else {
        use sha2::{Digest, Sha256};
        let evidence = Sha256::digest(codec::encode(source)?.as_bytes()).to_vec();
        c.execute(
            "INSERT INTO identities(storage_key,kind,wire_id,scope_key,encoding,registration_source) VALUES(?,'agent',?,?,'registered-exception',?)",
            rusqlite::params![id,agent.as_str(),scope,evidence],
        ).map_err(sql)?;
    }
    Ok(id)
}

fn family(value: ImportFamily) -> StoreResult<String> {
    let value = serde_json::to_value(value).map_err(invalid)?;
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("import family tag"))
}
fn counts(value: &ImportCounts) -> StoreResult<()> {
    let accounted = value
        .imported
        .checked_add(value.duplicate)
        .and_then(|v| v.checked_add(value.unreadable))
        .and_then(|v| v.checked_add(value.dropped_by_policy))
        .and_then(|v| v.checked_add(value.deferred));
    if accounted != Some(value.read) {
        return Err(invalid(
            "each imported source row needs exactly one disposition",
        ));
    }
    Ok(())
}
/// Only the owner-admitted adapter can carry historical actors and ended
/// sessions. The closed allowlist excludes every live capability/custody fact.
pub(crate) fn validate_batch(c: &Connection, batch: &AtomicBatch) -> StoreResult<bool> {
    let transfer = is_transfer(batch);
    if !transfer && !batch.events.iter().any(|e| e.header.door == Door::Import) {
        return Ok(false);
    }
    let Actor::Human(owner) = &batch.admission.actor else {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "user-history import requires owner admission",
        ));
    };
    let owner_key = key(c, "human", owner.as_str(), &[0], false)?;
    let registered: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM owners WHERE human_id=?)",
            [owner_key],
            |row| row.get(0),
        )
        .map_err(sql)?;
    let owns_scope = match &batch.admission.scope {
        Scope::Registry => true,
        Scope::Project(_) => {
            let p = project_id(c, &batch.admission.scope, false)?;
            crate::apply::project::owner(c, &p)?.as_deref() == Some(owner.as_str())
        }
    };
    if batch.admission.session.is_some() || !registered || !owns_scope {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "user-history import requires owner admission in the imported scope",
        ));
    }
    if transfer {
        crate::apply::moved::require_schema(&crate::connection::info(c)?)?;
        transfer::validate(batch)?;
    }
    use EventBody::*;
    for event in &batch.events {
        if matches!(
            event.body,
            ProjectRegistered { .. } | ProjectUpdated { .. } | ProjectRemoved { .. }
        ) && event.header.actor != batch.admission.actor
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "native project mutations require the admitted owner as their actor",
            ));
        }
        // A transfer's own validation is the closed list of what it carries.
        if event.header.door != Door::Import || !(transfer || is_importable_event(&event.body)) {
            return Err(invalid(
                "import can retain user history, never credentials, grants, live sessions or process authority",
            ));
        }
        if let SessionPrepared { session, .. } = &event.body
            && !batch
                .events
                .iter()
                .any(|e| matches!(&e.body,SessionEnded{session:ended,..} if ended==session))
        {
            return Err(invalid(
                "an imported conversation must end in the same atomic operation",
            ));
        }
        if matches!(event.body, PrincipalRegistered { .. })
            && batch.admission.scope == Scope::Registry
        {
            return Err(invalid(
                "historical owner identities are correspondence data, not registry owner proof",
            ));
        }
    }
    Ok(true)
}

fn is_importable_event(body: &EventBody<InputText>) -> bool {
    use EventBody::*;
    matches!(
        body,
        ImportStarted { .. }
            | ImportProgress { .. }
            | ImportFinished { .. }
            | ImportUnreadable { .. }
            | LegacyRetained { .. }
            | ProjectRegistered { .. }
            | ProjectUpdated { .. }
            | ProjectRemoved { .. }
            | PrincipalRegistered { .. }
            | PrincipalRenamed { .. }
            | PrincipalRoleUpdated { .. }
            | AliasImported { .. }
            | ProfileSaved { .. }
            | MessageSent { .. }
            | MessageDelivered { .. }
            | MessageRead { .. }
            | MessageDismissed { .. }
            | MessageSuperseded { .. }
            | DecisionProposed { .. }
            | DecisionRatified { .. }
            | DecisionRejected { .. }
            | DecisionRetracted { .. }
            | DecisionSuperseded { .. }
            | WorkingStateSet { .. }
            | SessionPrepared { .. }
            | SessionEnded { .. }
            | SessionTurn { .. }
            | CaptureSource { .. }
            | CaptureProgress { .. }
            | CaptureFailed { .. }
            | CaptureVerified { .. }
    )
}

pub(crate) fn validate_checkpoint(batch: &AtomicBatch) -> StoreResult<()> {
    let progress: Vec<_> = batch
        .events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ImportProgress { checkpoint, .. } => Some(checkpoint),
            _ => None,
        })
        .collect();
    match (&batch.import_checkpoint, progress.as_slice()) {
        (None, []) => Ok(()),
        (Some(want), [found]) if codec::encode(want)? == codec::encode(found)? => Ok(()),
        _ => Err(invalid(
            "one import progress event and its identical atomic checkpoint are required together",
        )),
    }
}
pub(crate) fn revision(c: &Connection, e: &NewEvent) -> StoreResult<u64> {
    use EventBody::*;
    match &e.body {
        ImportStarted { import, .. } => expected(
            c,
            "import_runs",
            "import_id=?",
            &[import.as_bytes()],
            Expected::Absent,
        ),
        ImportFinished {
            import,
            expected: want,
            ..
        } => expected(c, "import_runs", "import_id=?", &[import.as_bytes()], *want),
        ImportProgress { checkpoint: p, .. } => expected(
            c,
            "import_progress",
            "import_id=? AND family=? AND source_key=?",
            &[p.import.as_bytes(), &family(p.family)?, &p.source_key],
            p.expected,
        ),
        ImportUnreadable { .. } | LegacyRetained { .. } | AliasImported { .. } => Ok(1),
        _ => Err(invalid("import revision dispatch")),
    }
}

/// Import-specific finite reads; ordinary Snapshot implementers do not grow
/// an adapter-specific wire protocol.
pub trait ImportSnapshot: Snapshot {
    fn import_root_claim(
        &mut self,
        canonical_key: &[u8],
    ) -> StoreResult<Option<se_types::ProjectId>>;
}
