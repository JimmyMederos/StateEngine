//! Registry-scoped lookup and decoding of a keyed restore receipt.
use super::*;
use rusqlite::OptionalExtension;
use se_types::IdempotencyKey;

/// The receipt a key already published, verbatim; absent before any restore.
pub(crate) fn receipt(
    options: &StoreOptions,
    request: &RequestIdentity,
    admission: &Admission,
) -> StoreResult<se_types::Read<RestoreReceipt>> {
    let path = options.state_directory.join("state.db");
    let (c, info) = receipt_snapshot(&path, options.busy_timeout)?;
    Ok(match receipt_on(&c, &info, request, admission)? {
        Some(value) => se_types::Read::Present { value },
        None => se_types::Read::Absent {
            checked: "no registry operation was published for this request key".into(),
        },
    })
}

pub(super) fn receipt_snapshot(
    path: &Path,
    timeout: Duration,
) -> StoreResult<(rusqlite::Connection, StoreInfo)> {
    let c = connection::connect(path, false, timeout)?;
    connection::begin_snapshot(&c, path)?;
    let info = connection::info_at(&c, path)?;
    Ok((c, info))
}

struct RestoreOperationRow {
    seq: Option<i64>,
    fingerprint: Option<Vec<u8>>,
    codec: u16,
    erased: bool,
}

pub(super) fn receipt_on(
    c: &rusqlite::Connection,
    info: &StoreInfo,
    request: &RequestIdentity,
    admission: &Admission,
) -> StoreResult<Option<RestoreReceipt>> {
    let actor = crate::identity::key(
        c,
        admission.actor.kind(),
        admission.actor.wire(),
        &[0],
        false,
    )?;
    let owner: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM owners WHERE human_id=?)",
            [&actor],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !owner
        || !matches!(admission.actor, Actor::Human(_))
        || admission.scope != Scope::Registry
        || admission.session.is_some()
    {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "recovery receipts require the registered owner in registry scope",
        ));
    }
    let scope = crate::identity::scope_key(c, &Scope::Registry, false)?;
    let found = c
        .query_row(
            "SELECT (
                 SELECT e.seq FROM operation_events m JOIN events e ON e.seq=m.event_seq
                 WHERE m.operation_id=o.operation_id AND m.newly_appended=1 AND e.kind='recovery.recorded'
                 ORDER BY m.ordinal LIMIT 1
             ),o.fingerprint,o.fingerprint_codec,o.erased
             FROM operations o WHERE o.scope_key=? AND o.actor_id=? AND o.request_key=?",
            crate::sql_value::sql_params![scope, actor, request.key.as_str()],
            |r| {
                Ok(RestoreOperationRow {
                    seq: crate::sql_value::value(r, 0)?,
                    fingerprint: crate::sql_value::value(r, 1)?,
                    codec: crate::sql_value::value(r, 2)?,
                    erased: crate::sql_value::value(r, 3)?,
                })
            },
        )
        .optional()
        .map_err(sql)?;
    let Some(RestoreOperationRow {
        seq,
        fingerprint,
        codec,
        erased,
    }) = found
    else {
        return Ok(None);
    };
    // A replay answers only the intent that key recorded, as every keyed write does.
    if erased {
        return Err(fail(
            StoreErrorCode::ContentErased,
            "this restore request key's recorded intent was erased; use a new key",
        ));
    }
    let expected = crate::transaction::idempotency::fingerprint(
        &scope,
        &actor,
        admission.actor.kind(),
        &request.intent,
    )?;
    let event = seq
        .map(|seq| crate::read::load_event(c, seq, info))
        .transpose()?;
    if event.is_none()
        || codec != request.intent.codec_version
        || fingerprint.as_deref() != Some(&expected)
    {
        let mut error = fail(
            StoreErrorCode::IdempotencyKeyReused,
            "this restore request key already recorded a different intent; use a new key",
        );
        error.detail = StoreDetail::Request {
            scope: Scope::Registry,
            actor: admission.actor.clone(),
            key: request.key.clone(),
            original_event: event.map(|event| event.header.event),
        };
        return Err(error);
    }
    let event = event.ok_or_else(|| restore_failed("restore event is absent"))?;
    decode_receipt(event, &request.key).map(Some)
}

fn decode_receipt(event: StoredEvent, key: &IdempotencyKey) -> StoreResult<RestoreReceipt> {
    let EventBody::RecoveryRecorded {
        request_key,
        source,
        source_incarnation,
        target,
        target_incarnation,
        backup,
        restored_through,
        loss,
        receipt: StoredText::Present(text),
        ..
    } = event.body
    else {
        return Err(restore_failed(
            "the published recovery fact has no complete receipt",
        ));
    };
    let payload: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| restore_failed("the published recovery receipt is unreadable"))?;
    let backup_id = uuid::Uuid::from_bytes(*backup.as_bytes()).to_string();
    if &request_key != key
        || payload["schema"].as_str() != Some("se.restore/v1")
        || payload["state"].as_str() != Some("restored")
        || payload["request_key"].as_str() != Some(key.as_str())
        || payload["target"].as_str() != Some(target.as_str())
        || payload["target_incarnation"].as_u64() != Some(target_incarnation)
        || payload["backup"].as_str() != Some(backup_id.as_str())
    {
        return Err(restore_failed(
            "the recovery receipt disagrees with its operation or recovery fact",
        ));
    }
    Ok(RestoreReceipt {
        original_receipt: text,
        request_key,
        event: event.header.event,
        backup,
        source,
        source_incarnation,
        target,
        target_incarnation,
        restored_through,
        loss,
        writer: event.writer,
    })
}
