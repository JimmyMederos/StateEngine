//! Protects: a schema-6 home with legacy channel rows migrates end to end
//! through the real host open, keeps integrity and foreign keys clean,
//! decodes the retired channel fact inertly, preserves its saved reply route,
//! and refuses any new channel append.
#![cfg(any(target_os = "linux", windows))]

use se_store::*;
use se_types::{EventId, Generation, MessageId};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/host_fixture.rs"]
#[allow(
    dead_code,
    reason = "The shared host fixture serves several independent test binaries; this consumer needs only options, wait and the epoch identity."
)]
mod native_host;
use native_host::*;
#[path = "support/historical_schema.rs"]
mod historical_schema;

/// The inert retired fact the legacy rows reference; decode-only data that no
/// current build interprets.
fn legacy_change() -> Value {
    json!({
        "connector": "telegram",
        "bot_id": "legacy-bot-42",
        "update_id": "7",
        "recorded_at": "2024-01-15T10:00:00.000Z",
        "synthetic_fixture": true,
    })
}

/// Seed one ordinary historical message, then downgrade the store to schema
/// 6 and hand-build the exact rows an older build would have committed: one
/// retired `channel.recorded` event plus the connection/update pair that
/// saved the reply route. Returns the message and the schema the migration
/// must restore.
fn legacy_seed(f: &Fixture) -> Result<(MessageId, u32), Box<dyn std::error::Error>> {
    let mail = message()?;
    let (mut d, lease) = f.direct()?;
    d.append(
        f.send(
            Actor::Agent(f.a.clone()),
            Actor::Agent(f.b.clone()),
            mail.clone(),
            "legacy channel-era note",
            "channel-legacy-mail",
        )?,
        &*lease,
    )?;
    d.close()?;
    drop(lease);
    let current = present(SqliteFactory::open_reader(&f.options)?)?
        .info()?
        .schema_version;

    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    let historical = historical_schema::through(6)?;
    historical_schema::remove_later_objects(&db, &historical, &[])?;
    // Migration 009 rebuilt the channel tables under their historical names,
    // so the object-level downgrade keeps the wider form; restore the
    // schema-6 definitions before seeding legacy rows.
    for table in ["channel_connections", "channel_updates", "channel_outbox"] {
        let definition: Option<String> = historical.query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?1",
            [table],
            |row| row.get(0),
        )?;
        let definition = definition.ok_or_else(|| format!("the historical schema lost {table}"))?;
        db.execute_batch(&format!("DROP TABLE {table};\n{definition};"))?;
    }
    db.execute_batch(
        "ALTER TABLE messages DROP COLUMN recorded_at_us;
         ALTER TABLE principals DROP COLUMN retired_seq;
         ALTER TABLE principals DROP COLUMN ephemeral_one_shot;
         ALTER TABLE principals DROP COLUMN ephemeral_ttl_seconds;
         PRAGMA user_version=6",
    )?;
    seed_channel_rows(&db, f, &mail)?;
    db.close().map_err(|(_, error)| error)?;
    Ok((mail, current))
}

/// The keyed identities are the canonical storage bytes the reader derives
/// for these exact wire IDs; the rows reference each other in dependency
/// order so the schema-6 foreign keys hold.
fn seed_channel_rows(
    db: &rusqlite::Connection,
    f: &Fixture,
    mail: &MessageId,
) -> Result<(), Box<dyn std::error::Error>> {
    let project = f
        .project
        .canonical_bytes()?
        .ok_or("non-canonical fixture project")?
        .to_vec();
    let owner = f
        .owner
        .canonical_bytes()?
        .ok_or("non-canonical owner")?
        .to_vec();
    let store = f
        .store
        .canonical_bytes()?
        .ok_or("non-canonical store")?
        .to_vec();
    let mail = mail
        .canonical_bytes()?
        .ok_or("non-canonical message")?
        .to_vec();
    let event_id = EventId::from_parts(1_700_000_000_000, [0xC4; 10])?
        .canonical_bytes()?
        .ok_or("non-canonical event identity")?
        .to_vec();
    let operation = RecordId::from_parts(1_700_000_000_000, [0x0A; 10])?
        .as_bytes()
        .to_vec();
    let mut scope_key = vec![1u8];
    scope_key.extend_from_slice(&project);

    db.execute(
        "INSERT INTO operations(operation_id, scope_key, actor_id, request_key, fingerprint,
                                recorded_incarnation, writer_mode, host_generation, durability,
                                erased)
         VALUES(?, ?, ?, NULL, NULL, 1, 'direct', NULL, 'full', 0)",
        rusqlite::params![operation, scope_key, owner],
    )?;
    db.execute(
        "INSERT INTO events(seq, event_id, project_id, actor_id, session_id, origin_id, door,
                            kind, schema_version, recorded_incarnation, entity_revision,
                            writer_mode, host_generation, durability, operation_id,
                            occurred_at_us, recorded_at_us, cause_event_id,
                            supersedes_event_id)
         VALUES(NULL, ?, ?, ?, NULL, ?, 'cli', 'channel.recorded', 1, 1, 1, 'direct', NULL,
                'full', ?, 1700000000000000, 1700000000000000, NULL, NULL)",
        rusqlite::params![event_id, project, owner, store, operation],
    )?;
    let seq: i64 = db.query_row("SELECT last_insert_rowid()", [], |row| row.get(0))?;
    db.execute(
        "INSERT INTO operation_events(operation_id, ordinal, event_seq, newly_appended)
         VALUES(?, 0, ?, 1)",
        rusqlite::params![operation, seq],
    )?;
    db.execute(
        "INSERT INTO aux_data(event_seq, facts) VALUES(?, ?)",
        rusqlite::params![seq, json!({"change": legacy_change()}).to_string()],
    )?;
    let state = json!({"owner": f.owner.as_str(), "pairing": {"kind": "paired"}});
    db.execute(
        "INSERT INTO channel_connections(id, project_id, owner_id, bot_id, credential_id,
                                         credential_revision, revision, active,
                                         credential_removed, state_json, saved_count,
                                         last_seq)
         VALUES('legacy-connection-1', ?, ?, 42, 'legacy-credential', 1, 1, 1, 0, ?, 0, ?)",
        rusqlite::params![project, owner, state.to_string(), seq],
    )?;
    db.execute(
        "INSERT INTO channel_updates(bot_id, update_id, connection_id, handled_seq,
                                     disposition, receipt_id, message_id, pending,
                                     status_due_at_us)
         VALUES(42, 7, 'legacy-connection-1', ?, 'saved', 'legacy-receipt-1', ?, 0, NULL)",
        rusqlite::params![seq, mail],
    )?;
    Ok(())
}

fn history_query() -> HistoryQuery {
    HistoryQuery {
        agent: None,
        session: None,
        kinds: vec![],
        families: vec![],
        transcript: TranscriptFilter::All,
        since: None,
        direction: HistoryDirection::OldestFirst,
    }
}

fn all_events(
    snapshot: &mut SqliteSnapshot,
) -> Result<Vec<StoredEvent>, Box<dyn std::error::Error>> {
    let mut events = Vec::new();
    let mut after = None;
    loop {
        let page = snapshot.history(history_query(), budget(100, 1_048_576, after.take())?)?;
        events.extend(page.items().iter().cloned());
        match page.next() {
            Some(next) => after = Some(next.clone()),
            None => break,
        }
    }
    Ok(events)
}

/// The migration's verified pre-migration backup needs the lease's native
/// backup ports; the shared host fixture acquires plain state ports only.
fn backup_host(f: &Fixture) -> Result<(SqliteHost, Arc<Lease>), Box<dyn std::error::Error>> {
    let lease = Lease::acquire_with_backup_ports(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
        true,
    )?;
    let mut host = present(SqliteFactory::open_host(&f.options, &*lease)?)?;
    let receipt = host.record_runtime_ownership(
        f.batch(
            f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            Some(request("runtime-owner")?),
            vec![EventBody::RuntimeOwnerEstablished {
                epoch: epoch()?,
                generation: Generation::new(1)?,
                expected_owner_generation: None,
                expected: Expected::Absent,
                witnesses: vec![],
                recovered: None,
            }],
        )?,
        &*lease,
    )?;
    assert_eq!(receipt.durability, CommitDurability::Full);
    assert_eq!(receipt.writer.kind(), WriterKind::Host { generation: 1 });
    Ok((host, lease))
}

#[test]
fn schema_six_channel_history_migrates_inert_and_keeps_its_reply_route() -> Check {
    let f = Fixture::new()?;
    let (mail, current) = legacy_seed(&f)?;
    // The real host open runs every migration past schema 6 over the seeded home.
    let (host, lease) = backup_host(&f)?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    assert_eq!(
        reader.info()?.schema_version,
        current,
        "the migrated store is not at the current schema"
    );

    let db = rusqlite::Connection::open_with_flags(
        f.options.state_directory.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    assert_eq!(
        db.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))?,
        "ok",
        "the migrated store lost integrity"
    );
    let violations: i64 =
        db.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    assert_eq!(
        violations, 0,
        "the migrated store has foreign-key violations"
    );
    drop(db);

    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    let recorded: Vec<Value> = all_events(&mut snapshot)?
        .into_iter()
        .filter_map(|event| match event.body {
            EventBody::ChannelRecorded { change } => Some(change),
            _ => None,
        })
        .collect();
    assert_eq!(
        recorded.len(),
        1,
        "exactly one retired channel fact must remain"
    );
    assert_eq!(
        recorded.first(),
        Some(&legacy_change()),
        "the retired channel fact changed across migration"
    );

    let route = snapshot
        .channel_reply_route(&mail)?
        .ok_or("the migrated store lost the saved channel reply route")?;
    assert_eq!(route.owner, f.owner, "the reply route lost its owner");
    assert_eq!(route.original, mail, "the reply route lost its message");
    assert!(
        route.active,
        "a paired legacy route must stay active after migration"
    );
    snapshot.close()?;

    let writer = host.start_writer(options(256)?, lease.clone())?;
    let client = writer.client();
    let pending = client.submit(f.batch(
        f.owner_project(),
        Some(request("channel-recorded-refused")?),
        vec![EventBody::ChannelRecorded {
            change: json!({"synthetic": true}),
        }],
    )?)?;
    let Err(error) = wait(pending)? else {
        return Err("a retired channel append was accepted".into());
    };
    assert_eq!(
        error.code,
        StoreErrorCode::VersionUnsupported,
        "the refused channel append reported another code"
    );
    drop(wait(writer.drain(Duration::from_secs(4)))??);
    Ok(())
}
