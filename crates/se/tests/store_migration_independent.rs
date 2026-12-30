//! Public native host migration consumer; no private migration implementation.
#[path = "../../se-store/tests/support/historical_schema.rs"]
mod historical_schema;
#[path = "support/home_snapshot.rs"]
mod home_snapshot;
#[path = "../../se-host/tests/support/wave2_host_fixture.rs"]
mod support;
use se_host::{HostedRuntime, initialize_host_process};
use se_store::*;
use std::fs;
use support::*;

fn schema_one(f: &Fixture, obstruct: bool) -> Result<u32, Box<dyn std::error::Error>> {
    seed(f)?;
    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    let current_schema = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let historical = historical_schema::through(1)?;
    let retained: &[&str] = if obstruct {
        &["cursor_data_cursor"]
    } else {
        &[]
    };
    historical_schema::remove_later_objects(&db, &historical, retained)?;
    db.execute_batch("ALTER TABLE message_data DROP COLUMN quiet; ALTER TABLE messages DROP COLUMN recorded_at_us; ALTER TABLE principals DROP COLUMN retired_seq; ALTER TABLE principals DROP COLUMN ephemeral_one_shot; ALTER TABLE principals DROP COLUMN ephemeral_ttl_seconds; PRAGMA user_version=1")?;
    Ok(current_schema)
}
fn schema_four(f: &Fixture) -> Result<u32, Box<dyn std::error::Error>> {
    seed(f)?;
    let (mut writer, lease) = direct(f)?;
    let mut batch = f.send(
        Actor::Agent(f.a.clone()),
        Actor::Agent(f.b.clone()),
        message()?,
        "quiet intent before Atlas",
        "atlas-migration-quiet",
    )?;
    let EventBody::MessageSent { quiet, .. } = &mut batch.events[0].body else {
        return Err("message fixture returned another event".into());
    };
    *quiet = true;
    writer.append(batch, &*lease)?;
    let current_schema = writer.info()?.schema_version;
    writer.close()?;
    drop(lease);
    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    let historical = historical_schema::through(4)?;
    historical_schema::remove_later_objects(&db, &historical, &[])?;
    db.execute_batch("ALTER TABLE messages DROP COLUMN recorded_at_us; ALTER TABLE principals DROP COLUMN retired_seq; ALTER TABLE principals DROP COLUMN ephemeral_one_shot; ALTER TABLE principals DROP COLUMN ephemeral_ttl_seconds; PRAGMA user_version=4")?;
    Ok(current_schema)
}
fn backup_is_original(f: &Fixture, expected_schema: u32, expected_head: u64) -> Check {
    // Backup inventory is a named, unsupported API on this base. Read the
    // public on-disk manifest and independently hash/open its exact old copy.
    let root = f.options.state_directory.join("backups");
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("backup-index.json"))?)?;
    let backup = manifest["generations"]
        .as_array()
        .ok_or("backup generations absent")?
        .iter()
        .find(|entry| entry["schema"] == expected_schema && entry["validated"] == true)
        .ok_or("verified original pre-migration backup absent")?;
    assert_eq!(backup["through"].as_u64(), Some(expected_head));
    let name = backup["file"].as_str().ok_or("backup filename absent")?;
    assert!(
        name.starts_with("state-backup-")
            && name.ends_with(".db")
            && !name.contains('/')
            && !name.contains('\\')
    );
    let path = root.join(name);
    let bytes = fs::read(&path)?;
    use sha2::{Digest, Sha256};
    assert_eq!(Some(bytes.len() as u64), backup["bytes"].as_u64());
    assert_eq!(
        serde_json::to_value(<[u8; 32]>::from(Sha256::digest(&bytes)))?,
        backup["sha256"]
    );
    let db =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))?,
        expected_schema
    );
    assert_eq!(
        db.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))?,
        "ok"
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'atlas_resume_%'",
            [],
            |row| row.get::<_, u32>(0)
        )?,
        if expected_schema >= 5 { 3 } else { 0 },
        "the backup must preserve the exact pre-migration Atlas schema"
    );
    Ok(())
}
fn verify_post_migration_schema(f: &Fixture, from: u32, obstruct: bool) -> Check {
    let db = rusqlite::Connection::open_with_flags(
        f.options.state_directory.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let added: u32 = db.query_row("SELECT count(*) FROM sqlite_schema WHERE type='index' AND name IN ('cursor_data_cursor','process_data_principal','effect_offer_attempt','sessions_cleanup','process_data_session')", [], |row| row.get(0))?;
    assert_eq!(
        added,
        if obstruct { 1 } else { 5 },
        "DDL was only partly committed"
    );
    let atlas: u32 = db.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('atlas_resume_roots','atlas_resume_cursors','atlas_resume_deliveries')", [], |row| row.get(0))?;
    assert_eq!(atlas, if obstruct { 0 } else { 3 });
    let channels: u32 = db.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('channel_connections','channel_updates','channel_outbox','channel_actions')", [], |r| r.get(0))?;
    assert_eq!(channels, if obstruct { 0 } else { 4 });
    if from == 4 {
        let quiet_messages: u32 =
            db.query_row("SELECT count(*) FROM message_data WHERE quiet=1", [], |r| {
                r.get(0)
            })?;
        let quiet_deliveries: u32 = db.query_row(
            "SELECT count(*) FROM message_deliveries WHERE quiet=1 AND wake_state='quiet'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(
            (quiet_messages, quiet_deliveries),
            (1, 1),
            "Atlas migration changed existing quiet-mail intent"
        );
    }
    Ok(())
}

fn check(from: u32, obstruct: bool) -> Check {
    let initialized = initialize_host_process()?;
    let f = Fixture::new()?;
    let current_schema = if from == 1 {
        schema_one(&f, obstruct)?
    } else {
        schema_four(&f)?
    };
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let before = reader.info()?;
    let before_sequence: i64 = rusqlite::Connection::open_with_flags(
        f.options.state_directory.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?
    .query_row("SELECT MAX(seq) FROM events", [], |row| row.get(0))?;
    assert_eq!(
        before.schema_version, from,
        "a read-only open must not migrate"
    );
    {
        let snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
        assert!(
            matches!(
                snapshot.atlas_resume_cursor(
                    &f.a,
                    &se_types::AtlasRootId::from_parts(1, [33; 10])?,
                    &se_types::IndexEpochId::from_parts(1, [34; 10])?
                )?,
                se_types::Read::Unknown { .. }
            ),
            "old schema must defer private Atlas reads before querying absent tables"
        );
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    let outcome = rt.block_on(async {
        let prepared =
            HostedRuntime::prepare(initialized, start(&f)?, rt.handle().clone(), &bound()?).await;
        if obstruct {
            return match prepared {
                Err(error) => {
                    assert!(
                        error.to_string().contains("rolled back"),
                        "wrong migration refusal: {error}"
                    );
                    Ok(())
                }
                Ok(_) => Err(
                    "partially indexed schema-1 store incorrectly escaped as a prepared host"
                        .into(),
                ),
            };
        }
        let mut host = prepared?;
        let listener = host.listen(rt.handle().clone(), &bound()?).await?;
        host.local_stop().request();
        let report = host.serve(listener).await.finish(&bound()?).await;
        assert!(
            report.transport_closed && report.endpoint_retired,
            "native fixture endpoint did not close"
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    });
    outcome?;
    let after = reader.info()?;
    assert_eq!(
        after.schema_version,
        if obstruct { from } else { current_schema }
    );
    assert_eq!(after.id, before.id);
    // Startup may append runtime ownership; the backup must bind the old head.
    backup_is_original(&f, from, u64::try_from(before_sequence)?)?;
    verify_post_migration_schema(&f, from, obstruct)
}
/// Protects: 49 — preserve verified pre-Atlas backups and quiet mail while adding channels.
#[test]
fn native_host_upgrades_schema_one_only_after_verified_original_backup() -> Check {
    check(1, false)
}
/// Protects: 49 — refused earlier DDL never partially installs channel tables.
#[test]
fn refused_ddl_keeps_schema_one_and_verified_backup_without_partial_indexes() -> Check {
    check(1, true)
}

/// Protects: 49 — preserve verified pre-Atlas backups and quiet mail while adding channels.
#[test]
fn native_host_adds_atlas_after_schema_four_without_reapplying_quiet_mail() -> Check {
    check(4, false)
}

/// Protects: 49 — add channel storage to an existing schema-five home without changing ordinary mail.
#[test]
fn channel_schema_upgrade_preserves_schema_five_mail_and_original_backup() -> Check {
    let f = Fixture::new()?;
    seed(&f)?;
    let (mut writer, lease) = direct(&f)?;
    let message = fixture::message()?;
    writer.append(
        f.send(
            Actor::Agent(f.a.clone()),
            Actor::Agent(f.b.clone()),
            message.clone(),
            "original mail survives channel migration",
            "channel-migration-original",
        )?,
        &*lease,
    )?;
    let current_schema = writer.info()?.schema_version;
    writer.close()?;
    drop(lease);
    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    let historical = historical_schema::through(5)?;
    historical_schema::remove_later_objects(&db, &historical, &[])?;
    db.execute_batch("ALTER TABLE messages DROP COLUMN recorded_at_us; ALTER TABLE principals DROP COLUMN retired_seq; ALTER TABLE principals DROP COLUMN ephemeral_one_shot; ALTER TABLE principals DROP COLUMN ephemeral_ttl_seconds; PRAGMA user_version=5")?;
    db.execute("INSERT INTO atlas_resume_roots(project_id,root,epoch,active) SELECT project_id,'original-root','original-epoch',1 FROM projects LIMIT 1", [])?;
    let head: i64 = db.query_row("SELECT MAX(seq) FROM events", [], |row| row.get(0))?;
    drop(db);
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    assert_eq!(reader.info()?.schema_version, 5);
    let mut old = reader.snapshot(f.scoped(Visibility::Owner))?;
    assert!(old.channel_reply_route(&message)?.is_none());
    old.close()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(&f)?,
            rt.handle().clone(),
            &bound()?,
        )
        .await?;
        let listener = host.listen(rt.handle().clone(), &bound()?).await?;
        host.local_stop().request();
        let report = host.serve(listener).await.finish(&bound()?).await;
        assert!(report.transport_closed && report.endpoint_retired);
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(reader.info()?.schema_version, current_schema);
    backup_is_original(&f, 5, u64::try_from(head)?)?;
    let db = rusqlite::Connection::open_with_flags(
        f.options.state_directory.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let epoch: String = db.query_row(
        "SELECT epoch FROM atlas_resume_roots WHERE root='original-root'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(epoch, "original-epoch");
    let phase = reader.read_phase()?;
    let mut snapshot = phase.into_snapshot(f.self_scope(&f.b))?;
    let mail = present(snapshot.message(message)?)?;
    assert!(
        matches!(mail.body, StoredText::Present(body) if body == "original mail survives channel migration")
    );
    assert!(mail.read.is_none());
    snapshot.close()?;
    Ok(())
}

/// Start a real host that may not migrate; the refusal must leave no backup, no
/// upgrade and no other change in the home, SQLite's own files included.
fn refused_start(f: &Fixture) -> Result<se_types::SeError, Box<dyn std::error::Error>> {
    let initialized = initialize_host_process()?;
    let home = &f.options.state_directory;
    let before = home_snapshot::snapshot(home)?;
    let mut options = start(f)?;
    options.migration = MigrationPolicy::Refuse;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    let refused = rt.block_on(async {
        HostedRuntime::prepare(initialized, options, rt.handle().clone(), &bound()?)
            .await
            .err()
            .ok_or("the host prepared a store it may not open")
            .map_err(Box::<dyn std::error::Error>::from)
    })?;
    assert_eq!(home_snapshot::snapshot(home)?, before);
    Ok(refused)
}

#[test]
fn a_host_that_may_not_migrate_refuses_before_any_backup_or_write() -> Check {
    let f = Fixture::new()?;
    schema_four(&f)?;
    let refused = refused_start(&f)?;
    let se_types::Detail::NeedsMigration(detail) = refused.body.detail() else {
        return Err(format!("wrong refusal: {refused}").into());
    };
    assert_eq!(detail.schema_version, 4);
    Ok(())
}

fn record_schema(f: &Fixture, version: u32) -> Check {
    seed(f)?;
    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    db.pragma_update(None, "user_version", version)?;
    db.close().map_err(|(_, error)| error)?;
    Ok(())
}

#[test]
fn a_host_that_may_not_migrate_refuses_a_newer_store_untouched() -> Check {
    let f = Fixture::new()?;
    record_schema(&f, StoreSchema::SUPPORTED + 1)?;
    let refused = refused_start(&f)?;
    let se_types::Detail::StoreTooNew(detail) = refused.body.detail() else {
        return Err(format!("wrong refusal: {refused}").into());
    };
    assert_eq!(detail.store_version, u64::from(StoreSchema::SUPPORTED) + 1);
    assert_eq!(detail.supported, u64::from(StoreSchema::SUPPORTED));
    Ok(())
}

#[test]
fn a_host_that_may_not_migrate_refuses_an_unsupported_store_untouched() -> Check {
    let f = Fixture::new()?;
    record_schema(&f, 0)?;
    let refused = refused_start(&f)?;
    assert!(refused.to_string().contains("schema 0"), "{refused}");
    Ok(())
}

/// The last check before the writable open, for a store that changed after
/// every earlier one.
#[test]
fn the_host_writer_refuses_an_older_store_it_may_not_migrate() -> Check {
    let f = Fixture::new()?;
    schema_four(&f)?;
    let home = &f.options.state_directory;
    let before = home_snapshot::snapshot(home)?;
    let lease = Lease::acquire(home, LeaseMode::Host, Some(f.store.clone()))?;
    let refused =
        SqliteFactory::open_host_writer(&f.options, lease.as_ref(), MigrationPolicy::Refuse)
            .err()
            .ok_or("the writer opened a store it may not upgrade")?;
    assert_eq!(refused.code, StoreErrorCode::MigrationRequired);
    assert!(
        matches!(refused.detail, StoreDetail::NeedsMigration { found: 4, .. }),
        "{refused:?}"
    );
    drop(lease);
    assert_eq!(home_snapshot::snapshot(home)?, before);
    Ok(())
}
