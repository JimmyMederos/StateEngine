use crate::sql::{error::*, identity, *};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, config::DbConfig, functions::FunctionFlags,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
pub const APP: u32 = 0x53454e47;
pub const SCHEMA: u32 = 23;
/// Oldest schema still served: 002 only adds indexes, so the same SQL reads
/// schema 1 correctly while its host migrates it.
pub const MIN_SCHEMA: u32 = 1;
/// WAL length a writer keeps after the log restarts. Writers restart the log
/// once it reaches this size, so the trim after a restart frees only
/// the overshoot and the file stays clear of the 64 MiB backup and cutoff limit.
pub const WAL_KEEP_BYTES: u64 = 48 * 1024 * 1024;
pub fn connect(path: &Path, writable: bool, timeout: Duration) -> StoreResult<Connection> {
    connect_checked(path, writable, timeout, |_| Ok(()))
}
pub fn connect_checked(
    path: &Path,
    writable: bool,
    timeout: Duration,
    check: impl FnOnce(&Connection) -> StoreResult<()>,
) -> StoreResult<Connection> {
    let flags = if writable {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let c = open(
        path,
        flags | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    check(&c)?;
    configure(&c, path, writable, timeout)?;
    Ok(c)
}
/// Open a checkpointed database in SQLite read-only `immutable=1` mode so
/// reading a stopped home never creates `-wal` or `-shm` sidecar files.
/// Callers must verify that no writer holds the runtime lock and that no
/// `-wal`/`-shm`/`-journal` sidecars exist before calling this.
pub fn connect_immutable_checked(
    path: &Path,
    timeout: Duration,
    check: impl FnOnce(&Connection) -> StoreResult<()>,
) -> StoreResult<Connection> {
    connect_uri_checked(path, timeout, se_proc::sqlite_checkpoint_uri, check)
}
/// Open a store whose `-wal` and `-shm` both exist, reading through them
/// without writing either. With no live owner SQLite rebuilds the index in its
/// own memory. Callers must verify that both files exist: SQLite would create
/// a missing `-wal` even for this read-only connection.
pub fn connect_existing_index_checked(
    path: &Path,
    timeout: Duration,
    check: impl FnOnce(&Connection) -> StoreResult<()>,
) -> StoreResult<Connection> {
    let c = connect_uri_checked(path, timeout, se_proc::sqlite_existing_index_uri, check)?;
    // Closing the last connection must not checkpoint or remove the log.
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(|error| sqlite_context(error, path, StoreIoStage::Open))?;
    Ok(c)
}
fn connect_uri_checked(
    path: &Path,
    timeout: Duration,
    uri: fn(&Path) -> std::io::Result<String>,
    check: impl FnOnce(&Connection) -> StoreResult<()>,
) -> StoreResult<Connection> {
    let c = open_with_name(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
        |resolved| uri(&resolved).map(PathBuf::from),
    )?;
    check(&c)?;
    configure(&c, path, false, timeout)?;
    Ok(c)
}
pub fn open(path: &Path, flags: OpenFlags) -> StoreResult<Connection> {
    open_with_name(path, flags, Ok)
}
pub fn open_with_name(
    path: &Path,
    flags: OpenFlags,
    name: impl FnOnce(PathBuf) -> std::io::Result<PathBuf>,
) -> StoreResult<Connection> {
    // Use a verbatim Windows path to keep SQLite sidecars reachable past MAX_PATH.
    let target = se_proc::sqlite_path(path);
    // The verbatim exception is decided before ancestor resolution: only the
    // verbatim prefix cannot honour NOFOLLOW, and a Unix path resolved by
    // se_native_path::trusted_path keeps the guard on the database name itself.
    let verbatim = target != path;
    // SQLite's NOFOLLOW refuses a symlinked ancestor outright (extended code
    // 1550), which breaks the ordinary macOS temp directory under /var. The
    // state-files walk admits only root- or current-user-owned link
    // ancestors; resolve that same rule here and hand SQLite the resolved
    // path, leaving NOFOLLOW to own the database name itself.
    let target = se_native_path::trusted_path::resolve(&target)
        .map_err(|error| io(error, path, StoreIoStage::Open))?;
    // SQLite's NOFOLLOW resolves symlinks by its own walk and refuses a path it
    // cannot resolve. Under a verbatim prefix Win32 does not follow the usual
    // root rules, so the flag is dropped only for that form; the caller's own
    // pin already establishes which file it laced.
    let mut effective = flags | OpenFlags::SQLITE_OPEN_EXRESCODE;
    if verbatim {
        // Callers pass NOFOLLOW; it cannot be honoured through the prefix, and
        // the caller's pin already named the exact file.
        effective.remove(OpenFlags::SQLITE_OPEN_NOFOLLOW);
    }
    let name = name(target).map_err(|error| io(error, path, StoreIoStage::Open))?;
    Connection::open_with_flags(name, effective)
        .map_err(|error| sqlite_context(error, path, StoreIoStage::Open))
}

pub fn begin_snapshot(c: &Connection, path: &Path) -> StoreResult<()> {
    c.execute_batch("BEGIN")
        .map_err(|error| sqlite_context(error, path, StoreIoStage::BeginSnapshot))
}
pub fn info_at(c: &Connection, path: &Path) -> StoreResult<StoreInfo> {
    info(c).map_err(|error| context(error, path, StoreIoStage::HeaderReadback))
}
pub fn configure(
    c: &Connection,
    path: &Path,
    writable: bool,
    timeout: Duration,
) -> StoreResult<()> {
    let result = (|| {
        if timeout > Duration::from_secs(5) {
            return Err(invalid("busy timeout exceeds 5000ms"));
        }
        c.busy_timeout(timeout).map_err(sql)?;
        // Nine decoder queries use this bounded cache of SQL programs, never results.
        c.set_prepared_statement_cache_capacity(32);
        c.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA mmap_size=0; PRAGMA temp_store=FILE; PRAGMA cache_size=-512;").map_err(sql)?;
        if writable {
            let journal: String = c
                .query_row("PRAGMA journal_mode=WAL", [], |r| {
                    crate::sql::sql_value::value(r, 0)
                })
                .map_err(sql)?;
            if journal != "wal" {
                return Err(fail(StoreErrorCode::PragmaRefused, "WAL refused"));
            }
            c.execute_batch(&format!("PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=0; PRAGMA journal_size_limit={WAL_KEEP_BYTES};")).map_err(sql)?;
        }
        for (name, arity) in [
            ("se_erase_operation_allowed", 1),
            ("se_erase_body_allowed", 2),
        ] {
            c.create_scalar_function(
                name,
                arity,
                FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS,
                |_| Ok(0i64),
            )
            .map_err(sql)?;
        }
        c.create_scalar_function(
            "se_contains_ci",
            2,
            FunctionFlags::SQLITE_UTF8
                | FunctionFlags::SQLITE_DETERMINISTIC
                | FunctionFlags::SQLITE_INNOCUOUS,
            |ctx| {
                let needle = ctx.get::<String>(1)?;
                let bytes = match ctx.get_raw(0) {
                    rusqlite::types::ValueRef::Blob(bytes) => bytes,
                    rusqlite::types::ValueRef::Text(bytes) => bytes,
                    _ => return Ok(0i64),
                };
                match std::str::from_utf8(bytes) {
                    Ok(text) => Ok(i64::from(text.to_lowercase().contains(&needle))),
                    // Pass invalid UTF-8 through so Rust records it as unreadable.
                    Err(_) => Ok(1i64),
                }
            },
        )
        .map_err(sql)?;
        for (name, expected) in [
            ("foreign_keys", 1i64),
            ("trusted_schema", 0),
            ("mmap_size", 0),
            ("temp_store", 1),
        ] {
            let actual: i64 = c
                .query_row(&format!("PRAGMA {name}"), [], |r| {
                    crate::sql::sql_value::value(r, 0)
                })
                .map_err(sql)?;
            if actual != expected {
                return Err(fail(
                    StoreErrorCode::PragmaRefused,
                    format!("{name} readback differs"),
                ));
            }
        }
        Ok(())
    })();
    result.map_err(|error| context(error, path, StoreIoStage::PragmaReadback))
}
pub fn set_temp_store(c: &Connection, path: &Path, memory: bool) -> StoreResult<()> {
    let (mode, expected) = if memory {
        ("MEMORY", 2i64)
    } else {
        ("FILE", 1i64)
    };
    let result = (|| {
        c.execute_batch(&format!("PRAGMA temp_store={mode};"))
            .map_err(sql)?;
        let actual: i64 = c
            .query_row("PRAGMA temp_store", [], |r| {
                crate::sql::sql_value::value(r, 0)
            })
            .map_err(sql)?;
        if actual != expected {
            return Err(fail(
                StoreErrorCode::PragmaRefused,
                "temp_store readback differs",
            ));
        }
        Ok(())
    })();
    result.map_err(|error| context(error, path, StoreIoStage::PragmaReadback))
}
/// The schema version this StateEngine store records, whether or not this
/// build can read that schema.
pub fn recorded_schema(c: &Connection) -> StoreResult<u32> {
    let app: u32 = c
        .query_row("PRAGMA application_id", [], |r| {
            crate::sql::sql_value::value(r, 0)
        })
        .map_err(sql)?;
    if app != APP {
        return Err(fail(
            StoreErrorCode::ApplicationMismatch,
            "state.db application_id differs",
        ));
    }
    c.query_row("PRAGMA user_version", [], |r| {
        crate::sql::sql_value::value(r, 0)
    })
    .map_err(sql)
}
/// Store header without the head scan: schema gate, id, incarnation and
/// state. The background checkpoint task validates its lease through this
/// instead of paying for the latest event position on every tick.
pub fn header(c: &Connection) -> StoreResult<(u32, StoreId, u64, StoreState)> {
    let version = recorded_schema(c)?;
    if !(MIN_SCHEMA..=SCHEMA).contains(&version) {
        return Err(fail(
            if version > SCHEMA {
                StoreErrorCode::TooNew
            } else {
                StoreErrorCode::VersionUnsupported
            },
            format!("schema {version}; supported schema is {SCHEMA}"),
        ));
    }
    let (id, inc, state): (Vec<u8>, u64, String) = c
        .query_row(
            "SELECT store_id,incarnation,state FROM store_info WHERE singleton=1",
            [],
            |r| {
                Ok((
                    crate::sql::sql_value::value(r, 0)?,
                    crate::sql::sql_value::value(r, 1)?,
                    crate::sql::sql_value::value(r, 2)?,
                ))
            },
        )
        .map_err(sql)?;
    let id = StoreId::from_bytes(id.try_into().map_err(|_| invalid("store_id length"))?)
        .map_err(invalid)?;
    let state = match state.as_str() {
        "ready" => StoreState::Ready,
        "migrating" => StoreState::Migrating,
        "recovering" => StoreState::Recovering,
        "erasing" => StoreState::Erasing,
        _ => return Err(invalid("unknown store state")),
    };
    Ok((version, id, inc, state))
}
pub fn info(c: &Connection) -> StoreResult<StoreInfo> {
    let (version, id, inc, state) = header(c)?;
    let last: Option<u64> = c
        .query_row(
            "SELECT seq FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |r| crate::sql::sql_value::value(r, 0),
        )
        .optional()
        .map_err(sql)?;
    Ok(StoreInfo {
        id: id.clone(),
        incarnation: inc,
        schema_version: version,
        head: last
            .map(|s| StorePosition::new_internal(id, inc, s))
            .transpose()?,
        state,
    })
}
/// Lease-facing header: the store identity and state, without the head scan.
pub fn lease_state(c: &Connection) -> StoreResult<(StoreId, StoreState)> {
    let (_version, id, _inc, state) = header(c)?;
    Ok((id, state))
}
/// The lease gate without a full StoreInfo: for connections that must not
/// pay for the head scan (the background checkpoint task, once per tick).
pub fn validate_lease_state(
    store: &StoreId,
    state: StoreState,
    identity: &LeaseIdentity,
    mode: LeaseMode,
) -> StoreResult<()> {
    if identity.store.as_ref() != Some(store)
        || identity.mode != mode
        || identity.generation == 0
        || identity.generation > i64::MAX as u64
    {
        return Err(fail(
            StoreErrorCode::GenerationChanged,
            "store, mode or generation does not match the held runtime lease",
        ));
    }
    if state != StoreState::Ready {
        return Err(fail(
            StoreErrorCode::NotReady,
            "store maintenance is not ready",
        ));
    }
    Ok(())
}
pub fn symbol(c: &Connection, value: &[u8]) -> StoreResult<i64> {
    c.execute(
        "INSERT INTO symbols(value) VALUES(?) ON CONFLICT(value) DO NOTHING",
        [value],
    )
    .map_err(sql)?;
    c.query_row("SELECT id FROM symbols WHERE value=?", [value], |r| {
        crate::sql::sql_value::value(r, 0)
    })
    .map_err(sql)
}
pub fn payload(c: &Connection, seq: i64, field: &str, text: &str) -> StoreResult<i64> {
    use sha2::{Digest, Sha256};
    c.execute(
        "INSERT INTO payloads(event_seq,field,encoding,content,sha256) VALUES(?,?,'utf8',?,?)",
        crate::sql::sql_value::sql_params![
            seq,
            field,
            text.as_bytes(),
            Sha256::digest(text.as_bytes()).as_slice()
        ],
    )
    .map_err(sql)?;
    Ok(c.last_insert_rowid())
}
pub fn project_id(c: &Connection, scope: &Scope, insert: bool) -> StoreResult<Vec<u8>> {
    identity::key(
        c,
        "project",
        identity::project(scope)?.as_str(),
        &[0],
        insert,
    )
}
pub fn now() -> StoreResult<i64> {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(invalid)?;
    i64::try_from(t.as_micros()).map_err(invalid)
}

/// The only two trusted projection names; no caller controls SQL identifiers.
pub fn mail_table(c: &Connection) -> StoreResult<&'static str> {
    Ok(if info(c)?.schema_version >= 3 {
        "message_deliveries"
    } else {
        "messages"
    })
}

#[cfg(test)]
mod tests;
