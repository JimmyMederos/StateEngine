//! Extra time, beyond an ordinary call bound, that a verified automatic backup
//! of a large store may need. Runtime start and stop share it. This is a
//! best-effort estimate read outside the runtime lease; it only sizes a wait.
use crate::connection;
use std::{io::ErrorKind, path::Path, time::Duration};

/// Sustained rate assumed for copy, validation and digests on a busy disk. A
/// steady-state backup of 1 GiB measured about 45 MiB/s on a contended NVMe disk.
const ASSUMED_BYTES_PER_SECOND: u64 = 8 * 1024 * 1024;
/// Largest allowance. Added to an ordinary 30 s bound it stays inside the
/// 300 s runtime start and stop ceiling; a bound that adds two allowances
/// is still clamped to that ceiling.
const BACKUP_ALLOWANCE_CAP: Duration = Duration::from_secs(240);

/// Time beyond an ordinary call bound that a backup of the store in
/// `state_directory` may need: one second per 8 MiB of database and WAL,
/// capped at four minutes. An absent store needs none. A size that cannot be
/// read, or an entry that is not a regular file, gets the cap, so an unknown
/// size never shortens the wait.
pub fn backup_allowance(state_directory: &Path) -> Duration {
    let mut bytes = 0u64;
    for name in ["state.db", "state.db-wal"] {
        match std::fs::symlink_metadata(state_directory.join(name)) {
            Ok(metadata) if metadata.is_file() => bytes = bytes.saturating_add(metadata.len()),
            // A directory or link here is not a measured database size.
            Ok(_) => return BACKUP_ALLOWANCE_CAP,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return BACKUP_ALLOWANCE_CAP,
        }
    }
    bytes_allowance(bytes)
}

/// Time beyond an ordinary call bound to copy, validate or hash `bytes` of
/// backup data: one second per 8 MiB, capped at four minutes.
pub(crate) fn bytes_allowance(bytes: u64) -> Duration {
    Duration::from_secs(bytes.div_ceil(ASSUMED_BYTES_PER_SECOND)).min(BACKUP_ALLOWANCE_CAP)
}

/// The backup allowance when this build must migrate the store before serving
/// it, because the pre-migration backup runs inside startup; otherwise zero.
/// Nothing is opened unless the database is a regular file. The schema is then
/// read through SQLite's own no-follow connection: closing a plain descriptor
/// would drop every POSIX lock this process holds on the database. A schema
/// that cannot be read is treated as needing migration.
pub fn migration_allowance(state_directory: &Path) -> Duration {
    let path = state_directory.join("state.db");
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Duration::ZERO,
        Ok(metadata) if metadata.is_file() => {}
        _ => return BACKUP_ALLOWANCE_CAP,
    }
    let schema = connection::connect(&path, false, Duration::ZERO)
        .ok()
        .and_then(|c| {
            c.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .ok()
        });
    match schema {
        Some(version) if version >= connection::SCHEMA => Duration::ZERO,
        _ => backup_allowance(state_directory),
    }
}
