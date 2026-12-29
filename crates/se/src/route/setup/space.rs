//! SQLite may report exhausted WAL shared-memory growth as generic I/O.
//! Refine that diagnosis only with a current native zero-space observation.
use se_store::{StoreDetail, StoreError, StoreErrorCode};
use se_types::{Code, Detail, SeError, details};
use std::{error::Error, path::Path};
fn io_path(error: &SeError) -> Option<&str> {
    let mut cause = error.cause.as_deref().map(|value| value as &dyn Error);
    while let Some(value) = cause {
        if let Some(store) = value.downcast_ref::<StoreError>()
            && store.code == StoreErrorCode::Unreadable
            && let StoreDetail::Io {
                opened_path,
                sqlite_extended_code: Some(code),
                ..
            } = &store.detail
            && code & 0xff == 10
        {
            return Some(opened_path);
        }
        cause = value.source();
    }
    None
}
/// Free space as this user may use it, or nothing when it cannot be measured.
pub(super) fn free_bytes(directory: &Path) -> Option<u64> {
    se_proc::NativeStateFiles::open(directory)
        .and_then(|files| files.available_bytes())
        .ok()
}
pub(super) fn diagnose(
    error: SeError,
    home: &Path,
    free: impl FnOnce(&Path) -> Option<u64>,
) -> SeError {
    if error.code() == Code::StoreDiskFull {
        return error;
    }
    let Some(path) = io_path(&error).map(Path::new) else {
        return error;
    };
    if !path.starts_with(home) {
        return error;
    }
    let Some(parent) = path.parent() else {
        return error;
    };
    if free(parent) != Some(0) {
        return error;
    }
    let committed = error.committed();
    SeError::new(Detail::StoreDiskFull(details::StoreDiskFull {
        path: path.display().to_string(),
        free_bytes: Some(0),
    }))
    .with_committed(committed)
    .with_cause(error)
}
