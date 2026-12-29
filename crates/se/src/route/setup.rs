//! Read-only setup observation, before any identity is selected or state created.
use super::files::Files;
use se_core::{
    ops::{StatusOutput, status},
    store_error::store_error,
};
use se_host::client::lease::Deadline;
use se_store::{
    IdleHome, ReadPhase, SqliteFactory, SqliteReader, StoreFactory, StoreOptions, StoreResult,
    UntouchedStore,
};
use se_types::{Read, RenderCx, Result, SeError};
use std::{path::Path, time::Duration};
#[path = "setup/recovery.rs"]
mod recovery;
#[path = "setup/space.rs"]
mod space;
pub(super) use recovery::{quarantine, require_no_prior_store_metadata};

/// Mark an error returned strictly before any store, config, or state mutation
/// begins as guaranteed uncommitted (`committed: "no"`).
pub(crate) fn uncommitted<T>(result: Result<T>) -> Result<T> {
    result.map_err(|error| error.with_committed(se_types::ErrorCommitted::No))
}
/// After a prior write (such as `config.toml` publication or workspace
/// bootstrap), never let a later refusal's default `committed: "no"` hide
/// that mutation, while preserving `committed: "yes"` verbatim.
pub(crate) fn after_prior_write(error: SeError) -> SeError {
    if error.committed() == se_types::ErrorCommitted::No {
        error.with_committed(se_types::ErrorCommitted::Unknown)
    } else {
        error
    }
}
pub(crate) fn uncommitted_store(error: &se_store::StoreError) -> SeError {
    store_error(error).with_committed(se_types::ErrorCommitted::No)
}

/// CLI presentation adds literal home-bound commands without changing the cause
/// or losing what the remedy already added to the error's own, such as a private
/// copy to delete. Doing it again changes nothing.
pub fn with_recovery_remedy(error: SeError, home: &Path) -> SeError {
    recovery_remedy(error, home, space::free_bytes)
}

fn recovery_remedy(
    mut error: SeError,
    home: &Path,
    free: impl FnOnce(&Path) -> Option<u64>,
) -> SeError {
    let added = added_remedy(&error);
    error = space::diagnose(error, home, free);
    if error.code() == se_types::Code::StoreCorrupt {
        let shown = error.body.remedy(&RenderCx::default());
        if shown.is_ok_and(|shown| recovery::is_corrupt_remedy(&shown.text)) {
            return error;
        }
        if let Ok(text) = recovery::corrupt_remedy(home) {
            error.body = error.body.with_remedy(se_types::Remedy {
                text,
                command: None,
            });
        }
    }
    if let Some(added) = added
        && let Ok(mut remedy) = error.body.remedy(&RenderCx::default())
        && !remedy.text.contains(&added)
    {
        // On its own line: the text above may end in a command to run.
        remedy.text = format!("{}\n{added}", remedy.text);
        error.body = error.body.with_remedy(remedy);
    }
    error
}

/// What an error's remedy says after the text its code always has.
fn added_remedy(error: &SeError) -> Option<String> {
    let cx = RenderCx::default();
    let own = error.code().remedy(error.body.detail(), &cx).ok()?.text;
    let shown = error.body.remedy(&cx).ok()?.text;
    let added = shown
        .strip_prefix(own.trim_end_matches('.'))?
        .trim_start_matches('.')
        .trim_start();
    (!added.is_empty()).then(|| added.to_owned())
}

pub enum Setup<T = SqliteReader> {
    Absent(Box<StatusOutput>),
    Present(T),
}
pub fn inspect(home: &Path, generated_at: String) -> Result<Setup> {
    inspect_home(home, generated_at, None)
}
pub(super) fn inspect_for_init(
    home: &Path,
    generated_at: String,
    recovered: bool,
) -> Result<Setup> {
    inspect_home(home, generated_at, Some(recovered))
}
fn inspect_home(home: &Path, generated_at: String, pending_init: Option<bool>) -> Result<Setup> {
    if pending_init.is_some() && se_proc::is_empty_unprotected_user_home(home) {
        return Ok(missing(
            home,
            generated_at,
            format!("empty pre-created directory at {}", home.display()),
        ));
    }
    let observed = inspect_with(
        home,
        generated_at,
        SqliteFactory::open_reader,
        |files| {
            recovery::missing_database(files, pending_init.is_some(), pending_init.unwrap_or(false))
        },
        Files::open,
        None,
    )?;
    Ok(match observed {
        Setup::Absent(output) => Setup::Absent(output),
        Setup::Present((_, reader)) => Setup::Present(reader),
    })
}
/// The initialized home and its reader on one retained, verified root.
pub(super) fn inspect_existing(
    home: &Path,
    generated_at: String,
) -> Result<Setup<(Files, SqliteReader)>> {
    inspect_with(
        home,
        generated_at,
        SqliteFactory::open_reader,
        |files| recovery::missing_database(files, false, false),
        Files::open_retained,
        None,
    )
}
type Phase = Setup<(Files, (SqliteReader, ReadPhase))>;
pub fn inspect_phase(home: &Path, bound: Option<&Deadline>) -> Result<Phase> {
    let at = se_core::ops::receipt::timestamp(super::execute::now_us()?)?;
    phase(home, at, Files::open, bound)
}
/// A bounded CLI request reuses its verified state root for a short interval.
pub(super) fn inspect_short(home: &Path, generated_at: String) -> Result<Phase> {
    phase(home, generated_at, Files::open_retained, None)
}
type StatusPhase = Setup<(Files, (SqliteReader, ReadPhase, Option<IdleHome>))>;
fn endpoint_absent(home: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(home.join("endpoint.json")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}
/// Read-only status open: when the home is cleanly stopped (`endpoint.json` is
/// absent, exclusive lock on `runtime.lock` succeeds, and no
/// `-wal`/`-shm`/`-journal` sidecars exist), open SQLite with `immutable=1`
/// while holding that exclusive lock so status reads leave the stopped home
/// untouched and exclude both hosts and direct writers. Falls back to normal
/// read-only open on contention, stale endpoint, or any sidecar.
pub(super) fn inspect_status_short(home: &Path, generated_at: String) -> Result<StatusPhase> {
    inspect_with_files(
        home,
        generated_at,
        |files, options| {
            let lock = endpoint_absent(home)
                .then(|| {
                    super::files::DirectLease::try_exclusive_lock_if_present(
                        files,
                        &home.join("runtime.lock"),
                    )
                })
                .flatten();
            let (read, held) = if lock.is_some()
                && endpoint_absent(home)
                && SqliteFactory::sidecars_absent(home)
            {
                let opened = SqliteFactory::open_immutable_reader_with_phase(options)?;
                if SqliteFactory::sidecars_absent(home) {
                    (opened, lock)
                } else {
                    drop((opened, lock));
                    (SqliteFactory::open_reader_with_phase(options)?, None)
                }
            } else {
                drop(lock);
                (SqliteFactory::open_reader_with_phase(options)?, None)
            };
            Ok(match read {
                Read::Present {
                    value: (reader, phase),
                } => Read::Present {
                    value: (reader, phase, held),
                },
                Read::Absent { checked } => Read::Absent { checked },
                Read::Unreadable {
                    source,
                    reason,
                    error,
                } => Read::Unreadable {
                    source,
                    reason,
                    error,
                },
                Read::Unknown { what } => Read::Unknown { what },
            })
        },
        |files| recovery::missing_database(files, false, false),
        Files::open_retained,
        None,
    )
}
pub(super) type UntouchedHome = Setup<(Files, UntouchedStore)>;
/// One read of `home` that creates, changes and removes no file in it. It has
/// the home to itself when `runtime.lock` is there and free; otherwise it reads
/// a copy, so neither a live host nor a missing lock file makes it wait.
pub(super) fn inspect_untouched(home: &Path, generated_at: String) -> Result<UntouchedHome> {
    inspect_with_files(
        home,
        generated_at,
        |files, options| {
            let idle = super::files::DirectLease::try_exclusive_lock_if_present(
                files,
                &home.join("runtime.lock"),
            );
            SqliteFactory::open_untouched(options, idle)
        },
        |files| recovery::missing_database(files, false, false),
        Files::open_retained,
        None,
    )
}
fn phase(
    home: &Path,
    at: String,
    files: fn(&Path) -> StoreResult<Files>,
    bound: Option<&Deadline>,
) -> Result<Phase> {
    inspect_with(
        home,
        at,
        SqliteFactory::open_reader_with_phase,
        |files| recovery::missing_database(files, false, false),
        files,
        bound,
    )
}
pub(super) fn inspect_diagnostic(home: &Path, at: String) -> Result<Phase> {
    inspect_with(
        home,
        at,
        SqliteFactory::open_reader_with_phase,
        |files| recovery::require_no_prior_store(files, false),
        Files::open,
        None,
    )
}
fn inspect_with<T>(
    home: &Path,
    generated_at: String,
    open: impl FnOnce(&StoreOptions) -> StoreResult<Read<T>>,
    missing_database: impl FnOnce(&Files) -> Result<()>,
    files: fn(&Path) -> StoreResult<Files>,
    bound: Option<&Deadline>,
) -> Result<Setup<(Files, T)>> {
    inspect_with_files(
        home,
        generated_at,
        |_, options| open(options),
        missing_database,
        files,
        bound,
    )
}
fn inspect_with_files<T>(
    home: &Path,
    generated_at: String,
    open: impl FnOnce(&Files, &StoreOptions) -> StoreResult<Read<T>>,
    missing_database: impl FnOnce(&Files) -> Result<()>,
    files: fn(&Path) -> StoreResult<Files>,
    bound: Option<&Deadline>,
) -> Result<Setup<(Files, T)>> {
    match std::fs::symlink_metadata(home) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(missing(
                home,
                generated_at,
                format!("native directory absence at {}", home.display()),
            ));
        }
        Err(error) => return Err(se_core::scope::unreadable("state home", &error.to_string())),
        Ok(metadata) if !metadata.is_dir() || metadata.file_type().is_symlink() => {
            return Err(se_core::scope::unreadable(
                "state home",
                "not a native directory without links",
            ));
        }
        Ok(_) => (),
    }
    // Protection and directory identity are native facts, independent of DB bytes.
    // A lock or config alone does not establish initialization. Surviving
    // identity/state records prevent an absent DB becoming first-time setup.
    let files = files(home).map_err(|e| unsafe_home_error(home, &e))?;
    let busy_timeout = Duration::from_millis(250);
    let maximum_wait = bound.map(Deadline::remaining).transpose()?;
    match open(
        &files,
        &StoreOptions {
            state_directory: home.to_owned(),
            busy_timeout: maximum_wait.map_or(busy_timeout, |wait| wait.min(busy_timeout)),
        },
    )
    .map_err(|e| store_error(&e))?
    {
        Read::Absent { checked } => {
            missing_database(&files)?;
            Ok(missing(home, generated_at, checked))
        }
        Read::Present { value } => Ok(Setup::Present((files, value))),
        Read::Unreadable { source, reason, .. } => {
            Err(se_core::scope::unreadable(&source, &reason))
        }
        Read::Unknown { what } => Err(se_core::scope::unreadable("state store", &what)),
    }
}
/// Refine a pre-open `LocationUnsafe` refusal only when `home` is an empty,
/// current-user-owned directory that has not been initialized yet. Non-empty,
/// linked, or tampered homes keep the standard custody recovery text unchanged.
fn unsafe_home_error(home: &Path, error: &se_store::StoreError) -> SeError {
    let mut mapped = store_error(error);
    if error.code != se_store::StoreErrorCode::LocationUnsafe {
        return mapped;
    }
    let Some(next_step) = empty_unprotected_home_remedy(home) else {
        return mapped;
    };
    if let se_types::Detail::StateConflict(detail) = mapped.body.detail() {
        let mut detail = detail.clone();
        detail.next_step = next_step;
        mapped.body = mapped
            .body
            .with_detail(se_types::Detail::StateConflict(detail));
    }
    mapped
}
fn empty_unprotected_home_remedy(home: &Path) -> Option<String> {
    let quoted_home = || {
        se_core::ops::AgentCommand::home_argument(home)
            .and_then(se_core::ops::AgentCommand::quoted_word)
    };
    #[cfg(windows)]
    {
        if !is_empty_unprotected_windows_dir(home) {
            return None;
        }
        Some(match quoted_home() {
            Some(home_arg) => format!(
                "This directory is empty and has not been initialized yet. Run `se --home {home_arg} init` to initialize and protect it; nothing was written."
            ),
            None => "This directory is empty and has not been initialized yet. Run `se init` with this `--home` to initialize and protect it; nothing was written.".into(),
        })
    }
    #[cfg(unix)]
    {
        if !is_empty_unprotected_unix_dir(home) {
            return None;
        }
        Some(match quoted_home() {
            Some(home_arg) => format!(
                "This directory is empty and has not been initialized yet, and its permissions grant group or other access. Restrict it with `chmod 0700 {home_arg}`, then run `se --home {home_arg} init` to initialize it; nothing was written."
            ),
            None => "This directory is empty and has not been initialized yet, and its permissions grant group or other access. Restrict it to owner-only (`chmod 0700`), then run `se init` with this `--home` to initialize it; nothing was written.".into(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (home, quoted_home);
        None
    }
}
#[cfg(windows)]
fn is_empty_unprotected_windows_dir(home: &Path) -> bool {
    let Ok(Some(pin)) = se_proc::PermissionRepairPin::open(home) else {
        return false;
    };
    if pin.snapshot().kind != se_proc::PermissionKind::Directory
        || !matches!(pin.is_owner_only(), Ok(false))
    {
        return false;
    }
    se_proc::is_empty_unprotected_user_home(home) && pin.reopen_unchanged().is_ok()
}
#[cfg(unix)]
fn is_empty_unprotected_unix_dir(home: &Path) -> bool {
    let Ok(Some(pin)) = se_proc::PermissionRepairPin::open(home) else {
        return false;
    };
    if pin.snapshot().kind != se_proc::PermissionKind::Directory
        || !matches!(pin.is_owner_only(), Ok(false))
    {
        return false;
    }
    let has_loose_mode = match &pin.snapshot().protection {
        se_proc::PermissionProtection::UnixMode { mode, .. } => mode & 0o077 != 0,
        #[cfg(target_os = "macos")]
        se_proc::PermissionProtection::MacOsAcl { mode, .. } => mode & 0o077 != 0,
        se_proc::PermissionProtection::WindowsDacl { .. } => false,
    };
    if !has_loose_mode || !matches!(pin.has_blocking_directory_acl(), Ok(false)) {
        return false;
    }
    let Ok(mut entries) = std::fs::read_dir(home) else {
        return false;
    };
    entries.next().is_none() && pin.reopen_unchanged().is_ok()
}
fn missing<T>(home: &Path, generated_at: String, checked: String) -> Setup<T> {
    Setup::Absent(Box::new(status::missing(
        home.to_string_lossy().into_owned(),
        generated_at,
        checked,
    )))
}

/// Resolved setup inputs produce both the readable hint and literal remedy argv.
pub struct InitRemedy<'a> {
    pub home: Option<&'a Path>,
    pub workspace: &'a Path,
}
impl se_types::OperationCommand for InitRemedy<'_> {
    fn cli_argv(&self) -> Vec<String> {
        let mut argv = vec!["se".into()];
        if let Some(home) = self.home {
            argv.extend(["--home".into(), home.display().to_string()]);
        }
        argv.extend([
            "init".into(),
            "--repo".into(),
            self.workspace.display().to_string(),
        ]);
        argv
    }
}
impl se_types::RemedyCommands for InitRemedy<'_> {
    fn for_error(&self, error: &se_types::ErrorBody) -> Result<Option<se_types::Cmd>> {
        if let Some(se_types::Cmd::Se { argv }) = error.recovery_command() {
            let Some(home) = self.home else {
                return Ok(Some(se_types::Cmd::Se {
                    argv: strip_implied_home(argv),
                }));
            };
            let home = home.to_str().ok_or_else(|| {
                se_core::scope::unreadable("recovery command home", "UTF-8 state home required")
            })?;
            return se_types::Argv::from_op(&RecoveryInHome { argv, home })
                .map(|argv| Some(se_types::Cmd::Se { argv }));
        }
        (error.code() == se_types::Code::SetupRequired)
            .then(|| se_types::Argv::from_op(self).map(|argv| se_types::Cmd::Se { argv }))
            .transpose()
    }
}
fn strip_implied_home(argv: &se_types::Argv) -> se_types::Argv {
    let slice = argv.as_slice();
    if slice.first().is_some_and(|w| w == "se")
        && slice.get(1).is_some_and(|w| w == "--home")
        && let Some(home) = slice.get(2)
        && crate::hint_home(Path::new(home), false).is_none()
    {
        let mut trimmed = vec![slice[0].clone()];
        trimmed.extend_from_slice(&slice[3..]);
        if let Ok(cleaned) = se_types::Argv::from_op(&LiteralArgv(trimmed)) {
            return cleaned;
        }
    }
    argv.clone()
}
struct LiteralArgv(Vec<String>);
impl se_types::OperationCommand for LiteralArgv {
    fn cli_argv(&self) -> Vec<String> {
        self.0.clone()
    }
}
struct RecoveryInHome<'a> {
    argv: &'a se_types::Argv,
    home: &'a str,
}
impl se_types::OperationCommand for RecoveryInHome<'_> {
    fn cli_argv(&self) -> Vec<String> {
        let mut argv = self.argv.as_slice().to_vec();
        // Core recovery commands may already carry their adapter-resolved home.
        if argv.get(1).is_none_or(|word| word != "--home") {
            argv.splice(1..1, ["--home".into(), self.home.into()]);
        }
        argv
    }
}
pub fn required(cx: &crate::bootstrap::Bootstrap) -> se_types::SeError {
    use se_core::ops::AgentCommand;
    use se_types::{Detail, SeError, details};
    let next_step = AgentCommand::home_argument(&cx.home)
        .and_then(AgentCommand::quoted_word)
        .zip(AgentCommand::home_argument(&cx.cwd).and_then(AgentCommand::quoted_word))
        .map(|(home, repo)| format!("Run se --home {home} init --repo {repo}"))
        .unwrap_or_else(|| AgentCommand::HOME_UNAVAILABLE.into());
    SeError::new(Detail::SetupRequired(details::SetupRequired {
        subject: "StateEngine store".into(),
        reason: "not initialized for the selected state home".into(),
        next_step,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_store::{StoreDetail, StoreError, StoreErrorCode};

    fn failed(code: StoreErrorCode, detail: StoreDetail) -> SeError {
        store_error(&StoreError {
            code,
            cause: "the store could not be read".into(),
            detail,
            remedy: se_types::Remedy {
                text: "Preserve the database.".into(),
                command: None,
            },
            retry: se_types::Retry::Never,
        })
    }

    fn corrupt(detail: StoreDetail) -> SeError {
        failed(StoreErrorCode::Corrupt, detail)
    }

    fn left_behind(first: StoreDetail) -> StoreDetail {
        StoreDetail::LeftBehind {
            directory: "/tmp/copy".into(),
            first: Box::new(first),
        }
    }

    fn shown(error: &SeError) -> Result<String> {
        Ok(error.body.remedy(&RenderCx::default())?.text)
    }

    #[test]
    fn a_corrupt_stores_recovery_steps_keep_the_copy_to_delete() -> Result<()> {
        let home = std::env::temp_dir().join("se-no-such-home");
        // Named by the store's own error, and by a read that failed for another
        // reason and then could not remove its copy.
        let own = corrupt(left_behind(StoreDetail::None));
        let beside = super::super::inspection::leaving(
            corrupt(StoreDetail::None),
            corrupt(left_behind(StoreDetail::None)),
        );
        for error in [own, beside] {
            let once = with_recovery_remedy(error, &home);
            let text = shown(&once)?;
            assert!(text.contains("BEGIN SE RESTORE COMMANDS"), "{text}");
            assert!(text.contains("delete /tmp/copy"), "{text}");
            // The steps name the time, so making them again would show.
            std::thread::sleep(Duration::from_millis(5));
            assert_eq!(shown(&with_recovery_remedy(once, &home))?, text);
        }
        // With nothing left behind the steps stand alone, as before.
        let plain = shown(&with_recovery_remedy(corrupt(StoreDetail::None), &home))?;
        assert!(plain.contains("BEGIN SE RESTORE COMMANDS"), "{plain}");
        assert!(!plain.contains("private copy"), "{plain}");
        assert_eq!(added_remedy(&corrupt(StoreDetail::None)), None);
        Ok(())
    }

    #[test]
    fn a_full_disk_is_diagnosed_once_and_keeps_the_copy_to_delete() -> Result<()> {
        let home = std::env::temp_dir().join("se-no-such-home");
        let error = failed(
            StoreErrorCode::Unreadable,
            left_behind(StoreDetail::Io {
                path: "state.db".into(),
                opened_path: home.join("state.db").display().to_string(),
                stage: se_store::StoreIoStage::Open,
                sqlite_extended_code: Some(10),
                native_os_code: None,
            }),
        );
        let full = |error| recovery_remedy(error, &home, |_| Some(0));
        let once = full(error);
        assert_eq!(once.code(), se_types::Code::StoreDiskFull);
        let text = shown(&once)?;
        assert!(text.contains("delete /tmp/copy"), "{text}");
        let twice = full(once);
        assert_eq!(shown(&twice)?, text);
        let cause = twice
            .cause
            .as_ref()
            .and_then(|c| c.downcast_ref::<SeError>());
        assert_eq!(
            cause.map(SeError::code),
            Some(se_types::Code::SourceUnreadable),
            "a full disk was wrapped in another"
        );
        Ok(())
    }

    #[test]
    fn full_disk_diagnosis_preserves_pre_open_and_uncertain_commit_classification() {
        let home = std::env::temp_dir().join("se-no-such-home");
        let io_error = || {
            failed(
                StoreErrorCode::Unreadable,
                StoreDetail::Io {
                    path: "state.db".into(),
                    opened_path: home.join("state.db").display().to_string(),
                    stage: se_store::StoreIoStage::Open,
                    sqlite_extended_code: Some(10),
                    native_os_code: None,
                },
            )
        };
        let pre_open = recovery_remedy(
            io_error().with_committed(se_types::ErrorCommitted::No),
            &home,
            |_| Some(0),
        );
        assert_eq!(pre_open.code(), se_types::Code::StoreDiskFull);
        assert_eq!(pre_open.committed(), se_types::ErrorCommitted::No);

        let uncertain = recovery_remedy(io_error(), &home, |_| Some(0));
        assert_eq!(uncertain.code(), se_types::Code::StoreDiskFull);
        assert_eq!(uncertain.committed(), se_types::ErrorCommitted::Unknown);
    }
}
