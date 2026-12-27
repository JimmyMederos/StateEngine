//! Read-only setup observation, before any identity is selected or state created.
use super::files::Files;
use se_core::{
    ops::{StatusOutput, status},
    store_error::store_error,
};
use se_host::client::lease::Deadline;
use se_store::{
    ReadPhase, SqliteFactory, SqliteReader, StoreFactory, StoreOptions, StoreResult, UntouchedStore,
};
use se_types::{Read, Result};
use std::{path::Path, time::Duration};
#[path = "setup/recovery.rs"]
mod recovery;
#[path = "setup/space.rs"]
mod space;
pub(super) use recovery::{quarantine, require_no_prior_store_metadata};

/// CLI presentation adds literal home-bound commands without changing the cause.
pub fn with_recovery_remedy(mut error: se_types::SeError, home: &Path) -> se_types::SeError {
    error = space::diagnose(error, home);
    if error.code() == se_types::Code::StoreCorrupt
        && let Ok(text) = recovery::corrupt_remedy(home)
    {
        error.body = error.body.with_remedy(se_types::Remedy {
            text,
            command: None,
        });
    }
    error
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
type Phase = Setup<(Files, (SqliteReader, ReadPhase))>;
pub fn inspect_phase(home: &Path, bound: Option<&Deadline>) -> Result<Phase> {
    let at = se_core::ops::receipt::timestamp(super::execute::now_us()?)?;
    phase(home, at, Files::open, bound)
}
/// A bounded CLI request reuses its verified state root for a short interval.
pub(super) fn inspect_short(home: &Path, generated_at: String) -> Result<Phase> {
    phase(home, generated_at, Files::open_retained, None)
}
type StatusPhase = Setup<(Files, (SqliteReader, ReadPhase, Option<std::fs::File>))>;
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
pub(super) type UntouchedHome = Setup<(Files, (UntouchedStore, Option<std::fs::File>))>;
/// One read of `home` that creates and writes no file in it. The exclusive lock
/// on `runtime.lock` is returned when this read depends on the home being idle
/// and got it; a live host's store is read beside it without any lock.
pub(super) fn inspect_untouched(home: &Path, generated_at: String) -> Result<UntouchedHome> {
    inspect_with_files(
        home,
        generated_at,
        |files, options| {
            let lock = if SqliteFactory::untouched_read_needs_idle(home)? {
                super::files::DirectLease::try_exclusive_lock_if_present(
                    files,
                    &home.join("runtime.lock"),
                )
            } else {
                None
            };
            let opened = SqliteFactory::open_untouched(options, lock.is_some())?;
            Ok(opened.map(|store| (store, lock)))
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
    let files = files(home).map_err(|e| store_error(&e))?;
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
