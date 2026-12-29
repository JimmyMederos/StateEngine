//! Protected machine credential bytes. No secret is decoded from JSON, argv or
//! environment, and all read buffers become zeroizing Secret values immediately.
use super::files::Files;
use se_core::{scope, store_error::store_error};
use se_store::{StoreErrorCode, StoreResult};
use se_types::{Detail, ErrorCommitted, Read, Result, SeError, Secret, details};
use sha2::{Digest, Sha256};
use std::{
    io::{ErrorKind, Read as _, Write as _},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
const FILE: &str = "credential";
const LENGTH: usize = 32;

pub fn read(files: &Files) -> Result<Read<Secret>> {
    let path = files.0.root().join(FILE);
    let Some(file) = files
        .0
        .readback(&path)
        .map_err(|error| scope::unreadable("protected machine credential", &error.to_string()))?
    else {
        return Ok(Read::Absent {
            checked: format!("native protected credential absence at {}", path.display()),
        });
    };
    let secret = read_bytes(file)?;
    let again = files
        .0
        .readback(&path)
        .map_err(|error| scope::unreadable("protected machine credential", &error.to_string()))?
        .ok_or_else(|| {
            scope::unreadable(
                "protected machine credential",
                "credential disappeared during readback",
            )
        })?;
    if read_bytes(again)?.expose() != secret.expose() {
        return Err(scope::unreadable(
            "protected machine credential",
            "credential changed during independent readback",
        ));
    }
    Ok(Read::Present { value: secret })
}
fn read_bytes(mut file: std::fs::File) -> Result<Secret> {
    // Room for one byte too many, so that an oversized file is noticed. The
    // buffer never grows, so no freed memory keeps a part of the secret.
    let mut bytes = Zeroizing::new([0_u8; LENGTH + 1]);
    let mut length = 0;
    while length < bytes.len() {
        match file.read(&mut bytes[length..]) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) => {
                return Err(scope::unreadable(
                    "protected machine credential",
                    &error.to_string(),
                ));
            }
        }
    }
    let secret = Secret::new(bytes[..length].to_vec()).map_err(|_| {
        scope::unreadable(
            "protected machine credential",
            "credential is empty or malformed; explicit rotation is required",
        )
    })?;
    if secret.expose().len() != LENGTH {
        return Err(scope::unreadable(
            "protected machine credential",
            "credential must contain exactly 32 protected bytes; explicit rotation is required to replace a corrupt credential",
        ));
    }
    Ok(secret)
}
pub fn require(files: &Files) -> Result<Secret> {
    match read(files)? {
        Read::Present { value } => Ok(value),
        Read::Absent { .. } => Err(scope::unreadable_with(
            "protected machine credential",
            "credential is missing",
            "Restore the original credential file, or run `se credential recover` with the same `--home` to create a new one; saved projects, agents and history are kept.",
        )),
        other => scope::require_present(
            other,
            "protected machine credential",
            "Restore access to the original protected credential in this data home; do not replace it or generate a new credential.",
        ),
    }
}
/// Only authorized initial setup calls this after establishing that no initialized
/// owner exists. Startup and ordinary retry paths call `require`, never regenerate.
pub fn initialize(files: &Files) -> Result<Secret> {
    initialize_before_publish(files, |_| Ok(()))
}

pub(super) fn initialize_before_publish(
    files: &Files,
    before_publish: impl FnOnce(&Secret) -> Result<()>,
) -> Result<Secret> {
    match read(files)? {
        Read::Present { value } => return Ok(value),
        Read::Absent { .. } => (),
        other => {
            return scope::require_present(
                other,
                "protected machine credential",
                "Restore access to the original protected credential in this data home; do not replace it or generate a new credential.",
            );
        }
    }
    let secret = generate()?;
    before_publish(&secret)?;
    // Setup has already written other files, so it cannot promise "no".
    let staged = stage(files, &secret).map_err(|e| e.with_committed(ErrorCommitted::Unknown))?;
    match settle(files, &staged, &secret, publish(files, &staged))? {
        Publication::Ours => verify_published(files, &secret),
        Publication::Theirs => require(files),
        Publication::Failed(error) => Err(error),
    }
}

/// What an explicit recovery did. The secret never leaves this module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    Created,
    AlreadyPresent,
}

/// Create the credential only where its absence is witnessed. The caller holds
/// the home's exclusive runtime lock and has admitted its owner. A present
/// credential is kept, and one that cannot be read or is malformed refuses.
pub fn recover(files: &Files) -> Result<Recovery> {
    let secret = match prepare_recovery(files) {
        Ok(Some(secret)) => secret,
        Ok(None) => return Ok(Recovery::AlreadyPresent),
        Err(error) => return Err(error.with_committed(ErrorCommitted::No)),
    };
    let staged = stage(files, &secret)?;
    recovered(files, &staged, &secret, publish(files, &staged))
}

fn prepare_recovery(files: &Files) -> Result<Option<Secret>> {
    match read(files)? {
        Read::Present { .. } => Ok(None),
        Read::Absent { .. } => generate().map(Some),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("protected machine credential", &what)),
    }
}

/// Report a recovery from what `published` left in the home.
pub(super) fn recovered(
    files: &Files,
    staged: &Path,
    secret: &Secret,
    published: StoreResult<()>,
) -> Result<Recovery> {
    match settle(files, staged, secret, published)? {
        Publication::Ours => verify_published(files, secret)
            .map(|_| Recovery::Created)
            .map_err(|error| error.with_committed(ErrorCommitted::Unknown)),
        // These are not our bytes, so they are never reported as recovered.
        Publication::Theirs => Err(SeError::new(Detail::StateConflict(details::StateConflict {
            subject: "machine credential recovery".into(),
            reason: "another credential appeared during recovery; it was kept and no credential was created".into(),
            next_step: "Run `se credential recover` again with the same `--home` to check the credential that is now present.".into(),
            stop_conflict: None,
        }))
        .with_committed(ErrorCommitted::No)),
        // The new name may exist although its publication reported a failure.
        Publication::Failed(error) => {
            let committed = match read(files) {
                Ok(Read::Absent { .. }) => ErrorCommitted::No,
                Ok(Read::Present { .. } | Read::Unreadable { .. } | Read::Unknown { .. })
                | Err(_) => ErrorCommitted::Unknown,
            };
            Err(error.with_committed(committed))
        }
    }
}

/// OS RNG failure happens before any staging or permanent credential write.
fn generate() -> Result<Secret> {
    se_proc::random_secret().map_err(|error| {
        scope::unreadable_with(
            "OS cryptographic random source",
            &error.to_string(),
            "Restore access to the OS random source and retry; no credential was published.",
        )
        .with_cause(error)
    })
}

/// Write `secret` to a new staging file. A failed write removes that file.
pub(super) fn stage(files: &Files, secret: &Secret) -> Result<PathBuf> {
    let failed = |error: &dyn std::error::Error| {
        scope::unreadable("credential staging", &error.to_string())
            .with_committed(ErrorCommitted::No)
    };
    let mut staged = files
        .0
        .create_staging(files.0.root())
        .map_err(|error| failed(&error))?;
    let path = staged.path.clone();
    let Err(error) = staged.file.write_all(secret.expose()) else {
        return Ok(path);
    };
    // Emptied through its own handle first: whatever part was written is gone
    // even when the name then stays.
    staged
        .file
        .set_len(0)
        .map_err(|left| left.to_string())
        .and_then(|()| {
            files
                .0
                .retire_empty_staging(staged)
                .map_err(|left| left.to_string())
        })
        .map_err(|left| left_behind(&path, &failed(&error), &left))?;
    Err(failed(&error))
}

pub(super) fn publish(files: &Files, staged: &Path) -> StoreResult<()> {
    se_store::StateFiles::publish_no_replace(files, staged, &files.0.root().join(FILE))
}

/// What one publication did, with its staging file proved gone.
enum Publication {
    Ours,
    /// Another credential already had the name, and keeps it.
    Theirs,
    Failed(SeError),
}

/// Remove what an unsuccessful publication left staged. An error means a file
/// holding the secret may remain, and names it.
fn settle(
    files: &Files,
    staged: &Path,
    secret: &Secret,
    published: StoreResult<()>,
) -> Result<Publication> {
    let Err(refused) = published else {
        return Ok(Publication::Ours);
    };
    let error = store_error(&refused);
    files
        .retire_staging(staged, Sha256::digest(secret.expose()).into())
        .map_err(|left| left_behind(staged, &error, &store_error(&left).body.message()))?;
    Ok(if refused.code == StoreErrorCode::AlreadyExists {
        Publication::Theirs
    } else {
        Publication::Failed(error)
    })
}

fn left_behind(staged: &Path, error: &SeError, left: &str) -> SeError {
    scope::unreadable_with(
        "credential staging",
        &format!(
            "{}. The staging file {} may still hold credential bytes, because it could not be removed: {left}",
            error.body.message().trim_end_matches('.'),
            staged.display()
        ),
        "Delete that staging file while no other `se` command uses this home, then retry.",
    )
    .with_committed(ErrorCommitted::Unknown)
}

fn verify_published(files: &Files, secret: &Secret) -> Result<Secret> {
    let actual = require(files)?;
    if actual.expose() != secret.expose() {
        return Err(scope::unreadable(
            "protected machine credential",
            "published bytes differ on independent readback",
        ));
    }
    Ok(actual)
}
