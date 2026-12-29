//! Protected machine credential bytes. No secret is decoded from JSON, argv or
//! environment, and all read buffers become zeroizing Secret values immediately.
use super::files::Files;
use se_core::{scope, store_error::store_error};
use se_store::{StoreErrorCode, StoreResult};
use se_types::{Detail, ErrorCommitted, Read, Result, SeError, Secret, details};
use sha2::{Digest, Sha256};
use std::{
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
const FILE: &str = "credential";
pub(crate) const SUBJECT: &str = "protected machine credential";

pub fn read(files: &Files) -> Result<Read<Secret>> {
    let path = files.0.root().join(FILE);
    let Some(file) = files
        .0
        .readback(&path)
        .map_err(|error| scope::unreadable(SUBJECT, &error.to_string()))?
    else {
        return Ok(Read::Absent {
            checked: format!("native protected credential absence at {}", path.display()),
        });
    };
    let secret = read_bytes(file)?;
    let again = files
        .0
        .readback(&path)
        .map_err(|error| scope::unreadable(SUBJECT, &error.to_string()))?
        .ok_or_else(|| scope::unreadable(SUBJECT, "credential disappeared during readback"))?;
    if read_bytes(again)?.expose() != secret.expose() {
        return Err(scope::unreadable(
            SUBJECT,
            "credential changed during independent readback",
        ));
    }
    Ok(Read::Present { value: secret })
}
fn read_bytes(file: std::fs::File) -> Result<Secret> {
    // Leave room for the overlength probe without reallocating secret bytes.
    let mut bytes = Vec::with_capacity(34);
    let result = file.take(33).read_to_end(&mut bytes);
    // Wrap even partial failed reads before branching so every retained secret
    // byte is zeroized on both success and error paths.
    let secret = Secret::new(bytes);
    if let Err(error) = result {
        drop(secret);
        return Err(scope::unreadable(SUBJECT, &error.to_string()));
    }
    let secret = secret.map_err(|_| {
        scope::unreadable(
            SUBJECT,
            "credential is empty or malformed; explicit rotation is required",
        )
    })?;
    if secret.expose().len() != 32 {
        return Err(scope::unreadable(
            SUBJECT,
            "credential must contain exactly 32 protected bytes; explicit rotation is required to replace a corrupt credential",
        ));
    }
    Ok(secret)
}
pub(crate) fn missing(home: &Path) -> SeError {
    SeError::new(Detail::CredentialMissing(details::CredentialMissing {
        home: home.display().to_string(),
    }))
}

pub(crate) enum Refusal<'a> {
    Missing,
    Unreadable(&'a str),
}

pub(crate) fn refusal(error: &SeError) -> Option<Refusal<'_>> {
    match error.body.detail() {
        Detail::CredentialMissing(_) => Some(Refusal::Missing),
        Detail::SourceUnreadable(detail) if detail.subject == SUBJECT => {
            Some(Refusal::Unreadable(&detail.reason))
        }
        _ => None,
    }
}

pub fn require(files: &Files) -> Result<Secret> {
    match read(files)? {
        Read::Present { value } => Ok(value),
        Read::Absent { .. } => Err(missing(files.0.root())),
        Read::Unreadable { reason, .. } => Err(scope::unreadable(SUBJECT, &reason)),
        Read::Unknown { what } => Err(scope::unreadable(SUBJECT, &what)),
    }
}

/// The owner must be able to stop any new standalone host. Discard the
/// checked secret here so it never crosses the launch boundary.
pub(crate) fn check_start(files: &Files) -> Result<()> {
    require(files)
        .map(drop)
        .map_err(|error| error.with_committed(ErrorCommitted::No))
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
                SUBJECT,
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
        Publication::Theirs => {
            require(files).map_err(|e| e.with_committed(ErrorCommitted::Unknown))
        }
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
        Read::Unknown { what } => Err(scope::unreadable(SUBJECT, &what)),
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
        Publication::Ours => verify_published(files, secret).map(|_| Recovery::Created),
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
        "While no other `se` command uses this home, check that the staging file is the one left here: it may have been replaced, and a staged credential has at most 32 bytes. Remove it only then, and retry.",
    )
    .with_committed(ErrorCommitted::Unknown)
}

fn verify_published(files: &Files, secret: &Secret) -> Result<Secret> {
    let actual = require(files).map_err(|e| e.with_committed(ErrorCommitted::Unknown))?;
    if actual.expose() != secret.expose() {
        return Err(scope::unreadable(
            SUBJECT,
            "published bytes differ on independent readback",
        ));
    }
    Ok(actual)
}
