//! Protected machine credential bytes. No secret is decoded from JSON, argv or
//! environment, and all read buffers become zeroizing Secret values immediately.
use super::files::Files;
use se_core::{scope, store_error::store_error};
use se_types::{Detail, ErrorCommitted, Read, Result, SeError, Secret, details};
use sha2::{Digest, Sha256};
use std::{
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
const FILE: &str = "credential";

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
fn read_bytes(file: std::fs::File) -> Result<Secret> {
    let mut bytes = Vec::new();
    let result = file.take(33).read_to_end(&mut bytes);
    // Wrap even partial failed reads before branching so every retained secret
    // byte is zeroized on both success and error paths.
    let secret = Secret::new(bytes);
    if let Err(error) = result {
        drop(secret);
        return Err(scope::unreadable(
            "protected machine credential",
            &error.to_string(),
        ));
    }
    let secret = secret.map_err(|_| {
        scope::unreadable(
            "protected machine credential",
            "credential is empty or malformed; explicit rotation is required",
        )
    })?;
    if secret.expose().len() != 32 {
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
    let staged = stage(files, &secret)?;
    match se_store::StateFiles::publish_no_replace(files, &staged, &files.0.root().join(FILE)) {
        Ok(()) => verify_published(files, &secret),
        Err(error) if error.code == se_store::StoreErrorCode::AlreadyExists => {
            retire(files, &staged, &secret)?;
            require(files)
        }
        Err(error) => Err(store_error(&error)),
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
    let staged = stage(files, &secret).map_err(|e| e.with_committed(ErrorCommitted::No))?;
    publish_recovered(files, &staged, &secret)
}

fn prepare_recovery(files: &Files) -> Result<Option<Secret>> {
    match read(files)? {
        Read::Present { .. } => Ok(None),
        Read::Absent { .. } => generate().map(Some),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("protected machine credential", &what)),
    }
}

pub(super) fn publish_recovered(files: &Files, staged: &Path, secret: &Secret) -> Result<Recovery> {
    match se_store::StateFiles::publish_no_replace(files, staged, &files.0.root().join(FILE)) {
        Ok(()) => verify_published(files, secret)
            .map(|_| Recovery::Created)
            .map_err(|error| error.with_committed(ErrorCommitted::Unknown)),
        // These are not our bytes, so they are never reported as recovered.
        Err(error) if error.code == se_store::StoreErrorCode::AlreadyExists => {
            retire(files, staged, secret).map_err(|e| e.with_committed(ErrorCommitted::No))?;
            Err(SeError::new(Detail::StateConflict(details::StateConflict {
                subject: "machine credential recovery".into(),
                reason: "another credential appeared during recovery; it was kept and no credential was created".into(),
                next_step: "Run `se credential recover` again with the same `--home` to check the credential that is now present.".into(),
                stop_conflict: None,
            }))
            .with_committed(ErrorCommitted::No))
        }
        Err(error) => Err(store_error(&error).with_committed(ErrorCommitted::Unknown)),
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

pub(super) fn stage(files: &Files, secret: &Secret) -> Result<PathBuf> {
    let staged = files
        .0
        .create_staging(files.0.root())
        .map_err(|error| scope::unreadable("credential staging", &error.to_string()))?;
    let mut file = staged.file;
    file.write_all(secret.expose())
        .map_err(|error| scope::unreadable("credential staging", &error.to_string()))?;
    Ok(staged.path)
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

fn retire(files: &Files, staged: &Path, secret: &Secret) -> Result<()> {
    files
        .retire_staging(staged, Sha256::digest(secret.expose()).into())
        .map_err(|error| store_error(&error))
}
