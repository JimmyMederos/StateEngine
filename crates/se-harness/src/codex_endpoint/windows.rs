//! Windows custody of the forwarder's AF_UNIX socket in its private per-launch
//! directory. This module keeps its own record
//! beside the launch record: the directory's native identity at creation, and
//! the socket leaf's identity and AF_UNIX tag when the launch first checks it.
//! Removal compares and disposes through one handle; anything that changed is
//! preserved and reported, never repaired.
use se_local_socket::identity::{DirectoryPin, ObjectId};
use se_proc::NativeStateFiles;
use se_types::{NativePath, Result, SeError, SessionId};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The directory record, written when the launch creates the directory.
const DIRECTORY: &str = "codex-endpoint.json";
/// The socket leaf's identity, pinned when the host first checks it.
const LEAF: &str = "codex-endpoint-leaf.json";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    session: SessionId,
    socket: NativePath,
    directory: [u8; 32],
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Leaf {
    session: SessionId,
    leaf: [u8; 32],
}

fn failure(reason: &str) -> SeError {
    se_core::scope::unreadable("Codex private endpoint custody", reason)
}
fn native(error: impl std::fmt::Display) -> SeError {
    failure(&error.to_string())
}

/// The short fallback's shared `cx` root, held private while a launch creates
/// its directory under it.
pub(crate) fn hold_short_root(parent: &Path) -> Result<Option<se_proc::NativeStateFiles>> {
    match parent.parent() {
        Some(root) if root.file_name().is_some_and(|name| name == "cx") => {
            se_proc::NativeStateFiles::create(root)
                .map(Some)
                .map_err(native)
        }
        _ => Ok(None),
    }
}

fn beside(record: &Path, name: &str) -> Result<PathBuf> {
    Ok(record
        .parent()
        .ok_or_else(|| failure("missing launch directory"))?
        .join(name))
}

fn read<T: serde::de::DeserializeOwned>(
    files: &NativeStateFiles,
    path: &Path,
) -> Result<Option<(T, Vec<u8>)>> {
    let Some(mut file) = files.owned_file(path).map_err(native)? else {
        return Ok(None);
    };
    let bytes = file.read(8192).map_err(native)?;
    Ok(Some((
        serde_json::from_slice(&bytes).map_err(native)?,
        bytes,
    )))
}

fn publish(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec(value).map_err(native)?;
    let parent = path
        .parent()
        .ok_or_else(|| failure("missing launch directory"))?;
    let files = se_proc::NativeStateFiles::open(parent).map_err(native)?;
    let mut staged = files.create_staging(parent).map_err(native)?;
    // Publication flushes the staged data before moving its name.
    staged.file.write_all(&bytes).map_err(native)?;
    drop(staged.file);
    files.publish_no_replace(&staged.path, path).map_err(native)
}

fn remove(files: &NativeStateFiles, path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(file) = files.owned_file(path).map_err(native)? {
        file.remove(Sha256::digest(bytes).into()).map_err(native)?;
    }
    Ok(())
}

fn directory_id(parent: &Path) -> Result<ObjectId> {
    // Opening checks the directory's owner-only access.
    let _private = se_proc::NativeStateFiles::open(parent).map_err(native)?;
    ObjectId::directory(parent).map_err(native)
}

/// Right after the launch creates the private directory, before the forwarder
/// can bind in it.
pub(crate) fn record(socket: &Path, record: &Path, session: &SessionId) -> Result<()> {
    let parent = socket
        .parent()
        .ok_or_else(|| failure("missing listen parent"))?;
    publish(
        &beside(record, DIRECTORY)?,
        &Directory {
            session: session.clone(),
            socket: NativePath::from_local(socket.to_owned())?,
            directory: directory_id(parent)?.to_bytes(),
        },
    )
}

/// The recorded directory, when it names this session and socket.
fn recorded(
    files: &NativeStateFiles,
    socket: &Path,
    record: &Path,
    session: &SessionId,
) -> Result<Option<(Directory, Vec<u8>)>> {
    let Some((value, bytes)) = read::<Directory>(files, &beside(record, DIRECTORY)?)? else {
        return Ok(None);
    };
    if &value.session != session
        || value.socket.to_local()? != socket
        || socket.file_name().is_none_or(|name| name != "s")
    {
        return Err(failure("the endpoint record names another session or path"));
    }
    Ok(Some((value, bytes)))
}

fn leaf(
    files: &NativeStateFiles,
    record: &Path,
    session: &SessionId,
) -> Result<Option<(ObjectId, Vec<u8>)>> {
    let Some((pin, bytes)) = read::<Leaf>(files, &beside(record, LEAF)?)? else {
        return Ok(None);
    };
    if &pin.session != session {
        return Err(failure("the endpoint pin names another session"));
    }
    Ok(Some((ObjectId::from_bytes(pin.leaf), bytes)))
}

/// The recorded owner-only directory, or a refusal that preserves a replacement.
fn same_directory(parent: &Path, value: &Directory) -> Result<()> {
    if directory_id(parent)?.to_bytes() != value.directory {
        return Err(failure(
            "original private listen directory was replaced; it is preserved",
        ));
    }
    Ok(())
}

/// During launch, before any session secret is sent: the recorded path and
/// directory, and the socket leaf, pinned the first time it is checked.
pub(crate) fn prepare(socket: &Path, record: &Path, session: &SessionId) -> Result<()> {
    check(socket, record, session, true)
}

/// During recovery: the same checks against the pin the launch published.
/// A missing pin is refused, never inferred from whatever holds the name now.
pub(crate) fn recover(socket: &Path, record: &Path, session: &SessionId) -> Result<()> {
    check(socket, record, session, false)
}

fn check(socket: &Path, record: &Path, session: &SessionId, publish_new: bool) -> Result<()> {
    let files = NativeStateFiles::open(
        record
            .parent()
            .ok_or_else(|| failure("missing launch directory"))?,
    )
    .map_err(native)?;
    let (value, _) = recorded(&files, socket, record, session)?
        .ok_or_else(|| failure("the endpoint record is absent"))?;
    let parent = socket
        .parent()
        .ok_or_else(|| failure("missing listen parent"))?;
    same_directory(parent, &value)?;
    let observed = ObjectId::local_socket(socket).map_err(|e| {
        let error = failure(&format!("listen leaf is not the local socket: {e}"));
        if e.kind() == std::io::ErrorKind::NotFound {
            error.with_recovery_reason(se_types::RecoveryPendingReason::ProviderGone)
        } else {
            error
        }
    })?;
    match leaf(&files, record, session)? {
        Some((pinned, _)) if pinned == observed => Ok(()),
        Some(_) => Err(failure("the socket leaf was replaced since it was pinned")),
        None if publish_new => publish(
            &beside(record, LEAF)?,
            &Leaf {
                session: session.clone(),
                leaf: observed.to_bytes(),
            },
        ),
        None => Err(failure(
            "the original endpoint identity journal is absent; no new custody was inferred",
        )),
    }
}

/// After native exit: remove only the pinned leaf and the recorded directory,
/// each compared and disposed through one handle, then this module's records.
pub(crate) fn retire(
    files: &NativeStateFiles,
    socket: &Path,
    record: &Path,
    session: &SessionId,
) -> Result<()> {
    let parent = socket
        .parent()
        .ok_or_else(|| failure("missing listen parent"))?;
    let present = match std::fs::symlink_metadata(parent) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(native(e)),
        Ok(_) => true,
    };
    let Some((value, directory_bytes)) = recorded(files, socket, record, session)? else {
        return if present {
            Err(failure(
                "the directory remains without its endpoint record; it is preserved",
            ))
        } else {
            Ok(())
        };
    };
    let pinned = leaf(files, record, session)?;
    if present {
        // The directory is checked before anything inside it is removed.
        let private = NativeStateFiles::open(parent).map_err(native)?;
        let directory = DirectoryPin::open(parent).map_err(native)?;
        if directory.identity().to_bytes() != value.directory {
            return Err(failure(
                "original private listen directory was replaced; it is preserved",
            ));
        }
        match &pinned {
            Some((pin, _)) => {
                directory
                    .remove_socket(socket, *pin, || Ok(()))
                    .map_err(|e| failure(&format!("socket leaf: {e}")))?;
            }
            // A launch that failed before its first check left no pin. The
            // recorded directory still bounds the name, so only an AF_UNIX
            // leaf is removed, compared and disposed through one handle.
            None => match std::fs::symlink_metadata(socket) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(failure(&format!("socket leaf: {e}"))),
                Ok(_) => {
                    ObjectId::local_socket(socket)
                        .and_then(|id| directory.remove_socket(socket, id, || Ok(())))
                        .map_err(|e| failure(&format!("unpinned socket leaf: {e}")))?;
                }
            },
        }
        // The protected pin excludes rename during leaf discovery. Release
        // its delete-sharing guard before disposing the verified directory.
        drop(private);
        directory
            .remove_empty()
            .map_err(|e| failure(&format!("private listen directory: {e}")))?;
    }
    if let Some((_, bytes)) = pinned {
        remove(files, &beside(record, LEAF)?, &bytes)?;
    }
    remove(files, &beside(record, DIRECTORY)?, &directory_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swapped_launch_directory_cannot_donate_endpoint_journals()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = crate::test_directory::private_directory()?;
        let launch = NativeStateFiles::create(&root.join("launch"))?;
        let other = NativeStateFiles::create(&root.join("replacement"))?;
        let listen = root.join("listen");
        drop(NativeStateFiles::create(&listen)?);
        let socket = listen.join("s");
        let session = SessionId::from_parts(1_700_000_000_000, [1; 10])?;
        // The Windows launch pin prevents renaming its directory. Supply a
        // different directory's otherwise valid record under the original pin.
        let replacement = other.root().join("codex-runtime.json");
        record(&socket, &replacement, &session)?;
        let leaf_path = beside(&replacement, LEAF)?;
        publish(
            &leaf_path,
            &Leaf {
                session: session.clone(),
                leaf: [1; 32],
            },
        )?;
        let journal = beside(&replacement, DIRECTORY)?;
        let original = std::fs::read(&journal)?;
        let pinned = std::fs::read(&leaf_path)?;
        assert!(retire(&launch, &socket, &replacement, &session).is_err());
        assert!(listen.is_dir());
        assert_eq!(std::fs::read(journal)?, original);
        assert_eq!(std::fs::read(leaf_path)?, pinned);
        Ok(())
    }
}
