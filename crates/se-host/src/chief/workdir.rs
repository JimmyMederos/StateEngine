//! The managed Chief of Staff's private working directory in the data home.
use se_types::{NativePath, Result};
use std::path::Path;

fn unreadable(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("Chief of Staff working directory", reason)
}

/// The coordination folder `prepare` checked; on Linux, its identity, which
/// the launched process's folder must still match before it may exec.
#[derive(Clone, Debug)]
pub(crate) struct PreparedDir {
    #[cfg(target_os = "linux")]
    directory: std::path::PathBuf,
    #[cfg(target_os = "linux")]
    identity: (u64, u64),
}

/// Create the Chief of Staff's working directory before its launch runs
/// there: owner-only on Unix, inside the data home (whose access it inherits
/// on Windows). A link in its place is refused rather than followed, and a
/// plan that names another folder is refused rather than created.
pub(crate) fn prepare(home: &Path, cwd: &NativePath) -> Result<PreparedDir> {
    let directory = se_core::chief::working_directory(home);
    if cwd.to_local()? != directory {
        return Err(unreadable(
            "the launch plan names a different folder than this data home's coordination folder",
        ));
    }
    #[cfg(unix)]
    let builder = {
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    let created = match builder.create(&directory) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(unreadable(&error.to_string())),
    };
    let metadata =
        std::fs::symlink_metadata(&directory).map_err(|error| unreadable(&error.to_string()))?;
    if !metadata.is_dir() {
        return Err(unreadable(&format!(
            "{} exists and is not a directory; move it aside, then launch again",
            directory.display()
        )));
    }
    #[cfg(unix)]
    if !created {
        owner_only(&directory, &metadata)?;
    }
    #[cfg(not(unix))]
    let _ = created;
    Ok(PreparedDir {
        #[cfg(target_os = "linux")]
        identity: {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino())
        },
        #[cfg(target_os = "linux")]
        directory,
    })
}

/// Narrow an existing directory to owner-only through an open handle that is
/// proven to be the directory checked above, so a link swapped in between is
/// never followed by the mode change.
#[cfg(unix)]
fn owner_only(directory: &Path, checked: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if checked.mode() & 0o777 == 0o700 {
        return Ok(());
    }
    let opened = std::fs::File::open(directory).map_err(|error| unreadable(&error.to_string()))?;
    let held = opened
        .metadata()
        .map_err(|error| unreadable(&error.to_string()))?;
    if (held.dev(), held.ino()) != (checked.dev(), checked.ino()) {
        return Err(unreadable(&format!(
            "{} changed while it was being checked; launch again",
            directory.display()
        )));
    }
    opened
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|error| unreadable(&error.to_string()))
}

/// Just before a Chief of Staff launch's paused root may exec: the folder is
/// still the real owner-only directory `prepare` checked, and it is the one
/// the root changed into, so a link or another folder swapped in after
/// `prepare` never becomes its workspace. The native spawn reopens the
/// folder by name, which leaves that window.
#[cfg(target_os = "linux")]
pub(crate) fn verify_child(prepared: &PreparedDir, pid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let checked = std::fs::symlink_metadata(&prepared.directory)
        .map_err(|error| unreadable(&error.to_string()))?;
    let child = std::fs::metadata(format!("/proc/{pid}/cwd"))
        .map_err(|error| unreadable(&format!("the launched process's folder: {error}")))?;
    if !checked.is_dir()
        || checked.mode() & 0o777 != 0o700
        || (checked.dev(), checked.ino()) != prepared.identity
        || (child.dev(), child.ino()) != prepared.identity
    {
        return Err(unreadable(&format!(
            "{} changed between its check and the launch; nothing ran there. Launch again",
            prepared.directory.display()
        )));
    }
    Ok(())
}

/// No portable query reads another process's working directory here; the
/// folder was checked by `prepare` (on Windows it inherits the data home's
/// owner-only access).
#[cfg(not(target_os = "linux"))]
pub(crate) fn verify_child(_prepared: &PreparedDir, _pid: u32) -> Result<()> {
    Ok(())
}
