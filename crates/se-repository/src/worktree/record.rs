//! Git's own record of a linked worktree, `<common_dir>/worktrees/<name>`, and
//! the `worktrees` registry folder that holds every such record.
use crate::{
    worktree_guard::clear_admin_dir,
    worktree_types::{WorktreeRemoveError, format_delete_child_err, format_dir_op_err},
};
use se_native_path::dir_ops::{DeleteChildError, DirHandle, DirOpError, NodeId};
use std::{ffi::OsStr, io, path::Path};

const REGISTRY: &str = "worktrees";
/// Largest `gitdir` file read to learn which folder a record is for.
const MAX_GITDIR_BYTES: usize = 64 * 1024;

/// One record, by its verified identity in a held registry folder.
pub(crate) struct AdminDir<'a> {
    pub(crate) registry: &'a DirHandle,
    pub(crate) name: &'a str,
    pub(crate) id: NodeId,
    pub(crate) path: &'a Path,
    /// The worktree folder it records.
    pub(crate) worktree: &'a Path,
}

/// Remove one unlocked record without following links or leaving its identity.
pub(crate) fn prune_admin_dir(admin: &AdminDir<'_>) -> Result<(), WorktreeRemoveError> {
    let name = OsStr::new(admin.name);
    let prune_err = |reason: String| WorktreeRemoveError::PruneFailed {
        worktree_name: admin.name.to_owned(),
        reason,
        locked_path: None,
    };
    let custody = |reason: String| WorktreeRemoveError::CustodyChanged {
        path: admin.path.to_path_buf(),
        reason,
    };
    let record = admin
        .registry
        .open_child_dir(name)
        .map_err(|err| match err {
            DirOpError::Link(kind) => custody(format!(
                "worktree metadata directory became a {kind} before prune"
            )),
            other => prune_err(format!(
                "cannot open worktree metadata directory: {}",
                format_dir_op_err(&other)
            )),
        })?;
    let (actual_id, is_mount_root) = record
        .stat_self()
        .map_err(|err| prune_err(format!("cannot stat worktree metadata directory: {err}")))?;
    if is_mount_root || actual_id != admin.id {
        return Err(custody(
            "worktree metadata directory changed identity before prune".to_owned(),
        ));
    }
    match record.inspect_child(OsStr::new("locked")) {
        Err(DirOpError::NotFound) => {}
        Ok(_) | Err(DirOpError::Link(_)) => {
            return Err(WorktreeRemoveError::Locked {
                path: admin.worktree.to_path_buf(),
                reason: Some("worktree was locked before metadata prune".to_owned()),
            });
        }
        Err(err) => {
            return Err(prune_err(format!(
                "cannot verify lock status before prune: {}",
                format_dir_op_err(&err)
            )));
        }
    }
    clear_admin_dir(&record, admin.registry, name, actual_id, admin.path)
        .map_err(|err| prune_err(format!("failed clearing metadata directory: {err:?}")))?;
    drop(record);

    admin
        .registry
        .remove_child_dir(name, Some(admin.id))
        .map_err(|err| match err {
            DeleteChildError::IdentityMismatch | DeleteChildError::Link(_) => {
                custody("worktree metadata directory changed identity during prune".to_owned())
            }
            DeleteChildError::ClearReadonlyFailed(e) => prune_err(format!(
                "failed clearing readonly attribute on metadata directory: {e}"
            )),
            DeleteChildError::Io(e) => prune_err(e.to_string()),
        })
}

/// Remove the record of a worktree whose folder is not there, however little of
/// it was written. A finished record of another folder is refused.
pub(crate) fn prune_partial_record(
    common_dir: &Path,
    name: &str,
    worktree: &Path,
) -> Result<(), String> {
    let at = common_dir.join(REGISTRY);
    let registry = match DirHandle::open_root(&at) {
        Ok(registry) => registry,
        Err(DirOpError::NotFound) => return Ok(()),
        Err(error) => return Err(format!("{}: {}", at.display(), format_dir_op_err(&error))),
    };
    let path = at.join(name);
    let refuse = |why: String| format!("{}: {why}", path.display());
    match registry.open_child_dir(OsStr::new(name)) {
        Err(DirOpError::NotFound) => {}
        Err(error) => return Err(refuse(format_dir_op_err(&error))),
        Ok(record) => {
            let (id, _) = record
                .stat_self()
                .map_err(|error| refuse(error.to_string()))?;
            refuse_foreign(&record, worktree).map_err(refuse)?;
            drop(record);
            prune_admin_dir(&AdminDir {
                registry: &registry,
                name,
                id,
                path: &path,
                worktree,
            })
            .map_err(|error| refuse(error.summary()))?;
        }
    }
    drop_empty_registry(common_dir, registry)
}

/// Git ends a finished `gitdir` with a newline; a missing or cut-short one
/// names no folder and cannot belong to a working worktree.
fn refuse_foreign(record: &DirHandle, worktree: &Path) -> Result<(), String> {
    let bytes = match record.read_child_file(OsStr::new("gitdir"), MAX_GITDIR_BYTES) {
        Ok(bytes) => bytes,
        Err(DirOpError::NotFound) => return Ok(()),
        Err(error) => return Err(format!("its gitdir: {}", format_dir_op_err(&error))),
    };
    let Some(line) = bytes.strip_suffix(b"\n") else {
        return Ok(());
    };
    let named = std::str::from_utf8(line)
        .ok()
        .and_then(|git_file| Path::new(git_file).parent());
    if named.is_some_and(|folder| same_folder(folder, worktree)) {
        Ok(())
    } else {
        Err("it records another worktree folder".to_owned())
    }
}

/// Whether two paths name one folder, which need not exist inside its parent.
fn same_folder(a: &Path, b: &Path) -> bool {
    let parent = |path: &Path| path.parent().map(se_proc::canonicalize_path);
    a.file_name() == b.file_name()
        && matches!((parent(a), parent(b)), (Some(Ok(a)), Some(Ok(b))) if a == b)
}

/// Remove the registry folder with its last record, as Git does: a leftover
/// empty folder still marks the clone as sharing its metadata. A registry that
/// still holds records, or that another cleanup is using, is left to them.
pub(crate) fn drop_empty_registry(common_dir: &Path, registry: DirHandle) -> Result<(), String> {
    let failed = |why: String| {
        format!(
            "cannot remove the empty {}: {why}",
            common_dir.join(REGISTRY).display()
        )
    };
    // Asking first keeps a shared registry from ever being opened for deletion,
    // which on Windows would refuse every other cleanup that opens it meanwhile.
    let entries = registry
        .read_entries()
        .map_err(|error| failed(error.to_string()))?;
    if !entries.is_empty() {
        return Ok(());
    }
    let (id, _) = registry
        .stat_self()
        .map_err(|error| failed(error.to_string()))?;
    let common =
        DirHandle::open_root(common_dir).map_err(|error| failed(format_dir_op_err(&error)))?;
    // Our own handle would block the removal on Windows.
    drop(registry);
    match common.remove_child_dir(OsStr::new(REGISTRY), Some(id)) {
        Ok(()) => Ok(()),
        Err(DeleteChildError::Io(error) | DeleteChildError::ClearReadonlyFailed(error))
            if gone_or_in_use(&error) =>
        {
            Ok(())
        }
        Err(error) => Err(failed(format_delete_child_err(&error))),
    }
}

fn gone_or_in_use(error: &io::Error) -> bool {
    #[cfg(windows)]
    if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
        return true;
    }
    // POSIX lets `rmdir` report a folder with entries as either of the last two.
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
    )
}

/// Another cleanup holds the folder open and denies its deletion meanwhile.
#[cfg(windows)]
const ERROR_SHARING_VIOLATION: i32 = 32;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{error::Error, fs, path::PathBuf};

    type Check = Result<(), Box<dyn Error>>;

    fn common_dir(label: &str) -> io::Result<PathBuf> {
        let dir = std::env::temp_dir().join(format!("se-record-{label}-{}", std::process::id()));
        fs::create_dir_all(dir.join(REGISTRY))?;
        Ok(dir)
    }

    fn registry(common: &Path) -> Result<DirHandle, String> {
        DirHandle::open_root(&common.join(REGISTRY)).map_err(|error| format_dir_op_err(&error))
    }

    #[test]
    fn a_registry_with_records_or_another_user_is_left_and_an_empty_one_goes() -> Check {
        let common = common_dir("shared")?;
        let other = common.join(REGISTRY).join("other");
        fs::create_dir(&other)?;
        drop_empty_registry(&common, registry(&common)?)?;
        assert!(other.exists());
        fs::remove_dir(&other)?;

        // Windows keeps the folder while another cleanup holds it; Unix removes
        // it. Neither is a failure.
        let held = registry(&common)?;
        drop_empty_registry(&common, registry(&common)?)?;
        assert_eq!(common.join(REGISTRY).exists(), cfg!(windows));
        drop(held);
        fs::create_dir_all(common.join(REGISTRY))?;
        drop_empty_registry(&common, registry(&common)?)?;
        assert!(!common.join(REGISTRY).exists());
        fs::remove_dir_all(common)?;
        Ok(())
    }

    #[test]
    fn every_way_to_say_not_empty_is_benign_and_other_failures_are_not() {
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::DirectoryNotEmpty,
            io::ErrorKind::AlreadyExists,
        ] {
            assert!(gone_or_in_use(&kind.into()), "{kind}");
        }
        assert!(!gone_or_in_use(&io::ErrorKind::PermissionDenied.into()));
        assert_eq!(
            gone_or_in_use(&io::Error::from_raw_os_error(32)),
            cfg!(windows)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_registry_swapped_for_a_link_or_another_folder_is_refused() -> Check {
        let common = common_dir("swapped")?;
        let (at, aside) = (common.join(REGISTRY), common.join("aside"));
        let held = registry(&common)?;
        fs::rename(&at, &aside)?;
        std::os::unix::fs::symlink(&aside, &at)?;
        assert!(drop_empty_registry(&common, held).is_err());
        assert!(fs::symlink_metadata(&at)?.is_symlink() && aside.exists());

        fs::remove_file(&at)?;
        fs::create_dir(&at)?;
        let held = DirHandle::open_root(&aside).map_err(|error| format_dir_op_err(&error))?;
        assert!(drop_empty_registry(&common, held).is_err());
        assert!(at.exists());
        fs::remove_dir_all(common)?;
        Ok(())
    }
}
