//! Liveness of the original root name, independent of permission policy.
//! The retained handle prevents identity reuse, even after a Unix unlink.
use super::NativeStateFiles;
use crate::NativeObjectKey;
use std::{io, path::Path};

impl NativeStateFiles {
    /// Only a missing name or a different object on the original volume
    /// proves displacement. Loss of access or of the volume is inconclusive.
    /// This probe does not confer authority to open any state file.
    pub fn root_displaced(&self) -> io::Result<bool> {
        let held = crate::observe_file_revision_for(&self.directory.file, true)?.object_key();
        let root = self.watch_root();
        displaced(root, held, |path| observe(path, path == root))
    }

    /// Subscribe to the same name we probe, including the retained verbatim
    /// Windows prefix for paths beyond the legacy length limit.
    pub fn watch_root(&self) -> &Path {
        #[cfg(windows)]
        {
            &self.directory.resolved_root
        }
        #[cfg(unix)]
        {
            &self.root
        }
    }
}

fn displaced(
    root: &Path,
    held: NativeObjectKey,
    inspect: impl Fn(&Path) -> io::Result<(NativeObjectKey, bool)>,
) -> io::Result<bool> {
    // A disconnected drive or an unmounted ancestor can also give NotFound.
    // Require a reachable ancestor on the held volume before accepting absence.
    for path in root.ancestors() {
        match inspect(path) {
            Ok((id, directory)) if id.volume == held.volume => {
                return Ok(path != root || !directory || id != held);
            }
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("original state volume unavailable"))
}

#[cfg(unix)]
fn observe(path: &Path, leaf: bool) -> io::Result<(NativeObjectKey, bool)> {
    let meta = if leaf {
        std::fs::symlink_metadata(path)?
    } else {
        std::fs::metadata(path)?
    };
    Ok((crate::object_key_from_metadata(&meta), meta.is_dir()))
}

#[cfg(windows)]
fn observe(path: &Path, leaf: bool) -> io::Result<(NativeObjectKey, bool)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::*;
    // Keep the protected directory's existing delete-sharing guard. The
    // short-lived probe takes no additional pin and never traverses a junction at the root leaf.
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS
                | if leaf {
                    FILE_FLAG_OPEN_REPARSE_POINT
                } else {
                    0
                },
        )
        .open(path)?;
    let meta = file.metadata()?;
    Ok((
        crate::observe_object_key(&file)?,
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELD: NativeObjectKey = NativeObjectKey {
        volume: [1; 16],
        file: [2; 16],
    };

    #[cfg(unix)]
    #[test]
    fn missing_leaf_checks_the_target_volume_of_a_linked_parent()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        crate::initialize_file_creation_owner()?;
        let mut nonce = [0; 16];
        crate::fill_entropy(&mut nonce)?;
        let base = std::env::temp_dir().join(se_types::hex_lower(&nonce));
        let parent = base.join("parent");
        let alias = base.join("alias");
        let leaf = alias.join("state");
        drop(NativeStateFiles::create(&parent)?);
        symlink(&parent, &alias)?;
        let state = NativeStateFiles::create(&parent.join("state"))?;
        let held = crate::observe_file_revision_for(&state.directory.file, true)?.object_key();
        std::fs::remove_dir(&leaf)?;
        let target = observe(&parent, true)?.0;
        assert!(displaced(&leaf, held, |path| {
            let observed = observe(path, path == leaf)?;
            assert_eq!(observed.0, target);
            Ok(observed)
        })?);
        assert!(state.root_displaced()?);
        drop(state);
        std::fs::remove_file(alias)?;
        std::fs::remove_dir(parent)?;
        std::fs::remove_dir(base)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn long_root_and_permissive_rename_use_real_volume_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::*;
        crate::initialize_file_creation_owner()?;
        let mut nonce = [0; 16];
        crate::fill_entropy(&mut nonce)?;
        let base = std::env::temp_dir().join(se_types::hex_lower(&nonce));
        let home = base.join("a".repeat(125)).join("b".repeat(125));
        let mut state = NativeStateFiles::create(&home)?;
        assert!(!state.root_displaced()?);
        let path = state.directory.resolved_root.clone();
        let volume = path.ancestors().last().ok_or("missing volume")?;
        let (id, directory) = observe(volume, true)?;
        assert!(directory);
        assert!(!displaced(volume, id, |p| observe(p, true))?);
        // Only this fixture substitutes a delete-sharing handle for the
        // production pin. Its file identity and absolute name stay unchanged.
        state.directory.file = std::fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        let moved = path.with_file_name("moved");
        std::fs::rename(&path, &moved)?;
        assert!(state.root_displaced()?);
        std::fs::create_dir(&path)?;
        assert!(state.root_displaced()?);
        drop(state);
        std::fs::remove_dir_all(base)?;
        Ok(())
    }

    #[test]
    fn unreadable_or_disconnected_is_not_proof_of_removal() {
        let root = Path::new("volume/home");
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::ResourceBusy,
            io::ErrorKind::Other,
            io::ErrorKind::NotFound,
        ] {
            assert!(displaced(root, HELD, |_| Err(kind.into())).is_err());
        }
        let other = NativeObjectKey {
            volume: [3; 16],
            ..HELD
        };
        assert!(displaced(root, HELD, |_| Ok((other, true))).is_err());
        assert!(
            displaced(root, HELD, |p| if p == root {
                Err(io::ErrorKind::NotFound.into())
            } else {
                Ok((other, true))
            })
            .is_err()
        );
    }

    #[test]
    fn only_the_same_directory_keeps_the_name() -> io::Result<()> {
        let root = Path::new("volume/home");
        let other = NativeObjectKey {
            file: [3; 16],
            ..HELD
        };
        assert!(!displaced(root, HELD, |_| Ok((HELD, true)))?);
        assert!(displaced(root, HELD, |_| Ok((HELD, false)))?);
        assert!(displaced(root, HELD, |_| Ok((other, true)))?);
        assert!(displaced(root, HELD, |p| if p == root {
            Err(io::ErrorKind::NotFound.into())
        } else {
            Ok((other, true))
        })?);
        Ok(())
    }
}
