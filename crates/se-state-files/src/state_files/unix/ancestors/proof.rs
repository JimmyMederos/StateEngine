//! A completed private-group proof belongs to this process and one unchanged
//! ancestor. Directory metadata and the private final root are still checked
//! on every traversal; account authority is never serialized or shared.
use super::*;
use std::{fs::Metadata, sync::Mutex};

// Directory ctime also tracks unrelated child creation and removal.
// Compare the pinned object and its access policy across account lookup.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    process: u32,
    user: libc::uid_t,
    group: libc::gid_t,
    device: u64,
    inode: u64,
    owner: u32,
    directory_group: u32,
    mode: u32,
}
impl Stamp {
    fn read(meta: &Metadata) -> Self {
        Self {
            process: std::process::id(),
            // SAFETY: immutable observations of the actual process credentials.
            user: unsafe { libc::geteuid() },
            // SAFETY: immutable observation; credential changes invalidate reuse.
            group: unsafe { libc::getegid() },
            device: meta.dev(),
            inode: meta.ino(),
            owner: meta.uid(),
            directory_group: meta.gid(),
            mode: meta.mode(),
        }
    }
}
pub(super) fn private_group(file: &File, meta: &Metadata, path: &Path) -> Result<bool> {
    static PROOFS: Mutex<Vec<Stamp>> = Mutex::new(Vec::new());
    const MAX_PROOFS: usize = 64;
    let stamp = Stamp::read(meta);
    let mut proofs = PROOFS
        .lock()
        .map_err(|_| unsafe_path("native ancestor proof lock poisoned", path))?;
    if proofs.contains(&stamp) {
        return Ok(true);
    }
    // Never remember false, incomplete or unreadable account observations.
    if !super::private_group(meta.gid(), path)? {
        return Ok(false);
    }
    recheck(file, path, stamp)?;
    // Retain only the newest proof for this directory and process.
    proofs.retain(|prior| {
        prior.process == stamp.process
            && !(prior.device == stamp.device && prior.inode == stamp.inode)
    });
    if proofs.len() < MAX_PROOFS {
        proofs.push(stamp);
    }
    Ok(true)
}

fn recheck(file: &File, path: &Path, stamp: Stamp) -> Result<()> {
    let after = file
        .metadata()
        .map_err(|e| io_error("recheck proven ancestor", path, e))?;
    if Stamp::read(&after) != stamp {
        return Err(failure(
            StateFileErrorCode::SourceChanged,
            "ancestor changed during native account proof",
            path,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn group_proof_ignores_siblings_but_rejects_permission_changes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!(
            "ancestor-proof-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir(&root)?;
        let dir = File::open(&root)?;
        dir.set_permissions(std::fs::Permissions::from_mode(0o770))?;
        let before = Stamp::read(&dir.metadata()?);
        let sibling = root.join("sibling");
        File::create_new(&sibling)?;
        recheck(&dir, &root, before)?;
        std::fs::remove_file(sibling)?;
        recheck(&dir, &root, before)?;
        dir.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        let result = recheck(&dir, &root, before);
        std::fs::remove_dir(root)?;
        assert!(matches!(result, Err(error) if error.code == StateFileErrorCode::SourceChanged));
        Ok(())
    }
}
