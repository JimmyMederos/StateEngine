//! Protected state-file staging, publication, readback and owned-file custody,
//! exercised against real throwaway state directories.
use se_state_files::{DirectoryRemoval, NativeStateFiles, OwnedFile, StateFileErrorCode};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn Error>>;

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// A throwaway parent directory removed on drop, named uniquely per run.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "se-state-files-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn child(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// A protected state root created inside this scratch parent.
    fn state(&self, name: &str) -> Result<NativeStateFiles, Box<dyn Error>> {
        Ok(NativeStateFiles::create(&self.child(name))?)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Protected roots deny traversal to others; restore it so removal works.
        #[cfg(unix)]
        if let Ok(entries) = fs::read_dir(&self.0) {
            use std::os::unix::fs::PermissionsExt;
            for entry in entries.flatten() {
                let _ = fs::set_permissions(
                    entry.path(),
                    fs::Permissions::from_mode(if entry.path().is_dir() { 0o755 } else { 0o644 }),
                );
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_staged(
    state: &NativeStateFiles,
    directory: &Path,
    bytes: &[u8],
) -> Result<PathBuf, Box<dyn Error>> {
    let mut staged = state.create_staging(directory)?;
    use std::io::Write;
    staged.file.write_all(bytes)?;
    staged.file.sync_all()?;
    drop(staged.file);
    Ok(staged.path)
}

#[test]
fn a_new_state_root_is_created_and_a_missing_root_is_never_invented() -> Check {
    let scratch = ScratchDir::new("create-root")?;
    let location = scratch.child("state");
    let state = NativeStateFiles::create(&location)?;
    assert_eq!(state.root(), location);
    assert!(location.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&location)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "a new state root is not owner-only");
    }
    let absent = scratch.child("never-created");
    let error = NativeStateFiles::open(&absent)
        .err()
        .ok_or("opening a missing state root succeeded")?;
    assert!(
        !absent.exists(),
        "opening a missing state root created it: {error}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_unsafe_existing_root_is_refused_and_never_chmod_repaired() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let scratch = ScratchDir::new("unsafe-root")?;
    let location = scratch.child("loose");
    fs::create_dir(&location)?;
    fs::set_permissions(&location, fs::Permissions::from_mode(0o777))?;
    let error = NativeStateFiles::create(&location)
        .err()
        .ok_or("an existing world-writable root was accepted")?;
    assert_eq!(error.code, StateFileErrorCode::LocationUnsafe);
    let mode = fs::metadata(&location)?.permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o777,
        "the refusal repaired permissions instead of refusing"
    );
    Ok(())
}

#[test]
fn staging_produces_a_unique_protected_name_inside_its_directory() -> Check {
    let scratch = ScratchDir::new("staging")?;
    let state = scratch.state("state")?;
    let directory = state.root().join("directory");
    state.prepare_new_directory(&directory)?;
    let mut seen: Vec<PathBuf> = Vec::new();
    for _ in 0..4 {
        let staged = state.create_staging(&directory)?;
        let name = staged
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .ok_or("staging name is not UTF-8")?;
        let suffix = name
            .strip_prefix(".se-stage-")
            .ok_or_else(|| format!("staging name is not a staging name: {name}"))?;
        assert_eq!(
            suffix.len(),
            32,
            "staging nonce is not 32 characters: {name}"
        );
        assert!(
            suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "staging nonce is not lowercase hex: {name}"
        );
        assert_eq!(staged.path.parent(), Some(directory.as_path()));
        assert!(staged.path.exists(), "the staged name is not on disk");
        seen.push(staged.path.clone());
        drop(staged.file);
    }
    let unique: BTreeSet<&PathBuf> = seen.iter().collect();
    assert_eq!(unique.len(), seen.len(), "two stagings reused one name");
    Ok(())
}

#[test]
fn publication_moves_a_staged_file_and_leaves_no_residue() -> Check {
    let scratch = ScratchDir::new("publish")?;
    let state = scratch.state("state")?;
    let staged = write_staged(&state, state.root(), b"published bytes")?;
    let destination = state.root().join("state.db");
    state.publish_no_replace(&staged, &destination)?;
    assert!(!staged.exists(), "the staging name survived publication");
    assert_eq!(fs::read(&destination)?, b"published bytes");
    // Readback witnesses the published file as present.
    assert!(state.readback(&destination)?.is_some());
    Ok(())
}

#[test]
fn publication_refuses_a_destination_that_is_not_a_fresh_staging_name() -> Check {
    let scratch = ScratchDir::new("publish-refusal")?;
    let state = scratch.state("state")?;
    let plain = state.root().join("plain.txt");
    fs::write(&plain, b"plain")?;
    let destination = state.root().join("moved.txt");
    let error = state
        .publish_no_replace(&plain, &destination)
        .err()
        .ok_or("publishing a non-staging name succeeded")?;
    assert_eq!(error.code, StateFileErrorCode::LocationUnsafe);
    assert!(plain.exists(), "the refused publication moved the source");
    assert!(!destination.exists());

    // Publishing onto a name that already exists preserves the incumbent.
    let staged = write_staged(&state, state.root(), b"replacement")?;
    let collision = state
        .publish_no_replace(&staged, &plain)
        .err()
        .ok_or("publication overwrote an existing file")?;
    assert_eq!(collision.code, StateFileErrorCode::AlreadyExists);
    assert_eq!(fs::read(&plain)?, b"plain", "the incumbent changed");
    assert!(
        staged.exists(),
        "the refused publication lost the staged file"
    );
    Ok(())
}

#[test]
fn readback_separates_witnessed_absence_from_a_present_file() -> Check {
    let scratch = ScratchDir::new("readback")?;
    let state = scratch.state("state")?;
    let absent = state.root().join("absent.db");
    assert!(
        state.readback(&absent)?.is_none(),
        "an absent file was reported present"
    );
    let staged = write_staged(&state, state.root(), b"present")?;
    let present = state.root().join("present.db");
    state.publish_no_replace(&staged, &present)?;
    assert!(state.readback(&present)?.is_some());
    Ok(())
}

#[test]
fn every_state_operation_refuses_a_path_outside_the_held_root() -> Check {
    let scratch = ScratchDir::new("escape")?;
    let state = scratch.state("state")?;
    let outside = scratch.child("outside");
    fs::create_dir(&outside)?;
    let stray = outside.join("stray.db");
    fs::write(&stray, b"stray")?;

    let read = state
        .readback(&stray)
        .err()
        .ok_or("readback reached outside the held root")?;
    assert_eq!(read.code, StateFileErrorCode::LocationUnsafe);

    let staging = state
        .create_staging(&outside)
        .err()
        .ok_or("staging was created outside the held root")?;
    assert_eq!(staging.code, StateFileErrorCode::LocationUnsafe);

    // A relative path is not an admitted state path either.
    let relative = state
        .readback(Path::new("state.db"))
        .err()
        .ok_or("a relative path was admitted")?;
    assert_eq!(relative.code, StateFileErrorCode::LocationUnsafe);
    assert_eq!(
        fs::read(&stray)?,
        b"stray",
        "a refusal modified outside data"
    );
    Ok(())
}

#[test]
fn retiring_staging_requires_a_fresh_empty_staging_name() -> Check {
    let scratch = ScratchDir::new("retire")?;
    let state = scratch.state("state")?;
    let empty = state.create_staging(state.root())?;
    let retained = state.retire_empty_staging(empty)?;
    assert_eq!(retained.metadata()?.len(), 0);

    // A populated staging file may not become anonymous.
    let staged = write_staged(&state, state.root(), b"occupied")?;
    let occupied = se_state_files::ProtectedStateStaging {
        path: staged.clone(),
        file: state.readback(&staged)?.ok_or("the staged file vanished")?,
    };
    let error = state
        .retire_empty_staging(occupied)
        .err()
        .ok_or("a populated staging file was retired")?;
    assert_eq!(error.code, StateFileErrorCode::LocationUnsafe);
    assert!(staged.exists(), "the refused retirement deleted the file");
    Ok(())
}

/// Another empty file at the staging name is not the one being retired.
#[cfg(unix)]
#[test]
fn retiring_staging_keeps_an_empty_file_that_took_its_name() -> Check {
    use std::os::unix::fs::MetadataExt;
    let names = |root: &Path| -> std::io::Result<BTreeSet<PathBuf>> {
        fs::read_dir(root)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect()
    };
    let scratch = ScratchDir::new("retire-replaced")?;
    let state = scratch.state("state")?;
    let original = state.create_staging(state.root())?;
    let replacement = state.create_staging(state.root())?;
    let (name, aside) = (original.path.clone(), state.root().join("aside"));
    fs::rename(&name, &aside)?;
    fs::rename(&replacement.path, &name)?;
    let error = state
        .retire_empty_staging(original)
        .err()
        .ok_or("a replacement was retired as the original staging file")?;
    assert_eq!(error.code, StateFileErrorCode::LocationUnsafe);
    assert_eq!(
        fs::metadata(&name)?.ino(),
        replacement.file.metadata()?.ino()
    );
    assert_eq!(names(state.root())?, BTreeSet::from([name, aside]));
    Ok(())
}

#[test]
fn owned_removal_verifies_the_digest_before_unlinking() -> Check {
    let scratch = ScratchDir::new("owned-remove")?;
    let path = scratch.child("secret");
    OwnedFile::create_new(&path, b"secret bytes")?;
    let observed = {
        let mut file = OwnedFile::open(&path)?.ok_or("the created file is absent")?;
        file.sha256()?
    };
    assert_eq!(observed, digest(b"secret bytes"));

    let wrong = OwnedFile::open(&path)?.ok_or("the file became absent")?;
    let error = wrong
        .remove([0u8; 32])
        .err()
        .ok_or("removal accepted a foreign digest")?;
    assert_eq!(error.code, StateFileErrorCode::SourceChanged);
    assert!(path.exists(), "the refused removal unlinked the file");

    let exact = OwnedFile::open(&path)?.ok_or("the file became absent")?;
    exact.remove(observed)?;
    assert!(!path.exists(), "the verified removal left the file behind");
    assert!(
        OwnedFile::open(&path)?.is_none(),
        "removal is not witnessed"
    );
    Ok(())
}

#[test]
fn owned_replacement_verifies_the_digest_and_preserves_the_content() -> Check {
    let scratch = ScratchDir::new("owned-replace")?;
    let path = scratch.child("profile");
    OwnedFile::create_new(&path, b"original")?;
    let original = {
        let mut file = OwnedFile::open(&path)?.ok_or("the created file is absent")?;
        file.sha256()?
    };
    let stale = OwnedFile::open(&path)?.ok_or("the file became absent")?;
    let error = stale
        .replace(digest(b"different"), b"replaced")
        .err()
        .ok_or("replacement accepted a stale digest")?;
    assert_eq!(error.code, StateFileErrorCode::SourceChanged);
    {
        let mut file = OwnedFile::open(&path)?.ok_or("the file became absent")?;
        assert_eq!(file.read(64)?, b"original", "the refused replacement wrote");
    }
    let current = OwnedFile::open(&path)?.ok_or("the file became absent")?;
    current.replace(original, b"replaced")?;
    let mut reopened = OwnedFile::open(&path)?.ok_or("the file became absent")?;
    assert_eq!(reopened.read(64)?, b"replaced");
    Ok(())
}

#[test]
fn owned_read_enforces_its_bound_without_truncating_silently() -> Check {
    let scratch = ScratchDir::new("owned-read")?;
    let path = scratch.child("bounded");
    OwnedFile::create_new(&path, b"0123456789")?;
    {
        let mut file = OwnedFile::open(&path)?.ok_or("the created file is absent")?;
        assert_eq!(file.read(10)?, b"0123456789");
    }
    let mut file = OwnedFile::open(&path)?.ok_or("the file became absent")?;
    let error = file
        .read(9)
        .err()
        .ok_or("a nine-byte bound returned ten bytes")?;
    assert_eq!(error.code, StateFileErrorCode::Unsupported);
    Ok(())
}

#[test]
fn a_staging_pin_refuses_a_name_that_is_not_a_staging_name() -> Check {
    let scratch = ScratchDir::new("staging-pin")?;
    let plain = scratch.child("plain.txt");
    fs::write(&plain, b"plain")?;
    let error = OwnedFile::open_staging(&plain)
        .err()
        .ok_or("a staging pin accepted an ordinary name")?;
    assert_eq!(error.code, StateFileErrorCode::LocationUnsafe);
    assert!(
        OwnedFile::open(&plain)?.is_some(),
        "the refusal removed the file"
    );
    Ok(())
}

#[test]
fn directory_preparation_refuses_an_incumbent_and_a_grandchild() -> Check {
    let scratch = ScratchDir::new("prepare")?;
    let state = scratch.state("state")?;
    let direct = state.root().join("direct");
    state.prepare_new_directory(&direct)?;
    assert!(direct.is_dir());

    // An incumbent directory is preserved and refused, never reused.
    let error = state
        .prepare_new_directory(&direct)
        .err()
        .ok_or("an incumbent directory was reused")?;
    assert_eq!(error.code, StateFileErrorCode::AlreadyExists);
    assert!(direct.is_dir());

    // A grandchild is not an immediate child of the held root.
    let nested = direct.join("nested");
    let refused = state
        .prepare_new_directory(&nested)
        .err()
        .ok_or("a grandchild directory was prepared")?;
    assert_eq!(refused.code, StateFileErrorCode::LocationUnsafe);
    Ok(())
}

#[test]
fn empty_directory_removal_reports_each_distinct_outcome() -> Check {
    let scratch = ScratchDir::new("remove-directory")?;
    let empty = scratch.child("empty");
    fs::create_dir(&empty)?;
    assert_eq!(
        se_state_files::remove_empty_directory(&empty)?,
        DirectoryRemoval::Removed
    );
    assert!(!empty.exists());
    assert_eq!(
        se_state_files::remove_empty_directory(&empty)?,
        DirectoryRemoval::AlreadyAbsent
    );
    let occupied = scratch.child("occupied");
    fs::create_dir(&occupied)?;
    fs::write(occupied.join("inner.txt"), b"inner")?;
    assert_eq!(
        se_state_files::remove_empty_directory(&occupied)?,
        DirectoryRemoval::NotEmpty
    );
    assert!(
        occupied.join("inner.txt").exists(),
        "removal destroyed contents"
    );
    Ok(())
}

#[test]
fn recovery_inventory_lists_only_native_recovery_siblings() -> Check {
    let scratch = ScratchDir::new("scan")?;
    let directory = scratch.child("scan-target");
    fs::create_dir(&directory)?;
    let nonce = "0123456789abcdef0123456789abcdef";
    fs::write(directory.join(format!(".se-edit-backup-{nonce}")), b"a")?;
    fs::write(directory.join(format!(".se-stage-{nonce}")), b"b")?;
    fs::write(directory.join("ordinary.txt"), b"c")?;
    let found = se_state_files::scan_recovery(&directory)?;
    assert_eq!(found.len(), 1, "unexpected recovery inventory: {found:?}");
    assert_eq!(
        found[0].file_name().and_then(|name| name.to_str()),
        Some(format!(".se-edit-backup-{nonce}").as_str())
    );
    // A missing directory refuses with the raw absence as its cause rather
    // than reporting an empty inventory.
    let absent = se_state_files::scan_recovery(&scratch.child("absent"))
        .err()
        .ok_or("scanning an absent directory reported an inventory")?;
    assert_eq!(absent.code, StateFileErrorCode::Unreadable);
    assert!(
        absent
            .source
            .as_ref()
            .is_some_and(|source| source.kind() == std::io::ErrorKind::NotFound),
        "the absent-directory refusal lost its cause: {absent:?}"
    );
    Ok(())
}

#[test]
fn artifact_recognition_requires_the_exact_native_nonce_shape() -> Check {
    use std::ffi::OsStr;
    let nonce = "0123456789abcdef0123456789abcdef";
    assert!(NativeStateFiles::is_recovery_artifact(OsStr::new(
        &format!(".se-stage-{nonce}")
    )));
    assert!(NativeStateFiles::is_recovery_artifact(OsStr::new(
        &format!(".se-edit-backup-{nonce}")
    )));
    assert!(NativeStateFiles::is_directory_artifact(OsStr::new(
        &format!(".se-dir-stage-{nonce}")
    )));
    // A short, upper-case, or foreign suffix is not a native artifact.
    assert!(!NativeStateFiles::is_recovery_artifact(OsStr::new(
        ".se-stage-abc"
    )));
    assert!(!NativeStateFiles::is_recovery_artifact(OsStr::new(
        &format!(".se-stage-{}", nonce.to_uppercase())
    )));
    assert!(!NativeStateFiles::is_recovery_artifact(OsStr::new(
        "state.db"
    )));
    // Directory artifacts are not recovery artifacts and the reverse holds.
    assert!(!NativeStateFiles::is_recovery_artifact(OsStr::new(
        &format!(".se-dir-stage-{nonce}")
    )));
    assert!(!NativeStateFiles::is_directory_artifact(OsStr::new(
        &format!(".se-stage-{nonce}")
    )));
    assert!(!NativeStateFiles::is_recovery_artifact(OsStr::new("")));
    Ok(())
}

#[cfg(unix)]
#[test]
fn owned_custody_refuses_a_symlink_instead_of_following_it() -> Check {
    let scratch = ScratchDir::new("owned-symlink")?;
    let real = scratch.child("real.txt");
    fs::write(&real, b"real")?;
    let link = scratch.child("link.txt");
    std::os::unix::fs::symlink(&real, &link)?;
    let error = OwnedFile::open(&link)
        .err()
        .ok_or("owned custody followed a symlink")?;
    assert_eq!(error.code, StateFileErrorCode::LocationUnsafe);
    assert!(real.exists(), "the refusal reached through the link");
    // A hard link is equally refused: custody belongs to one directory entry.
    let second = scratch.child("hard.txt");
    fs::hard_link(&real, &second)?;
    let hard = OwnedFile::open(&second)
        .err()
        .ok_or("owned custody accepted a hard link")?;
    assert_eq!(hard.code, StateFileErrorCode::LocationUnsafe);
    Ok(())
}

#[cfg(unix)]
#[test]
fn owned_custody_refuses_a_fifo_without_blocking_on_it() -> Check {
    use std::os::unix::ffi::OsStrExt;
    let scratch = ScratchDir::new("owned-fifo")?;
    let fifo = scratch.child("pipe");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes())?;
    // SAFETY: `mkfifo` creates one named pipe at a path this test owns, with an
    // owner-only mode; the return value is checked before any further use.
    let created = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
    assert_eq!(
        created,
        0,
        "mkfifo failed: {}",
        std::io::Error::last_os_error()
    );
    assert!(
        OwnedFile::open(&fifo).is_err(),
        "owned custody accepted a non-regular file"
    );
    assert!(fifo.exists(), "the refusal removed the pipe");
    Ok(())
}
