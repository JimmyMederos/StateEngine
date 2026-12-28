use super::*;
use std::os::unix::{fs::symlink, net::UnixListener};
type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
#[path = "../../../../../../test-support/directory.rs"]
#[allow(
    clippy::duplicate_mod,
    reason = "Independent fixture modules also compile together in native unit tests."
)]
mod directory;
struct Fixture {
    root: directory::PrivateDirectory,
    socket: PathBuf,
    record: PathBuf,
    target: PathBuf,
    value: Record,
}
impl Fixture {
    fn new(alias: bool) -> Check<Self> {
        let root = directory::private_directory()?;
        let listen = root.join("listen");
        se_proc::NativeStateFiles::create(&listen)?;
        let parent = private_parent(&listen)?;
        let socket = listen.join("s");
        let target = if alias {
            let directory = root.join(format!("codex-daemon-{}", parent.uid()));
            se_proc::NativeStateFiles::create(&directory)?;
            directory.join(se_types::hex_lower(&Sha256::digest(
                socket.as_os_str().as_bytes(),
            )))
        } else {
            socket.clone()
        };
        let listener = UnixListener::bind(&target)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
        if alias {
            symlink(&target, &socket)?;
        }
        drop(listener);
        let value = Record {
            session: se_types::SessionId::from_parts(1_700_000_000_000, [1; 10])?,
            socket: NativePath::from_local(socket.clone())?,
            device: parent.dev(),
            inode: parent.ino(),
        };
        let record = root.join("codex-runtime.json");
        let files = se_proc::NativeStateFiles::open(&root)?;
        let mut staging = files.create_staging(&root)?;
        staging.file.write_all(&serde_json::to_vec(&value)?)?;
        drop(staging.file);
        files.publish_no_replace(&staging.path, &record)?;
        Ok(Self {
            root,
            socket,
            record,
            target,
            value,
        })
    }
    fn cleanup(&self) -> Check {
        // All names were created here; never recurse or follow links.
        for path in [
            &self.socket,
            &self.target,
            &sidecar(&self.record),
            &self.record,
        ] {
            if metadata(path)?.is_some() {
                std::fs::remove_file(path)?;
            }
        }
        if self.target != self.socket {
            std::fs::remove_dir(self.target.parent().ok_or("owned endpoint parent absent")?)?;
        }
        std::fs::remove_dir(self.socket.parent().ok_or("owned endpoint parent absent")?)?;
        std::fs::remove_dir(&self.root)?;
        Ok(())
    }
}
#[test]
fn direct_and_stock_alias_are_pinned_and_retired_without_removing_vendor_parent() -> Check {
    for alias in [false, true] {
        let f = Fixture::new(alias)?;
        prepare(&f.socket, &f.record, &f.value.session)?;
        assert_eq!(
            CodexHarness::retained_socket(&f.record, &f.value.session)?,
            f.socket
        );
        prepare(&f.socket, &f.record, &f.value.session)?;
        retire(
            &launch_directory(&f.record)?,
            &f.socket,
            &f.record,
            &f.value,
        )?;
        assert!(metadata(&f.socket)?.is_none());
        assert!(metadata(&f.target)?.is_none());
        assert!(
            f.target
                .parent()
                .ok_or("owned endpoint parent absent")?
                .is_dir()
        );
        f.cleanup()?;
    }
    Ok(())
}
#[test]
fn recovery_requires_the_original_session_and_endpoint_journal() -> Check {
    let f = Fixture::new(false)?;
    assert!(CodexHarness::retained_socket(&f.record, &f.value.session).is_err());
    assert!(metadata(&sidecar(&f.record))?.is_none());
    prepare(&f.socket, &f.record, &f.value.session)?;
    let other = se_types::SessionId::from_parts(1_700_000_000_000, [2; 10])?;
    assert!(CodexHarness::retained_socket(&f.record, &other).is_err());
    let held = f.root.join("original-endpoint");
    std::fs::rename(sidecar(&f.record), &held)?;
    assert!(CodexHarness::retained_socket(&f.record, &f.value.session).is_err());
    assert!(metadata(&sidecar(&f.record))?.is_none());
    std::fs::rename(held, sidecar(&f.record))?;
    retire(
        &launch_directory(&f.record)?,
        &f.socket,
        &f.record,
        &f.value,
    )?;
    f.cleanup()
}
#[test]
fn substituted_socket_or_non_stock_alias_refuses_without_removing_the_leaf() -> Check {
    let f = Fixture::new(true)?;
    prepare(&f.socket, &f.record, &f.value.session)?;
    // Keep the displaced inode allocated, preventing inode reuse.
    let displaced = f.target.with_extension("original");
    std::fs::rename(&f.target, &displaced)?;
    let listener = UnixListener::bind(&f.target)?;
    assert!(
        retire(
            &launch_directory(&f.record)?,
            &f.socket,
            &f.record,
            &f.value
        )
        .is_err()
    );
    assert!(f.target.exists());
    drop(listener);
    std::fs::remove_file(&f.target)?;
    std::fs::rename(displaced, &f.target)?;
    retire(
        &launch_directory(&f.record)?,
        &f.socket,
        &f.record,
        &f.value,
    )?;
    f.cleanup()?;
    let f = Fixture::new(true)?;
    std::fs::remove_file(&f.socket)?;
    symlink(f.target.with_extension("foreign"), &f.socket)?;
    assert!(prepare(&f.socket, &f.record, &f.value.session).is_err());
    assert!(
        retire(
            &launch_directory(&f.record)?,
            &f.socket,
            &f.record,
            &f.value
        )
        .is_err()
    );
    assert!(metadata(&f.socket)?.is_some());
    assert!(f.target.exists());
    f.cleanup()?;
    Ok(())
}
#[test]
fn failed_readiness_cleans_owned_alias_after_vendor_removes_target() -> Check {
    let f = Fixture::new(true)?;
    std::fs::remove_file(&f.target)?;
    retire(
        &launch_directory(&f.record)?,
        &f.socket,
        &f.record,
        &f.value,
    )?;
    assert!(metadata(&f.socket)?.is_none());
    assert!(
        f.target
            .parent()
            .ok_or("owned endpoint parent absent")?
            .is_dir()
    );
    f.cleanup()?;
    Ok(())
}

#[test]
fn swapped_launch_directory_cannot_donate_an_endpoint_journal() -> Check {
    let f = Fixture::new(false)?;
    prepare(&f.socket, &f.record, &f.value.session)?;
    let original = launch_directory(&f.record)?;
    let journal = sidecar(&f.record);
    let bytes = std::fs::read(&journal)?;
    let moved = f.root.with_extension("moved");
    std::fs::rename(&*f.root, &moved)?;
    let replacement = se_proc::NativeStateFiles::create(&f.root)?;
    let mut staging = replacement.create_staging(&f.root)?;
    staging.file.write_all(&bytes)?;
    drop(staging.file);
    replacement.publish_no_replace(&staging.path, &journal)?;
    assert!(retire(&original, &f.socket, &f.record, &f.value).is_err());
    assert_eq!(std::fs::read(&journal)?, bytes);
    drop(replacement);
    std::fs::remove_file(journal)?;
    std::fs::remove_dir(&*f.root)?;
    std::fs::rename(moved, &*f.root)?;
    f.cleanup()
}

#[test]
fn already_absent_alias_directory_does_not_strand_the_journal() -> Check {
    let f = Fixture::new(true)?;
    prepare(&f.socket, &f.record, &f.value.session)?;
    let files = launch_directory(&f.record)?;
    std::fs::remove_file(&f.socket)?;
    let parent = f.socket.parent().ok_or("missing listen parent")?;
    std::fs::remove_dir(parent)?;
    retire_endpoint(&files, &f.socket, &f.record, &f.value)?;
    assert!(!sidecar(&f.record).try_exists()?);
    assert!(!f.target.try_exists()?);
    assert!(!parent.try_exists()?);
    drop(files);
    std::fs::remove_file(&f.record)?;
    std::fs::remove_dir(f.target.parent().ok_or("missing target parent")?)?;
    Ok(())
}
