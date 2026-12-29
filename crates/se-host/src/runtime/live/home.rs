//! Watch the home name and its machine key. A directory pin can keep the
//! name intact even when every removable file inside has been deleted.
//! Events are hints only. Authority stays with the retained state root.
use se_proc::{NativeSourceRoot, NativeSourceWatch, NativeWatchAction, NativeWatchEvents};
use std::{io, path::Path};

pub(super) struct Watch {
    source: NativeSourceWatch,
    #[cfg(target_os = "macos")]
    home_leaf: std::ffi::OsString,
    #[cfg(target_os = "linux")]
    names: linux::Names,
    #[cfg(target_os = "linux")]
    ready: tokio::io::unix::AsyncFd<std::fs::File>,
    #[cfg(any(windows, target_os = "macos"))]
    ready: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(target_os = "linux")]
mod linux;

impl Watch {
    // Native setup and partial subscription cleanup both run on the pool.
    pub(super) fn arm(home: &Path) -> se_types::Result<Option<Self>> {
        #[cfg(target_os = "macos")]
        let canonical = home.canonicalize().ok();
        #[cfg(target_os = "macos")]
        let Some(home_leaf) = canonical
            .as_deref()
            .and_then(Path::file_name)
            .or_else(|| home.file_name())
        else {
            return Ok(None);
        };
        let Ok(source) = NativeSourceWatch::new() else {
            return Ok(None);
        };
        match Self::subscribe(&source, home) {
            Ok(ready) => Ok(Some(Self {
                source,
                #[cfg(target_os = "macos")]
                home_leaf: home_leaf.to_owned(),
                #[cfg(target_os = "linux")]
                names: ready.0,
                #[cfg(target_os = "linux")]
                ready: ready.1,
                #[cfg(any(windows, target_os = "macos"))]
                ready,
            })),
            Err(_) => {
                retire(source)?;
                Ok(None)
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn subscribe(
        source: &NativeSourceWatch,
        home: &Path,
    ) -> io::Result<(linux::Names, tokio::io::unix::AsyncFd<std::fs::File>)> {
        use std::os::fd::AsFd;
        let ready = crate::process::reactor::register_file(
            std::fs::File::from(source.as_fd().try_clone_to_owned()?),
            tokio::io::Interest::READABLE,
        )?;
        Ok((linux::subscribe(source, home)?, ready))
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn subscribe(
        source: &NativeSourceWatch,
        home: &Path,
    ) -> io::Result<std::sync::Arc<tokio::sync::Notify>> {
        // Windows adds ancestor sentinels to a non-recursive subscription.
        #[cfg(windows)]
        let directory = home;
        #[cfg(target_os = "macos")]
        let directory = home
            .parent()
            .ok_or_else(|| io::Error::other("home has no parent"))?;
        let root = NativeSourceRoot::open(&directory.canonicalize()?)?;
        let ready = std::sync::Arc::new(tokio::sync::Notify::new());
        let signal = ready.clone();
        source.set_signal(std::sync::Arc::new(move || signal.notify_one()))?;
        #[cfg(target_os = "macos")]
        let subscription = source.subscribe_tree(&root)?;
        #[cfg(windows)]
        let subscription = source.subscribe(&root, "")?;
        subscription.ok_or_else(|| io::Error::other("home watch directory disappeared"))?;
        Ok(ready)
    }

    // Native stream retirement may join a worker or callback.
    pub(super) async fn close(self, runtime: &tokio::runtime::Handle) -> se_types::Result<()> {
        runtime
            .spawn_blocking(move || retire(self.source))
            .await
            .map_err(|error| {
                se_core::scope::unreadable("home watcher retirement", &error.to_string())
            })?
    }

    pub(super) async fn changed(&mut self) -> io::Result<()> {
        loop {
            #[cfg(target_os = "linux")]
            self.ready.readable().await?.clear_ready();
            #[cfg(any(windows, target_os = "macos"))]
            self.ready.notified().await;
            if self.drain()? {
                return Ok(());
            }
        }
    }

    fn drain(&self) -> io::Result<bool> {
        let mut bytes = vec![0; 32768];
        let mut relevant = false;
        // Drain through EAGAIN after clearing readiness. A sustained flood
        // gets the same bounded resubscription as a native queue overflow.
        for _ in 0..16 {
            let count = self.source.read(&mut bytes)?;
            if count == 0 {
                return Ok(relevant);
            }
            for event in NativeWatchEvents::new(&bytes[..count]) {
                let event = event?;
                if matches!(
                    event.action,
                    NativeWatchAction::Invalidated
                        | NativeWatchAction::Overflow
                        | NativeWatchAction::RetiredAfterOverflow
                ) {
                    return Err(io::Error::other("home watch requires renewal"));
                }
                #[cfg(target_os = "linux")]
                if !event.name.is_empty()
                    && !event
                        .descriptor
                        .and_then(|wd| self.names.get(&wd))
                        .is_some_and(|names| names.contains(event.name))
                {
                    continue;
                }
                #[cfg(windows)]
                if !event.name.is_empty() && !is_key(event.name) {
                    continue;
                }
                // The macOS stream is relative to the parent. Keep its direct
                // children and only the machine key below our home.
                #[cfg(target_os = "macos")]
                if !macos_relevant(&self.home_leaf, event.name) {
                    continue;
                }
                relevant = true;
            }
        }
        Err(io::Error::other("home watch backlog"))
    }
}

#[cfg(any(test, target_os = "macos"))]
fn macos_relevant(home_leaf: &std::ffi::OsStr, name: &std::ffi::OsStr) -> bool {
    let mut parts = Path::new(name).iter();
    let (Some(dir), Some(file)) = (parts.next(), parts.next()) else {
        return true;
    };
    // FSEvents can use different normalization or case on the same volume.
    // Only reject a sibling when the ASCII comparison is conclusive.
    let different = dir.as_encoded_bytes().is_ascii()
        && home_leaf.as_encoded_bytes().is_ascii()
        && !dir.eq_ignore_ascii_case(home_leaf);
    !different && is_key(file) && parts.next().is_none()
}

#[cfg(any(test, windows, target_os = "macos"))]
fn is_key(name: &std::ffi::OsStr) -> bool {
    name.eq_ignore_ascii_case(std::ffi::OsStr::new("credential"))
}

#[cfg(not(windows))]
fn retire(source: NativeSourceWatch) -> se_types::Result<()> {
    drop(source);
    Ok(())
}

#[cfg(windows)]
fn retire(mut source: NativeSourceWatch) -> se_types::Result<()> {
    if let Err(error) = source.shutdown(std::time::Duration::from_secs(2)) {
        return Err(
            se_core::scope::unreadable("home watcher retirement", &error.to_string()).with_cause(
                PendingWatch {
                    _worker: std::sync::Mutex::new(source),
                },
            ),
        );
    }
    Ok(())
}

// A timeout is not a joined worker. Keep its handle in the shutdown report.
#[cfg(windows)]
struct PendingWatch {
    _worker: std::sync::Mutex<NativeSourceWatch>,
}
#[cfg(windows)]
impl std::fmt::Debug for PendingWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingWatch")
    }
}
#[cfg(windows)]
impl std::fmt::Display for PendingWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("home watcher join is pending")
    }
}
#[cfg(windows)]
impl std::error::Error for PendingWatch {}

#[cfg(test)]
#[test]
fn only_key_changes_in_the_home_wake_the_monitor() -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, time::Duration};

    let root = crate::test_directory::private_directory()?;
    let home = root.join("state");
    fs::create_dir(&home)?;
    let key = home.join("credential");
    fs::write(&key, b"fixture")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut watch = {
        let _entered = rt.enter();
        Watch::arm(&home)?.ok_or("home watch unavailable")?
    };
    #[cfg(target_os = "macos")]
    {
        // Let the setup batch arrive before measuring unrelated writes.
        std::thread::sleep(Duration::from_millis(250));
        watch.source.synchronize(Duration::from_secs(2))?;
        watch.drain()?;
    }
    for name in ["state.db-wal", "state.db-shm", "endpoint.json"] {
        fs::write(home.join(name), b"fixture")?;
    }
    let quiet = rt.block_on(async {
        tokio::time::timeout(Duration::from_millis(250), watch.changed()).await
    });
    fs::rename(key, home.join("saved"))?;
    let changed =
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(3), watch.changed()).await });
    rt.block_on(watch.close(rt.handle()))?;
    assert!(
        quiet.is_err(),
        "unrelated write woke the monitor: {quiet:?}"
    );
    changed??;
    Ok(())
}

#[cfg(test)]
#[test]
fn macos_keeps_ambiguous_key_names_but_ignores_other_descendants() {
    use std::ffi::OsStr;
    let relevant = |home: &str, path: &str| macos_relevant(OsStr::new(home), OsStr::new(path));
    assert!(relevant("state", "state"));
    assert!(relevant("state", "STATE/Credential"));
    assert!(relevant("caf\u{e9}", "cafe\u{301}/credential"));
    assert!(!relevant("state", "sibling/credential"));
    assert!(!relevant("caf\u{e9}", "cafe\u{301}/state.db-wal"));
    assert!(!relevant("state", "state/sessions/credential"));
}
