//! Observe the parent entry, since an open home handle can delay delete-self.
//! Events are hints only. Authority stays with the retained state root.
use se_proc::{NativeSourceRoot, NativeSourceWatch, NativeWatchAction, NativeWatchEvents};
use std::{io, path::Path};

pub(super) struct Watch {
    source: NativeSourceWatch,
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
        let Ok(source) = NativeSourceWatch::new() else {
            return Ok(None);
        };
        match Self::subscribe(&source, home) {
            Ok(ready) => Ok(Some(Self {
                source,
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
        let parent = home
            .parent()
            .ok_or_else(|| io::Error::other("home has no parent"))?;
        let root = NativeSourceRoot::open(&parent.canonicalize()?)?;
        let ready = std::sync::Arc::new(tokio::sync::Notify::new());
        let signal = ready.clone();
        source.set_signal(std::sync::Arc::new(move || signal.notify_one()))?;
        #[cfg(target_os = "macos")]
        let subscription = source.subscribe_tree(&root)?;
        #[cfg(windows)]
        let subscription = source.subscribe(&root, "")?;
        subscription.ok_or_else(|| io::Error::other("home parent disappeared"))?;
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
                    return Err(io::Error::other("home parent watch requires renewal"));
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
                // A macOS tree subscription includes all descendant writes.
                #[cfg(target_os = "macos")]
                if Path::new(event.name).components().count() > 1 {
                    continue;
                }
                relevant = true;
            }
        }
        Err(io::Error::other("home parent watch backlog"))
    }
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
