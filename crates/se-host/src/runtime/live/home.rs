//! Observe the parent entry, since an open home handle can delay delete-self.
//! Events are hints only. Authority stays with the retained state root.
use se_proc::{NativeSourceRoot, NativeSourceWatch, NativeWatchAction, NativeWatchEvents};
use std::{io, path::Path};

pub(super) struct Watch {
    source: NativeSourceWatch,
    #[cfg(target_os = "linux")]
    leaf: std::ffi::OsString,
    #[cfg(target_os = "linux")]
    ready: tokio::io::unix::AsyncFd<std::fs::File>,
    #[cfg(any(windows, target_os = "macos"))]
    ready: std::sync::Arc<tokio::sync::Notify>,
}

impl Watch {
    pub(super) fn arm(home: &Path) -> io::Result<Self> {
        let parent = home
            .parent()
            .ok_or_else(|| io::Error::other("home has no parent"))?;
        let root = NativeSourceRoot::open(&parent.canonicalize()?)?;
        let source = NativeSourceWatch::new()?;
        #[cfg(target_os = "linux")]
        let ready = {
            use std::os::fd::AsFd;
            crate::process::reactor::register_file(
                std::fs::File::from(source.as_fd().try_clone_to_owned()?),
                tokio::io::Interest::READABLE,
            )?
        };
        #[cfg(any(windows, target_os = "macos"))]
        let ready = {
            let ready = std::sync::Arc::new(tokio::sync::Notify::new());
            let signal = ready.clone();
            source.set_signal(std::sync::Arc::new(move || signal.notify_one()))?;
            ready
        };
        #[cfg(target_os = "macos")]
        let subscription = source.subscribe_tree(&root)?;
        #[cfg(not(target_os = "macos"))]
        let subscription = source.subscribe(&root, "")?;
        subscription.ok_or_else(|| io::Error::other("home parent disappeared"))?;
        Ok(Self {
            source,
            ready,
            #[cfg(target_os = "linux")]
            leaf: home
                .file_name()
                .ok_or_else(|| io::Error::other("missing home name"))?
                .to_owned(),
        })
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
                if !event.name.is_empty() && event.name != self.leaf {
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
