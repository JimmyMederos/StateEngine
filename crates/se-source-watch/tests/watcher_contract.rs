//! Bounded native file-event delivery on macOS: the buffer contract, stream
//! accounting, and one live end-to-end event smoke test.
//!
//! The watcher is macOS-only; every other platform compiles this file to an
//! empty test binary, because it publishes no symbols there.
#![cfg(target_os = "macos")]

use se_source_watch::fsevents::Watcher;
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn Error>>;

/// The smallest and largest buffers the native reader accepts.
const MIN_BUFFER: usize = 4096;
const MAX_BUFFER: usize = 32768;

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "se-fsevents-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_reader_rejects_every_buffer_outside_its_bounded_range() -> Check {
    let watcher = Watcher::new()?;
    for length in [0usize, 1, MIN_BUFFER - 1, MAX_BUFFER + 1, 65536] {
        let mut buffer = vec![0u8; length];
        let error = watcher
            .read(&mut buffer)
            .err()
            .ok_or_else(|| format!("a {length}-byte watch buffer was accepted"))?;
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::InvalidData,
            "a {length}-byte watch buffer was refused for the wrong reason: {error}"
        );
    }
    Ok(())
}

#[test]
fn a_fresh_watcher_reads_nothing_and_its_first_bound_is_honoured() -> Check {
    let watcher = Watcher::new()?;
    let mut buffer = [0u8; MIN_BUFFER];
    assert_eq!(
        watcher.read(&mut buffer)?,
        0,
        "a watcher with no subscriptions reported events"
    );
    let mut largest = [0u8; MAX_BUFFER];
    assert_eq!(watcher.read(&mut largest)?, 0);
    Ok(())
}

#[test]
fn subscriptions_take_distinct_identifiers_and_stop_at_the_capacity() -> Check {
    let scratch = Scratch::new("streams")?;
    let watcher = Watcher::new()?;
    // The native stream capacity is three; a fourth subscription must refuse
    // rather than grow an unbounded watch set.
    let mut identifiers = Vec::new();
    for index in 0..3 {
        let root = scratch.path().join(format!("tree-{index}"));
        fs::create_dir(&root)?;
        identifiers.push(watcher.subscribe_tree(&root)?);
    }
    let unique: std::collections::BTreeSet<u32> = identifiers.iter().copied().collect();
    assert_eq!(
        unique.len(),
        identifiers.len(),
        "two subscriptions share one identifier: {identifiers:?}"
    );
    let extra = scratch.path().join("tree-3");
    fs::create_dir(&extra)?;
    let error = watcher
        .subscribe_tree(&extra)
        .err()
        .ok_or("the watch capacity was exceeded without a refusal")?;
    assert!(
        error.to_string().contains("capacity"),
        "the capacity refusal does not name its cause: {error}"
    );
    // darwin checks stream capacity before canonicalizing, so the missing-path
    // probe needs a fresh watcher instead of the saturated one above.
    let fresh = Watcher::new()?;
    let absent = fresh
        .subscribe_tree(&scratch.path().join("never-created"))
        .err()
        .ok_or("subscribing to a missing path succeeded")?;
    assert_eq!(
        absent.kind(),
        std::io::ErrorKind::NotFound,
        "the missing-path refusal did not report NotFound: {absent}"
    );
    Ok(())
}

#[test]
fn a_barrier_on_an_idle_watcher_completes_within_its_timeout() -> Check {
    let watcher = Watcher::new()?;
    watcher.synchronize(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn a_change_inside_a_watched_tree_is_delivered() -> Check {
    let scratch = Scratch::new("live")?;
    let root = scratch.path().join("watched");
    fs::create_dir(&root)?;
    let watcher = Watcher::new()?;
    watcher.subscribe_tree(&root)?;
    // Event delivery is asynchronous and coalesced, so write and drain until
    // something arrives, inside a bounded total budget.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut observed = 0usize;
    for counter in 0.. {
        fs::write(root.join(format!("event-{counter}.txt")), b"change")?;
        watcher.synchronize(Duration::from_millis(250))?;
        let mut buffer = [0u8; MIN_BUFFER];
        observed += watcher.read(&mut buffer)?;
        if observed > 0 || std::time::Instant::now() > deadline {
            break;
        }
    }
    assert!(
        observed > 0,
        "no file event was delivered for a change inside a watched tree"
    );
    Ok(())
}
