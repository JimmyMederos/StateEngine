//! glibc's process-wide free-page reclaim, without changing allocation policy.
//!
//! This is the host's only memory release. It deliberately does not advise
//! address ranges read from `/proc/self/smaps`: in a live multi-threaded
//! host that snapshot is stale by the time it is used, because a concurrent
//! `dlclose`/`munmap` can free a listed range and a heap arena, thread stack
//! or new mapping can reuse the addresses. `MADV_DONTNEED` on such a range
//! zero-fills live anonymous memory, and the content-preserving
//! `MADV_PAGEOUT` skips pages any other process maps (every concurrent `se`
//! process shares the executable) while evicting the rest from the page
//! cache. Clean code pages are left to the kernel's own reclaim.

/// Release unused heap pages across all glibc arenas. This is thread-safe and
/// leaves live allocations valid. False means glibc released no pages, not an
/// error or a claim about the process's remaining resident memory.
pub fn reclaim_unused_allocator_pages() -> bool {
    // SAFETY: malloc_trim is glibc's thread-safe, argument-only allocator API;
    // zero requests no retained padding and does not access caller-owned memory.
    unsafe { libc::malloc_trim(0) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The trim is safe to call at any time and never invalidates live
    /// allocations: freed arenas shrink, retained data stays intact.
    #[test]
    fn trimming_keeps_live_allocations_intact() {
        let keep = vec![0xa5u8; 1 << 20];
        let freed: Vec<Vec<u8>> = (0..64).map(|_| vec![0x5au8; 64 << 10]).collect();
        drop(freed);
        let _released_any = reclaim_unused_allocator_pages();
        assert!(keep.iter().all(|byte| *byte == 0xa5));
    }

    /// No code path in this crate may advise `MADV_DONTNEED`: every range it
    /// could name comes from a snapshot that a concurrent unmap can make stale,
    /// and on reused anonymous memory the advice zero-fills live pages.
    #[test]
    fn the_crate_never_advises_dontneed() -> std::io::Result<()> {
        fn visit(dir: &std::path::Path, hits: &mut Vec<String>) -> std::io::Result<()> {
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    visit(&path, hits)?;
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let text = std::fs::read_to_string(&path)?;
                    let needle = ["libc::", "MADV_", "DONTNEED"].concat();
                    if text.contains(&needle) {
                        hits.push(path.display().to_string());
                    }
                }
            }
            Ok(())
        }
        let mut hits = Vec::new();
        visit(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut hits,
        )?;
        assert!(hits.is_empty(), "MADV_DONTNEED advised in {hits:?}");
        Ok(())
    }
}
