//! The host-run Atlas service, authoritative record rendering, and the
//! host-side Atlas query, continuity, hook, and owner-driver adapters.
#[cfg(feature = "listener")]
pub mod atlas_continuity;
pub mod atlas_hooks;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub mod atlas_owner;
pub mod atlas_queries;
pub mod atlas_records;
pub mod atlas_runtime;
pub mod delegate_worktree;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub mod host;
pub mod records;
pub mod service;
/// Ending an Atlas read whose caller left.
pub use se_atlas::search::stop;
