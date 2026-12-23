//! The Atlas v5 service the host runs: one single-writer engine per
//! registered worktree, a native watcher feeding a bounded dirty set, and
//! queries that overlay that set so an edit is visible before its batch
//! commits. Answers are mapped onto the shared `se_types::code` wire.
//!
//! Every source byte is read through `se_atlas::index` custody; nothing here
//! opens a source file by an OS path. Each root's writer runs on its own
//! thread; queries open read-only connections and never write.
#![forbid(unsafe_code)]

mod authorship;
#[cfg(feature = "listener")]
mod diff_reads;
mod dirty;
mod engine;
mod error;
mod filter;
mod githead;
mod ignores;
mod overlay;
mod read;
mod reconcile;
mod records;
mod root;
mod settle;
mod watch;
pub(crate) mod wire;

pub(crate) use authorship::RecentEdit;
#[cfg(feature = "listener")]
pub(crate) use engine::walk_options;
#[cfg(feature = "listener")]
pub(crate) use error::index_error;
pub(crate) use error::report;
pub use filter::{Reported, classify};
pub(crate) use read::HookEdit;
pub use read::{HookRead, RecordCheck, STARTING};
pub use root::{FeedReceipt, Root, RootSpec};
pub use wire::history::retrieval as resume_retrieval;
