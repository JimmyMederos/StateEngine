//! Shared local IPC client/listener and host contracts.
//! Runtime/provider admission and dispatch are supplied by their host adapters.
#[cfg(test)]
extern crate self as se_host;
/// Best-effort operator diagnostic on stderr. Unlike `eprintln!`, a closed or
/// broken stderr (a detached host, an exited reader) never panics: the line has
/// no other destination, so dropping it is the only outcome left.
#[cfg(feature = "listener")]
macro_rules! diagnostic {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr().lock(), $($arg)*);
    }};
}
#[cfg(feature = "listener")]
pub use se_harness::acp;
#[cfg(all(test, feature = "listener"))]
#[path = "../tests/support/acp_session_independent.rs"]
mod acp_session_independent;
#[cfg(all(test, feature = "listener"))]
#[path = "../tests/support/acp_transport_independent.rs"]
mod acp_transport_independent;
pub mod adoption;
#[cfg(feature = "listener")]
pub(crate) mod approvals;
#[cfg(feature = "listener")]
mod chief;
pub mod client;
pub mod events;
pub mod external;
pub mod host_process;
pub mod lifecycle_bound;
pub mod remote;
#[cfg(test)]
#[path = "../../test-support/directory.rs"]
mod test_directory;
pub(crate) use se_harness::harness;
#[cfg(feature = "runtime")]
pub use se_harness::{
    AgentObservation, AgentObservationPlan, observe_agent, prepare_agent_observation,
};
pub mod delegation_config;
pub mod harness_setup;
mod owner_inventory;
pub use owner_inventory::{
    DecodedOwnerInventory, OwnerInventoryMode, auxiliary_custody_held, codex_recovery_required,
    decode_auxiliary_custody, decode_owner_inventory, decode_owner_inventory_with_mode,
    is_live_pending_conflict, owner_mode_for, verify_session_process,
};
#[cfg(feature = "runtime")]
mod launch_proofs;
#[cfg(feature = "runtime")]
pub use launch_proofs::{
    ObservedFirstRequests, PreparedFirstRequests, PreparedRequestProofs, VerifiedPreparedRequest,
};
#[cfg(feature = "listener")]
mod http;
#[cfg(feature = "listener")]
pub use http::HttpListener;
mod connection_hello;
mod ipc;
mod launch_sign_in;
pub use launch_sign_in::SignIn;
#[cfg(feature = "listener")]
mod mcp_lease;
pub use mcp::{McpBackend, McpReply};
pub mod mcp {
    pub use se_mcp::{McpBackend, McpPrincipal, McpReply, dispatch, prompt::SeatIdentityHeader};
}
pub(crate) use se_harness::model;
#[cfg(feature = "listener")]
pub(crate) use se_store::read_budget;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
mod process;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub use process::unoffered_wake_hint;
pub mod project_instructions;
#[cfg(feature = "runtime")]
pub mod project_summaries;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
mod reboot;
#[cfg(feature = "listener")]
pub(crate) use se_harness::process_io;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub mod provider_cli;
#[cfg(feature = "listener")]
pub mod provider_mcp;
mod runtime;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub use process::launch_util::resolve_provider as resolve_provider_executable;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub use process::{
    ProcessConfiguration, ProcessDrain, ProcessOptions, Reconciliation, mail_wake_interval,
};
#[cfg(all(unix, feature = "listener"))]
pub use process::{pty_attach, pty_bridge};
#[cfg(all(unix, feature = "listener"))]
pub use process_io::UnixProviderIo;
#[cfg(all(windows, feature = "listener"))]
pub use process_io::WindowsProviderIo;
#[cfg(feature = "listener")]
use se_atlas_host::atlas_continuity;
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub use se_atlas_host::atlas_owner::warm_root as warm_atlas_index;
pub use se_atlas_host::{atlas_hooks, atlas_queries, atlas_records, atlas_runtime};
pub(crate) use se_harness::session;
#[cfg(feature = "listener")]
pub(crate) use se_harness::startup_timing;
pub mod state_files;
pub use harness::*;
pub use ipc::*;
pub use model::*;
pub use runtime::*;
pub use session::*;

#[cfg(feature = "grapt")]
pub use se_harness::linked;

#[cfg(feature = "listener")]
pub(crate) fn encode_prefixed_token(
    prefix: &str,
    raw: &[u8],
) -> se_types::Result<se_types::Secret> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let encoded_len = (raw.len() * 8).div_ceil(6);
    let mut value = zeroize::Zeroizing::new(Vec::with_capacity(prefix.len() + encoded_len));
    value.extend_from_slice(prefix.as_bytes());
    let mut accumulator = 0u32;
    let mut bits = 0;
    for byte in raw {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            value.push(ALPHABET[((accumulator >> bits) & 63) as usize]);
        }
    }
    if bits > 0 {
        value.push(ALPHABET[((accumulator << (6 - bits)) & 63) as usize]);
    }
    se_types::Secret::new(std::mem::take(&mut *value))
}

#[cfg(all(test, feature = "listener"))]
#[path = "../tests/support/acp_correction_independent.rs"]
mod acp_correction_independent;

/// After a prior state or configuration write, upgrade default `committed: "no"`
/// refusals to `committed: "unknown"` while preserving `committed: "yes"` verbatim.
#[cfg(any(feature = "runtime", feature = "listener"))]
pub(crate) fn guard_prior_write(prior_write: bool, error: se_types::SeError) -> se_types::SeError {
    if prior_write && error.committed() == se_types::ErrorCommitted::No {
        error.with_committed(se_types::ErrorCommitted::Unknown)
    } else {
        error
    }
}
