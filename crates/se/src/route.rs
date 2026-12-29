//! Native CLI routing. Startup is called at process entry, before Bootstrap
//! reads configuration and before a worker or store is opened.
#[path = "route/admit.rs"]
pub(crate) mod admit;
#[path = "route/adoption.rs"]
pub(crate) mod adoption;
mod agent_transfer;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "route/autostart.rs"]
pub(crate) mod autostart;
#[path = "route/chief.rs"]
pub(crate) mod chief;
#[path = "route/clock.rs"]
mod clock;
#[path = "route/credential.rs"]
pub mod credential;
mod credential_recover;
mod diagnostic_bundle;
#[path = "route/direct.rs"]
pub mod direct;
mod doctor;
#[path = "route/empty_home.rs"]
mod empty_home;
use se_host::client::endpoint::diagnostic as endpoint_diagnostic;
#[path = "route/execute.rs"]
pub mod execute;
#[path = "route/files.rs"]
pub mod files;
mod first_init;
use crate::repository::{identity as git_identity, state as git_state};
mod harness_setup;
mod home_config;
#[path = "route/hook.rs"]
mod hook;
#[path = "route/hosted.rs"]
mod hosted;
#[path = "route/identity.rs"]
pub mod identity;
#[path = "route/init.rs"]
mod init;
pub(crate) mod inspection;
pub(crate) mod mail_follow;
#[path = "route/owner.rs"]
pub mod owner;
#[path = "route/process.rs"]
mod process;
#[path = "route/project_move.rs"]
mod project_move;
#[path = "route/remove.rs"]
mod remove;
#[path = "route/restore.rs"]
mod restore;
mod retained;
#[path = "route/runtime.rs"]
mod runtime_control;
#[path = "route/select.rs"]
pub(crate) mod select;
mod session_observation;
#[path = "route/setup.rs"]
pub mod setup;
pub(crate) mod startup_retry;
#[path = "route/status.rs"]
mod status;
mod status_dispatch;
#[path = "route/uninstall.rs"]
pub mod uninstall;
mod watch_targets;
mod write;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use runtime_control::foreground;

#[path = "route/command_hint.rs"]
mod command_hint;

#[cfg(feature = "remote")]
pub(crate) mod remote_owner;
