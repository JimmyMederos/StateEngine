//! What an always-on owner client relies on, through the installed binary and
//! the Owner's native IPC connection: home-wide queries, live updates, seat
//! states and list filters, and a host that is only stopped when it is idle.
#![cfg(target_os = "linux")]

mod host;
mod live_updates;
mod owner;
#[path = "../support/owner_ipc.rs"]
mod owner_ipc;
mod queries;
mod remote_approvals;
