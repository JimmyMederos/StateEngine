//! One saved agent carried between two real data homes by the compiled `se`:
//! `se agent export`, `--move-to` and `se agent import`, with the homes both
//! stopped and running.
#![cfg(target_os = "linux")]

#[path = "agent_transfer/home.rs"]
mod home;
#[path = "agent_transfer/import.rs"]
mod import;
#[allow(dead_code)]
#[path = "support/owner_ipc.rs"]
mod owner_ipc;
#[path = "agent_transfer/relocate.rs"]
mod relocate;
#[path = "agent_transfer/round_trip.rs"]
mod round_trip;
