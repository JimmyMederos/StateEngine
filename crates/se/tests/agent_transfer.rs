//! One saved agent carried between two real data homes by the compiled `se`:
//! `se agent export`, `--move-to` and `se agent import`, with the homes both
//! stopped and running.

#[cfg(windows)]
#[path = "../../test-support/executable.rs"]
mod executable;
#[cfg(windows)]
#[path = "support/foreground_host.rs"]
mod foreground_host;
#[path = "agent_transfer/home.rs"]
mod home;
#[cfg(windows)]
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "agent_transfer/import.rs"]
mod import;
#[allow(dead_code)]
#[path = "support/owner_ipc.rs"]
mod owner_ipc;
#[path = "agent_transfer/privacy.rs"]
mod privacy;
#[path = "agent_transfer/relocate.rs"]
mod relocate;
#[path = "agent_transfer/round_trip.rs"]
mod round_trip;
