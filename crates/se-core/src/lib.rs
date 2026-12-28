//! Kernel operations and the single operation registry that generates the CLI and MCP surfaces.

pub mod admission;
pub mod atlas_resume;
pub mod chief;
pub mod clock;
/// Synchronous read/batch/typed-continuation seam.
pub mod commit;
pub mod dispatch;
pub mod external_seat;
pub mod orientation;
pub mod ports;
pub mod project_row;
pub mod scope;
pub mod store_error;

mod harness_choice;
pub mod harness_selection;
pub mod registry;
pub mod remote;

pub mod ops;

pub mod machine_identity;
pub mod mail_notice;
mod mark_budget;
