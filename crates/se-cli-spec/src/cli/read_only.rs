//! The global `--read-only` flag. Only `se status` can promise to leave a home
//! untouched, so every other command that reads or changes one refuses it.
use super::{Arg, ArgMatches, CATALOGUE, ProjectStatus, Result, flag, toggle, unknown_flag};

const ID: &str = "read-only";
/// Why a command that may change something refuses the flag.
pub const NOT_READ_ONLY: &str =
    "this command changes state; only se status inspects a home read-only";

/// What a command may do to the files in its state home.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HomeAccess {
    #[default]
    ReadWrite,
    /// `--read-only`: no file in the home may be created or written.
    ReadOnly,
}

pub(super) fn argument() -> Arg {
    toggle(ID)
        .help("With se status: inspect the home without creating or changing any file in it")
        .global(true)
}

/// The access the caller asked for, refused before any state is reached.
pub(super) fn requested(operation: &str, m: &ArgMatches) -> Result<HomeAccess> {
    if !flag(m, ID) {
        return Ok(HomeAccess::ReadWrite);
    }
    // Help, version, guide and schema output never open a home.
    if operation == ProjectStatus::META.name || operation.starts_with("meta.") {
        return Ok(HomeAccess::ReadOnly);
    }
    let changes = CATALOGUE
        .iter()
        .any(|meta| meta.name == operation && meta.mutates());
    Err(unknown_flag(
        "--read-only",
        operation,
        if changes {
            NOT_READ_ONLY
        } else {
            "only se status inspects a home read-only"
        },
    ))
}
