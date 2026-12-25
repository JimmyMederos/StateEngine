//! Native execution and common CLI presentation remain owned by the caller.
use super::Input;
use clap::{ArgMatches, Command};
use se_core::ops::AnyOutput;
use se_host::client::lease::Deadline;
use se_types::{ErrorEnvelope, RenderCx, Result, SeError};
use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
};

pub trait OwnerCommands: Sync {
    type Context;
    fn resolve_owner(
        &self,
        home: Option<PathBuf>,
        no_color: bool,
        json: bool,
    ) -> Result<Self::Context>;
    fn owner_args(&self, context: &Self::Context) -> (PathBuf, bool, bool);
    fn execute_owner(
        &self,
        context: &Self::Context,
        input: Input,
    ) -> Result<se_host::remote::OwnerOutput>;
    fn execute_owner_bounded(
        &self,
        home: PathBuf,
        no_color: bool,
        json: bool,
        input: Input,
        bound: Deadline,
    ) -> Result<se_host::remote::OwnerOutput>;
    /// List or answer what waits for the Owner on a paired machine: `name` is
    /// `approvals`, `approve` or `deny`.
    fn approvals(&self, name: &str, matches: &ArgMatches) -> io::Result<u8>;
}

pub trait Presentation {
    fn help_grammar(&self, command: Command) -> Command;
    fn usage_error(&self, error: clap::Error, args: &[OsString]) -> SeError;
    fn json_requested(&self, args: &[OsString]) -> bool;
    fn escape_far_text(&self, envelope: ErrorEnvelope) -> ErrorEnvelope;
    fn write_error<O: Write, E: Write>(
        &self,
        error: &SeError,
        context: &RenderCx<'_>,
        json: bool,
        stdout: &mut O,
        stderr: &mut E,
    ) -> io::Result<u8>;
    fn write_output<O: Write>(
        &self,
        value: &AnyOutput,
        json: bool,
        quiet: bool,
        stdout: &mut O,
    ) -> io::Result<u8>;
}
