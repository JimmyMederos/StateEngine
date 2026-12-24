//! Native Owner execution and shared CLI formatting adapt the remote command module.
pub(crate) use crate::remote_cli::Input;
use clap::Command;
use se_core::ops::{AnyOp, AnyOutput};
use se_host::client::lease::{CALL_TIMEOUT, Deadline};
use se_types::{RenderCx, Result, SeError};
use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
};
struct Host;

impl crate::remote_cli::OwnerCommands for Host {
    type Context = crate::bootstrap::Bootstrap;
    fn resolve_owner(
        &self,
        home: Option<PathBuf>,
        no_color: bool,
        json: bool,
    ) -> Result<Self::Context> {
        crate::bootstrap::Bootstrap::resolve_remote_owner(home, no_color, json)
    }
    fn owner_args(&self, context: &Self::Context) -> (PathBuf, bool, bool) {
        (context.home.clone(), context.no_color, context.json)
    }
    fn execute_owner(
        &self,
        context: &Self::Context,
        input: Input,
    ) -> Result<se_host::remote::OwnerOutput> {
        let bound = Deadline::new(CALL_TIMEOUT, std::sync::Arc::default())?;
        crate::route::remote_owner::execute_bounded(context, input, &bound)
    }
    fn execute_owner_bounded(
        &self,
        home: PathBuf,
        no_color: bool,
        json: bool,
        input: Input,
        bound: Deadline,
    ) -> Result<se_host::remote::OwnerOutput> {
        bound.remaining()?;
        let context =
            crate::bootstrap::Bootstrap::resolve_remote_owner(Some(home), no_color, json)?;
        crate::route::remote_owner::execute_bounded(&context, input, &bound)
    }
    fn approvals(&self, name: &str, matches: &clap::ArgMatches) -> io::Result<u8> {
        crate::approval::run_remote(name, matches)
    }
}
impl crate::remote_cli::Presentation for Host {
    fn help_grammar(&self, command: Command) -> Command {
        crate::grammar::help_grammar(command)
    }
    fn usage_error(&self, error: clap::Error, args: &[OsString]) -> SeError {
        crate::grammar::usage_error(error, args)
    }
    fn json_requested(&self, args: &[OsString]) -> bool {
        crate::grammar::json_requested(args)
    }
    fn escape_far_text(&self, envelope: se_types::ErrorEnvelope) -> se_types::ErrorEnvelope {
        crate::render::error::escape_far_text(envelope)
    }
    fn write_error<O: Write, E: Write>(
        &self,
        error: &SeError,
        context: &RenderCx<'_>,
        json: bool,
        stdout: &mut O,
        stderr: &mut E,
    ) -> io::Result<u8> {
        crate::render::error::write(error, context, json, stdout, stderr)
    }
    fn write_output<O: Write>(
        &self,
        value: &AnyOutput,
        json: bool,
        quiet: bool,
        stdout: &mut O,
    ) -> io::Result<u8> {
        crate::render::output(value, json, quiet, stdout)
    }
}
pub(crate) fn entry(args: &[OsString]) -> Option<io::Result<u8>> {
    crate::remote_cli::entry(args, &Host)
}
pub(crate) fn help(operation: &AnyOp) -> Option<AnyOutput> {
    crate::remote_cli::help(operation)
}
