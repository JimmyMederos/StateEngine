//! Shared explicit and fallback foreground CLI lifetime and output handling.
use crate::{bootstrap::Bootstrap, render, route};
use se_types::RenderCx;
use std::io::{self, Write};

/// Serve in this process, after releasing the caller's own output locks.
pub(crate) fn take_over(
    context: &Bootstrap,
    migration: se_store::MigrationPolicy,
    json: bool,
    quiet: bool,
    stdout: io::StdoutLock<'_>,
    stderr: io::StderrLock<'_>,
) -> io::Result<u8> {
    // The Windows host loop uses its own bounded stack. Do not hold a
    // main-thread stream lock while that loop prints startup or shutdown.
    drop(stdout);
    drop(stderr);
    run(context, migration, json, quiet)
}

/// Whether Windows refused a detached host, so this terminal must serve it.
#[cfg(windows)]
pub(crate) fn replaces_detached(
    result: &se_types::Result<se_core::ops::AnyOutput>,
    stderr: &mut io::StderrLock<'_>,
) -> io::Result<bool> {
    if result
        .as_ref()
        .is_err_and(|error| error.code() == se_types::Code::JobBreakawayRefused)
    {
        writeln!(
            stderr,
            "Windows prevented detached startup; starting in the foreground. Keep this terminal open; use se down with the same home from another terminal to stop the host."
        )?;
        stderr.flush()?;
        return Ok(true);
    }
    Ok(false)
}

fn run(
    context: &Bootstrap,
    migration: se_store::MigrationPolicy,
    json: bool,
    quiet: bool,
) -> io::Result<u8> {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let result = route::foreground(context, migration, &mut |output| {
        render::output(&output, json, quiet, &mut stdout)
            .map(|_| ())
            .map_err(|error| {
                se_core::scope::unreadable("foreground startup output", &error.to_string())
                    .with_cause(error)
            })?;
        stdout.flush().map_err(|error| {
            se_core::scope::unreadable("foreground startup output", &error.to_string())
                .with_cause(error)
        })
    });
    match result {
        Ok(code) => Ok(code),
        Err(error) => {
            render::error::write(&error, &RenderCx::default(), json, &mut stdout, &mut stderr)
        }
    }
}
