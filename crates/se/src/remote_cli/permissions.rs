//! Launch consent is available from pairing and the native Owner menu.
use super::*;
use std::io::{BufRead, IsTerminal};
pub(super) fn command<H: OwnerCommands + Presentation>(
    m: &ArgMatches,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    host: &H,
) -> io::Result<u8> {
    if !m.get_flag("launch") {
        return super::source_permissions::command(m, json, stdout, stderr, host);
    }
    if text(m, "name").is_none() || json || !plain_terminal(m) {
        return host.write_error(
            &invalid(
                "launch permission review requires a native Owner terminal: run se remote permissions --name <saved-alias> --launch; omit --json, --project, --version and --key",
            ),
            &se_types::RenderCx::default(),
            json,
            stdout,
            stderr,
        );
    }
    super::launch_permissions::review(m, stdout, &mut io::stdin().lock(), host)?;
    Ok(0)
}
pub(super) fn review<H: OwnerCommands>(
    m: &ArgMatches,
    stdout: &mut impl Write,
    host: &H,
) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        writeln!(
            stdout,
            "Launch permission review requires a native Owner terminal. Run se remote permissions --name <saved-alias> --launch in a terminal."
        )?;
        return Ok(());
    }
    writeln!(
        stdout,
        "Review which existing destination agents this paired machine may launch? [launch/Enter to finish]"
    )?;
    stdout.flush()?;
    let mut input = io::stdin().lock();
    if line(&mut input)? == "launch" {
        super::launch_permissions::review(m, stdout, &mut input, host)?;
    }
    drop(input);
    super::source_permissions::review(m, stdout, host)
}
pub(super) fn line(input: &mut impl BufRead) -> io::Result<String> {
    let mut bytes = Vec::new();
    let count = std::io::Read::take(input, 257).read_until(b'\n', &mut bytes)?;
    if count > 256 || (count > 0 && bytes.last() != Some(&b'\n')) {
        return Err(io::Error::other("pairing choice exceeds 256 bytes"));
    }
    String::from_utf8(bytes)
        .map(|s| s.trim().to_owned())
        .map_err(io::Error::other)
}
/// Whether the Owner can answer here, with no option these reviews ignore.
pub(super) fn plain_terminal(m: &ArgMatches) -> bool {
    io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && !m.get_flag("version")
        && m.get_one::<String>("project").is_none()
        && text(m, "key").is_none()
}
pub(super) enum PageChoice<'a, T> {
    Finish,
    Next,
    Again,
    Item(&'a T),
}
pub(super) fn page_choice<'a, T>(
    stdout: &mut impl Write,
    input: &mut impl BufRead,
    page: &'a [T],
) -> io::Result<PageChoice<'a, T>> {
    writeln!(
        stdout,
        "Choose an agent number to allow or revoke, n for the next page, or Enter to finish."
    )?;
    stdout.flush()?;
    let selected = line(input)?;
    let number = selected
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1));
    Ok(
        match (selected.as_str(), number.and_then(|n| page.get(n))) {
            ("", _) => PageChoice::Finish,
            ("n", _) => PageChoice::Next,
            (_, Some(item)) => PageChoice::Item(item),
            (_, None) => {
                writeln!(stdout, "Choose a number shown on this page.")?;
                PageChoice::Again
            }
        },
    )
}
/// The next page's cursor, or `None` once the Owner is told it is the last.
pub(super) fn next_page<T: serde::de::DeserializeOwned>(
    stdout: &mut impl Write,
    output: &serde_json::Value,
    kind: &str,
) -> io::Result<Option<T>> {
    if output["more"] == true {
        return serde_json::from_value(output["next"].clone()).map_err(io::Error::other);
    }
    writeln!(stdout, "There are no more {kind} agents.")?;
    Ok(None)
}
