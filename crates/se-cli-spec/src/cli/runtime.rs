//! Arguments of `se up` and `se down`.
use super::{Command, toggle, value};

pub(super) fn command(name: &str, c: Command) -> Command {
    match name {
        "runtime.up" => c
            .arg(toggle("foreground").help("Run the runtime in this terminal instead of detaching"))
            .arg(toggle("no-migrate").help(
                "Refuse with needs-migration, changing nothing, when this se would have to upgrade the store's schema",
            )),
        "runtime.down" => c
            .arg(
                value("expected-generation")
                    .value_parser(clap::value_parser!(u64))
                    .help("Stop only the host with this generation, as se status reports it"),
            )
            .arg(toggle("if-idle").help(
                "Refuse, naming each one, while an agent, external seat or pending claim is live",
            )),
        _ => c,
    }
}
