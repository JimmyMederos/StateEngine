//! Protects: a Codex agent launched anew is told where its earlier conversation
//! stopped, and its capture still acknowledges that first message, which is
//! saved without the quote. Unacknowledged, the message stays queued and every
//! later capture and the stop fail. Public CLI only, against the app-server
//! protocol double; this binary is also that double. No provider account, model
//! or network is used. Runs on Linux, macOS and native Windows.
#[path = "../../se-proc/tests/support/detachment_venue.rs"]
mod detachment_venue;
#[path = "../../test-support/directory.rs"]
mod directory;
#[path = "support/codex_app_server_double.rs"]
mod double;
#[path = "support/exact_process.rs"]
mod exact_process;
#[path = "../../test-support/executable.rs"]
mod executable;
#[path = "support/codex_fixture.rs"]
mod fixture;
#[path = "support/foreground_host.rs"]
mod foreground_host;
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
use fixture::{Check, Fixture};
use std::time::{Duration, Instant};

const NAME: &str = "codex_quoted_launch_capture";
const QUOTE: &str = "Your earlier conversation stopped at ";

fn main() -> Check {
    fixture::main(NAME, run)
}

fn run(mut judge: Fixture) -> Check {
    let _host = host_guard::HostGuard::arm(judge.command(&["down"]), &judge.state, false)?;
    let (project, worker) = judge.init_agent()?;
    judge.ok(&["down"])?;
    let _owned = foreground_host::ForegroundHost::start(judge.command(&[]), &judge.state)?;
    std::fs::create_dir_all(&judge.login)?;
    std::fs::write(judge.login.join("items"), b"")?;
    for launches in 1..=2 {
        let agent = judge.launch(&project, worker.clone())?;
        let turn = judge.turn(&agent.thread, 1)?;
        let sent = judge.witness(&format!("turn-{}-1", agent.thread), 5)?;
        if sent["input"].to_string().contains(QUOTE) != (launches == 2) {
            return Err(format!("launch {launches} was sent {sent}").into());
        }
        judge.release(&turn)?;
        judge.witness(&format!("completed-{turn}"), 30)?;
        let until = Instant::now() + Duration::from_secs(30);
        let saved = loop {
            let list = ["--project", &project, "history", "--agent", &worker];
            let saved = judge.ok(&[&list[..], &["--all"]].concat())?.to_string();
            if saved.matches("StateEngine seat: ").count() >= launches {
                break saved;
            }
            if Instant::now() >= until {
                return Err(format!("launch {launches} was never captured: {saved}").into());
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        if saved.contains(QUOTE) {
            return Err(format!("the quote was saved: {saved}").into());
        }
        // A message still unacknowledged leaves the last capture unfinished.
        let stopped = judge.ok(&["--project", &project, "stop", &worker])?;
        if stopped["capture"]["flushed"] != true {
            return Err(format!("launch {launches} was not captured whole: {stopped}").into());
        }
    }
    Ok(())
}
