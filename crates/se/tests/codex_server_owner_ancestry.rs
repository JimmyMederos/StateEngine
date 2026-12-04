//! Protects: a process inside a login's shared Codex app-server tree, where
//! agents' tool commands run, is never admitted as the Owner. Owner read,
//! write and stop commands it runs are refused with `owner-required`, both
//! through the running host and with no host, while the same read from
//! outside the tree still works. Public CLI only, against the app-server
//! protocol double; this binary is also that double. No provider account,
//! model or network is used. Runs on Linux, macOS and native Windows.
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
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
const NAME: &str = "codex_server_owner_ancestry";
/// The double runs `probe-1`, `probe-2`, ... in order.
static PROBES: AtomicUsize = AtomicUsize::new(0);

fn main() -> Check {
    fixture::main(NAME, |fixture| fixture.run())
}

trait Ancestry {
    fn run(self) -> Check;
    fn refused_inside(&mut self, project: &str, agent: &str, when: &str) -> Check;
    fn probe(&self, argv: &[&str]) -> Check<Value>;
}

impl Ancestry for Fixture {
    fn run(mut self) -> Check {
        let host = host_guard::HostGuard::arm(self.command(&["down"]), &self.state, false)?;
        let (project, [worker, helper]) = self.two_agents()?;
        self.ok(&["down"])?;
        let owned = foreground_host::ForegroundHost::start(self.command(&[]), &self.state)?;
        let agents = [
            self.launch(&project, worker)?,
            self.launch(&project, helper)?,
        ];
        let server = self.server()?;
        // Through the running host's own admission.
        self.refused_inside(&project, &agents[0].id, "with the host running")?;
        // With no host, the command line admits Owner calls itself.
        self.kill_host(&owned)?;
        self.require_live(&agents, &server, "after the host was killed")?;
        self.refused_inside(&project, &agents[0].id, "with no host")?;
        self.ok(&["up"])?;
        self.require_live(&agents, &server, "after the refused stops")?;
        drop(host);
        Ok(())
    }

    /// Read, write and stop from inside the server tree are refused as
    /// non-Owner, while the same read from this judge, outside it, works.
    fn refused_inside(&mut self, project: &str, agent: &str, when: &str) -> Check {
        for command in [
            vec!["--project", project, "status"],
            vec!["--project", project, "msg", "send", agent, "Owner probe."],
            vec!["--project", project, "stop", agent],
        ] {
            let witness = self.probe(&command)?;
            let code = serde_json::from_str::<Value>(witness["stdout"].as_str().unwrap_or(""))
                .ok()
                .and_then(|error| error["code"].as_str().map(str::to_owned));
            if witness["code"] == 0 || code.as_deref() != Some("owner-required") {
                return Err(format!(
                    "`se {}` from inside the shared server tree {when} was not refused as non-Owner: {witness}",
                    command.join(" ")
                )
                .into());
            }
        }
        self.ok(&["--project", project, "status"])?;
        Ok(())
    }

    /// Run `se` with `argv` as a child of the login's shared server.
    fn probe(&self, argv: &[&str]) -> Check<Value> {
        let number = PROBES.fetch_add(1, Ordering::Relaxed) + 1;
        let mut command = vec![
            self.se.to_string_lossy().into_owned(),
            "--home".into(),
            self.state.to_string_lossy().into_owned(),
            "--json".into(),
        ];
        command.extend(argv.iter().map(|arg| (*arg).to_owned()));
        let staged = self.login.join(format!("probe-{number}.tmp"));
        std::fs::write(&staged, serde_json::to_vec(&command)?)?;
        std::fs::rename(staged, self.login.join(format!("probe-{number}.json")))?;
        self.witness(&format!("probe-{number}"), 60)
    }
}
