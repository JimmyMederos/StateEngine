//! Protects: two Codex agents on one login keep running, with a turn in flight,
//! when their host is killed; the next host reconnects to the same processes,
//! the in-flight turns complete and each agent accepts a new turn.
//! Public CLI only, against a persistent app-server protocol double served on
//! the production local socket. This binary is also that double: started with
//! `app-server` it serves the protocol instead of judging. No provider account,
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
#[cfg(feature = "remote")]
#[path = "support/live_output_timing.rs"]
mod live_output_timing;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
use fixture::{Agent, Check, Fixture};
use se_proc::ProcessIdentity;
use serde_json::Value;
use std::time::{Duration, Instant};
const NAME: &str = "codex_host_kill_survival";

fn main() -> Check {
    if std::env::args_os().any(|arg| arg == "--measure-live-output") {
        #[cfg(feature = "remote")]
        {
            if detachment_venue::hosted_runner_without_breakaway() {
                return Err(detachment_venue::HOSTED_REASON.into());
            }
            return fixture::main(NAME, live_output_timing::run);
        }
        #[cfg(not(feature = "remote"))]
        return Err("live-output measurement requires --features remote".into());
    }
    fixture::main(NAME, |fixture| fixture.run())
}

trait Survival {
    fn run(self) -> Check;
    fn require_reconnected(&self, agents: &[Agent], server: &ProcessIdentity) -> Check;
    fn complete_and_continue(&mut self, project: &str, agents: &[Agent], first: &[String])
    -> Check;
    fn require_original_sessions(&mut self, project: &str, agents: &[Agent]) -> Check;
}

impl Survival for Fixture {
    fn run(mut self) -> Check {
        let host = host_guard::HostGuard::arm(self.command(&["down"]), &self.state, false)?;
        let (project, ids) = self.two_agents()?;
        // The host is this judge's own child, so its crash goes through the
        // owned child handle: the exact process, never a bare PID.
        self.ok(&["down"])?;
        let owned = foreground_host::ForegroundHost::start(self.command(&[]), &self.state)?;
        let mut agents = Vec::new();
        for id in ids {
            agents.push(self.launch(&project, id)?);
        }
        let server = self.server()?;
        let first: Vec<String> = agents
            .iter()
            .map(|agent| self.turn(&agent.thread, 1))
            .collect::<Check<_>>()?;
        self.kill_host(&owned)?;
        self.require_live(&agents, &server, "after the host was killed")?;
        self.ok(&["up"])?;
        self.require_reconnected(&agents, &server)?;
        self.complete_and_continue(&project, &agents, &first)?;
        self.require_live(&agents, &server, "after recovery")?;
        self.require_original_sessions(&project, &agents)?;
        drop(host);
        let until = Instant::now() + Duration::from_secs(30);
        let fixture: Vec<&ProcessIdentity> = agents
            .iter()
            .map(|agent| &agent.process)
            .chain([&server])
            .collect();
        // Each recorded birth must be proved gone; an unreadable one fails.
        loop {
            let mut running = false;
            for process in &fixture {
                running |= self.live(process)?;
            }
            if !running {
                break;
            }
            if Instant::now() >= until {
                return Err("`se down` left a fixture agent or server running".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// The next host reached each agent's original server with its turn in flight.
    fn require_reconnected(&self, agents: &[Agent], server: &ProcessIdentity) -> Check {
        for agent in agents {
            let reconnect = self.witness(&format!("reconnect-{}", agent.thread), 60)?;
            if reconnect["pid"].as_u64() != Some(u64::from(server.pid.0))
                || reconnect["status"]["type"] != "active"
            {
                return Err(format!(
                    "agent {} did not reconnect to its original server with its turn in flight: {reconnect}",
                    agent.id
                )
                .into());
            }
        }
        Ok(())
    }

    /// Release the in-flight turns, then give each agent a new turn.
    fn complete_and_continue(
        &mut self,
        project: &str,
        agents: &[Agent],
        first: &[String],
    ) -> Check {
        for agent in agents {
            let activity = self.activity(project, &agent.id)?;
            if activity == "turn-completed" {
                return Err(format!("agent {} read as completed before release", agent.id).into());
            }
        }
        for turn in first {
            self.release(turn)?;
        }
        for (agent, turn) in agents.iter().zip(first) {
            self.witness(&format!("completed-{turn}"), 30)?;
            // The host itself, not only the double, recorded the completion.
            let until = Instant::now() + Duration::from_secs(30);
            while self.activity(project, &agent.id)? != "turn-completed" {
                if Instant::now() >= until {
                    return Err(
                        format!("agent {} never recorded its turn as completed", agent.id).into(),
                    );
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            self.ok(&[
                "--project",
                project,
                "msg",
                "send",
                &agent.id,
                "Second turn after restart.",
            ])?;
            let second = self.turn(&agent.thread, 2)?;
            self.release(&second)?;
            self.witness(&format!("completed-{second}"), 30)?;
        }
        Ok(())
    }

    fn require_original_sessions(&mut self, project: &str, agents: &[Agent]) -> Check {
        let status = self.ok(&["--project", project, "status"])?;
        for agent in agents {
            let row = status["agents"]["items"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["id"] == agent.id.as_str()))
                .ok_or("an agent is missing from status")?;
            let session = &row["session"];
            if session["session_id"] != agent.session.as_str()
                || session["state"] != "running"
                || session["liveness"]["value"] != "live"
                || session["process"]["pid"] != u64::from(agent.process.pid.0)
                || row.pointer("/provider_activity/value/activity")
                    != Some(&Value::from("turn-completed"))
            {
                return Err(format!(
                    "agent {} is not its original live session with its turn completed: {row}",
                    agent.id
                )
                .into());
            }
        }
        Ok(())
    }
}
