//! A private data home with one project, driven only through `se`.
use crate::owner_ipc::*;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::Write as _,
    path::PathBuf,
    process::{Command, Stdio},
};

pub(crate) type Fallible<T> = Result<T, Box<dyn std::error::Error>>;
pub(crate) type Check = Fallible<()>;

pub(crate) struct Home {
    /// Declared first: it ends before the folder it runs in goes.
    #[cfg(windows)]
    host: std::cell::RefCell<Option<crate::foreground_host::ForegroundHost>>,
    pub(crate) root: TempRoot,
    pub(crate) home: PathBuf,
    pub(crate) repo: PathBuf,
    /// The project's ID.
    pub(crate) project: String,
}

impl Home {
    pub(crate) fn new(label: &str) -> Fallible<Self> {
        let root = TempRoot::new(label)?;
        let home = root.path().join("home");
        let repo = root.path().join(label);
        fs::create_dir_all(&repo)?;
        let init = ["init", "--provider", "claude", "--no-provider-mcp"];
        let project = run_se_json(root.path(), &home, &repo, None, &init)?;
        Ok(Self {
            #[cfg(windows)]
            host: Default::default(),
            root,
            home,
            repo,
            project: text(&project["project"]["id"]),
        })
    }

    /// Start this home's runtime.
    pub(crate) fn up(&self) -> Check {
        // Hosted Windows runners forbid job breakaway, so there the test owns
        // a foreground host instead of a detached one.
        #[cfg(windows)]
        {
            let mut command = Command::new(image(self.root.path()));
            command
                .current_dir(&self.repo)
                .args(["--json", "--home"])
                .arg(&self.home);
            isolate(&mut command, self.root.path());
            let host = crate::foreground_host::ForegroundHost::start(command, &self.home)?;
            assert_eq!(host.ready()["state"], "running");
            *self.host.borrow_mut() = Some(host);
        }
        #[cfg(not(windows))]
        self.json(&["up"])?;
        Ok(())
    }

    pub(crate) fn down(&self) -> Check {
        self.json(&["down"])?;
        #[cfg(windows)]
        if let Some(host) = self.host.take() {
            host.wait()?;
        }
        Ok(())
    }

    pub(crate) fn json(&self, args: &[&str]) -> Fallible<Value> {
        run_se_json(self.root.path(), &self.home, &self.repo, None, args)
    }

    /// What a person sees.
    pub(crate) fn plain(&self, args: &[&str]) -> Fallible<String> {
        let (ok, out, err) =
            run_se_with_path(self.root.path(), &self.home, &self.repo, None, args)?;
        if !ok {
            return Err(format!("se {args:?} failed: {out}{err}").into());
        }
        Ok(out)
    }

    /// The error of a command that must be refused.
    pub(crate) fn refused(&self, args: &[&str]) -> Fallible<Value> {
        let mut args = args.to_vec();
        args.push("--json");
        let (ok, out, err) =
            run_se_with_path(self.root.path(), &self.home, &self.repo, None, &args)?;
        if ok {
            return Err(format!("se {args:?} was not refused: {out}").into());
        }
        Ok(serde_json::from_str(&out).or_else(|_| serde_json::from_str(&err))?)
    }

    /// Every check `se doctor` makes of the store passes. Whatever else it
    /// finds, such as an old provider program, belongs to this machine.
    pub(crate) fn store_is_sound(&self) -> Check {
        let args = ["doctor", "--json"];
        let (_, out, _) = run_se_with_path(self.root.path(), &self.home, &self.repo, None, &args)?;
        let found: Value = serde_json::from_str(&out)?;
        let checks = found["checks"].as_array().ok_or("doctor checks")?;
        let store: Vec<_> = checks
            .iter()
            .filter(|check| text(&check["id"]).starts_with("store."))
            .collect();
        assert!(!store.is_empty(), "{found}");
        assert!(
            store.iter().all(|check| check["state"] == "ok"),
            "{store:?}"
        );
        Ok(())
    }

    /// The same as `json`, with `input` on standard input.
    pub(crate) fn json_from(&self, input: &[u8], args: &[&str]) -> Fallible<Value> {
        let mut command = Command::new(image(self.root.path()));
        command
            .current_dir(&self.repo)
            .arg("--home")
            .arg(&self.home)
            .args(args)
            .arg("--json")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        isolate(&mut command, self.root.path());
        let mut child = command.spawn()?;
        child.stdin.take().ok_or("stdin")?.write_all(input)?;
        let done = child.wait_with_output()?;
        if !done.status.success() {
            return Err(format!("{args:?}: {}", String::from_utf8_lossy(&done.stderr)).into());
        }
        Ok(serde_json::from_slice(&done.stdout)?)
    }

    /// A path in this fixture's own folder, outside the data home.
    pub(crate) fn file(&self, name: &str) -> String {
        self.root.path().join(name).display().to_string()
    }

    /// Set up a scripted agent program that answers every prompt with "ready".
    pub(crate) fn add_harness(&self, name: &str) -> Check {
        let stub = write_acp_stub(self.root.path(), name, &json!([]), None)?;
        let stub = stub.display().to_string();
        if cfg!(windows) {
            // A script is no Windows program; its interpreter is.
            let asked = Command::new("python")
                .args(["-c", "import sys; print(sys.executable)"])
                .output()?;
            let python = String::from_utf8(asked.stdout)?;
            let script = format!("--arg={stub}");
            self.json(&["harness", "add", name, "--command", python.trim(), &script])?;
        } else {
            self.json(&["harness", "add", name, "--command", &stub])?;
        }
        Ok(())
    }

    /// The saved agent's row, as `se agent show` reports it.
    pub(crate) fn agent(&self, name: &str) -> Fallible<Value> {
        Ok(self.json(&["agent", "show", name])?["agent"]["value"].clone())
    }

    /// Every saved agent's name.
    pub(crate) fn names(&self) -> Fallible<Vec<String>> {
        let page = self.json(&["agent", "list"])?;
        let items = page["items"].as_array().ok_or("agent page")?;
        Ok(items.iter().map(|row| text(&row["name"])).collect())
    }

    /// Every event of this project, newest first.
    pub(crate) fn events(&self) -> Fallible<Vec<Value>> {
        let page = self.json(&["history", "--all", "--limit", "100"])?;
        Ok(page["items"].as_array().ok_or("history page")?.clone())
    }

    /// What was said to and by an agent, oldest first: when, by whom, what.
    pub(crate) fn said(&self, agent: &str) -> Fallible<Vec<(String, String, String)>> {
        let page = self.json(&[
            "history",
            "--agent",
            agent,
            "--kind",
            "session.turn",
            "--kind",
            "session.turn_published",
            "--limit",
            "100",
        ])?;
        let mut said: Vec<_> = page["items"]
            .as_array()
            .ok_or("history page")?
            .iter()
            .map(|event| {
                let turn = &event["payload"];
                (
                    text(&turn["occurred_at"]),
                    text(&turn["role"]),
                    text(&turn["body"]["text"]) + &text(&turn["prose"]["text"]),
                )
            })
            .collect();
        said.sort();
        Ok(said)
    }

    /// Publish one completed turn of `session`, the way a harness reports one.
    pub(crate) fn publish(&self, agent: &Value, turn: &str, fields: Value) -> Check {
        let request = Self::turn_request(agent, turn, fields)?.to_string();
        self.json(&["session", "publish-turn", &request, "--key", turn])?;
        Ok(())
    }

    /// Send a turn too large for a Windows command line through the real host.
    pub(crate) fn publish_hosted(&self, agent: &Value, turn: &str, fields: Value) -> Check {
        let mut request = Self::turn_request(agent, turn, fields)?;
        request["idempotency_key"] = json!(turn);
        ipc_owner_op(
            &self.home,
            Some(&self.project),
            "session.publish_turn",
            request,
            Some(turn),
        )?;
        Ok(())
    }

    fn turn_request(agent: &Value, turn: &str, fields: Value) -> Fallible<Value> {
        let mut request = json!({
            "target_agent_id": agent["id"], "session_id": agent["session"]["session_id"],
            "conversation_id": "conversation", "harness": "fixture",
            "model": { "provider": "fixture", "model": "fixture-1" },
            "vendor_turn_id": turn, "role": "assistant",
        });
        for (name, value) in fields.as_object().ok_or("fields")? {
            request[name] = value.clone();
        }
        Ok(request)
    }
}

pub(crate) fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

/// A bundle written by hand: a saved agent with nothing but its settings.
pub(crate) fn bundle(name: &str) -> Value {
    json!({
        "schema": "se.agent-bundle/v1",
        "source": {
            "project_id": "prj_source", "project": "source", "agent_id": "agt_source",
            "exported_at": "2026-01-02T03:04:05Z",
        },
        "agent": {
            "name": name, "provider": "claude", "profile": "default",
            "permission": "workspace-write",
        },
    })
}

/// The text of a published turn with its true digest, said at `second`.
pub(crate) fn published(text: &str, second: i64) -> Value {
    json!({
        "occurred_at_us": 1_795_000_000_000_000_i64 + second * 1_000_000, "body_text": text,
        "content_sha256": se_types::hex_lower(&Sha256::digest(text)),
    })
}

/// `count` turns of one conversation, a second apart, taking turns to speak.
pub(crate) fn conversation(count: usize, words: &str) -> Value {
    let turns: Vec<_> = (0..count)
        .map(|at| {
            json!({
                "session": 0, "at_us": 1_760_000_000_000_000_i64 + at as i64 * 1_000_000,
                "role": if at % 2 == 0 { "user" } else { "assistant" },
                "text": format!("{at} {words}"),
            })
        })
        .collect();
    json!({
        "sessions": [{
            "id": "ses_source", "provider": "claude",
            "started_at_us": 1_760_000_000_000_000_i64,
            "ended_at_us": 1_760_100_000_000_000_i64,
        }],
        "turns": turns,
    })
}

pub(crate) fn save(home: &Home, name: &str, bundle: &Value) -> Fallible<String> {
    let path = home.file(name);
    fs::write(&path, bundle.to_string())?;
    Ok(path)
}
