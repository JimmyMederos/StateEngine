//! The Owner's private home, driven through the installed binary.
use crate::owner_ipc::*;
use se_host::{
    IpcEnvelope, IpcRequest, RawOperation,
    client::lease::ClientCredential,
    external::{ActivityState, ExternalRequest},
};
use se_types::{Code, ProjectId, Secret};
use serde_json::Value;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
pub(crate) type Check = Result<(), Box<dyn std::error::Error>>;

pub(crate) type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

/// An ACP agent whose name says what it does: `asks` for a permission each
/// turn, `delegates` one helper and keeps its turn open, or `hangs` before it
/// answers its first request.
const SCRIPTED_AGENT: &str = r#"import json, os, subprocess, sys, time

role, folder, se = sys.argv[1:4]

def send(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)

prompt = None
for raw in sys.stdin:
    message = json.loads(raw)
    mid, method = message.get("id"), message.get("method")
    if method == "initialize":
        if role == "hangs":
            open(os.path.join(folder, "hanging"), "w").close()
            time.sleep(120)
        send({"id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"id": mid, "result": {"sessionId": role}})
    elif method == "session/prompt" and role == "asks":
        prompt = mid
        send({"id": "ask", "method": "session/request_permission", "params": {
            "sessionId": role,
            "toolCall": {"toolCallId": "call", "title": "run it", "kind": "execute",
                         "rawInput": {"command": "echo fixture-command"}},
            "options": [{"optionId": "yes", "name": "Yes", "kind": "allow_once"},
                        {"optionId": "no", "name": "No", "kind": "reject_once"}]}})
    elif method == "session/prompt" and role == "delegates":
        log = open(os.path.join(folder, "delegate.log"), "w")
        subprocess.Popen([se, "--home", os.environ["SE_HOME"], "delegate", "--harness", "hangs",
                          "--role", "stuck", "--task", "wait", "--json"], stdout=log, stderr=log)
    elif method is None and mid == "ask":
        send({"id": prompt, "result": {"stopReason": "end_turn"}})
    elif mid is not None:
        send({"id": mid, "result": {}})
"#;

/// A private home with one project, driven through the real binary.
pub(crate) struct Owner {
    pub(crate) root: TempRoot,
    pub(crate) home: PathBuf,
    pub(crate) repo: PathBuf,
    pub(crate) project: ProjectId,
}

impl Owner {
    pub(crate) fn new(label: &str) -> Fallible<Self> {
        let root = TempRoot::new(label)?;
        let home = root.path().join("home");
        let repo = root.path().join("first");
        fs::create_dir_all(&repo)?;
        let init = ["init", "--provider", "claude", "--no-provider-mcp"];
        let made = run_se_json(root.path(), &home, &repo, None, &init)?;
        let project = text(&made["project"]["id"])?.parse()?;
        Ok(Self {
            root,
            home,
            repo,
            project,
        })
    }

    pub(crate) fn json(&self, args: &[&str]) -> Fallible<Value> {
        run_se_json(self.root.path(), &self.home, &self.repo, None, args)
    }

    /// Run a command the Owner may only give at a terminal.
    pub(crate) fn at_a_terminal(&self, args: &[&str]) -> Check {
        let mut command = Command::new("script");
        let line = [env!("CARGO_BIN_EXE_se"), "--home"]
            .into_iter()
            .map(str::to_owned)
            .chain([self.home.display().to_string()])
            .chain(args.iter().map(|arg| (*arg).to_owned()))
            .collect::<Vec<_>>()
            .join(" ");
        command
            .args(["--quiet", "--return", "--command", &line, "/dev/null"])
            .current_dir(&self.repo)
            .stdin(Stdio::null());
        isolate(&mut command, self.root.path());
        let done = command.output()?;
        if !done.status.success() {
            return Err(format!("{args:?}: {}", String::from_utf8_lossy(&done.stdout)).into());
        }
        Ok(())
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
        serde_json::from_str(&out)
            .or_else(|_| serde_json::from_str(&err))
            .map_err(|_| format!("no structured refusal: {out}{err}").into())
    }

    pub(crate) fn add_project(&self, name: &str) -> Fallible<ProjectId> {
        let repo = self.root.path().join(name);
        fs::create_dir_all(&repo)?;
        let init = ["init", "--provider", "claude", "--no-provider-mcp"];
        let made = run_se_json(self.root.path(), &self.home, &repo, None, &init)?;
        Ok(text(&made["project"]["id"])?.parse()?)
    }

    /// Register the scripted agent in each role as a harness of that name.
    pub(crate) fn add_harnesses(&self, roles: &[&str]) -> Check {
        let script = self.root.path().join("scripted_agent.py");
        fs::write(&script, SCRIPTED_AGENT)?;
        for role in roles {
            let mut args = vec!["harness".into(), "add".into(), (*role).to_owned()];
            args.extend(["--command".into(), "python3".into()]);
            for arg in [
                "-u",
                &script.display().to_string(),
                role,
                &self.root.path().display().to_string(),
                env!("CARGO_BIN_EXE_se"),
            ] {
                args.push(format!("--arg={arg}"));
            }
            self.json(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
        // The locked preset asks the Owner before it runs a command.
        let config = self.home.join("config.toml");
        let mut contents = fs::read_to_string(&config)?;
        for role in roles {
            contents.push_str(&format!(
                "\n[harnesses.{role}.permissions.locked]\narguments = []\nmode = \"\"\n"
            ));
        }
        fs::write(&config, contents)?;
        Ok(())
    }

    /// A saved agent that asks its Owner before it runs a command.
    pub(crate) fn add_agent(&self, name: &str, harness: &str) -> Check {
        let args = ["agent", "add", name, "--harness", harness];
        self.json(&[&args[..], &["--profile", "locked"]].concat())?;
        Ok(())
    }

    pub(crate) fn launch(&self, name: &str) -> Check {
        self.json(&["launch", name, "--detach", "--task", "begin"])?;
        Ok(())
    }

    /// One Owner operation over IPC, without a project selector.
    pub(crate) fn ask(&self, name: &str, arguments: Value) -> se_types::Result<Value> {
        ipc_owner_op(&self.home, None, name, arguments, None).map(|output| output.value)
    }

    pub(crate) fn seat(&self, agent: &str) -> Fallible<Value> {
        Ok(self.json(&["agent", "show", agent])?["agent"]["value"].clone())
    }

    pub(crate) fn names(&self, args: &[&str]) -> Fallible<Vec<String>> {
        let listed = self.json(&[&["agent", "list"], args].concat())?;
        items(&listed)?
            .iter()
            .map(|row| text(&row["name"]))
            .collect()
    }
}

pub(crate) fn text(value: &Value) -> Fallible<String> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("expected text, found {value}").into())
}

pub(crate) fn items(page: &Value) -> Fallible<&Vec<Value>> {
    page["items"]
        .as_array()
        .ok_or_else(|| format!("expected a page, found {page}").into())
}

/// Wait for `probe` to find something, for at most 20 seconds.
pub(crate) fn eventually<T>(
    what: &str,
    mut probe: impl FnMut() -> Fallible<Option<T>>,
) -> Fallible<T> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(found) = probe()? {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(crate) fn code_of(result: se_types::Result<Value>) -> Fallible<Code> {
    match result {
        Ok(value) => Err(format!("expected a refusal, found {value}").into()),
        Err(error) => Ok(error.code()),
    }
}

/// One operation over an external seat's own connection.
pub(crate) fn ask_as_seat(
    owner: &Owner,
    capability: &str,
    name: &str,
    arguments: Value,
) -> se_types::Result<Value> {
    let operation = RawOperation {
        name: name.into(),
        key: arguments["idempotency_key"]
            .as_str()
            .map(str::parse)
            .transpose()?,
        arguments,
    };
    exchange_as_seat(owner, capability, IpcRequest::Operation(operation))
}

pub(crate) fn exchange_as_seat(
    owner: &Owner,
    capability: &str,
    request: IpcRequest,
) -> se_types::Result<Value> {
    let secret = Secret::new(capability.as_bytes().to_vec())?;
    let (mut connection, endpoint, options) =
        connect(&owner.home, ClientCredential::ExternalSession(secret))?;
    let call = IpcEnvelope {
        version: se_types::API_VERSION,
        request_id: 1,
        generation: endpoint.generation,
        authority: None,
        presence: None,
        cli_selections: None,
        request,
    };
    Ok(connection.exchange(call, &options)?.value)
}

/// Report a turn of an external seat, as its own runner does.
pub(crate) fn report(owner: &Owner, agent: &str, state: ActivityState) -> Check {
    let request = ExternalRequest::SessionActivity {
        project: Some(owner.project.clone()),
        agent: Some(agent.into()),
        session_id: None,
        state,
    };
    ipc_owner_external(&owner.home, request)?;
    Ok(())
}

pub(crate) fn revoke(owner: &Owner, agent: &str) -> Check {
    let request = ExternalRequest::Revoke {
        project: Some(owner.project.clone()),
        agent: agent.into(),
    };
    ipc_owner_external(&owner.home, request)?;
    Ok(())
}
