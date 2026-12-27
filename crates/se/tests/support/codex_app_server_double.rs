//! A persistent Codex app-server protocol double: no model, account or network.
//!
//! It serves the production local-socket transport (AF_UNIX on Windows too)
//! and keeps every thread and turn across client connections, as the stock
//! server does, so a host that dies mid-turn leaves the turn in progress. A
//! turn completes only when the judge writes `release-<turn>` into the login
//! home; the connection that holds the thread then reports `turn/completed`.
//! Every observation is a witness file under `<login>/witness`. A judge can
//! also have the server run a command as its own child (`probe-<n>.json`), or
//! report each turn's input as a completed item, as Codex does (`items`).
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    ffi::OsString,
    io::{self, Read, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

#[cfg(unix)]
type Listener = std::os::unix::net::UnixListener;
#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Listener = uds_windows::UnixListener;
#[cfg(windows)]
type Stream = uds_windows::UnixStream;

pub const VERSION: &str = "codex-cli 0.152.0";
#[cfg(feature = "remote")]
pub const TIMING_SAMPLES: usize = 120;
const MAX_FRAME: u64 = 4 * 1024 * 1024;

struct Turn {
    id: String,
    status: &'static str,
    input: Value,
}
struct Thread {
    result: Value,
    session: Option<String>,
    turns: Vec<Turn>,
}
struct Server {
    home: PathBuf,
    threads: Mutex<HashMap<String, Thread>>,
    connections: AtomicU64,
    turns: AtomicU64,
}

/// `<image> [-c key=value]... app-server --listen unix://[path]`.
pub fn serve(args: &[OsString]) -> io::Result<()> {
    let home = PathBuf::from(
        std::env::var_os("CODEX_HOME").ok_or_else(|| io::Error::other("CODEX_HOME absent"))?,
    );
    let listen = args
        .iter()
        .position(|arg| arg == "--listen")
        .and_then(|index| args.get(index + 1))
        .and_then(|value| value.to_str())
        .and_then(|value| value.strip_prefix("unix://"))
        .ok_or_else(|| io::Error::other("the double serves only --listen unix://"))?;
    let path = if listen.is_empty() {
        let directory = home.join("app-server-control");
        std::fs::create_dir_all(&directory)?;
        directory.join("app-server-control.sock")
    } else {
        let path = PathBuf::from(listen);
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory)?;
        }
        path
    };
    // Only this private login's own stale endpoint can be here.
    if std::fs::symlink_metadata(&path).is_ok() {
        std::fs::remove_file(&path)?;
    }
    let listener = Listener::bind(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::create_dir_all(home.join("witness"))?;
    let server = Arc::new(Server {
        home,
        threads: Mutex::new(HashMap::new()),
        connections: AtomicU64::new(0),
        turns: AtomicU64::new(0),
    });
    server.witness("server", &json!({"pid": std::process::id()}))?;
    {
        let server = Arc::clone(&server);
        std::thread::spawn(move || server.run_probes());
    }
    for client in listener.incoming() {
        let Ok(client) = client else { continue };
        let number = server.connections.fetch_add(1, Ordering::AcqRel) + 1;
        let server = Arc::clone(&server);
        std::thread::spawn(move || {
            if let Err(error) = Connection::run(&server, client, number) {
                let _ = server.witness(
                    &format!("error-{number}"),
                    &json!({"error": error.to_string()}),
                );
            }
        });
    }
    Ok(())
}

impl Server {
    /// Run each `probe-<n>.json` command the judge requests as this server's
    /// own child, inside its process tree as a tool command would be, and
    /// witness its exit and output as `probe-<n>`.
    fn run_probes(&self) {
        for number in 1.. {
            let request = self.home.join(format!("probe-{number}.json"));
            let argv = loop {
                match std::fs::read(&request) {
                    Ok(bytes) => break serde_json::from_slice::<Vec<String>>(&bytes),
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            };
            let outcome = argv.map_err(io::Error::from).and_then(|argv| {
                let (program, rest) = argv
                    .split_first()
                    .ok_or_else(|| io::Error::other("an empty probe command"))?;
                std::process::Command::new(program)
                    .args(rest)
                    .env_remove("SE_SESSION")
                    .stdin(std::process::Stdio::null())
                    .output()
            });
            let witness = match outcome {
                Ok(output) => json!({"code": output.status.code(),
                    "stdout": String::from_utf8_lossy(&output.stdout),
                    "stderr": String::from_utf8_lossy(&output.stderr)}),
                Err(error) => json!({"error": error.to_string()}),
            };
            if self.witness(&format!("probe-{number}"), &witness).is_err() {
                return;
            }
        }
    }

    fn witness(&self, name: &str, value: &Value) -> io::Result<()> {
        let directory = self.home.join("witness");
        let staged = directory.join(format!("{name}.{}.tmp", std::process::id()));
        std::fs::write(&staged, serde_json::to_vec(value)?)?;
        std::fs::rename(staged, directory.join(format!("{name}.json")))
    }
    fn snapshot(&self, id: &str) -> io::Result<Value> {
        let threads = self.threads.lock().map_err(|_| poisoned())?;
        let thread = threads
            .get(id)
            .ok_or_else(|| io::Error::other("an unknown thread was selected"))?;
        let turns: Vec<Value> = thread
            .turns
            .iter()
            .map(|turn| json!({"id": turn.id, "status": turn.status, "items": []}))
            .collect();
        let active = thread.turns.iter().any(|turn| turn.status == "inProgress");
        let mut result = thread.result.clone();
        result["thread"]["turns"] = Value::Array(turns);
        result["thread"]["status"] = json!({"type": if active { "active" } else { "idle" }});
        Ok(result)
    }
    /// The person's message of `turn` as Codex completes it: in the rollout,
    /// and then as the returned event. Nothing unless the judge wants `items`.
    fn message(&self, thread: &str, turn: &str) -> io::Result<Option<Value>> {
        if !self.home.join("items").exists() {
            return Ok(None);
        }
        let threads = self.threads.lock().map_err(|_| poisoned())?;
        let held = threads.get(thread).ok_or_else(poisoned)?;
        let input = held.turns.iter().find(|held| held.id == turn);
        let input = &input.ok_or_else(poisoned)?.input;
        let item =
            |kind: &str| json!({"id": format!("said-{turn}"), "type": kind, "content": input});
        let line = json!({"type": "event_msg", "payload": {"type": "item_completed",
            "thread_id": thread, "turn_id": turn, "item": item("UserMessage")}});
        let rollout = held.result["thread"]["path"].as_str().unwrap_or_default();
        let mut rollout = std::fs::OpenOptions::new().append(true).open(rollout)?;
        rollout.write_all(format!("{line}\n").as_bytes())?;
        Ok(Some(json!({"method": "item/completed", "params": {
            "threadId": thread, "turnId": turn, "item": item("userMessage")}})))
    }
    /// Complete each released in-progress turn of `thread` exactly once.
    fn released(&self, thread: &str) -> io::Result<Vec<String>> {
        let mut threads = self.threads.lock().map_err(|_| poisoned())?;
        let Some(thread) = threads.get_mut(thread) else {
            return Ok(Vec::new());
        };
        let mut done = Vec::new();
        for turn in &mut thread.turns {
            if turn.status == "inProgress"
                && self.home.join(format!("release-{}", turn.id)).exists()
            {
                turn.status = "completed";
                done.push(turn.id.clone());
            }
        }
        Ok(done)
    }
}

struct Connection {
    writer: Mutex<Stream>,
    thread: Mutex<Option<String>>,
}

impl Connection {
    fn run(server: &Arc<Server>, stream: Stream, number: u64) -> io::Result<()> {
        let mut reader = stream.try_clone()?;
        match upgrade(&mut reader) {
            // A readiness probe connects and leaves without an upgrade.
            Err(error) if is_closed(&error) => return Ok(()),
            outcome => outcome?,
        }
        let connection = Arc::new(Connection {
            writer: Mutex::new(stream),
            thread: Mutex::new(None),
        });
        let open = Arc::new(AtomicBool::new(true));
        let completer = {
            let (server, connection, open) = (
                Arc::clone(server),
                Arc::clone(&connection),
                Arc::clone(&open),
            );
            std::thread::spawn(move || connection.complete_released(&server, &open))
        };
        // Every exit, including a failed send or decode, reaches the teardown below.
        let outcome = (|| -> io::Result<()> {
            loop {
                match read_frame(&mut reader) {
                    Ok((8, _)) => return Ok(()),
                    Ok((9, body)) => connection.send(&body, 10)?,
                    Ok((1, body)) => {
                        connection.handle(server, number, &serde_json::from_slice(&body)?)?
                    }
                    Ok((opcode, _)) => {
                        return Err(io::Error::other(format!("frame opcode {opcode}")));
                    }
                    Err(error) if is_closed(&error) => return Ok(()),
                    Err(error) => return Err(error),
                }
            }
        })();
        open.store(false, Ordering::Release);
        let _ = completer.join();
        outcome
    }

    fn complete_released(&self, server: &Server, open: &AtomicBool) {
        while open.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
            let Some(thread) = self.thread.lock().ok().and_then(|value| value.clone()) else {
                continue;
            };
            #[cfg(feature = "remote")]
            if let Err(error) = self.emit_timed_deltas(server, &thread) {
                let _ = server.witness("timing-error", &json!({"error": error.to_string()}));
                return;
            }
            let Ok(done) = server.released(&thread) else {
                return;
            };
            for turn in done {
                match server.message(&thread, &turn) {
                    Ok(None) => {}
                    Ok(Some(said)) if self.send(said.to_string().as_bytes(), 1).is_ok() => {}
                    outcome => {
                        let error = format!("the turn's message was not reported: {outcome:?}");
                        let _ = server.witness("item-error", &json!({"error": error}));
                        return;
                    }
                }
                let event = json!({"method": "turn/completed", "params": {
                    "threadId": thread, "turn": {"id": turn, "status": "completed", "items": []}}});
                if self.send(event.to_string().as_bytes(), 1).is_err() {
                    return;
                }
                let _ = server.witness(&format!("completed-{turn}"), &json!({"thread": thread}));
            }
        }
    }

    #[cfg(feature = "remote")]
    fn emit_timed_deltas(&self, server: &Server, thread: &str) -> io::Result<()> {
        let request = server.home.join(format!("timing-{thread}"));
        let turn = match std::fs::read_to_string(&request) {
            Ok(turn) => turn,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        match std::fs::remove_file(request) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        for index in 0..TIMING_SAMPLES {
            let emitted = se_proc::monotonic_micros()?;
            let item = format!("timing-{index}-{emitted}");
            let event = json!({"method": "item/agentMessage/delta", "params": {
                "threadId": thread,
                "turnId": turn,
                "itemId": item,
                "delta": "Synthetic assistant output."
            }});
            self.send(event.to_string().as_bytes(), 1)?;
            std::thread::sleep(Duration::from_millis(15));
            let completed = json!({"method": "item/completed", "params": {
                "threadId": thread,
                "turnId": turn,
                "item": {"id": item, "type": "agentMessage", "text": "Synthetic assistant output."}
            }});
            self.send(completed.to_string().as_bytes(), 1)?;
            std::thread::sleep(Duration::from_millis(15));
        }
        Ok(())
    }

    fn handle(&self, server: &Server, number: u64, request: &Value) -> io::Result<()> {
        let Some(id) = request.get("id").cloned() else {
            return Ok(()); // a notification, such as `initialized`
        };
        let method = request["method"].as_str().unwrap_or_default();
        let params = &request["params"];
        let reply = match method {
            "initialize" => Ok((json!({"userAgent": "restart-judge-double"}), None)),
            "windowsSandbox/readiness" => Ok((json!({"status": "ready"}), None)),
            "thread/start" => self.start(server, params).map(|result| (result, None)),
            "thread/resume" if params.get("config").is_none() => self
                .resume(server, number, params)
                .map(|result| (result, None)),
            "thread/read" => server
                .snapshot(params["threadId"].as_str().unwrap_or_default())
                .map(|result| (result, None)),
            "turn/start" => self.turn(server, params),
            "turn/interrupt" => self.interrupt(server, params).map(|result| (result, None)),
            _ => Err(io::Error::other("method is outside this restart control")),
        };
        let (response, event) = match reply {
            Ok((result, event)) => (json!({"id": id, "result": result}), event),
            Err(error) => (
                json!({"id": id, "error": {"code": -32601, "message": error.to_string()}}),
                None,
            ),
        };
        self.send(response.to_string().as_bytes(), 1)?;
        match event {
            Some(event) => self.send(event.to_string().as_bytes(), 1),
            None => Ok(()),
        }
    }

    fn start(&self, server: &Server, params: &Value) -> io::Result<Value> {
        let config = &params["config"];
        discover(config)?;
        let cwd = params["cwd"].as_str().unwrap_or_default();
        let sandbox = match params["sandbox"].as_str() {
            Some("workspace-write") => {
                let policy = &config["sandbox_workspace_write"];
                let roots: Vec<&Value> = policy["writable_roots"]
                    .as_array()
                    .map(|roots| {
                        roots
                            .iter()
                            .filter(|root| root.as_str() != Some(cwd))
                            .collect()
                    })
                    .unwrap_or_default();
                json!({"type": "workspaceWrite", "networkAccess": policy["network_access"],
                    "writableRoots": roots, "excludeTmpdirEnvVar": true, "excludeSlashTmp": true})
            }
            Some("read-only") => json!({"type": "readOnly",
                "networkAccess": config["sandbox_read_only"]["network_access"]}),
            _ => json!({"type": "dangerFullAccess"}),
        };
        let number = server.turns.fetch_add(1, Ordering::AcqRel);
        let thread = format!("{:08x}-0000-4000-8000-{:012x}", std::process::id(), number);
        let rollout = server
            .home
            .join("sessions")
            .join(format!("rollout-{thread}.jsonl"));
        std::fs::create_dir_all(rollout.parent().unwrap_or(&server.home))?;
        let meta = json!({"type": "session_meta", "payload": {"id": thread, "cwd": cwd}});
        std::fs::write(&rollout, format!("{meta}\n"))?;
        let result = json!({"thread": {"id": thread, "path": rollout},
            "approvalPolicy": params["approvalPolicy"],
            "approvalsReviewer": params["approvalsReviewer"],
            "sandbox": sandbox, "cwd": cwd});
        let session = config
            .get("shell_environment_policy.set.SE_SESSION")
            .and_then(Value::as_str)
            .map(str::to_owned);
        server.threads.lock().map_err(|_| poisoned())?.insert(
            thread.clone(),
            Thread {
                result: result.clone(),
                session: session.clone(),
                turns: Vec::new(),
            },
        );
        *self.thread.lock().map_err(|_| poisoned())? = Some(thread.clone());
        server.witness(
            &format!("ready-{}", session.as_deref().unwrap_or("unknown")),
            &json!({"thread": thread, "pid": std::process::id()}),
        )?;
        Ok(result)
    }

    fn resume(&self, server: &Server, number: u64, params: &Value) -> io::Result<Value> {
        let thread = params["threadId"].as_str().unwrap_or_default().to_owned();
        let result = server.snapshot(&thread)?;
        *self.thread.lock().map_err(|_| poisoned())? = Some(thread.clone());
        let session = server.threads.lock().map_err(|_| poisoned())?[&thread]
            .session
            .clone();
        server.witness(
            &format!("reconnect-{thread}"),
            &json!({"connection": number, "pid": std::process::id(), "session": session,
                "status": result["thread"]["status"]}),
        )?;
        Ok(result)
    }

    /// A new in-progress turn, with the `turn/started` event that follows it.
    fn turn(&self, server: &Server, params: &Value) -> io::Result<(Value, Option<Value>)> {
        let thread = params["threadId"].as_str().unwrap_or_default().to_owned();
        let turn = format!("turn-{}", server.turns.fetch_add(1, Ordering::AcqRel));
        let count = {
            let mut threads = server.threads.lock().map_err(|_| poisoned())?;
            let entry = threads
                .get_mut(&thread)
                .ok_or_else(|| io::Error::other("turn/start named an unknown thread"))?;
            entry.turns.push(Turn {
                id: turn.clone(),
                status: "inProgress",
                input: params["input"].clone(),
            });
            entry.turns.len()
        };
        *self.thread.lock().map_err(|_| poisoned())? = Some(thread.clone());
        server.witness(
            &format!("turn-{thread}-{count}"),
            &json!({"turn": turn, "input": params["input"]}),
        )?;
        let shape = json!({"id": turn, "status": "inProgress", "items": []});
        let started = json!({"method": "turn/started",
            "params": {"threadId": thread, "turn": shape}});
        Ok((json!({"turn": shape}), Some(started)))
    }

    fn interrupt(&self, server: &Server, params: &Value) -> io::Result<Value> {
        let thread = params["threadId"].as_str().unwrap_or_default();
        let wanted = params["turnId"].as_str().unwrap_or_default();
        let mut threads = server.threads.lock().map_err(|_| poisoned())?;
        if let Some(turn) = threads
            .get_mut(thread)
            .and_then(|entry| entry.turns.iter_mut().find(|turn| turn.id == wanted))
        {
            turn.status = "interrupted";
        }
        Ok(json!({}))
    }

    fn send(&self, body: &[u8], opcode: u8) -> io::Result<()> {
        let mut header = vec![0x80 | opcode];
        match body.len() {
            size if size < 126 => header.push(size as u8),
            size if size < 65536 => {
                header.push(126);
                header.extend((size as u16).to_be_bytes());
            }
            size => {
                header.push(127);
                header.extend((size as u64).to_be_bytes());
            }
        }
        let mut stream = self.writer.lock().map_err(|_| poisoned())?;
        stream.write_all(&header)?;
        stream.write_all(body)?;
        stream.flush()
    }
}

/// The provider's first use of the thread's StateEngine tools: one
/// `tools/list` on the configured MCP URL with its configured headers.
fn discover(config: &Value) -> io::Result<()> {
    let servers: Vec<&Value> = config
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, entry)| key.starts_with("mcp_servers.") && entry["url"].is_string())
        .map(|(_, entry)| entry)
        .collect();
    let [server] = servers[..] else {
        return Err(io::Error::other("expected one thread MCP URL entry"));
    };
    let url = server["url"].as_str().unwrap_or_default();
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::other("the MCP URL is not loopback HTTP"))?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let mut request = format!(
        "POST /{path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in server["http_headers"].as_object().into_iter().flatten() {
        request.push_str(&format!(
            "{name}: {}\r\n",
            value.as_str().unwrap_or_default()
        ));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let mut stream = std::net::TcpStream::connect(authority)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let ok = response.starts_with("HTTP/1.1 200")
        && (response.contains("\"result\"") || response.contains("session-not-active:"));
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "MCP discovery was refused: {response}"
        )))
    }
}

fn poisoned() -> io::Error {
    io::Error::other("double state lock poisoned")
}

fn is_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// Answer the client's WebSocket upgrade on this connection.
fn upgrade(stream: &mut Stream) -> io::Result<()> {
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        request.push(byte[0]);
        if request.len() > 16384 {
            return Err(io::Error::other("upgrade header exceeded its bound"));
        }
    }
    let text = String::from_utf8_lossy(&request);
    let key = text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("sec-websocket-key"))
        .map(|(_, value)| value.trim().to_owned())
        .ok_or_else(|| io::Error::other("upgrade without a key"))?;
    let accept = base64(&sha1(
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    ));
    stream.write_all(
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        .as_bytes(),
    )
}

/// One bounded, masked client frame.
fn read_frame(stream: &mut Stream) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    let mut size = u64::from(head[1] & 0x7f);
    if size == 126 {
        let mut extended = [0u8; 2];
        stream.read_exact(&mut extended)?;
        size = u64::from(u16::from_be_bytes(extended));
    } else if size == 127 {
        let mut extended = [0u8; 8];
        stream.read_exact(&mut extended)?;
        size = u64::from_be_bytes(extended);
    }
    if head[0] & 0x80 == 0 || head[1] & 0x80 == 0 || size > MAX_FRAME {
        return Err(io::Error::other(
            "expected one bounded, masked client frame",
        ));
    }
    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask)?;
    let mut body = vec![0u8; size as usize];
    stream.read_exact(&mut body)?;
    for (index, value) in body.iter_mut().enumerate() {
        *value ^= mask[index % 4];
    }
    Ok((head[0] & 0x0f, body))
}

/// SHA-1 for the WebSocket accept header only; it protects nothing.
fn sha1(input: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut message = input.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend(((input.len() as u64) * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut words = [0u32; 80];
        for (index, chunk) in block.chunks(4).enumerate() {
            words[index] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (index, word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut digest = [0u8; 20];
    for (chunk, value) in digest.chunks_mut(4).zip(state) {
        chunk.copy_from_slice(&value.to_be_bytes());
    }
    digest
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let value = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for index in 0..4 {
            if index <= chunk.len() {
                output.push(TABLE[(value >> (18 - 6 * index) & 63) as usize] as char);
            } else {
                output.push('=');
            }
        }
    }
    output
}

/// The RFC 6455 handshake example pins both hand-written encoders.
pub fn self_check() -> io::Result<()> {
    let accept = base64(&sha1(
        b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
    ));
    if accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "WebSocket accept encoder is wrong: {accept}"
        )))
    }
}
