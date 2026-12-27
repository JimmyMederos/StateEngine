//! The Owner's live updates, followed while the installed binary changes things.
use crate::{owner::*, owner_ipc::*};
use se_host::{
    IpcEnvelope, IpcRequest,
    events::{ControlFrame, EventPushFrame, EventStreamKind, SubscribeFrame, SubscribeRequest},
    external::ActivityState,
};
use se_types::{EventId, ProjectId};
use serde_json::{Value, json};
use std::{
    fs,
    process::Command,
    sync::mpsc,
    time::{Duration, Instant},
};
/// The Owner's event stream, followed on its own thread.
struct Follow(mpsc::Receiver<Result<SubscribeFrame, String>>);

impl Follow {
    fn open(owner: &Owner, request: SubscribeRequest) -> Fallible<Self> {
        let (mut connection, endpoint, options) = owner_connection(&owner.home)?;
        let call = IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request: IpcRequest::Subscribe(Box::new(request)),
        };
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let ended = connection
                .subscribe_events(call, &options, |frame| Ok(send.send(Ok(frame)).is_ok()));
            if let Err(error) = ended {
                // Nobody listens once the test has read what it needs.
                let _unread = send.send(Err(error.to_string()));
            }
        });
        Ok(Self(receive))
    }

    fn frame(&self) -> Fallible<SubscribeFrame> {
        Ok(self.0.recv_timeout(Duration::from_secs(20))??)
    }

    /// The cursor of the stream's first heartbeat: everything after it is new.
    fn baseline(&self) -> Fallible<String> {
        match self.frame()? {
            SubscribeFrame::Control(ControlFrame::Heartbeat { head_cursor }) => Ok(head_cursor),
            other => Err(format!("expected a heartbeat, found {other:?}").into()),
        }
    }

    fn event(&self) -> Fallible<EventPushFrame> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match self.frame()? {
                SubscribeFrame::Event(event) => return Ok(event),
                SubscribeFrame::Control(ControlFrame::Heartbeat { .. }) => {}
                other => return Err(format!("expected an event, found {other:?}").into()),
            }
        }
        Err("timed out waiting for an event".into())
    }

    /// The next event, which must be of `kind` and carry these fields.
    fn expect(&self, kind: EventStreamKind, fields: Value) -> Fallible<EventPushFrame> {
        let event = self.event()?;
        assert_eq!(event.kind, kind, "{event:?}");
        for (field, expected) in fields.as_object().into_iter().flatten() {
            assert_eq!(&event.payload[field], expected, "{field} of {event:?}");
        }
        Ok(event)
    }
}

const LIVE: [EventStreamKind; 4] = [
    EventStreamKind::ProjectChanged,
    EventStreamKind::AgentChanged,
    EventStreamKind::ApprovalRequested,
    EventStreamKind::ApprovalDecided,
];

fn live(after_cursor: Option<String>) -> SubscribeRequest {
    SubscribeRequest {
        after_cursor,
        filter: Some(LIVE.to_vec()),
        ..Default::default()
    }
}

/// A Git project's registration, and an agent added to it and changed.
fn follow_a_project(owner: &Owner, stream: &Follow) -> Fallible<(ProjectId, Vec<EventPushFrame>)> {
    use EventStreamKind::{AgentChanged, ProjectChanged};
    let mut seen = Vec::new();
    // A move is proved by the commits the project was registered with.
    let repo = owner.root.path().join("second");
    fs::create_dir_all(&repo)?;
    for args in [
        &["init", "--quiet"][..],
        &["config", "user.email", "fixture@example.invalid"],
        &["config", "user.name", "fixture"],
        &["commit", "--quiet", "--allow-empty", "-m", "base"],
    ] {
        let git = Command::new("git").args(args).current_dir(&repo).status()?;
        assert!(git.success(), "git {args:?}");
    }
    let second = owner.add_project("second")?;
    seen.push(stream.expect(
        ProjectChanged,
        json!({ "project_id": second, "action": "created", "name": "second" }),
    )?);
    seen.push(stream.expect(
        AgentChanged,
        json!({ "project_id": second, "change": "created", "name": "main", "temporary": false }),
    )?);

    let on = |args: &[&str]| owner.json(&[args, &["--project", second.as_str()]].concat());
    let added = on(&["agent", "add", "draft", "--provider", "claude"])?;
    let agent = json!({ "project_id": second, "agent_id": added["agent"]["id"] });
    let about = |fields: Value| {
        let mut all = agent.clone();
        for (field, value) in fields.as_object().into_iter().flatten() {
            all[field] = value.clone();
        }
        all
    };
    seen.push(stream.expect(
        AgentChanged,
        about(json!({ "change": "created", "name": "draft" })),
    )?);
    on(&["agent", "rename", "draft", "final"])?;
    seen.push(stream.expect(
        AgentChanged,
        about(json!({ "change": "renamed", "name": "final" })),
    )?);
    on(&["config", "set", "agent.final.model", "opus"])?;
    seen.push(stream.expect(AgentChanged, about(json!({ "change": "config" })))?);
    Ok((second, seen))
}

/// Two approvals: one the Owner grants, one its session ends under.
fn follow_approvals(owner: &Owner, stream: &Follow) -> Fallible<Vec<EventPushFrame>> {
    use EventStreamKind::{AgentChanged, ApprovalDecided, ApprovalRequested};
    owner.add_agent("worker", "asks")?;
    let mut seen = vec![stream.expect(AgentChanged, json!({ "change": "created" }))?];
    owner.launch("worker")?;
    for outcome in ["approved", "session_ended"] {
        let asked = stream.expect(
            ApprovalRequested,
            json!({ "project_id": owner.project, "agent_name": "worker", "provider": "acp" }),
        )?;
        for field in ["tool", "requested_at_us", "grant"] {
            assert!(asked.payload.get(field).is_some(), "{field} of {asked:?}");
        }
        let id = text(&asked.payload["approval_id"])?;
        assert!(id.starts_with("apr_"), "{id}");
        if outcome == "approved" {
            owner.json(&["approve", &id])?;
        } else {
            owner.json(&["stop", "worker"])?;
        }
        let closed = stream.expect(
            ApprovalDecided,
            json!({ "approval_id": id, "agent_id": asked.payload["agent_id"], "outcome": outcome }),
        )?;
        seen.extend([asked, closed]);
        if outcome == "approved" {
            owner.json(&["msg", "send", "worker", "once more"])?;
        }
    }
    Ok(seen)
}

/// An external seat's connection, its turns and its end.
fn follow_a_seat(owner: &Owner, stream: &Follow) -> Fallible<Vec<EventPushFrame>> {
    use EventStreamKind::AgentChanged;
    owner.json(&[
        "agent",
        "add",
        "visitor",
        "--provider",
        "claude",
        "--external",
    ])?;
    let mut seen = vec![stream.expect(AgentChanged, json!({ "change": "created" }))?];
    let (_bridge, granted) = open_external_seat_on_home(&owner.home, &owner.project, "visitor")?;
    let session = granted.session_id;
    let seat = |change: &str, state: &str| json!({ "change": change, "session_id": session, "state": state });
    seen.push(stream.expect(AgentChanged, seat("seat_changed", "connected"))?);
    report(owner, "visitor", ActivityState::Busy)?;
    // A turn that is still going is not a new one.
    report(owner, "visitor", ActivityState::Busy)?;
    report(owner, "visitor", ActivityState::Idle)?;
    revoke(owner, "visitor")?;
    seen.push(stream.expect(AgentChanged, seat("activity", "busy"))?);
    seen.push(stream.expect(AgentChanged, seat("activity", "idle"))?);
    let revoked = stream.expect(AgentChanged, seat("seat_changed", "revoked"))?;
    assert_eq!(revoked.payload["revocation_reason"], "taken_back");
    assert_eq!(revoked.payload["revoked_by"], "owner");
    seen.push(revoked);
    Ok(seen)
}

/// Protects: the Owner's stream tells of projects, agents, seats and approvals
/// once each and in order; a reconnect to the same host replays exactly those;
/// after a restart the lost part is announced and the stored part still comes;
/// and a stream that names no kinds stays as it was.
#[test]
fn live_updates_arrive_once_and_resume_by_cursor() -> Check {
    let owner = Owner::new("live-updates")?;
    owner.add_harnesses(&["asks"])?;
    owner.json(&["up"])?;
    let plain = Follow::open(&owner, SubscribeRequest::default())?;
    plain.baseline()?;
    let stream = Follow::open(&owner, live(None))?;
    let start = stream.baseline()?;

    let (second, mut seen) = follow_a_project(&owner, &stream)?;
    seen.extend(follow_approvals(&owner, &stream)?);
    seen.extend(follow_a_seat(&owner, &stream)?);

    let middle = seen.len() / 2;
    for (after, missed) in [
        (start.clone(), &seen[..]),
        (seen[middle].cursor.clone(), &seen[middle + 1..]),
    ] {
        let again = Follow::open(&owner, live(Some(after)))?;
        let replayed: Vec<_> = missed
            .iter()
            .map(|_| again.event())
            .collect::<Fallible<_>>()?;
        // Stored and live updates each keep their order; a replay may bring
        // the stored ones first.
        for stored in [true, false] {
            assert_eq!(told(&replayed, stored), told(missed, stored));
        }
    }
    while let Ok(frame) = plain.0.try_recv() {
        if let SubscribeFrame::Event(event) = frame? {
            assert!(
                EventStreamKind::UNFILTERED.contains(&event.kind),
                "{event:?}"
            );
        }
    }

    // A project is moved while no host runs, so its event waits in the store.
    owner.json(&["down"])?;
    let moved = owner.root.path().join("moved");
    fs::rename(owner.root.path().join("second"), &moved)?;
    let select = ["--project", second.as_str()];
    let to = moved.display().to_string();
    owner.json(&[&["project", "move", &to][..], &select].concat())?;
    owner.json(&["up"])?;
    let later = Follow::open(&owner, live(Some(start)))?;
    // The new host holds none of the approvals and turns, and says so once.
    let (mut stored, mut gaps) = (Vec::new(), 0);
    while gaps == 0 || stored.len() < told(&seen, true).len() + 1 {
        match later.frame()? {
            SubscribeFrame::Event(event) => stored.push(event),
            SubscribeFrame::Control(ControlFrame::LiveGap { .. }) => gaps += 1,
            SubscribeFrame::Control(_) => return Err("the replay stopped early".into()),
        }
    }
    let moved = stored.pop().ok_or("no event after the restart")?;
    assert_eq!((told(&stored, true), gaps), (told(&seen, true), 1));
    assert_eq!(moved.kind, EventStreamKind::ProjectChanged, "{moved:?}");
    assert_eq!(moved.payload["action"], "moved");
    assert_eq!(moved.payload["project_id"], second.as_str());
    assert!(moved.payload["name"].is_string(), "{moved:?}");
    owner.at_a_terminal(&["remove", "--project", second.as_str()])?;
    let removed = json!({ "project_id": second, "action": "removed", "name": "second" });
    later.expect(EventStreamKind::ProjectChanged, removed)?;
    Ok(())
}

/// What a stream told from the store, or from the host's own memory.
fn told(events: &[EventPushFrame], stored: bool) -> Vec<(&EventId, &Value)> {
    let from_there = events.iter().filter(|event| is_stored(event) == stored);
    from_there
        .map(|event| (&event.event_id, &event.payload))
        .collect()
}

/// Approvals and turns live only in the host that saw them.
fn is_stored(event: &EventPushFrame) -> bool {
    match event.kind {
        EventStreamKind::ApprovalRequested | EventStreamKind::ApprovalDecided => false,
        _ => event.payload["change"] != "activity",
    }
}

/// Close stdin and reap the bridge even if an earlier assertion fails.
struct Bridge(std::process::Child);

impl Drop for Bridge {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        if let Err(error) = self.0.wait() {
            eprintln!("could not reap external bridge: {error}");
        }
    }
}

/// An idle stdio bridge sends no MCP frames. The replacement host must
/// replay the old seat's durable end and announce a new session on its own.
#[test]
fn an_idle_bridge_reclaims_only_a_host_retirement() -> Check {
    use std::process::Stdio;
    let owner = Owner::new("seat-restart")?;
    owner.json(&[
        "agent",
        "add",
        "visitor",
        "--provider",
        "claude",
        "--external",
    ])?;
    owner.json(&["up"])?;
    let stream = Follow::open(&owner, live(None))?;
    stream.baseline()?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
    isolate(&mut command, owner.root.path());
    let mut bridge = Bridge(
        command
            .current_dir(&owner.repo)
            .arg("--home")
            .arg(&owner.home)
            .args(["mcp", "--stdio", "--as", "visitor"])
            .stdin(Stdio::piped())
            .spawn()?,
    );
    let first = stream.expect(
        EventStreamKind::AgentChanged,
        json!({"change":"seat_changed","state":"connected"}),
    )?;
    owner.json(&["down"])?;
    owner.json(&["up"])?;
    let replay = Follow::open(&owner, live(Some(first.cursor)))?;
    let next = || -> Fallible<Value> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match replay.frame()? {
                SubscribeFrame::Event(event) => return Ok(event.payload),
                SubscribeFrame::Control(
                    ControlFrame::LiveGap { .. } | ControlFrame::Heartbeat { .. },
                ) => {}
                frame => return Err(format!("unexpected frame: {frame:?}").into()),
            }
        }
        Err("no seat event".into())
    };
    let ended = next()?;
    assert_eq!(ended["session_id"], first.payload["session_id"]);
    assert_eq!(ended["revocation_reason"], "host_replaced");
    let rebound = next()?;
    assert_eq!(rebound["state"], "connected");
    assert_ne!(rebound["session_id"], ended["session_id"]);
    let row = owner.seat("visitor")?;
    assert_eq!(row["external_seat"]["session_id"], rebound["session_id"]);
    assert!(row["external_seat"]["revocation_reason"].is_null());
    drop(bridge.0.stdin.take());
    assert!(bridge.0.wait()?.success());
    let closed = next()?;
    assert_eq!(closed["session_id"], rebound["session_id"]);
    assert_eq!(closed["revocation_reason"], "bridge_ended");
    assert_eq!(
        owner.seat("visitor")?["external_seat"]["revocation_reason"],
        "bridge_ended"
    );
    Ok(())
}
