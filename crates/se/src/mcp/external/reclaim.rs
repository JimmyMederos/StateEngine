//! Only a replacement host and a proved host retirement may trigger an
//! unattended claim. A tool call can still rediscover a late replacement.
use super::*;
use se_store::{EventBody, ReadStore as _, Scope, Snapshot as _};
use se_types::Read;

pub(super) fn spawn_claim_watcher(
    bridge: Weak<Bridge>,
    mut conn: se_host::client::BlockingConnection,
    generation: se_types::Generation,
    claim_id: String,
    state_bg: Arc<Mutex<ClaimState>>,
    retire: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let outcome = await_approval(&mut conn, generation, &claim_id, &retire);
        let approved = matches!(outcome, ClaimState::Approved(_));
        if let Ok(mut guard) = state_bg.lock() {
            *guard = outcome;
        }
        let closed = if approved {
            Some(conn.wait_for_claim_close())
        } else {
            // A second host can exit before delivering the replacement grant.
            // Keep watching for its successor using the last approved session.
            drop(conn);
            None
        };
        if !retire.load(Ordering::Acquire) {
            after_close(bridge, state_bg, &retire, closed);
        }
    })
}

/// Park on this bridge's own native connection until the host delivers the
/// approved capability, the claim closes, or the bridge retires.
fn await_approval(
    conn: &mut se_host::client::BlockingConnection,
    generation: se_types::Generation,
    claim_id: &str,
    retire: &Arc<AtomicBool>,
) -> ClaimState {
    let wait_opts = ClientOptions {
        expected_generation: Some(generation),
        timeout: Duration::from_secs(se_host::external::CLAIM_TTL_SECS + 10),
        cancelled: Arc::clone(retire),
    };
    let wait_env = IpcEnvelope {
        version: se_types::API_VERSION,
        request_id: 2,
        generation,
        authority: None,
        presence: None,
        cli_selections: None,
        request: IpcRequest::External(Box::new(ExternalRequest::ClaimWait {
            claim_id: claim_id.to_owned(),
        })),
    };
    let approved = conn
        .exchange_long_poll(wait_env, &wait_opts)
        .and_then(|out| {
            serde_json::from_value::<ExternalClaimApproved>(out.value)
                .map_err(|e| se_core::scope::unreadable("external claim approval", &e.to_string()))
        })
        .and_then(|approved| {
            Ok(ApprovedSeat {
                secret: Arc::new(Secret::new(approved.capability.into_bytes())?),
                project: approved.project_id,
                agent: approved.agent_id,
                session: approved.session_id,
            })
        });
    match approved {
        Ok(seat) => ClaimState::Approved(Arc::new(seat)),
        Err(err) => ClaimState::Failed(err.to_string()),
    }
}

fn after_close(
    bridge: Weak<Bridge>,
    state: Arc<Mutex<ClaimState>>,
    retire: &AtomicBool,
    closed: Option<Result<()>>,
) {
    let mut delay = Duration::from_millis(50);
    let mut ending = PriorEnding::Unknown;
    // Stop rediscovery after roughly five minutes without a replacement.
    // No timer runs before the connection closes.
    for attempt in 0..37 {
        if attempt > 0 {
            std::thread::park_timeout(delay);
            delay = (delay * 2).min(Duration::from_secs(10));
        }
        let Some(shared) = bridge.upgrade() else {
            return;
        };
        let Ok(mut slot) = shared.lock() else { return };
        let Some(backend) = slot.as_mut() else { return };
        if retire.load(Ordering::Acquire) || !Arc::ptr_eq(&backend.state, &state) {
            return;
        }
        if attempt == 0
            && let Some(result) = &closed
        {
            if backend.remember_seat().is_err() {
                return;
            }
            let Ok(mut claim) = state.lock() else { return };
            *claim = ClaimState::Closed(match result {
                Ok(()) => "the host closed the external seat connection".into(),
                Err(error) => error.to_string(),
            });
        }
        let Some((session, generation)) = &backend.last_session else {
            return;
        };
        let spec = &backend.spec;
        // EOF from an older host may precede the durable revocation. Never
        // assume an unknown ending is a host stop or wait out a proved revoke.
        if ending == PriorEnding::Unknown {
            ending = prior_ending(
                &spec.state_home,
                &spec.project_id,
                &spec.agent_id,
                session,
                generation.get(),
            );
        }
        match ending {
            PriorEnding::Other => {
                backend.spec.require_approval = true;
                return;
            }
            PriorEnding::Unknown => continue,
            PriorEnding::HostStopped if !endpoint_changed(&spec.state_home, &backend.endpoint) => {
                continue;
            }
            PriorEnding::HostStopped => {}
        }
        // The regular path repeats Owner verification and canonical binding.
        // A pending claim, refusal, or ambiguous approval is never retried.
        match backend.reopen_claim(ReopenReason::HostRestarted, "host replaced") {
            Err(error) if crate::mcp::connect::transient(&error) => continue,
            Ok(_) | Err(_) => return,
        }
    }
}

/// The previous seat's ending, as far as the store shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PriorEnding {
    /// The latest seat was revoked for a host shutdown or restart.
    HostStopped,
    /// The store proves another ending: an Owner revoke, an expiry, a
    /// disconnect, or an ordinary session end.
    Other,
    /// The record is absent or unreadable, so nothing is proven.
    Unknown,
}

/// Read `session`'s record in `project` from `state_home` as the Owner.
/// `old_generation` is the host generation the bridge last bound on.
pub(super) fn prior_ending(
    state_home: &std::path::Path,
    project: &ProjectId,
    agent: &AgentId,
    session: &SessionId,
    old_generation: u64,
) -> PriorEnding {
    let Ok((reader, mut admission)) = crate::route::select::owner_registry(state_home) else {
        return PriorEnding::Unknown;
    };
    admission.scope = Scope::Project(project.clone());
    let Ok(mut snapshot) = reader.snapshot(se_core::admission::read_scope(&admission)) else {
        return PriorEnding::Unknown;
    };
    let ending = match snapshot.latest_session(agent.clone()) {
        Ok(Read::Present { value }) => classify(&value, session, old_generation),
        _ => PriorEnding::Unknown,
    };
    match snapshot.close() {
        Ok(()) => ending,
        Err(_) => PriorEnding::Unknown,
    }
}

fn classify(
    record: &se_store::ProjectionRecord,
    session: &SessionId,
    old_generation: u64,
) -> PriorEnding {
    let original = record.original.as_deref().unwrap_or(&record.current);
    let EventBody::SessionPrepared {
        surface: Some(se_store::SessionSurface::External),
        session: prepared,
        generation,
        ..
    } = &original.body
    else {
        return PriorEnding::Other;
    };
    // A newer seat (even one already taken back) supersedes this bridge.
    if prepared != session || *generation != old_generation {
        return PriorEnding::Other;
    }
    match &record.current.body {
        EventBody::SessionRevoked {
            reason,
            session: ended,
            ..
        } if ended == session
            && se_core::external_seat::revocation_reason(reason)
                == Some(se_core::external_seat::HOST_REPLACED) =>
        {
            PriorEnding::HostStopped
        }
        EventBody::SessionRevoked { .. } | EventBody::SessionEnded { .. } => PriorEnding::Other,
        _ => PriorEnding::Unknown,
    }
}
