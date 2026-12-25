//! CLI consumer for the same admitted source-host broker used by named MCP.
//! stdout is final typed output/NDJSON; pending and errors have bounded stderr
//! records. No private key, socket runtime or helper is initialized here.
use se_core::ops::{AnyOp, AnyOutput, remote::*};
use se_types::{ErrorEnvelope, RenderCx, Result, SeError};
use serde::Serialize;
use std::io::{self, Write};
pub mod measure;
#[cfg(test)]
mod send_review;

pub trait ClientPresentation {
    fn escape_far_text(&self, envelope: ErrorEnvelope) -> ErrorEnvelope;
    fn write_error<O: Write, E: Write>(
        &self,
        error: &SeError,
        context: &RenderCx<'_>,
        json: bool,
        stdout: &mut O,
        stderr: &mut E,
    ) -> io::Result<u8>;
    fn write_output<O: Write>(
        &self,
        value: &AnyOutput,
        json: bool,
        quiet: bool,
        stdout: &mut O,
    ) -> io::Result<u8>;
    fn write_atlas_output<O: Write>(
        &self,
        value: &AnyOutput,
        json: bool,
        quiet: bool,
        _atlas: &se_core::ops::AtlasOptions,
        stdout: &mut O,
    ) -> io::Result<u8> {
        self.write_output(value, json, quiet, stdout)
    }
    fn write_watch<O: Write>(
        &self,
        value: &AnyOutput,
        renderer: &mut crate::render::WatchRenderer,
        json: bool,
        quiet: bool,
        final_page: bool,
        stdout: &mut O,
    ) -> io::Result<u8> {
        if json {
            self.write_output(value, true, quiet, stdout)
        } else {
            crate::render::watch_page(renderer, value, quiet, final_page, stdout)
        }
    }
}

type Dispatch<'a> =
    dyn FnMut(AnyOp, &mut dyn FnMut(&str) -> io::Result<()>) -> Result<AnyOutput> + 'a;
#[derive(Serialize)]
struct SendStatus<'a, T> {
    schema: &'static str,
    status: &'static str,
    #[serde(flatten)]
    binding: &'a T,
}
fn send_status<T: Serialize>(
    schema: &'static str,
    status: &'static str,
    binding: &T,
    description: std::fmt::Arguments<'_>,
    json: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    if json {
        se_types::terminal::write_json_line(
            &mut *out,
            &SendStatus {
                schema,
                status,
                binding,
            },
        )?;
    } else {
        writeln!(out, "{description}; waiting for durable receipt...")?;
    }
    out.flush()
}
/// This is presentation only. Native mail retains its ordinary admission,
/// transaction, notification completion and final receipt/error renderer.
pub fn pending_native(
    project: Option<&str>,
    input: &se_core::ops::MessageSend,
    json: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    let binding = serde_json::json!({
        "idempotency_key":input.idempotency_key,
        "project_selector":project,"recipient_selector":input.to,
        "body_bytes":input.body.len(),
    });
    send_status(
        "stateengine.send-status/v1",
        "local_pending",
        &binding,
        format_args!(
            "Pending send {} to {}",
            input.idempotency_key,
            input
                .to
                .as_deref()
                .unwrap_or("current captain (unresolved)")
        ),
        json,
        out,
    )
}
fn error(
    host: &impl ClientPresentation,
    error: &SeError,
    json: bool,
    key: Option<&RemoteSendPreparation>,
    original_key: Option<&se_types::IdempotencyKey>,
    out: &mut impl Write,
) -> io::Result<u8> {
    if json {
        let envelope =
            se_types::ErrorEnvelope::new(error.body.clone(), &se_types::RenderCx::default())
                .map_err(io::Error::other)?;
        let envelope = host.escape_far_text(envelope);
        if key.is_none() && original_key.is_none() {
            se_types::terminal::write_json_line(&mut *out, &envelope)?;
            out.flush()?;
            return Ok(1);
        }
        let status = if matches!(error.class(), se_types::Class::Unknown) {
            "unknown_retryable"
        } else {
            "failed"
        };
        // No plain banners on structured stderr and no error copied to stdout.
        se_types::terminal::write_json_line(
            &mut *out,
            &serde_json::json!({"schema":"stateengine.remote-send-status/v1","status":status,"binding":key,"idempotency_key":original_key,"error":envelope}),
        )?;
        out.flush()?;
        Ok(1)
    } else {
        if let Some(p) = key {
            writeln!(
                out,
                "Remote send {}: {}; retry an uncertain exchange with the same host, key, body, target and session",
                p.idempotency_key,
                if matches!(error.class(), se_types::Class::Unknown) {
                    "unknown"
                } else {
                    "failed"
                }
            )?;
        }
        host.write_error(
            error,
            &se_types::RenderCx::default(),
            false,
            &mut io::sink(),
            out,
        )
        .map(|_| 1)
    }
}
pub fn parse_refusal(
    host: &impl ClientPresentation,
    error: &SeError,
    json: bool,
    key: Option<&se_types::IdempotencyKey>,
    stderr: &mut impl Write,
) -> io::Result<u8> {
    self::error(host, error, json, None, key, stderr)
}

pub fn refusal(
    host: &impl ClientPresentation,
    error: &SeError,
    operation: &AnyOp,
    json: bool,
    stderr: &mut impl Write,
) -> io::Result<u8> {
    self::error(host, error, json, None, operation.idempotency_key(), stderr)
}
pub fn run(
    host: &impl ClientPresentation,
    operation: AnyOp,
    json: bool,
    quiet: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    dispatch: &mut Dispatch<'_>,
) -> io::Result<u8> {
    let original_key = operation.idempotency_key().cloned();
    let error = |e: &SeError, json, key, stderr: &mut _| {
        self::error(host, e, json, key, original_key.as_ref(), stderr)
    };
    let mut diagnostic = |_: &str| {
        Err(io::Error::other(
            "remote operations require typed status/errors, not progress banners",
        ))
    };
    match operation {
        AnyOp::RemoteSend(mut input) => {
            // Like native mail, echo the submitted request before host IPC.
            // These are selectors, not admitted host/grant facts or a receipt.
            let requested = serde_json::json!({
                "host_selector": input.host,
                "target": input.request.target,
                "session": input.request.session,
                "idempotency_key": input.request.idempotency_key,
                "body_bytes": input.request.body.len(),
            });
            send_status(
                "stateengine.remote-send-status/v1",
                "local_pending",
                &requested,
                format_args!(
                    "Pending remote send {} to {}/{} session {} via {}",
                    input.request.idempotency_key,
                    input.request.target.project,
                    input.request.target.agent,
                    input.request.session,
                    input.host,
                ),
                json,
                stderr,
            )?;
            let p = match prepare_remote_send(&mut input, dispatch) {
                Ok(p) => p,
                Err(e) => return error(&e, json, None, stderr),
            };
            // Preserve the resolved retry binding before a mutation can cross
            // the wire, even if this process loses the eventual final reply.
            send_status(
                "stateengine.remote-send-status/v1",
                "binding_ready",
                &p,
                format_args!(
                    "Prepared remote send {} to {}/{} session {} (host {:?}, grant {})",
                    p.idempotency_key, p.target.project, p.target.agent, p.session, p.host, p.grant
                ),
                json,
                stderr,
            )?;
            match dispatch(AnyOp::RemoteSend(input), &mut diagnostic) {
                Ok(AnyOutput::RemoteSend(v)) => {
                    if let se_types::Receipt::Refused { error: body } = &v.value.receipt {
                        return error(
                            &SeError::from((**body).clone().with_far_origin()),
                            json,
                            Some(&p),
                            stderr,
                        );
                    }
                    host.write_output(&AnyOutput::RemoteSend(v), json, quiet, stdout)
                }
                Ok(_) => error(
                    &SeError::invalid("remote send", "the same typed final send result"),
                    json,
                    Some(&p),
                    stderr,
                ),
                Err(e) => error(&e, json, Some(&p), stderr),
            }
        }
        AnyOp::RemoteWatch(input) => watch(
            host,
            remote_watch_call(input),
            json,
            quiet,
            stdout,
            stderr,
            dispatch,
        ),
        AnyOp::ClientWatch(input) => {
            watch(host, (input, None), json, quiet, stdout, stderr, dispatch)
        }
        operation => {
            let atlas_options = operation.atlas_options();
            match dispatch(operation, &mut diagnostic) {
                Ok(output) => match atlas_options {
                    Some(options) => {
                        host.write_atlas_output(&output, json, quiet, &options, stdout)
                    }
                    None => host.write_output(&output, json, quiet, stdout),
                },
                Err(e) => error(&e, json, None, stderr),
            }
        }
    }
}

fn remote_watch_call(input: RemoteWatchCall) -> (se_core::ops::ClientWatchCall, Option<String>) {
    (
        se_core::ops::ClientWatchCall {
            request: input.request,
            target_selectors: Vec::new(),
            reader_id: input.reader_id,
            wait_ms: input.wait_ms,
            follow: input.follow,
        },
        Some(input.host),
    )
}

fn prepare_remote_send<'a>(
    input: &mut RemoteSendCall,
    dispatch: &mut Dispatch<'a>,
) -> Result<RemoteSendPreparation> {
    let mut diagnostic = |_: &str| {
        Err(io::Error::other(
            "remote operations require typed status/errors, not progress banners",
        ))
    };
    let prepared = dispatch(
        AnyOp::RemotePrepareSend(RemotePrepareSendCall {
            host: input.host.clone(),
            request: input.request.clone(),
        }),
        &mut diagnostic,
    );
    let p = match prepared {
        Ok(AnyOutput::RemotePrepareSend(p)) => p.value,
        Ok(_) => {
            return Err(SeError::invalid(
                "remote preparation",
                "the admitted nonsecret binding result",
            ));
        }
        Err(e) => return Err(e),
    };
    if p.idempotency_key != input.request.idempotency_key
        || p.target != input.request.target
        || p.session != input.request.session
        || p.body_bytes as usize != input.request.body.len()
    {
        return Err(SeError::invalid(
            "remote preparation",
            "the original keyed request",
        ));
    }
    if input
        .expected_binding
        .as_ref()
        .is_some_and(|expected| expected.host != p.host || expected.grant != p.grant)
    {
        return Err(SeError::invalid(
            "remote binding",
            "the original host/grant; do not retarget an uncertain send",
        ));
    }
    input.expected_binding = Some(Box::new(RemoteBindingSelection {
        host: p.host,
        grant: p.grant.clone(),
    }));
    Ok(p)
}

fn watch(
    host: &impl ClientPresentation,
    selection: (se_core::ops::ClientWatchCall, Option<String>),
    json: bool,
    quiet: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    dispatch: &mut Dispatch<'_>,
) -> io::Result<u8> {
    let (mut input, remote_host) = selection;
    // Each terminal keeps its own bounded subscription, including when another
    // terminal has the same targets and cursors and is waiting on a long poll.
    input.reader_id = input.follow.then(|| *uuid::Uuid::new_v4().as_bytes());
    let mut diagnostic = |_: &str| {
        Err(io::Error::other(
            "client watch requires typed status/errors",
        ))
    };
    let mut watch_renderer = crate::render::WatchRenderer::default();
    loop {
        let started = std::time::Instant::now();
        let follow = input.follow;
        let operation = match &remote_host {
            Some(remote_host) => AnyOp::RemoteWatch(RemoteWatchCall {
                host: remote_host.clone(),
                request: input.request.clone(),
                reader_id: input.reader_id,
                wait_ms: input.wait_ms,
                follow: input.follow,
            }),
            None => AnyOp::ClientWatch(input.clone()),
        };
        let output = dispatch(operation, &mut diagnostic);
        match output {
            Ok(AnyOutput::RemoteWatch(v)) => {
                let reset = v.value.reset_required;
                if reset {
                    input.request.cursors.clear();
                }
                for cursor in &v.value.cursors {
                    if let Some(saved) = input
                        .request
                        .cursors
                        .iter_mut()
                        .find(|saved| saved.target == cursor.target)
                    {
                        *saved = cursor.clone();
                    } else {
                        input.request.cursors.push(cursor.clone());
                    }
                }
                let measured = input.request.measure;
                let final_page = !follow || input.wait_ms == 0 || reset;
                let output = AnyOutput::RemoteWatch(v);
                let code = host.write_watch(
                    &output,
                    &mut watch_renderer,
                    json,
                    quiet,
                    final_page,
                    stdout,
                )?;
                stdout.flush()?;
                if measured && let AnyOutput::RemoteWatch(v) = &output {
                    measure::flushed(&v.value, started, stderr)?;
                }
                if final_page {
                    return Ok(code);
                }
            }
            Ok(_) => {
                return self::error(
                    host,
                    &SeError::invalid("remote watch", "the typed watch batch"),
                    json,
                    None,
                    None,
                    stderr,
                );
            }
            Err(e) => return self::error(host, &e, json, None, None, stderr),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) struct TestPresentation;

    impl ClientPresentation for TestPresentation {
        fn escape_far_text(&self, envelope: ErrorEnvelope) -> ErrorEnvelope {
            if !envelope.body().far() {
                return envelope;
            }
            let message = se_types::terminal::line(envelope.message()).into_owned();
            let remedy_text = se_types::terminal::line(&envelope.remedy().text).into_owned();
            envelope.with_terminal_text(message, remedy_text)
        }

        fn write_error<O: Write, E: Write>(
            &self,
            error: &SeError,
            context: &RenderCx<'_>,
            _json: bool,
            _stdout: &mut O,
            stderr: &mut E,
        ) -> io::Result<u8> {
            let envelope = self.escape_far_text(
                ErrorEnvelope::new(error.body.clone(), context).map_err(io::Error::other)?,
            );
            writeln!(
                stderr,
                "error[{}]: {}",
                error.code().as_str(),
                envelope.message()
            )?;
            writeln!(stderr, "  fix: {}", envelope.remedy().text)?;
            Ok(1)
        }

        fn write_output<O: Write>(
            &self,
            _value: &AnyOutput,
            _json: bool,
            _quiet: bool,
            _stdout: &mut O,
        ) -> io::Result<u8> {
            Ok(0)
        }
    }

    fn far_error() -> SeError {
        SeError::from(
            se_types::ErrorBody::new(se_types::Detail::ListenerUnavailable(
                se_types::details::ListenerUnavailable {
                    subject: "the socket".into(),
                    reason: "peer says \u{1b}[31mbad".into(),
                    next_step: "reconnect \u{1b}[1mnow".into(),
                },
            ))
            .with_far_origin(),
        )
    }

    fn preparation() -> io::Result<RemoteSendPreparation> {
        Ok(RemoteSendPreparation {
            host: se_types::remote::RemoteHostId(se_types::Sha256::from_bytes([0; 32])),
            grant: "rgr_01920e00-7f00-7000-8000-000000000000"
                .parse()
                .map_err(io::Error::other)?,
            target: se_types::remote::RemoteTarget {
                project: "prj_01920e00-7f00-7000-8000-000000000000"
                    .parse()
                    .map_err(io::Error::other)?,
                agent: "ag_01920e00-7f00-7000-8000-000000000000"
                    .parse()
                    .map_err(io::Error::other)?,
            },
            session: "ses_01920e00-7f00-7000-8000-000000000000"
                .parse()
                .map_err(io::Error::other)?,
            idempotency_key: "test-idempotency-key".parse().map_err(io::Error::other)?,
            body_bytes: 1,
        })
    }

    #[test]
    fn far_error_shapes_escape_terminal_text() -> io::Result<()> {
        let far = far_error();
        let binding = preparation()?;

        // JSON without a binding: the bare escaped envelope.
        let mut out = Vec::new();
        assert_eq!(
            self::error(&TestPresentation, &far, true, None, None, &mut out)?,
            1
        );
        let value: serde_json::Value =
            serde_json::from_str(&String::from_utf8(out).map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        assert_eq!(
            value["message"],
            "Listener the socket: peer says \\u{1b}[31mbad"
        );
        assert_eq!(value["remedy"]["text"], "reconnect \\u{1b}[1mnow");
        assert_eq!(value["far"], true);

        // JSON with a binding: the send-status wrapper carries the same text.
        let mut out = Vec::new();
        assert_eq!(
            self::error(
                &TestPresentation,
                &far,
                true,
                Some(&binding),
                None,
                &mut out
            )?,
            1
        );
        let value: serde_json::Value =
            serde_json::from_str(&String::from_utf8(out).map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        assert_eq!(value["schema"], "stateengine.remote-send-status/v1");
        assert_eq!(
            value["error"]["message"],
            "Listener the socket: peer says \\u{1b}[31mbad"
        );

        // Plain without a binding: the escaped diagnostic line.
        let mut out = Vec::new();
        assert_eq!(
            self::error(&TestPresentation, &far, false, None, None, &mut out)?,
            1
        );
        let text = String::from_utf8(out).map_err(io::Error::other)?;
        assert!(!text.contains('\u{1b}'), "raw escape byte in {text:?}");
        assert!(text.contains("peer says \\u{1b}[31mbad"), "{text:?}");

        // Plain with a binding: the banner plus the escaped diagnostic.
        let mut out = Vec::new();
        assert_eq!(
            self::error(
                &TestPresentation,
                &far,
                false,
                Some(&binding),
                None,
                &mut out
            )?,
            1
        );
        let text = String::from_utf8(out).map_err(io::Error::other)?;
        assert!(!text.contains('\u{1b}'), "raw escape byte in {text:?}");
        assert!(
            text.contains(&format!("Remote send {}", binding.idempotency_key)),
            "{text:?}"
        );
        assert!(text.contains("  fix: reconnect \\u{1b}[1mnow"), "{text:?}");
        Ok(())
    }

    fn watch_snapshot_page(
        target: &se_types::remote::RemoteTarget,
    ) -> io::Result<RemoteWatchOutput> {
        use se_types::{
            LifecycleId, Omission, Page, Provider, Read, SessionId, Window,
            remote::{
                RemoteAgentStatus, RemoteAgentView, RemoteListBody, RemoteListResult,
                RemoteResponse, RemoteWatchRecord,
            },
        };
        let session =
            SessionId::from_parts(1_700_000_000_000, [4; 10]).map_err(io::Error::other)?;
        let lifecycle =
            LifecycleId::from_parts(1_700_000_000_000, [5; 10]).map_err(io::Error::other)?;
        let window: Window = serde_json::from_value(serde_json::json!({
            "from": null, "to": null, "limit": 20, "complete": true,
            "omitted": {"count": 0, "reason": null}
        }))
        .map_err(io::Error::other)?;
        let row = RemoteAgentView {
            target: target.clone(),
            project_name: "demo".into(),
            agent_name: "worker".into(),
            provider: Provider::Claude,
            status: Read::Present {
                value: RemoteAgentStatus::Running { session, lifecycle },
            },
            pending: Read::Present { value: 0 },
            pending_approvals: None,
        };
        Ok(RemoteWatchOutput {
            observation_clock: None,
            records: vec![RemoteWatchRecord::Snapshot {
                view: Box::new(RemoteResponse {
                    schema: RemoteListResult::SCHEMA.into(),
                    body: RemoteListBody {
                        agents: Page::new(vec![row], window, None).map_err(io::Error::other)?,
                    },
                }),
            }],
            cursors: Vec::new(),
            complete: true,
            omitted_records: Omission::None,
            reset_required: false,
        })
    }

    #[test]
    fn follow_watch_retains_friendly_names_across_snapshot_and_event_pages() -> io::Result<()> {
        use se_types::{
            AgentId, Cursor, Omission, ProjectId,
            remote::{RemoteAgentStatus, RemoteDurableEvent, RemoteTarget, RemoteWatchRecord},
        };
        let target = RemoteTarget {
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10]).map_err(io::Error::other)?,
            agent: AgentId::from_parts(1_700_000_000_000, [2; 10]).map_err(io::Error::other)?,
        };
        let snapshot = watch_snapshot_page(&target)?;
        let events = RemoteWatchOutput {
            observation_clock: None,
            records: vec![RemoteWatchRecord::Durable {
                target: target.clone(),
                cursor: Cursor::new("cur-1").map_err(io::Error::other)?,
                event: RemoteDurableEvent::Status {
                    status: RemoteAgentStatus::Stopped,
                },
            }],
            cursors: Vec::new(),
            complete: true,
            omitted_records: Omission::None,
            reset_required: true,
        };
        let mut pages = vec![events, snapshot];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut dispatch = |_op: AnyOp, _diag: &mut dyn FnMut(&str) -> io::Result<()>| {
            Ok(AnyOutput::from(
                pages
                    .pop()
                    .ok_or_else(|| SeError::invalid("watch", "page"))?,
            ))
        };
        let input = se_core::ops::ClientWatchCall {
            request: se_types::remote::RemoteWatch {
                targets: vec![target.clone()],
                cursors: Vec::new(),
                visible: None,
                budget: 10,
                measure: false,
            },
            target_selectors: Vec::new(),
            reader_id: None,
            wait_ms: 1000,
            follow: true,
        };
        let code = watch(
            &TestPresentation,
            (input, None),
            false,
            false,
            &mut stdout,
            &mut stderr,
            &mut dispatch,
        )?;
        assert_eq!(code, 2);
        let rendered = String::from_utf8(stdout).map_err(io::Error::other)?;
        assert!(
            rendered.contains("[durable] demo/worker: status stopped"),
            "follow loop must carry Snapshot names into later event pages:\n{rendered}"
        );
        assert!(
            !rendered.contains(&target.project.to_string()),
            "raw project ID must not appear when Snapshot named it:\n{rendered}"
        );
        assert_eq!(rendered.matches("Watch (durable = committed;").count(), 1);
        Ok(())
    }
}
