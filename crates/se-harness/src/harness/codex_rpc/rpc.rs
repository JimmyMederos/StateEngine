//! Correlated bidirectional RPC. Every request ID is fresh; a timed-out write
//! remains uncertain and never causes an automatic retry of user input.
use super::*;
use tokio::sync::oneshot;

/// The numeric code is provider classification; the diagnostic is presentation.
#[derive(Debug)]
pub struct RequestFailure {
    pub code: Option<i64>,
    pub error: SeError,
}
impl From<SeError> for RequestFailure {
    fn from(error: SeError) -> Self {
        Self { code: None, error }
    }
}
struct Pending<'a> {
    state: &'a Mutex<state::State>,
    id: i64,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.pending.remove(&self.id);
        }
    }
}

impl Binding {
    pub(super) async fn request(
        &self,
        method: &str,
        params: Value,
        cx: &CallContext,
    ) -> Result<Value> {
        self.request_classified(method, params, cx)
            .await
            .map_err(|failure| failure.error)
    }
    pub(super) async fn request_classified(
        &self,
        method: &str,
        params: Value,
        cx: &CallContext,
    ) -> std::result::Result<Value, RequestFailure> {
        let until = tokio::time::Instant::now() + cx.timeout;
        let (id, frame, reply) = {
            let mut state = self.state.lock().map_err(|_| poisoned())?;
            if let Some(error) = &state.failure {
                return Err(SeError::from(error.clone()).into());
            }
            if state.pending.len() >= 16 {
                return Err(SeError::invalid(
                    "Codex RPC capacity",
                    "resolve retained requests before another operation",
                )
                .into());
            }
            let (id, frame) = state.sequence.request(method, params)?;
            let wire::RequestId::Number(id) = id else {
                return Err(poisoned().into());
            };
            let (send, receive) = oneshot::channel();
            state.pending.insert(id, send);
            (id, frame, receive)
        };
        let _pending = Pending {
            state: &self.state,
            id,
        };
        let written = async {
            let mut sender = self.sender.lock().await;
            sender
                .send(
                    frame,
                    context(
                        cx.generation,
                        until.saturating_duration_since(tokio::time::Instant::now()),
                    ),
                )
                .await
        };
        match tokio::time::timeout_at(until, written).await {
            Ok(Ok(())) => (),
            Ok(Err(error)) => {
                self.fail(error.body.clone().into());
                return Err(error.into());
            }
            Err(_) => {
                let error = incompatible(
                    "RPC write timed out; acceptance is unknown",
                    "Preserve the original input and native binding; do not resend blindly.",
                );
                self.fail(error.body.clone().into());
                return Err(error.into());
            }
        }
        match tokio::time::timeout_at(until, reply).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(se_core::scope::unreadable(
                "Codex RPC response",
                "the retained dispatcher closed before a correlated response",
            ).into()),
            Err(_) => Err(se_core::scope::unreadable(
                "Codex RPC response",
                &format!(
                    "request {id} timed out; its original input remains uncertain and is not automatically retried"
                ),
            ).into()),
        }
    }
    pub(super) async fn notify(&self, method: &str, params: Value, cx: &CallContext) -> Result<()> {
        let frame = wire::notification(method, params)?;
        tokio::time::timeout(cx.timeout, async {
            self.sender
                .lock()
                .await
                .send(frame, context(cx.generation, cx.timeout))
                .await
        })
        .await
        .map_err(|_| {
            incompatible(
                "RPC notification write timed out",
                "Inspect the original provider binding.",
            )
        })?
    }
}
pub(super) async fn read(
    weak: std::sync::Weak<Binding>,
    mut receiver: channel::Receiver,
    generation: se_types::Generation,
) {
    loop {
        let next = receiver
            .next(context(generation, Duration::from_secs(86400)))
            .await;
        let Some(binding) = weak.upgrade() else {
            return;
        };
        // A lost connection, as opposed to a message that breaks the protocol.
        let ended = match &next {
            Ok(None) => true,
            Ok(Some(_)) => false,
            Err(error) => error.code() == se_types::Code::SourceUnreadable,
        };
        let result = match next {
            Ok(Some((
                wire::Message::Response {
                    id: wire::RequestId::Number(id),
                    result,
                },
                _,
            ))) => {
                let reply = binding
                    .state
                    .lock()
                    .map_err(|_| poisoned())
                    .map(|mut state| (state.pending.remove(&id), state.sequence.issued(id)));
                match reply {
                    Ok((Some(reply), _)) => {
                        let _ = reply.send(result.map_err(|failure| {
                            let category = crate::harness::failure_class::classify_rpc_error(
                                failure.code,
                                Some(&failure.message),
                                None,
                            );
                            let reason = diagnostic(failure.code, &failure.message);
                            let next_step = category.next_step("Codex");
                            RequestFailure {
                                code: Some(failure.code),
                                error: incompatible(&reason, &next_step),
                            }
                        }));
                        Ok(())
                    }
                    Ok((None, true)) => Ok(()),
                    Ok((None, false)) => Err(SeError::invalid(
                        "Codex response",
                        "an outstanding exact request ID",
                    )),
                    Err(error) => Err(error),
                }
            }
            Ok(Some((wire::Message::Response { .. }, _))) => Err(SeError::invalid(
                "Codex response",
                "the binding's numeric request ID",
            )),
            Ok(Some((wire::Message::Notification { method, params }, observed_at))) => {
                binding.observe_at(method, params, observed_at)
            }
            // The remote TUI is subscribed to the same thread and answers its
            // interactive requests. This observer must not race it with a refusal.
            Ok(Some((wire::Message::Request { .. }, _))) if binding.attended => Ok(()),
            Ok(Some((wire::Message::Request { id, method, params }, _))) => {
                handle_server_request(&binding, generation, id, method, params).await
            }
            Ok(None) => Err(se_core::scope::unreadable(
                "Codex RPC",
                "provider connection closed",
            )),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            if ended && binding.closed_by_host().unwrap_or(false) {
                binding.completion.nudge();
            } else {
                binding.fail(error);
            }
            return;
        }
    }
}

// Provider text can contain encoded, escaped or partial credentials, so exact
// substring replacement cannot make it safe. Retain classification, never the
// untrusted text or data, in durable/public diagnostics.
fn diagnostic(code: i64, message: &str) -> String {
    let category = crate::harness::failure_class::classify_rpc_error(code, Some(message), None);
    let summary = category.summary();
    format!(
        "provider refused request ({code}): {summary}; raw diagnostic withheld ({} bytes)",
        message.len()
    )
}

async fn handle_server_request(
    binding: &Binding,
    generation: se_types::Generation,
    id: wire::RequestId,
    method: String,
    params: Value,
) -> Result<()> {
    let parked = {
        let mut state = binding.state.lock().map_err(|_| poisoned())?;
        if state.conversation.is_none() {
            return Ok(());
        }
        match approval::classify_conversation(state.conversation.as_ref(), &params) {
            approval::ConversationMatch::Foreign => return Ok(()),
            approval::ConversationMatch::Matches if approval::is_approval_method(&method) => {
                let key = approval::request_key(&id);
                if state.pending_approvals.len() < approval::MAX_PENDING_APPROVALS
                    && !state.pending_approvals.contains_key(&key)
                {
                    let entry = approval::parse(id.clone(), method, params)?;
                    state.pending_approvals.insert(key, entry);
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    };
    if parked {
        binding.completion.nudge();
        return Ok(());
    }
    let frame = wire::refusal(
        &id,
        "This headless connection cannot answer this interactive request",
    )?;
    binding
        .sender
        .lock()
        .await
        .send(frame, context(generation, Duration::from_secs(5)))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dropping_request_waiters_releases_capacity_without_reusing_ids() -> Result<()> {
        let state = Mutex::new(state::State::default());
        for _ in 0..40 {
            let (id, _) = state
                .lock()
                .map_err(|_| poisoned())?
                .sequence
                .request("thread/read", json!({}))?;
            let wire::RequestId::Number(id) = id else {
                panic!("numeric id required")
            };
            let (send, _receive) = oneshot::channel();
            state
                .lock()
                .map_err(|_| poisoned())?
                .pending
                .insert(id, send);
            let pending = Pending { state: &state, id };
            assert_eq!(state.lock().map_err(|_| poisoned())?.pending.len(), 1);
            drop(pending);
            assert!(state.lock().map_err(|_| poisoned())?.pending.is_empty());
            assert!(state.lock().map_err(|_| poisoned())?.sequence.issued(id));
            assert!(
                !state
                    .lock()
                    .map_err(|_| poisoned())?
                    .sequence
                    .issued(id + 1)
            );
        }
        Ok(())
    }
    /// The app-server side of one connection. It answers every request with an
    /// empty page and, once the host closes or `answers` run out, drops the
    /// connection with bytes unread: the host then reads a reset.
    #[cfg(unix)]
    async fn resetting_server(
        listener: tokio::net::UnixListener,
        answers: usize,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use futures_util::{SinkExt as _, StreamExt as _};
        use tokio_tungstenite::tungstenite::Message as Frame;
        let (stream, _) = listener.accept().await?;
        let mut socket = tokio_tungstenite::accept_async(stream).await?;
        for _ in 0..answers {
            let Some(Ok(Frame::Text(text))) = socket.next().await else {
                return Err("expected one request".into());
            };
            let request: Value = serde_json::from_str(&text)?;
            let reply = json!({"id": request["id"], "result": {"data": []}});
            socket.send(Frame::text(reply.to_string())).await?;
        }
        socket.get_ref().readable().await?;
        Ok(())
    }

    /// What the binding reports after its connection is reset, with
    /// `active` as the running turn and `stop` as a host-requested stop.
    #[cfg(unix)]
    async fn failure_after_reset(
        active: Option<&str>,
        stop: bool,
    ) -> std::result::Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
        struct NoIo;
        impl ProviderIoPlatform for NoIo {
            fn open(
                &self,
                _: &se_proc::OwnedProcess,
                _: &crate::SessionIdentity,
            ) -> Result<crate::ProviderIo> {
                Err(poisoned())
            }
            fn read<'a>(
                &'a self,
                _: &'a ProviderTransport,
                _: ProviderStream,
                _: std::num::NonZeroU32,
                _: CallContext,
            ) -> HostFuture<'a, StreamRead> {
                Box::pin(async { Err(poisoned()) })
            }
            fn write<'a>(
                &'a self,
                _: &'a ProviderTransport,
                _: Vec<u8>,
                _: CallContext,
            ) -> HostFuture<'a, crate::StreamWrite> {
                Box::pin(async { Err(poisoned()) })
            }
            fn finish_input<'a>(
                &'a self,
                _: &'a ProviderTransport,
                _: CallContext,
            ) -> HostFuture<'a, ()> {
                Box::pin(async { Err(poisoned()) })
            }
            fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("se-cr-{}-{next}", std::process::id()));
        let listener = tokio::net::UnixListener::bind(&path)?;
        // The stop lists the thread's turns, then cleans its terminals; a
        // running turn is interrupted first.
        let answers = match (stop, active) {
            (false, _) => 0,
            (true, None) => 2,
            (true, Some(_)) => 3,
        };
        let server = tokio::spawn(resetting_server(listener, answers));
        let home = std::env::temp_dir();
        let harness = CodexHarness::new(
            Arc::new(NoIo),
            BlockingPool::new(tokio::runtime::Handle::current()),
            home.clone(),
            home.clone(),
            1,
            ConfigFile::default(),
        );
        let cx = context(se_types::Generation::new(1)?, Duration::from_secs(10));
        let transport = ProviderTransport::console();
        let connected = harness
            .connect(transport, Some(&path), false, None, &home, &cx)
            .await;
        std::fs::remove_file(&path)?;
        let binding = connected?;
        {
            let mut state = binding.state.lock().map_err(|_| "binding state")?;
            state.conversation = Some(ProviderSessionId::new("thread")?);
            state.active_turn = active.map(str::to_owned);
        }
        let held = HarnessBinding::new(binding.clone());
        if stop {
            harness.graceful_stop(&held, cx).await?;
        } else {
            // Bytes the server never reads turn its drop into a reset.
            let ping = binding.notify("ping", json!({}), &cx).await;
            ping?;
        }
        server.await??;
        let reader = binding.tasks.lock().map_err(|_| "tasks")?.remove(0);
        tokio::time::timeout(Duration::from_secs(10), reader).await??;
        let observed = held.observe(false);
        assert!(stop || observed.failure.is_some());
        Ok(observed.failure.map(|failure| failure.message()))
    }

    /// The reset that follows the host's own close of a settled worker is not
    /// a failure; one with a turn running, or that the host did not ask for,
    /// still is.
    #[cfg(unix)]
    #[test]
    fn only_a_reset_the_host_did_not_cause_is_a_binding_failure()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            assert_eq!(failure_after_reset(None, true).await?, None);
            for (active, stop) in [(None, false), (Some("turn"), false), (Some("turn"), true)] {
                let failure = failure_after_reset(active, stop).await?;
                let text = failure.ok_or("a lost connection was not reported")?;
                assert!(text.contains("Codex"), "{text}");
            }
            Ok(())
        })
    }
    #[test]
    fn provider_diagnostics_never_reflect_credentials_or_their_encodings() {
        for message in [
            "Bearer test-http-bearer",
            "test%2Dhttp%2Dbearer",
            "dGVzdC1odHRwLWJlYXJlcg==",
            "test-http",
        ] {
            let actual = diagnostic(-32602, message);
            assert!(actual.contains("-32602") && actual.contains("withheld"));
            assert!(!actual.contains(message));
        }
    }
}
