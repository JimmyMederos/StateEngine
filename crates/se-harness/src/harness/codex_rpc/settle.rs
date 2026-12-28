//! A login's shared app-server outlives its agents. Codex applies new MCP
//! credentials only to idle threads, so a thread that stays active or fails
//! must continue as a fork to carry both its history and the new credentials.
//!
//! A stop leaves the server the same way: it ends the thread's work, then
//! closes the host's own connection, whose end is then no failure.
use super::*;
use tokio::time::{Instant, sleep_until};

/// Cap the time spent settling before a resume falls back to a fork.
const SETTLE_BOUND: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InterruptPolicy {
    Interrupt,
    Skip,
}
impl InterruptPolicy {
    pub(super) fn from_latched(latched: bool) -> Self {
        if latched { Self::Skip } else { Self::Interrupt }
    }
}

/// Settle a thread on the shared server before closing the host's connection.
/// Unless `InterruptPolicy::Skip` is set (conditional idle-stop latch), interrupt
/// running turns while reserving half the deadline to clean background terminals.
pub(super) async fn end_work(
    binding: &Binding,
    thread: &str,
    until: Instant,
    generation: se_types::Generation,
    policy: InterruptPolicy,
) -> Result<()> {
    let (interrupted, interrupted_late) = match policy {
        InterruptPolicy::Interrupt => {
            let interrupts = until - until.saturating_duration_since(Instant::now()) / 2;
            let result = crate::codex_endpoint::turns::interrupt_turns(thread, |method, params| {
                ask(binding, method, params, interrupts, generation)
            })
            .await;
            (result, Instant::now() >= interrupts)
        }
        InterruptPolicy::Skip => (Ok(()), false),
    };
    ask(
        binding,
        "thread/backgroundTerminals/clean",
        json!({"threadId": thread}),
        until,
        generation,
    )
    .await
    .and(interrupted)?;
    if interrupted_late {
        return Err(SeError::invalid("Codex settle deadline", "time remaining"));
    }
    Ok(())
}

pub(super) enum Resumable {
    Thread,
    Fork,
}

/// Reserve at least two thirds of readiness for attach and activation.
pub(super) async fn settle(
    binding: &Binding,
    thread: &str,
    generation: se_types::Generation,
    remaining: Duration,
) -> Resumable {
    let until = Instant::now() + SETTLE_BOUND.min(remaining / 3);
    let read = json!({"threadId": thread});
    let mut first = true;
    loop {
        let reply = ask(binding, "thread/read", read.clone(), until, generation).await;
        let status = reply
            .as_ref()
            .ok()
            .and_then(|r| r.pointer("/thread/status/type"));
        match status.and_then(Value::as_str) {
            None if first && reply.is_err() => return Resumable::Thread, // Resume reports the refusal.
            Some("active") if first => {
                // Terminal cleanup failure does not prevent the thread settling.
                drop(
                    end_work(
                        binding,
                        thread,
                        until,
                        generation,
                        InterruptPolicy::Interrupt,
                    )
                    .await,
                );
                first = false;
            }
            Some("active") => {
                sleep_until(until.min(Instant::now() + Duration::from_millis(50))).await
            }
            Some("idle" | "notLoaded") => return Resumable::Thread,
            // Once known active, an unreadable status cannot witness idleness.
            _ => return Resumable::Fork,
        }
    }
}

pub(super) fn fork_refused(reason: &str) -> SeError {
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "saved Codex thread".into(),
            reason: format!(
                "the thread is still loaded in the login's shared Codex app-server after a failed or unfinished turn, so it cannot take this launch's credentials, and continuing it as a fork failed: {reason}"
            ),
            next_step: "Launch without --resume to start a fresh conversation. To resume this one, first make sure the login's shared Codex app-server has stopped: run se down in the StateEngine home that started it and wait for it to finish; if StateEngine did not start it, ask whoever runs it to confirm it has stopped. Then resume.".into(),
            stop_conflict: None,
        },
    ))
}

async fn ask(
    binding: &Binding,
    method: &str,
    params: Value,
    until: Instant,
    generation: se_types::Generation,
) -> Result<Value> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(SeError::invalid("Codex settle deadline", "time remaining"));
    }
    binding
        .request(method, params, &context(generation, left))
        .await
}

/// How far the host's own close has gone.
#[derive(Clone, Debug, Default)]
pub(super) enum HostClose {
    /// Not asked for, or the last attempt failed.
    #[default]
    Open,
    /// Being sent. An end read meanwhile waits in `lost`, and becomes a
    /// failure if the close is not sent after all.
    Closing { lost: Option<se_types::ErrorBody> },
    /// Sent, whatever the shared app-server left unconfirmed before it.
    Closed { unconfirmed_cleanup: Option<String> },
}

impl HostClose {
    /// The connection failed: a close still being sent no longer explains its
    /// end. One already sent stays sent, with what it left unconfirmed.
    pub(super) fn failed(&mut self) {
        match self {
            Self::Closing { .. } => *self = Self::Open,
            Self::Open | Self::Closed { .. } => {}
        }
    }
}

impl state::State {
    /// Whether this connection's end is the one the host asked for. It never
    /// is once the connection failed or while a turn runs.
    pub(super) fn end_expected(&self) -> bool {
        let asked = match self.host_close {
            HostClose::Open => false,
            HostClose::Closing { .. } | HostClose::Closed { .. } => true,
        };
        asked && self.failure.is_none() && self.active_turn.is_none()
    }
}

/// A close being sent. Dropping it unsent, by a failure or a cancelled stop,
/// opens the connection again and reports an end read meanwhile.
pub(super) struct Closing<'a>(&'a Binding);

impl Closing<'_> {
    pub(super) fn sent(self, unconfirmed_cleanup: Option<String>) -> Result<()> {
        self.0.state.lock().map_err(|_| poisoned())?.host_close = HostClose::Closed {
            unconfirmed_cleanup,
        };
        Ok(())
    }
}

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        let lost = match self.0.state.lock() {
            Ok(mut state) => match &mut state.host_close {
                HostClose::Closing { lost } => {
                    let lost = lost.take();
                    state.host_close = HostClose::Open;
                    lost
                }
                HostClose::Open | HostClose::Closed { .. } => None,
            },
            // Every later read of this binding reports the poison itself.
            Err(_) => None,
        };
        if let Some(error) = lost {
            self.0.fail(error.into());
        }
    }
}

impl Binding {
    pub(super) fn host_close(&self) -> Result<HostClose> {
        Ok(self
            .state
            .lock()
            .map_err(|_| poisoned())?
            .host_close
            .clone())
    }

    pub(super) fn begin_close(&self) -> Result<Closing<'_>> {
        self.state.lock().map_err(|_| poisoned())?.host_close = HostClose::Closing { lost: None };
        Ok(Closing(self))
    }

    /// The connection ended with `error`: a failure, unless the host asked.
    pub(super) fn ended(&self, error: SeError) {
        let expected = self.state.lock().is_ok_and(|mut state| {
            let expected = state.end_expected();
            if let (true, HostClose::Closing { lost }) = (expected, &mut state.host_close) {
                *lost = Some(error.body.clone());
            }
            expected
        });
        if expected {
            self.completion.nudge();
        } else {
            self.fail(error);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::harness::binding::LiveIdle;
    use std::{
        collections::VecDeque,
        sync::atomic::{AtomicU32, Ordering},
    };

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    /// An app-server on standard streams that answers every request.
    #[derive(Default)]
    pub(in crate::harness::codex_rpc) struct Server {
        output: Mutex<VecDeque<StreamRead>>,
        ready: tokio::sync::Notify,
        /// Refuse to clean a thread's background terminals.
        refuse_clean: bool,
        /// Closes that fail before one is accepted.
        failing_closes: u32,
        /// End the output during the first close.
        end_in_close: bool,
        /// Report a late in-progress turn on `thread/turns/list`.
        in_progress_turn: bool,
        closes: AtomicU32,
        interrupt_calls: AtomicU32,
    }

    impl Server {
        fn push(&self, output: StreamRead) -> Result<()> {
            let mut queue = self.output.lock().map_err(|_| poisoned())?;
            queue.push_back(output);
            self.ready.notify_one();
            Ok(())
        }

        fn say(&self, message: &Value) -> Result<()> {
            self.push(StreamRead::Bytes(format!("{message}\n").into_bytes()))
        }

        fn answer(&self, frame: &[u8]) -> Result<()> {
            let request: Value = serde_json::from_slice(frame).map_err(native_error)?;
            let id = &request["id"];
            let method = request["method"].as_str().unwrap_or("");
            if method == "turn/interrupt" {
                self.interrupt_calls.fetch_add(1, Ordering::Relaxed);
            }
            self.say(&if method == "thread/backgroundTerminals/clean" && self.refuse_clean {
                json!({"id": id, "error": {"code": -32000, "message": "busy"}})
            } else if method == "thread/turns/list" && self.in_progress_turn {
                json!({"id": id, "result": {"data": [{"id": "turn-late", "status": "inProgress"}]}})
            } else {
                json!({"id": id, "result": {"data": []}})
            })
        }

        fn unread(&self) -> Result<bool> {
            Ok(!self.output.lock().map_err(|_| poisoned())?.is_empty())
        }
    }

    impl ProviderIoPlatform for Server {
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
            stream: ProviderStream,
            _: std::num::NonZeroU32,
            _: CallContext,
        ) -> HostFuture<'a, StreamRead> {
            Box::pin(async move {
                if matches!(stream, ProviderStream::Error) {
                    return std::future::pending().await;
                }
                loop {
                    if let Some(next) = self.output.lock().map_err(|_| poisoned())?.pop_front() {
                        return Ok(next);
                    }
                    self.ready.notified().await;
                }
            })
        }
        fn write<'a>(
            &'a self,
            _: &'a ProviderTransport,
            bytes: Vec<u8>,
            _: CallContext,
        ) -> HostFuture<'a, crate::StreamWrite> {
            Box::pin(async move {
                if self.closes.load(Ordering::Relaxed) > self.failing_closes {
                    return Err(native_error("the input is closed"));
                }
                self.answer(&bytes)?;
                Ok(crate::StreamWrite {
                    completed_bytes: u32::try_from(bytes.len()).map_err(native_error)?,
                    failure: None,
                })
            })
        }
        fn finish_input<'a>(
            &'a self,
            _: &'a ProviderTransport,
            _: CallContext,
        ) -> HostFuture<'a, ()> {
            Box::pin(async move {
                let earlier = self.closes.fetch_add(1, Ordering::Relaxed);
                if self.end_in_close && earlier == 0 {
                    self.push(StreamRead::Eof)?;
                    while self.unread()? {
                        tokio::task::yield_now().await;
                    }
                }
                if earlier < self.failing_closes {
                    return Err(native_error("the close was not accepted"));
                }
                Ok(())
            })
        }
        fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    /// One settled connection to `server`, stopped the way the host does it.
    struct Connected {
        server: Arc<Server>,
        harness: CodexHarness,
        binding: Arc<Binding>,
        held: HarnessBinding,
    }

    impl Connected {
        async fn to(server: Server) -> std::result::Result<Self, Box<dyn std::error::Error>> {
            let server = Arc::new(server);
            let home = std::env::temp_dir();
            let harness = CodexHarness::new(
                server.clone(),
                BlockingPool::new(tokio::runtime::Handle::current()),
                home.clone(),
                home.clone(),
                1,
                ConfigFile::default(),
            );
            let transport = ProviderTransport::console();
            let binding = harness
                .connect(transport, None, false, None, &home, &Self::cx()?)
                .await?;
            binding
                .state
                .lock()
                .map_err(|_| "binding state")?
                .conversation = Some(ProviderSessionId::new("thread")?);
            Ok(Self {
                server,
                harness,
                held: HarnessBinding::new(binding.clone()),
                binding,
            })
        }

        fn cx() -> Result<CallContext> {
            let generation = se_types::Generation::new(1)?;
            Ok(context(generation, Duration::from_secs(10)))
        }

        async fn stop(&self) -> Result<ProviderInterrupt> {
            self.harness.graceful_stop(&self.held, Self::cx()?).await
        }

        /// What the host sees once the connection's reader has ended.
        async fn after_reading(&self) -> std::result::Result<Observation, &'static str> {
            let reader = self.binding.tasks.lock().map_err(|_| "tasks")?.remove(0);
            match tokio::time::timeout(Duration::from_secs(10), reader).await {
                Ok(Ok(())) => Ok(self.held.observe(false)),
                Ok(Err(_)) => Err("the reader panicked"),
                Err(_) => Err("the reader did not end"),
            }
        }
    }

    fn run(case: impl Future<Output = Check>) -> Check {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(case)
    }

    #[test]
    fn a_protocol_failure_after_the_hosts_close_is_still_reported() -> Check {
        run(async {
            let connected = Connected::to(Server::default()).await?;
            assert_eq!(connected.stop().await?.unconfirmed_cleanup, None);
            let settled = connected.held.observe(false);
            assert!(settled.failure.is_none() && settled.idle.is_none());

            // Too late to refuse, so not a failure by itself.
            let ask =
                json!({"id": 1, "method": "item/tool/call", "params": {"threadId": "thread"}});
            connected.server.say(&ask)?;
            connected.server.say(&json!({"id": 999, "result": {}}))?;
            let failure = connected.after_reading().await?.failure;
            let text = failure.ok_or("the failure was hidden")?.message();
            assert!(text.contains("Codex response"), "{text}");
            Ok(())
        })
    }

    #[test]
    fn a_failed_close_is_sent_again_and_keeps_what_was_unconfirmed() -> Check {
        run(async {
            let connected = Connected::to(Server {
                refuse_clean: true,
                failing_closes: 1,
                ..Server::default()
            })
            .await?;
            let Err(failed) = connected.stop().await else {
                return Err("a failed close was reported as sent".into());
            };
            assert!(failed.to_string().contains("did not confirm"), "{failed}");
            // Still open: watched, and closed for real by the retry.
            assert_eq!(connected.held.observe(false).idle, Some(true));

            let sent = connected.stop().await?.unconfirmed_cleanup;
            assert!(
                sent.as_ref()
                    .is_some_and(|text| text.contains("did not confirm"))
            );
            assert_eq!(connected.stop().await?.unconfirmed_cleanup, sent);
            assert_eq!(connected.server.closes.load(Ordering::Relaxed), 2);

            connected.server.push(StreamRead::Eof)?;
            assert!(connected.after_reading().await?.failure.is_none());
            Ok(())
        })
    }

    #[test]
    fn a_connection_lost_during_a_failed_close_is_a_failure() -> Check {
        run(async {
            let connected = Connected::to(Server {
                failing_closes: 1,
                end_in_close: true,
                ..Server::default()
            })
            .await?;
            assert!(connected.stop().await.is_err());
            assert!(connected.after_reading().await?.failure.is_some());
            Ok(())
        })
    }

    #[test]
    fn latched_conditional_stop_never_sends_turn_interrupt_even_with_in_progress_turn() -> Check {
        run(async {
            let latched = Connected::to(Server {
                in_progress_turn: true,
                ..Server::default()
            })
            .await?;
            assert_eq!(latched.held.try_latch_idle_stop(), LiveIdle::Idle);
            assert!(latched.stop().await?.requested);
            assert_eq!(latched.server.interrupt_calls.load(Ordering::Relaxed), 0);
            latched.server.push(StreamRead::Eof)?;
            assert!(latched.after_reading().await?.failure.is_none());

            let unlatched = Connected::to(Server {
                in_progress_turn: true,
                ..Server::default()
            })
            .await?;
            assert!(unlatched.stop().await?.requested);
            assert_eq!(unlatched.server.interrupt_calls.load(Ordering::Relaxed), 1);
            unlatched.server.push(StreamRead::Eof)?;
            assert!(unlatched.after_reading().await?.failure.is_none());
            Ok(())
        })
    }
}
