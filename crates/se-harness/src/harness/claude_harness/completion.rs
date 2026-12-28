//! Stream observations are coalesced wakeups only. Captured bodies and vendor turn
//! identities still come exclusively from the retained transcript pin.
use super::*;
use std::{sync::Weak, time::Instant};
use tokio::sync::Notify;

pub const MAX_LINE: usize = 4 * 1024 * 1024;
pub struct Observation {
    pub observed_at: Instant,
    pub completed: bool,
}
#[derive(Default)]
pub struct Completion {
    progress: Mutex<crate::harness::progress::Progress>,
    pending: Mutex<Option<Observation>>,
    wake: Mutex<Option<Weak<Notify>>>,
    failure: Mutex<Option<se_types::ErrorBody>>,
    stream_ended: std::sync::atomic::AtomicBool,
    context: Mutex<super::context::Context>,
    approvals: Mutex<super::approval::ClaudeApprovals>,
}
impl Completion {
    pub fn offered(&self) -> Result<()> {
        self.progress.lock().map_err(|_| poisoned())?.offered();
        Ok(())
    }
    pub fn activity(&self) -> Result<se_core::ops::ProviderActivityView> {
        Ok(self.progress.lock().map_err(|_| poisoned())?.view("Claude"))
    }
    /// The context usage Claude last reported for this conversation.
    pub fn context(
        &self,
        configured: Option<u64>,
    ) -> Result<se_types::Read<se_core::ops::ContextWindowView>> {
        let usage = self.context.lock().map_err(|_| poisoned())?.latest();
        Ok(crate::harness::context_usage::view(
            usage, configured, "Claude",
        ))
    }
    pub(super) fn inspect(&self, line: &[u8], conversation: &ProviderSessionId) {
        self.inspect_at(line, conversation, Instant::now());
    }
    fn inspect_at(&self, line: &[u8], conversation: &ProviderSessionId, observed_at: Instant) {
        #[derive(serde::Deserialize)]
        struct Frame {
            #[serde(rename = "type")]
            kind: String,
            session_id: Option<String>,
            #[serde(default)]
            is_error: bool,
        }
        let result = serde_json::from_slice::<Frame>(line)
            .map_err(|_| {
                SeError::invalid(
                    "Claude completion signal",
                    "a bounded complete stream-json frame",
                )
            })
            .and_then(|frame| {
                if frame.kind == "control_request" || frame.kind == "control_cancel_request" {
                    if let Some(sid) = frame.session_id.as_deref()
                        && sid != conversation.as_str()
                    {
                        return Err(SeError::invalid(
                            "Claude approval signal",
                            "the exact bound provider conversation",
                        ));
                    }
                    let mut approvals = self.approvals.lock().map_err(|_| poisoned())?;
                    let changed = if frame.kind == "control_request" {
                        approvals.observe_control_request(line)?
                    } else {
                        approvals.observe_control_cancel(line)
                    };
                    drop(approvals);
                    if changed && frame.kind == "control_cancel_request" {
                        self.wake_only();
                        return Ok(None);
                    }
                    return Ok(changed.then_some(false));
                }
                if frame.kind != "result" {
                    if frame.session_id.as_deref() == Some(conversation.as_str()) {
                        let mut progress = self.progress.lock().map_err(|_| poisoned())?;
                        if frame.kind == "assistant" {
                            progress.turn_output();
                            drop(progress);
                            self.observe_context(line, conversation);
                            return Ok(Some(false));
                        }
                        progress.event();
                    }
                    return Ok(None);
                }
                if frame.session_id.as_deref() != Some(conversation.as_str()) {
                    return Err(SeError::invalid(
                        "Claude completion signal",
                        "the exact bound provider conversation",
                    ));
                }
                if let Ok(mut approvals) = self.approvals.lock() {
                    approvals.clear();
                }
                self.observe_context(line, conversation);
                let category = if frame.is_error {
                    serde_json::from_slice::<serde_json::Value>(line)
                        .map(|value| crate::harness::failure_class::classify_claude_result(&value))
                        .unwrap_or(crate::harness::failure_class::FailureCategory::General)
                } else {
                    crate::harness::failure_class::FailureCategory::General
                };
                self.progress.lock().map_err(|_| poisoned())?.terminal_with(
                    if frame.is_error {
                        "failed"
                    } else {
                        "completed"
                    },
                    category,
                );
                Ok(Some(true))
            });
        let completed = match result {
            Ok(None) => return,
            Ok(Some(completed)) => completed,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        self.nudge(observed_at, completed);
    }
    fn observe_context(&self, line: &[u8], conversation: &ProviderSessionId) {
        if let Ok(mut context) = self.context.lock() {
            context.observe(line, conversation.as_str());
        }
    }
    fn nudge(&self, observed_at: Instant, completed: bool) {
        if let Ok(mut pending) = self.pending.lock() {
            let observed_at = pending
                .as_ref()
                .map_or(observed_at, |old| old.observed_at.min(observed_at));
            // Preserve the earliest capture clock and the latest turn state.
            *pending = Some(Observation {
                observed_at,
                completed,
            });
        }
        self.wake_only();
    }
    pub(super) fn wake_only(&self) {
        if let Ok(wake) = self.wake.lock()
            && let Some(wake) = wake.as_ref().and_then(Weak::upgrade)
        {
            wake.notify_one();
        }
    }
    pub(super) fn mark_stream_ended(&self) {
        self.stream_ended
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(super) fn fail(&self, error: SeError) {
        self.mark_stream_ended();
        if let Ok(mut progress) = self.progress.lock() {
            let category = crate::harness::failure_class::classify_se_error(&error);
            progress.terminal_with("failed", category);
        }
        if let Ok(mut failure) = self.failure.lock() {
            *failure = Some(error.body);
        }
        self.nudge(Instant::now(), true);
    }
    pub fn arm(&self, wake: &Arc<Notify>) -> Result<()> {
        *self.wake.lock().map_err(|_| poisoned())? = Some(Arc::downgrade(wake));
        if self.pending.lock().map_err(|_| poisoned())?.is_some() || self.has_pending_approvals() {
            wake.notify_one();
        }
        Ok(())
    }
    pub fn take(&self) -> Result<Option<Observation>> {
        let pending = self.pending.lock().map_err(|_| poisoned())?.take();
        if let Some(error) = self.failure.lock().map_err(|_| poisoned())?.take() {
            return Err(error.into());
        }
        Ok(pending)
    }
    pub fn pending_approvals(&self) -> Result<Vec<crate::harness::binding::PendingApproval>> {
        Ok(self.approvals.lock().map_err(|_| poisoned())?.list())
    }
    pub fn has_pending_approvals(&self) -> bool {
        self.approvals.lock().is_ok_and(|a| a.has_pending())
    }
    pub fn live_idle(&self) -> crate::harness::binding::LiveIdle {
        use crate::harness::binding::LiveIdle;
        if self.stream_ended.load(std::sync::atomic::Ordering::Acquire) {
            return LiveIdle::Uncertain("Claude output stream failed or ended");
        }
        let Ok(failure) = self.failure.lock() else {
            return LiveIdle::Uncertain("Claude stream failure state is unreadable");
        };
        if failure.is_some() {
            return LiveIdle::Uncertain("Claude stream reported a protocol failure");
        }
        drop(failure);
        let Ok(approvals) = self.approvals.lock() else {
            return LiveIdle::Uncertain("Claude approval state is unreadable");
        };
        if approvals.has_pending() {
            return LiveIdle::AtWork("pending tool approval awaits a decision");
        }
        drop(approvals);
        let Ok(pending) = self.pending.lock() else {
            return LiveIdle::Uncertain("Claude completion state is unreadable");
        };
        if let Some(obs) = pending.as_ref()
            && !obs.completed
        {
            return LiveIdle::AtWork("active turn in progress");
        }
        drop(pending);
        let Ok(progress) = self.progress.lock() else {
            return LiveIdle::Uncertain("Claude progress state is unreadable");
        };
        if progress.is_at_work() {
            return LiveIdle::AtWork("active turn in progress");
        }
        LiveIdle::Idle
    }
    pub(super) fn begin_approval_response(
        &self,
        harness_request_id: &str,
        decision: crate::harness::binding::ApprovalDecision,
        reason: Option<&str>,
    ) -> Result<Vec<u8>> {
        self.approvals
            .lock()
            .map_err(|_| poisoned())?
            .begin_response(harness_request_id, decision, reason)
    }
    pub(super) fn rollback_approval_response(&self, harness_request_id: &str) -> Result<()> {
        self.approvals
            .lock()
            .map_err(|_| poisoned())?
            .rollback(harness_request_id);
        self.wake_only();
        Ok(())
    }
    pub(super) fn finish_approval_response(&self, harness_request_id: &str) -> Result<()> {
        self.approvals
            .lock()
            .map_err(|_| poisoned())?
            .finish(harness_request_id);
        self.wake_only();
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Frames {
    pending: Vec<u8>,
    skipping: bool,
    observed_at: Option<Instant>,
}
impl Frames {
    pub(super) fn push(&mut self, bytes: &[u8], binding: &Binding) {
        let observed_at = Instant::now();
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            let complete = part.last() == Some(&b'\n');
            if !self.skipping {
                let first_byte = *self.observed_at.get_or_insert(observed_at);
                if self.pending.len().saturating_add(part.len()) > MAX_LINE {
                    let observed = self.pending.len().saturating_add(part.len());
                    self.pending = Vec::new();
                    self.skipping = true;
                    binding.completion.fail(SeError::too_large(
                        "Claude completion frame",
                        MAX_LINE,
                        observed,
                    ));
                } else {
                    self.pending.extend_from_slice(part);
                    if complete {
                        binding.completion.inspect_at(
                            &self.pending,
                            &binding.conversation,
                            first_byte,
                        );
                        self.pending.clear();
                        if self.pending.capacity() > 64 * 1024 {
                            self.pending = Vec::new();
                        }
                    }
                }
            }
            if complete {
                self.skipping = false;
                self.observed_at = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_claude_starts_itself_reads_as_active() -> Result<()> {
        let conversation = ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?;
        let frame = |kind: &str| {
            format!(
                r#"{{"type":"{kind}","session_id":"{}"}}"#,
                conversation.as_str()
            )
            .into_bytes()
        };
        let completion = Completion::default();
        completion.offered()?;
        completion.inspect(&frame("result"), &conversation);
        assert_eq!(completion.activity()?.activity, "turn-completed");
        // A finished background task starts a turn with no input from us.
        completion.inspect(&frame("system"), &conversation);
        assert_eq!(completion.activity()?.activity, "turn-completed");
        completion.inspect(&frame("assistant"), &conversation);
        assert_eq!(completion.activity()?.activity, "awaiting-provider");
        assert!(
            completion
                .take()?
                .is_some_and(|observed| !observed.completed)
        );
        Ok(())
    }
}

#[cfg(test)]
mod live_idle_tests {
    use super::*;
    use crate::harness::binding::LiveIdle;

    #[test]
    fn live_idle_stays_uncertain_after_fail_and_take_or_stream_eof() -> Result<()> {
        let completion = Completion::default();
        assert_eq!(completion.live_idle(), LiveIdle::Idle);

        completion.fail(SeError::invalid("Claude stream", "valid frame"));
        assert!(matches!(completion.live_idle(), LiveIdle::Uncertain(_)));
        assert!(completion.take().is_err());
        assert!(
            matches!(completion.live_idle(), LiveIdle::Uncertain(_)),
            "take() must not clear sticky stream failure state"
        );

        let eof_completion = Completion::default();
        assert_eq!(eof_completion.live_idle(), LiveIdle::Idle);
        eof_completion.mark_stream_ended();
        assert!(matches!(eof_completion.live_idle(), LiveIdle::Uncertain(_)));
        Ok(())
    }
}
