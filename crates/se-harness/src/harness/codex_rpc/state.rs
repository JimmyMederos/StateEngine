//! Bounded canonical notifications and exact thread/turn state. Deltas are
//! transient; only completed items and terminal turns enter the capture queue.
use super::*;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Notify, oneshot};
type Reply = std::result::Result<Value, rpc::RequestFailure>;
/// Bounded diagnostics for events which cannot change this retained binding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IgnoredNotifications {
    pub foreign_threads: u64,
    pub foreign_turns: u64,
    pub untracked_own_turns: u64,
    pub before_binding: u64,
}
#[derive(Default)]
pub(super) struct State {
    pub progress: crate::harness::progress::Progress,
    pub context: Option<crate::harness::context_usage::ContextUsage>,
    pub capture: bool,
    pub restoring: bool,
    pub ignored: IgnoredNotifications,
    pub sequence: wire::Requests,
    pub pending: BTreeMap<i64, oneshot::Sender<Reply>>,
    pub conversation: Option<ProviderSessionId>,
    pub active_turn: Option<String>,
    pub completed: VecDeque<String>,
    pub canonical: VecDeque<Value>,
    pub canonical_bytes: usize,
    pub(super) capture_overflow: Option<se_types::ErrorBody>,
    pub failure: Option<se_types::ErrorBody>,
    pub(super) host_close: settle::HostClose,
    pub(super) pending_approvals: approval::CodexApprovals,
    pub(super) conditional_stop_latched: bool,
}
#[derive(Default)]
pub struct Completion {
    pending: AtomicBool,
    wake: Mutex<Option<Weak<Notify>>>,
}
impl Completion {
    pub fn arm(&self, wake: &Arc<Notify>) -> Result<()> {
        *self.wake.lock().map_err(|_| poisoned())? = Some(Arc::downgrade(wake));
        if self.pending.load(Ordering::Acquire) {
            wake.notify_one();
        }
        Ok(())
    }
    pub fn take(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }
    pub(super) fn nudge(&self) {
        self.pending.store(true, Ordering::Release);
        if let Ok(wake) = self.wake.lock()
            && let Some(wake) = wake.as_ref().and_then(Weak::upgrade)
        {
            wake.notify_one();
        }
    }
}
impl Binding {
    pub fn activity(&self) -> Result<se_core::ops::ProviderActivityView> {
        Ok(self
            .state
            .lock()
            .map_err(|_| poisoned())?
            .progress
            .view("Codex"))
    }
    /// The context usage Codex last reported for this thread.
    pub fn context(
        &self,
        configured: Option<u64>,
    ) -> Result<Read<se_core::ops::ContextWindowView>> {
        let usage = self.state.lock().map_err(|_| poisoned())?.context;
        Ok(crate::harness::context_usage::view(
            usage, configured, "Codex",
        ))
    }
    pub fn conversation(&self) -> Result<ProviderSessionId> {
        self.state
            .lock()
            .map_err(|_| poisoned())?
            .conversation
            .clone()
            .ok_or_else(|| SeError::invalid("Codex binding", "the actual initialized thread"))
    }
    pub fn live_idle(&self) -> crate::harness::binding::LiveIdle {
        let Ok(state) = self.state.lock() else {
            return crate::harness::binding::LiveIdle::Uncertain(
                "Codex session state is unreadable",
            );
        };
        check_codex_state_idle(self.attended, &state)
    }
    pub fn try_latch_idle_stop(&self) -> crate::harness::binding::LiveIdle {
        let Ok(mut state) = self.state.lock() else {
            return crate::harness::binding::LiveIdle::Uncertain(
                "Codex session state is unreadable",
            );
        };
        let idle = check_codex_state_idle(self.attended, &state);
        if idle == crate::harness::binding::LiveIdle::Idle {
            state.conditional_stop_latched = true;
        }
        idle
    }
    pub fn release_idle_stop_latch(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.conditional_stop_latched = false;
        }
    }
    pub(super) fn is_conditional_stop_latched(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.conditional_stop_latched)
    }
    pub fn active_turn(&self) -> Result<Option<String>> {
        let state = self.state.lock().map_err(|_| poisoned())?;
        if let Some(error) = &state.failure {
            return Err(error.clone().into());
        }
        if state.end_expected() {
            return Err(SeError::invalid(
                "Codex transport",
                "a connection this host has not closed",
            ));
        }
        Ok(state.active_turn.clone())
    }
    pub fn capture_overflow(&self) -> Result<Option<se_types::ErrorBody>> {
        Ok(self
            .state
            .lock()
            .map_err(|_| poisoned())?
            .capture_overflow
            .clone())
    }
    pub fn acknowledge_capture_overflow(&self) -> Result<()> {
        self.state.lock().map_err(|_| poisoned())?.capture_overflow = None;
        Ok(())
    }
    /// Retained source bytes only, including after EOF or a failed transport.
    /// Final capture must independently prove them against the pinned rollout
    /// and committed items before acknowledgement. This does not clear failure
    /// or grant authority to issue further input on the broken connection.
    pub fn retained_notifications(&self) -> Result<Vec<Value>> {
        let state = self.state.lock().map_err(|_| poisoned())?;
        Ok(state.canonical.iter().cloned().collect())
    }
    pub fn acknowledge_notifications(&self, committed: &[Value]) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        if committed.len() > state.canonical.len()
            || !state.canonical.iter().take(committed.len()).eq(committed)
        {
            return Err(SeError::invalid(
                "Codex capture acknowledgement",
                "the exact durably committed canonical prefix",
            ));
        }
        for _ in committed {
            if let Some(value) = state.canonical.pop_front() {
                state.canonical_bytes = state.canonical_bytes.saturating_sub(encoded_size(&value)?);
            }
        }
        Ok(())
    }
    pub(super) fn fail(&self, error: SeError) {
        if let Ok(mut state) = self.state.lock() {
            let category = crate::harness::failure_class::classify_se_error(&error);
            state.progress.terminal_with("failed", category);
            state.failure.get_or_insert_with(|| error.body.clone());
            state.pending_approvals.clear();
            state.host_close.failed();
            for (_, reply) in std::mem::take(&mut state.pending) {
                let _ = reply.send(Err(SeError::from(error.body.clone()).into()));
            }
        }
        self.completion.nudge();
    }
    pub(super) fn observe_at(
        &self,
        method: String,
        params: Value,
        observed_at: std::time::Instant,
    ) -> Result<()> {
        #[cfg(feature = "remote")]
        self.observe_live(&method, &params, observed_at);
        #[cfg(not(feature = "remote"))]
        let _ = observed_at;
        if self
            .state
            .lock()
            .map_err(|_| poisoned())?
            .observe(method, params)?
        {
            self.completion.nudge();
        }
        Ok(())
    }
}
impl State {
    fn retain(&mut self, event: Value) -> Result<()> {
        let size = encoded_size(&event)?;
        if self.canonical.len() >= 128
            || size > (2 * wire::MAX_LINE_BYTES).saturating_sub(self.canonical_bytes)
        {
            let failure = se_core::scope::unreadable(
                "Codex capture queue",
                "canonical notification capacity reached; use the pinned rollout and committed cursor for catch-up",
            );
            if self.restoring {
                return Err(failure);
            }
            // Keep the prefix for acknowledgement and service RPC; native
            // capture reads the remainder from the pinned rollout.
            self.capture = false;
            self.capture_overflow = Some(failure.body);
            return Ok(());
        }
        self.canonical_bytes += size;
        self.canonical.push_back(event);
        Ok(())
    }
    #[cfg(any(unix, windows, test))]
    pub(super) fn restore(&mut self, response: &Value) -> Result<()> {
        let invalid = || {
            SeError::invalid(
                "Codex recovery snapshot",
                "the exact original thread with a bounded, consistent current turn",
            )
        };
        if !self.restoring
            || self.conversation.as_ref().map(|id| id.as_str())
                != response.pointer("/thread/id").and_then(Value::as_str)
        {
            return Err(invalid());
        }
        let turns = response
            .pointer("/thread/turns")
            .and_then(Value::as_array)
            .ok_or_else(invalid)?;
        let mut active = None;
        let mut completed = VecDeque::new();
        for turn in turns {
            let id = turn
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control))
                .ok_or_else(invalid)?;
            match turn.get("status").and_then(Value::as_str) {
                Some("inProgress") if active.is_none() => active = Some(id.to_owned()),
                Some("completed" | "failed" | "interrupted") => {
                    if completed.len() == 64 {
                        completed.pop_front();
                    }
                    completed.push_back(id.to_owned());
                }
                _ => return Err(invalid()),
            }
        }
        match response
            .pointer("/thread/status/type")
            .and_then(Value::as_str)
        {
            Some("active") if active.is_some() => (),
            // A thread whose last turn failed (`systemError`) is settled too.
            Some("idle" | "systemError") if active.is_none() => (),
            _ => return Err(invalid()),
        }
        if active.is_some() {
            self.progress.offered();
        } else if let Some(turn) = turns.last() {
            self.progress.terminal_with(
                turn.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("failed"),
                crate::harness::progress::classify_codex_error(&turn["error"]),
            );
        }
        self.active_turn = active;
        self.completed = completed;
        self.restoring = false;
        let pending = std::mem::take(&mut self.canonical);
        self.canonical_bytes = 0;
        for event in pending {
            let method = event
                .get("method")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?
                .to_owned();
            let params = event.get("params").cloned().ok_or_else(invalid)?;
            self.observe(method, params)?;
        }
        Ok(())
    }
    fn observe(&mut self, method: String, params: Value) -> Result<bool> {
        if method == "serverRequest/resolved" {
            if approval::classify_conversation(self.conversation.as_ref(), &params)
                == approval::ConversationMatch::Foreign
            {
                return Ok(false);
            }
            let settled = params
                .get("requestId")
                .and_then(|id| serde_json::from_value::<wire::RequestId>(id.clone()).ok());
            return Ok(settled.is_some_and(|id| self.pending_approvals.settled(&id)));
        }
        self.observe_progress(&method, &params);
        self.observe_context(&method, &params);
        if !matches!(
            method.as_str(),
            "turn/started" | "turn/completed" | "item/completed"
        ) {
            return Ok(false);
        }
        let thread = params
            .get("threadId")
            .and_then(Value::as_str)
            .ok_or_else(|| SeError::invalid("Codex event", "the actual threadId"))?;
        let state = self;
        match state.conversation.as_ref() {
            None => {
                state.ignored.before_binding = state.ignored.before_binding.saturating_add(1);
                return Ok(false);
            }
            Some(actual) if actual.as_str() != thread => {
                state.ignored.foreign_threads = state.ignored.foreign_threads.saturating_add(1);
                return Ok(false);
            }
            Some(_) => (),
        }
        if state.restoring {
            state.retain(json!({"method":method,"params":params}))?;
            return Ok(false);
        }
        if method.starts_with("turn/") && !state.observe_turn(&method, &params)? {
            return Ok(false);
        }
        if method == "item/completed" {
            let turn = params
                .get("turnId")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty() && id.len() <= 512)
                .ok_or_else(|| SeError::invalid("Codex item turn", "a bounded actual turnId"))?;
            if state.active_turn.as_deref() != Some(turn)
                && !state.completed.iter().any(|id| id == turn)
            {
                if state.active_turn.is_some() {
                    state.ignored.foreign_turns = state.ignored.foreign_turns.saturating_add(1);
                } else {
                    state.ignored.untracked_own_turns =
                        state.ignored.untracked_own_turns.saturating_add(1);
                }
                return Ok(false);
            }
        }
        if state.capture && method != "turn/started" {
            state.retain(json!({"method":method,"params":params}))?;
        }
        Ok(true)
    }
    /// `tokenUsage.last` is the latest request, so its total is what the thread
    /// holds now; `total` sums every request and would overstate it.
    fn observe_context(&mut self, method: &str, params: &Value) {
        if method != "thread/tokenUsage/updated"
            || self.restoring
            || !self.conversation.as_ref().is_some_and(|id| {
                params.get("threadId").and_then(Value::as_str) == Some(id.as_str())
            })
        {
            return;
        }
        let usage = &params["tokenUsage"];
        if let Some(used) = usage.pointer("/last/totalTokens").and_then(Value::as_u64) {
            let window = usage.get("modelContextWindow").and_then(Value::as_u64);
            self.context = Some(crate::harness::context_usage::ContextUsage::now(
                used, window,
            ));
        }
    }
    fn observe_progress(&mut self, method: &str, params: &Value) {
        if !self.restoring
            && self.conversation.as_ref().is_some_and(|id| {
                params.get("threadId").and_then(Value::as_str) == Some(id.as_str())
            })
            && self
                .active_turn
                .as_deref()
                .is_some_and(|id| params.get("turnId").and_then(Value::as_str) == Some(id))
        {
            if method == "error" {
                let category = crate::harness::progress::classify_codex_error(&params["error"]);
                let auth =
                    category == crate::harness::failure_class::FailureCategory::Authentication;
                if auth && params.get("willRetry").and_then(Value::as_bool) == Some(true) {
                    self.progress.retrying_authentication();
                } else if auth || params.get("willRetry").and_then(Value::as_bool) == Some(false) {
                    self.progress.terminal_with("failed", category);
                }
            } else if method.starts_with("item/") {
                self.progress.event();
            }
        }
    }
    fn observe_turn(&mut self, method: &str, params: &Value) -> Result<bool> {
        let id = params
            .pointer("/turn/id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.len() <= 512)
            .ok_or_else(|| SeError::invalid("Codex event turn", "a bounded actual turn.id"))?;
        let status = match (
            method,
            params.pointer("/turn/status").and_then(Value::as_str),
        ) {
            ("turn/started", _) => None,
            (_, status @ Some("completed" | "interrupted" | "failed")) => status,
            _ => {
                return Err(SeError::invalid(
                    "Codex turn completion",
                    "an actual terminal provider status",
                ));
            }
        };
        if let Some(active) = self.active_turn.as_deref()
            && active != id
        {
            self.ignored.foreign_turns = self.ignored.foreign_turns.saturating_add(1);
            return Ok(false);
        }
        if let Some(status) = status {
            let Some(completed) = self.active_turn.take() else {
                self.ignored.untracked_own_turns =
                    self.ignored.untracked_own_turns.saturating_add(1);
                return Ok(false);
            };
            self.progress.terminal_with(
                status,
                crate::harness::progress::classify_codex_error(&params["turn"]["error"]),
            );
            self.pending_approvals.clear();
            if self.completed.len() >= 64 {
                self.completed.pop_front();
            }
            self.completed.push_back(completed);
        } else {
            self.active_turn = Some(id.into());
            self.progress.offered();
        }
        Ok(true)
    }
}
fn encoded_size(value: &Value) -> Result<usize> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|e| se_core::scope::unreadable("Codex event encoding", &e.to_string()))
}

fn check_codex_state_idle(attended: bool, state: &State) -> crate::harness::binding::LiveIdle {
    use crate::harness::binding::LiveIdle;
    if attended {
        return LiveIdle::Uncertain("attended Codex terminal session cannot be verified as idle");
    }
    if state.failure.is_some() {
        return LiveIdle::Uncertain("Codex session stream reported a failure");
    }
    if state.end_expected() {
        return LiveIdle::Uncertain("Codex session transport is closing");
    }
    if state.conversation.is_none() {
        return LiveIdle::Uncertain("Codex thread is not established");
    }
    if state.restoring {
        return LiveIdle::AtWork("Codex session restoration is in progress");
    }
    if state.pending_approvals.has_pending() {
        return LiveIdle::AtWork("pending tool approval awaits a decision");
    }
    if state.active_turn.is_some() || state.progress.is_at_work() {
        return LiveIdle::AtWork("active turn in progress");
    }
    if !state.pending.is_empty() {
        return LiveIdle::AtWork("Codex RPC request is in flight");
    }
    LiveIdle::Idle
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state(capture: bool) -> Result<State> {
        Ok(State {
            capture,
            conversation: Some(ProviderSessionId::new("main-thread")?),
            active_turn: Some("main-turn".into()),
            ..Default::default()
        })
    }
    #[test]
    fn restart_snapshot_replays_a_completion_received_during_resume() -> Result<()> {
        let mut state = state(true)?;
        state.restoring = true;
        state.active_turn = None;
        state.observe(
            "item/completed".into(),
            json!({"threadId":"main-thread","turnId":"main-turn","item":{"id":"reply"}}),
        )?;
        state.observe(
            "turn/completed".into(),
            json!({"threadId":"main-thread","turn":{"id":"main-turn","status":"completed"}}),
        )?;
        state.restore(&json!({"thread":{"id":"main-thread","status":{"type":"active"},"turns":[{"id":"main-turn","status":"inProgress"}]}}))?;
        assert_eq!(state.active_turn, None);
        assert_eq!(state.canonical.len(), 2);
        assert!(!state.restoring);
        Ok(())
    }
    #[test]
    fn restart_snapshot_keeps_a_later_turn_and_refuses_unknown_activity() -> Result<()> {
        let mut state = state(false)?;
        state.restoring = true;
        state.observe(
            "turn/started".into(),
            json!({"threadId":"main-thread","turn":{"id":"next-turn"}}),
        )?;
        state
            .restore(&json!({"thread":{"id":"main-thread","status":{"type":"idle"},"turns":[]}}))?;
        assert_eq!(state.active_turn.as_deref(), Some("next-turn"));
        assert!(state.canonical.is_empty());
        state.restoring = true;
        state.restore(&json!({"thread":{"id":"main-thread","status":{"type":"systemError"},"turns":[{"id":"failed-turn","status":"failed"}]}}))?;
        state.restoring = true;
        for response in [
            json!({"thread":{"id":"another-thread","status":{"type":"idle"},"turns":[]}}),
            json!({"thread":{"id":"main-thread","status":{"type":"active"},"turns":[]}}),
            json!({"thread":{"id":"main-thread","status":{"type":"systemError"},"turns":[{"id":"a","status":"inProgress"}]}}),
            json!({"thread":{"id":"main-thread","status":{"type":"active"},"turns":[{"id":"a","status":"inProgress"},{"id":"b","status":"inProgress"}]}}),
        ] {
            assert!(state.restore(&response).is_err());
            assert!(state.restoring);
        }
        Ok(())
    }
    #[test]
    fn disabled_capture_does_not_accumulate_items_or_terminal_turns() -> Result<()> {
        let mut state = state(false)?;
        for n in 0..256 {
            assert!(state.observe("item/completed".into(), json!({"threadId":"main-thread","turnId":"main-turn","item":{"id":format!("item-{n}")}}))?);
        }
        state.observe(
            "turn/completed".into(),
            json!({"threadId":"main-thread","turn":{"id":"main-turn","status":"completed"}}),
        )?;
        assert!(state.active_turn.is_none());
        assert_eq!(
            state.completed.back().map(String::as_str),
            Some("main-turn")
        );
        assert!(state.canonical.is_empty() && state.canonical_bytes == 0);
        Ok(())
    }
    #[test]
    fn other_threads_and_turns_cannot_change_the_retained_parent() -> Result<()> {
        let mut state = state(true)?;
        for (method, params) in [
            (
                "turn/started",
                json!({"threadId":"sub-agent","turn":{"id":"child-turn"}}),
            ),
            (
                "turn/completed",
                json!({"threadId":"main-thread","turn":{"id":"another-turn","status":"completed"}}),
            ),
            (
                "item/completed",
                json!({"threadId":"main-thread","turnId":"another-turn","item":{"id":"foreign-item"}}),
            ),
        ] {
            assert!(!state.observe(method.into(), params)?);
        }
        assert_eq!(state.active_turn.as_deref(), Some("main-turn"));
        assert!(state.canonical.is_empty() && state.completed.is_empty());
        assert_eq!(state.ignored.foreign_threads, 1);
        assert_eq!(state.ignored.foreign_turns, 2);
        assert!(state.observe(
            "item/completed".into(),
            json!({"threadId":"main-thread","turnId":"main-turn","item":{"id":"actual-item"}})
        )?);
        assert_eq!(state.canonical.len(), 1);
        Ok(())
    }
    #[test]
    fn own_completion_without_a_tracked_turn_is_counted_and_left_to_native_capture() -> Result<()> {
        let mut state = state(true)?;
        state.active_turn = None;
        assert!(!state.observe(
            "item/completed".into(),
            json!({"threadId":"main-thread","turnId":"resumed-turn","item":{"id":"native-item"}})
        )?);
        assert_eq!(state.ignored.untracked_own_turns, 1);
        assert!(state.canonical.is_empty());
        assert!(state.active_turn.is_none());
        Ok(())
    }
    #[test]
    fn enabled_capture_keeps_its_explicit_unacknowledged_capacity_bound() -> Result<()> {
        let mut state = state(true)?;
        for n in 0..128 {
            state.observe("item/completed".into(), json!({"threadId":"main-thread","turnId":"main-turn","item":{"id":format!("item-{n}")}}))?;
        }
        assert!(state.observe(
            "item/completed".into(),
            json!({"threadId":"main-thread","turnId":"main-turn","item":{"id":"overflow"}})
        )?);
        assert!(state.capture_overflow.is_some());
        assert_eq!(state.canonical.len(), 128);
        Ok(())
    }
    #[test]
    fn live_idle_refuses_attended_unestablished_and_in_flight_codex_sessions() -> Result<()> {
        use crate::harness::binding::LiveIdle;
        let mut st = state(false)?;
        st.active_turn = None;
        assert_eq!(check_codex_state_idle(false, &st), LiveIdle::Idle);
        assert!(matches!(
            check_codex_state_idle(true, &st),
            LiveIdle::Uncertain(_)
        ));
        let (tx, _rx) = oneshot::channel();
        st.pending.insert(1, tx);
        assert!(matches!(
            check_codex_state_idle(false, &st),
            LiveIdle::AtWork(_)
        ));
        st.pending.clear();
        st.conversation = None;
        assert!(matches!(
            check_codex_state_idle(false, &st),
            LiveIdle::Uncertain(_)
        ));
        Ok(())
    }
}
