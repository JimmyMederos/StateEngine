//! Session durability helpers: autonomous turns, sealed prompt errors,
//! cross-turn open background tools, and capture/history helpers.
use super::*;

const MAX_CARRIED_OPEN_TOOLS: usize = 256;

/// Bounded FIFO registry of background tool calls that stayed open across an
/// autonomous flush or an errored prompt, mapping `toolCallId -> is_edit`.
#[derive(Default)]
pub(super) struct CarriedTools {
    order: VecDeque<String>,
    entries: BTreeMap<String, bool>,
}

impl CarriedTools {
    pub(super) fn record_open(&mut self, open: impl IntoIterator<Item = (String, bool)>) {
        for (id, is_edit) in open {
            if let Some(slot) = self.entries.get_mut(&id) {
                *slot = is_edit;
                continue;
            }
            while self.entries.len() >= MAX_CARRIED_OPEN_TOOLS {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&oldest);
            }
            self.order.push_back(id.clone());
            self.entries.insert(id, is_edit);
        }
    }

    pub(super) fn observe_settled(&mut self, settled: impl IntoIterator<Item = String>) {
        let mut removed = false;
        for id in settled {
            if self.entries.remove(&id).is_some() {
                removed = true;
            }
        }
        if removed {
            self.order.retain(|id| self.entries.contains_key(id));
        }
    }

    pub(super) fn snapshot(&self) -> BTreeMap<String, bool> {
        self.entries.clone()
    }

    pub(super) fn has_open(&self) -> bool {
        !self.entries.is_empty()
    }
}

impl State {
    pub(super) fn ensure_autonomous(&mut self) -> Result<&mut Turn> {
        if self.autonomous.is_none() {
            self.next_autonomous = self
                .next_autonomous
                .checked_add(1)
                .ok_or_else(|| failure("ACP capture", "autonomous turn space exhausted"))?;
            let mut turn = Turn::new_autonomous(self.next_autonomous);
            turn.seed_carried_tools(self.carried_tools.snapshot());
            self.autonomous = Some(turn);
        }
        self.autonomous
            .as_mut()
            .ok_or_else(|| failure("ACP capture", "autonomous turn absent"))
    }

    /// Seal an errored `session/prompt` turn into `completed` (preserving user
    /// input, partial output, and a sanitized error note), carry still-open
    /// tools forward, and record structured `PromptErrorState`.
    pub(super) fn retire_prompt_error(&mut self, id: u64, record: PromptErrorState) -> Result<()> {
        let turn = self
            .active
            .take()
            .ok_or_else(|| failure("ACP completion", "original offered input absent"))?;
        self.sync_carried_tools(&turn);
        let completed = turn.seal_prompt_error(id, record.clone());
        self.completed.push(completed);
        self.permissions.retain(|_, p| p.view.response_uncertain);
        self.cancelling = Cancellation::None;
        self.phase_started = Some(std::time::Instant::now());
        self.last_prompt_error = Some(record.clone());
        if self.prompt_errors.len() >= 16 {
            let _ = self.prompt_errors.pop_front();
        }
        self.prompt_errors.push_back(record);
        Ok(())
    }

    pub(super) fn flush_autonomous_into_completed(&mut self) -> Option<u64> {
        let turn = self.autonomous.take()?;
        self.sync_carried_tools(&turn);
        if !turn.has_items() {
            return None;
        }
        let completed = turn.seal_autonomous();
        let id = completed.request;
        self.completed.push(completed);
        Some(id)
    }

    pub(super) fn sync_carried_tools(&mut self, turn: &Turn) {
        self.carried_tools.observe_settled(turn.settled_tool_ids());
        self.carried_tools.record_open(turn.unsettled_tools());
    }
}

impl Session {
    /// Snapshot permanently sealed items from the active turn after `from_order`.
    pub fn active_progress(
        &self,
        input_key: &str,
        from_order: usize,
    ) -> Result<Option<ActiveProgress>> {
        let state = self.lock()?;
        Ok(state
            .active
            .as_ref()
            .filter(|turn| turn.input_key == input_key)
            .and_then(|turn| turn.active_progress(from_order)))
    }

    pub fn completed(&self, request: u64) -> Result<CompletedTurn> {
        let state = self.lock()?;
        if let Some(turn) = state.completed.iter().find(|v| v.request == request) {
            return Ok(turn.clone());
        }
        if let Some(err) = state.prompt_errors.iter().find(|e| e.request == request) {
            return Err(SeError::from(err.error.clone()));
        }
        Err(failure("ACP capture", "original completed turn is absent"))
    }

    pub fn prompt_error(&self, request: u64) -> Result<Option<PromptErrorState>> {
        Ok(self
            .lock()?
            .prompt_errors
            .iter()
            .find(|e| e.request == request)
            .cloned())
    }

    pub fn flush_autonomous(&self) -> Result<Option<u64>> {
        let flushed = self.lock()?.flush_autonomous_into_completed();
        if flushed.is_some() {
            self.notify_owner();
            self.signal();
        }
        Ok(flushed)
    }

    /// Called after outside canonical readback, never merely after a write.
    pub fn acknowledge(&self, request: u64) -> Result<()> {
        self.remove_completed(request)
    }

    /// The caller has the owner’s explicit capture opt-out. No persisted reply
    /// or delivery witness is claimed when releasing this in-memory payload.
    pub fn discard_after_capture_opt_out(&self, request: u64) -> Result<()> {
        self.remove_completed(request)
    }

    fn remove_completed(&self, request: u64) -> Result<()> {
        let mut state = self.lock()?;
        if state.completed.first().is_none_or(|v| v.request != request) {
            return Err(failure(
                "ACP capture",
                "acknowledge only the original first completed turn",
            ));
        }
        state.completed.remove(0);
        Ok(())
    }

    /// Call only after the stream is drained. This is a provisional
    /// prefix, never a completed turn or proof the offered input was accepted.
    pub fn interrupted_prefix(&self) -> Result<Option<(String, Value)>> {
        let transport = self.connection.diagnostics()?;
        let state = self.lock()?;
        let eof_settled = transport.stdout_complete || state.failure.is_some();
        if !transport.stdout_terminal || !eof_settled || state.processed < transport.events_queued {
            return Err(failure(
                "ACP interrupted capture",
                "complete stream drain is unproved",
            ));
        }
        Ok(state.active.as_ref().map(|turn| {
            let mut prefix = turn.interrupted_prefix();
            // Preserve the parsed prefix and its failure together. Neither is
            // a terminal protocol response or permission to offer more input.
            prefix["failure"] = json!(state.failure.as_ref().or(transport.failure.as_ref()));
            prefix["permissions"] = json!(
                state
                    .permissions
                    .values()
                    .map(|p| &p.view)
                    .collect::<Vec<_>>()
            );
            (turn.input_key.clone(), prefix)
        }))
    }
}

/// `used` is what the session's context holds and `size` its whole window; both
/// are required, so an update missing either reports nothing.
pub(super) fn update_usage(state: &mut State, update: &Value) {
    if let (Some(used), Some(size)) = (
        update.get("used").and_then(Value::as_u64),
        update.get("size").and_then(Value::as_u64),
    ) {
        state.context = Some(crate::harness::context_usage::ContextUsage::now(
            used,
            Some(size),
        ));
    }
}

pub(super) fn update_history(state: &mut State, update: &Value) -> Result<()> {
    let kind = update
        .get("sessionUpdate")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if matches!(kind, "agent_message_chunk" | "user_message_chunk") {
        let role = if kind == "agent_message_chunk" {
            "assistant"
        } else {
            "user"
        };
        // A non-text block carries no comparable history text.
        let Some(text) = text(update.get("content"))? else {
            return Ok(());
        };
        let overhead = if text.is_empty()
            || state
                .replay
                .last()
                .is_some_and(|message| message.role == role)
        {
            0
        } else {
            role.len() + std::mem::size_of::<CapturedMessage>()
        };
        state.replay_bytes = state
            .replay_bytes
            .checked_add(text.len())
            .and_then(|bytes| bytes.checked_add(overhead))
            .filter(|bytes| *bytes <= 8 * 1024 * 1024)
            .ok_or_else(|| {
                failure(
                    "ACP replay",
                    "eight-MiB history bound exceeded; no prefix accepted",
                )
            })?;
        append(&mut state.replay, role, text);
    } else if kind.is_empty() {
        return Err(failure("ACP replay", "update variant is absent"));
    }
    // Other content is not compared on resume; metadata and vendor
    // extensions carry no conversation text.
    Ok(())
}

/// Variants that carry conversation content, which only an owned prompt or
/// replay may produce. Metadata and vendor extensions are ignored.
pub(super) fn carries_content(kind: &str) -> bool {
    matches!(
        kind,
        "agent_message_chunk"
            | "user_message_chunk"
            | "agent_thought_chunk"
            | "tool_call"
            | "tool_call_update"
            | "plan"
    )
}

/// If an agent ends a prompt with zero messages and zero tools while stderr
/// recorded a classified quota/auth/context/service failure, surface that
/// failure instead of reporting a silent idle turn.
pub(super) fn check_empty_prompt_stderr(
    state: &State,
    connection: &Connection,
    result: &Value,
) -> Result<()> {
    if !matches!(
        result.get("stopReason").and_then(Value::as_str),
        Some("end_turn" | "cancelled")
    ) {
        return Ok(());
    }
    let Some(turn) = state.active.as_ref() else {
        return Ok(());
    };
    if !turn.messages.is_empty() || !turn.tools.is_empty() {
        return Ok(());
    }
    let Some(category) = connection.diagnostics()?.live_stderr_issue else {
        return Ok(());
    };
    let mut err = failure(
        "ACP operation",
        format!(
            "{} (agent ended turn without output after reporting an error; original request is not replayed)",
            category.summary()
        ),
    );
    err.body = err.body.with_remedy(se_types::Remedy {
        text: category.next_step("ACP"),
        command: Some(se_types::Cmd::Manual),
    });
    Err(err)
}
