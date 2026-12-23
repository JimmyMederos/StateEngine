//! Inbound protocol state transitions; no streamed prefix is a sealed turn.
use super::mode::{ModeOptionPolicy, apply_open_modes, update_config_options, update_mode};
use super::*;
use crate::acp::config_options::SelectOptionSlot;
impl Session {
    pub(super) async fn consume(self: Arc<Self>, mut receiver: mpsc::Receiver<Incoming>) {
        // Frames read while a reply to the agent is being written. Taking them
        // keeps stdout draining, so an agent blocked writing stdout can read the
        // reply from stdin; past either bound, the channel's backpressure resumes.
        // Raw frame bytes are budgeted: held JSON stays near four MiB plus one frame.
        const BACKLOG: usize = 1024;
        const BACKLOG_BYTES: usize = 4 * crate::acp::wire::MAX_FRAME;
        let mut backlog = std::collections::VecDeque::<Incoming>::new();
        let mut backlog_bytes = 0usize;
        let mut open = true;
        let mut changed = self.subscribe();
        let mut transport = self.connection.subscribe();
        loop {
            let value = match backlog.pop_front() {
                Some(value) => {
                    backlog_bytes = backlog_bytes.saturating_sub(value.bytes);
                    value
                }
                None => tokio::select! {
                    value = receiver.recv() => { let Some(value)=value else { break; }; value }
                    _ = changed.changed() => { if self.closing.load(Ordering::Acquire) { break; } continue; }
                    _ = transport.changed() => {
                        self.signal();
                        if self.connection.diagnostics().is_ok_and(|v| v.failure.is_some() || v.stdout_terminal) { self.notify_owner(); }
                        continue;
                    },
                },
            };
            let mut notify = !matches!(&value.message, Message::Update(_));
            let before_flushable = if notify {
                0
            } else {
                self.lock()
                    .ok()
                    .and_then(|s| s.active.as_ref().map(Turn::flushable_order_len))
                    .unwrap_or(0)
            };
            let handling = self.handle(value.message);
            tokio::pin!(handling);
            let handled = loop {
                tokio::select! {
                    biased;
                    handled = &mut handling => break handled,
                    next = receiver.recv(), if open && backlog.len() < BACKLOG && backlog_bytes < BACKLOG_BYTES => match next {
                        Some(next) => {
                            backlog_bytes = backlog_bytes.saturating_add(next.bytes);
                            backlog.push_back(next);
                        }
                        None => open = false,
                    },
                }
            };
            if let Err(error) = handled {
                let _ = self.fail(error.body);
            }
            if let Ok(mut state) = self.lock() {
                state.processed = value.sequence;
                if !notify
                    && state
                        .active
                        .as_ref()
                        .is_some_and(|turn| turn.flushable_order_len() > before_flushable)
                {
                    notify = true;
                }
            }
            self.signal();
            if notify {
                self.notify_owner();
            }
        }
    }
    async fn handle(self: &Arc<Self>, message: Message) -> Result<()> {
        match message {
            // A workspace file call never holds up this pump; it changes no conversation
            // state, so it counts as processed once admitted. It is admitted here, in order, only for the
            // established conversation; calls beyond the bound are refused.
            Message::Request { id, method, params } if self.client.handles(&method) => {
                match self.admit(&params) {
                    Ok(permit) => {
                        tokio::spawn(self.clone().client_call(permit, method, id, params));
                        Ok(())
                    }
                    Err(refusal) => {
                        self.connection
                            .answer(id, Err((refusal.code, refusal.message)), self.reply_cx())
                            .await
                    }
                }
            }
            message => self.event(message).await,
        }
    }
    /// Admits a client call that names the established conversation exactly.
    fn reply_cx(&self) -> CallContext {
        CallContext::new(
            self.connection.generation(),
            std::time::Duration::from_secs(10),
        )
    }
    fn admit(
        &self,
        params: &Value,
    ) -> std::result::Result<tokio::sync::OwnedSemaphorePermit, Refusal> {
        self.lock()
            .and_then(|state| {
                ready(&state)?;
                established(&state, params)
            })
            .map_err(|error| Refusal {
                code: -32602,
                message: error.body.message(),
            })?;
        self.client.admit()
    }
    /// Answers one admitted client call from the agent.
    async fn client_call(
        self: Arc<Self>,
        _permit: tokio::sync::OwnedSemaphorePermit,
        method: String,
        id: Value,
        params: Value,
    ) {
        let outcome = self
            .client
            .call(method, params)
            .await
            .map_err(|refusal| (refusal.code, refusal.message));
        let cx = self.reply_cx();
        let sent = self.connection.answer(id, outcome, cx).await;
        if let Err(error) = sent
            && !self.closing.load(Ordering::Acquire)
        {
            let _ = self.fail(error.body);
            self.signal();
        }
    }
    async fn event(&self, message: Message) -> Result<()> {
        match message {
            Message::Update(params) => self.update(params),
            Message::Response {
                id,
                method,
                outcome,
                error_meta,
            } => self.response(id, method, outcome, error_meta),
            Message::Request { id, method, params } => {
                if method != "session/request_permission" {
                    return self
                        .connection
                        .unsupported(
                            id,
                            CallContext::new(
                                self.connection.generation(),
                                std::time::Duration::from_secs(10),
                            ),
                        )
                        .await;
                }
                self.handle_permission_request(id, params).await
            }
        }
    }
    fn prepare_permission_request(
        &self,
        id: Value,
        params: &Value,
    ) -> Result<(
        Permission,
        crate::tool_capture::workspace_targets::TargetInspection,
    )> {
        let state = self.lock()?;
        ready(&state)?;
        session_matches(&state, params)?;
        ensure_permission_slot(&state, &id)?;
        let mut parsed = Permission::parse(0, id, params)?;
        let inspected = if let Some(active) = state.active.as_ref() {
            let own = state.attached_stateengine_server.as_deref();
            parsed.correlated =
                crate::acp::permission::correlate_tool_call(&parsed.view.tool, &active.tools, own);
            parsed.stateengine_mcp = crate::acp::permission::is_own_stateengine_mcp(
                own,
                state.server_match_mode(),
                &parsed.correlated,
                &active.tools,
            );
            crate::acp::permission::inspect_correlated_targets(&parsed.view.tool, &active.tools)
        } else {
            crate::tool_capture::workspace_targets::inspect_target_paths(&parsed.view.tool)
        };
        Ok((parsed, inspected))
    }
    async fn handle_permission_request(&self, id: Value, params: Value) -> Result<()> {
        let (mut permission, inspected) = self.prepare_permission_request(id, &params)?;
        let fallback_display: Vec<String> = inspected.display_paths().into_iter().take(4).collect();
        let ws_outcome = self
            .client
            .check_tool_workspace_inspected(
                self.policy,
                &permission.correlated.tool,
                permission.correlated.has_raw_command_key,
                inspected,
            )
            .await;
        permission.targets_truncated = ws_outcome.truncated;
        permission.prioritized_targets = if !ws_outcome.outside_targets.is_empty() {
            ws_outcome.outside_targets
        } else if !ws_outcome.truncated
            && !permission.correlated.has_raw_command_key
            && permission.view.tool.get("locations").is_none()
            && permission.view.tool.get("content").is_none()
        {
            fallback_display
        } else {
            Vec::new()
        };
        let ws = ws_outcome.check;
        let immediate = {
            let mut state = self.lock()?;
            ready(&state)?;
            ensure_permission_slot(&state, &permission.id)?;
            state.next_permission = state
                .next_permission
                .checked_add(1)
                .ok_or_else(|| failure("ACP permission", "identity space exhausted"))?;
            let request = state.next_permission;
            permission.view.request = request;
            let tool = params
                .pointer("/toolCall/toolCallId")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty() && v.len() <= 512);
            if let Some(active) = state.active.as_mut()
                && let Some(tool) = tool
            {
                active.permission_tool(tool)?;
            }
            permission.tool_call_id = tool.map(str::to_owned);
            let should_park = state.cancelling == Cancellation::None
                && permission.should_park_for_owner(self.policy, ws);
            if should_park {
                state.permissions.insert(request, permission);
                None
            } else {
                let (response, reason) = if state.cancelling != Cancellation::None {
                    (
                        json!({"outcome":{"outcome":"cancelled"}}),
                        Some("Cancellation owns this prompt; this tool call was refused."),
                    )
                } else {
                    permission.automatic_with_workspace(self.policy, ws)
                };
                let option = response
                    .pointer("/outcome/optionId")
                    .and_then(Value::as_str);
                let mut response = permission.select(option)?;
                if let Some(reason) = reason {
                    record_permission_refusal(
                        &mut state,
                        request,
                        tool,
                        permission.describe_refusal(reason),
                        &mut response,
                    )?;
                }
                let automatic = (permission.id.clone(), response);
                state.permissions.insert(request, permission);
                Some((request, automatic))
            }
        };
        self.signal();
        if let Some((request, (id, response))) = immediate {
            self.connection
                .respond(id, response, self.reply_cx())
                .await?;
            self.lock()?.permissions.remove(&request);
            self.signal();
        }
        Ok(())
    }
    fn update(&self, params: Value) -> Result<()> {
        let mut state = self.lock()?;
        ready(&state)?;
        let id = valid_id(
            params
                .get("sessionId")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        if let OpenPhase::Opening {
            provisional_conversation,
            ..
        } = &mut state.open
            && provisional_conversation.is_none()
        {
            *provisional_conversation = Some(id.into());
        }
        let update = params
            .get("update")
            .ok_or_else(|| failure("ACP update", "update absent"))?;
        if let Some(parent) = state.open.conversation()
            && id != parent
        {
            // Helper/sub-session updates never touch parent mode/config/usage state.
            return if let Some(active) = state.active.as_mut() {
                active.record_helper_update(id, update)
            } else {
                state.ensure_autonomous()?.record_helper_update(id, update)
            };
        }
        session_matches(&state, &params)?;
        let kind = update.get("sessionUpdate").and_then(Value::as_str);
        match kind {
            Some("current_mode_update") => update_mode(&mut state, update)?,
            Some("config_option_update") => {
                let _ = update_config_options(&mut state, update, ModeOptionPolicy::Enforce, true)?;
            }
            Some("usage_update") => update_usage(&mut state, update),
            _ => {}
        }
        if matches!(
            state.open,
            OpenPhase::Opening {
                loading: Some(_),
                ..
            }
        ) {
            update_history(&mut state, update)?;
        } else if state.active.is_some() {
            let copilot_notice =
                state.is_copilot_agent() && crate::acp::turn::is_copilot_ephemeral_notice(update);
            if let Some(active) = state.active.as_mut() {
                if copilot_notice {
                    active.record_unrecognized(update)?;
                } else {
                    active.update(update)?;
                }
            }
        } else if state.open.conversation().is_some() {
            let Some(kind) = kind else {
                return Err(failure("ACP update", "variant is absent"));
            };
            if carries_content(kind) && kind != "agent_thought_chunk" {
                state.ensure_autonomous()?.update_autonomous(update)?;
            }
        } else if kind.is_none_or(carries_content) {
            return Err(failure(
                "ACP updates",
                "conversation content outside an owned prompt or replay",
            ));
        }
        Ok(())
    }
    fn response(
        &self,
        id: u64,
        method: &str,
        outcome: Result<Value>,
        error_meta: Option<crate::acp::wire::RpcErrorMeta>,
    ) -> Result<()> {
        if matches!(method, "session/new" | "session/load")
            && let Err(ref err) = outcome
            && crate::acp::wire::is_auth_required_error(err)
        {
            let mut state = self.lock()?;
            if matches!(
                state.open,
                OpenPhase::Opening {
                    auth_retry_allowed: true,
                    ..
                }
            ) {
                state.open = OpenPhase::Idle;
                super::setup::reset_open_negotiation(
                    &mut state,
                    ManualPermissionsPolicy::Unconstrained,
                );
                state.available_modes = None;
                state.thought_level = SelectOptionSlot::Absent;
                state.model_option = SelectOptionSlot::Absent;
                state.selected_model = None;
                state.context = None;
                state.replay.clear();
                state.replay_bytes = 0;
                return Ok(());
            }
        }
        if method == "session/set_model"
            && let Err(ref err) = outcome
            && crate::acp::wire::is_protocol_error(err, crate::acp::wire::METHOD_NOT_FOUND_CODE)
            && self.lock()?.failure.is_none()
        {
            return Ok(());
        }
        if method == "session/prompt"
            && let Err(err) = outcome
        {
            let mut state = self.lock()?;
            ready(&state)?;
            let turn = state
                .active
                .as_ref()
                .ok_or_else(|| failure("ACP completion", "original offered input absent"))?;
            if turn.request.is_some_and(|request| request != id) {
                return Err(failure("ACP completion", "original request differs"));
            }
            let record = PromptErrorState::from_rpc(
                id,
                turn.input_key.clone(),
                err,
                state.auth_remedy,
                error_meta,
            );
            state.retire_prompt_error(record);
            self.connection.clear_live_stderr();
            return Ok(());
        }
        let result = outcome?;
        let mut state = self.lock()?;
        ready(&state)?;
        match method {
            "initialize" => response_initialize(&mut state, result)?,
            "session/new" | "session/load" => response_session(&mut state, method, result)?,
            "session/set_model" | "session/set_config_option" => {
                let _ =
                    update_config_options(&mut state, &result, ModeOptionPolicy::Enforce, false)?;
            }
            "session/set_mode" => {
                if result.get("configOptions").is_some_and(|v| {
                    !v.is_null()
                        || state.mode_mirror.is_some()
                        || state.manual_permissions != ManualPermissionsPolicy::Unconstrained
                }) {
                    let _ = update_config_options(
                        &mut state,
                        &result,
                        ModeOptionPolicy::Enforce,
                        false,
                    )?;
                }
            }
            "session/prompt" => {
                check_empty_prompt_stderr(&state, &self.connection, &result)?;
                response_prompt(&mut state, id, result)?;
                self.connection.clear_live_stderr();
            }
            _ => {}
        }
        Ok(())
    }
}

/// `used` is what the session's context holds and `size` its whole window; both
/// are required, so an update missing either reports nothing.
fn update_usage(state: &mut State, update: &Value) {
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

fn update_history(state: &mut State, update: &Value) -> Result<()> {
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
fn carries_content(kind: &str) -> bool {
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

fn response_initialize(state: &mut State, result: Value) -> Result<()> {
    if state.handshake != Handshake::Initializing {
        return Err(failure(
            "ACP initialization",
            "The original handshake is not active; stop this agent and retry launch with a fresh connection.",
        ));
    }
    let version = result.get("protocolVersion").and_then(Value::as_u64);
    if version != Some(1) {
        return Err(failure(
            "ACP initialization",
            format!(
                "The agent offered protocolVersion {version:?}; ACP version 1 is required. Configure command and arguments in the selected [harnesses.NAME] entry, or providers.acp.command and acp.arguments for a legacy agent, to an ACP v1 entrypoint, then retry launch."
            ),
        ));
    }
    state.capabilities = result
        .get("agentCapabilities")
        .cloned()
        .unwrap_or_else(|| json!({}));
    state.auth_methods = result
        .get("authMethods")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|entry| entry.get("id").and_then(Value::as_str))
        .filter_map(|id| valid_id(id).ok().map(str::to_owned))
        .collect();
    state.agent_name = result
        .pointer("/agentInfo/name")
        .and_then(Value::as_str)
        .and_then(|name| valid_id(name).ok())
        .map(str::to_owned);
    state.handshake = Handshake::Initialized;

    Ok(())
}

fn response_session(state: &mut State, method: &str, result: Value) -> Result<()> {
    let OpenPhase::Opening {
        provisional_conversation,
        loading,
        ..
    } = &state.open
    else {
        return Err(failure("ACP session", "unexpected session response"));
    };
    let conversation = if method == "session/new" {
        valid_id(
            result
                .get("sessionId")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?
        .to_owned()
    } else {
        provisional_conversation
            .clone()
            .ok_or_else(|| failure("ACP resume", "original conversation absent"))?
    };
    if provisional_conversation
        .as_ref()
        .is_some_and(|v| v != &conversation)
    {
        return Err(failure(
            "ACP session",
            "response and update identities differ",
        ));
    }
    if let Some(expected) = loading.as_ref()
        && !same_history(expected, &state.replay)
    {
        return Err(failure(
            "ACP replay",
            "Loaded history differs from committed text; no input was offered. Restore the complete original capture or omit --resume to start a separate conversation.",
        ));
    }
    apply_open_modes(state, &result)?;
    state.replay.clear();
    state.replay_bytes = 0;
    state.open = OpenPhase::Established { conversation };

    Ok(())
}

fn response_prompt(state: &mut State, id: u64, result: Value) -> Result<()> {
    if state
        .permissions
        .values()
        .any(|p| !p.view.response_uncertain)
    {
        return Err(failure(
            "ACP completion",
            "permission responses remain unsettled",
        ));
    }
    let turn = state
        .active
        .as_ref()
        .ok_or_else(|| failure("ACP completion", "original offered input absent"))?;
    if turn.request.is_some_and(|request| request != id) {
        return Err(failure("ACP completion", "original request differs"));
    }
    // A validation failure must retain the original input as uncertain.
    let completed = turn.seal(id, &result)?;
    state.active = None;
    state.phase_started = Some(std::time::Instant::now());
    if state.cancelling == Cancellation::Written {
        state.cancelling = Cancellation::None;
    }
    // A terminal prompt does not prove our permission reply finished.
    // Keep uncertain responses until their owned writer confirms them;
    // they continue to block a new prompt or reuse of the same ID.
    state.completed.push(completed);

    Ok(())
}

/// If an agent ends a prompt with zero messages and zero tools while stderr
/// recorded a classified quota/auth/context/service failure, surface that
/// failure instead of reporting a silent idle turn.
fn check_empty_prompt_stderr(state: &State, connection: &Connection, result: &Value) -> Result<()> {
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

impl Session {
    pub fn pending_approvals(&self) -> Result<Vec<crate::harness::binding::PendingApproval>> {
        let state = self.lock()?;
        Ok(state
            .permissions
            .values()
            .filter(|p| !p.view.response_uncertain)
            .map(|p| crate::harness::binding::PendingApproval {
                harness_request_id: format!("acp:{}", p.view.request),
                tool: p.tool_label(),
                summary: p.summary(),
                requested_at_us: p.requested_at_us,
            })
            .collect())
    }
    pub async fn resolve_approval(
        &self,
        harness_request_id: &str,
        decision: crate::harness::binding::ApprovalDecision,
        custom_reason: Option<&str>,
        cx: CallContext,
    ) -> Result<()> {
        let req_num: u64 = harness_request_id
            .strip_prefix("acp:")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                SeError::invalid("ACP approval ID", "a pending `acp:<number>` request")
            })?;
        if cx.timeout.is_zero() {
            return Err(failure(
                "ACP permission",
                "approval response deadline already expired before sending",
            ));
        }
        let (rpc_id, response) = {
            let mut state = self.lock()?;
            let permission = state.permissions.get_mut(&req_num).ok_or_else(|| {
                SeError::invalid(
                    "ACP approval",
                    "an active pending permission request on this session",
                )
            })?;
            let (option, denial_reason, approval_detail) = match decision {
                crate::harness::binding::ApprovalDecision::Approve => {
                    let allow = permission
                        .allow_once_id()
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            failure("ACP permission", "no allow_once option offered by harness")
                        })?;
                    (Some(allow), None, Some(permission.describe_approval()))
                }
                crate::harness::binding::ApprovalDecision::Deny => {
                    let reject = permission.reject_id().map(str::to_owned);
                    let base = custom_reason
                        .filter(|s| !s.trim().is_empty())
                        .or(permission.policy_reason)
                        .unwrap_or("Denied by Owner.");
                    (reject, Some(permission.describe_refusal(base)), None)
                }
            };
            let mut response = permission.select(option.as_deref())?;
            let rpc_id = permission.id.clone();
            let tool_call_id = permission.tool_call_id.clone();
            if let Some(detail) = approval_detail
                && let Some(active) = state.active.as_mut()
            {
                active.record_approval(detail)?;
            }
            if let Some(reason) = denial_reason {
                record_permission_refusal(
                    &mut state,
                    req_num,
                    tool_call_id.as_deref(),
                    reason,
                    &mut response,
                )?;
            }
            (rpc_id, response)
        };
        self.signal();
        if let Err(error) = self.connection.respond(rpc_id, response, cx).await {
            if let Ok(mut state) = self.lock() {
                state.permissions.remove(&req_num);
            }
            let _ = self.fail(error.body.clone());
            self.signal();
            return Err(error);
        }
        self.lock()?.permissions.remove(&req_num);
        self.signal();
        Ok(())
    }
}

fn ensure_permission_slot(state: &State, id: &Value) -> Result<()> {
    let busy = state.active.is_none()
        || state.permissions.len() >= 32
        || state.permissions.values().any(|v| &v.id == id);
    (!busy).then_some(()).ok_or_else(|| {
        failure(
            "ACP permission",
            "no active prompt, duplicate request or permission bound exceeded",
        )
    })
}

fn record_permission_refusal(
    state: &mut State,
    request: u64,
    tool: Option<&str>,
    reason: String,
    response: &mut Value,
) -> Result<()> {
    if let Some(active) = state.active.as_mut() {
        if let Some(tool) = tool {
            active.refused_tool(tool)?;
        }
        active.record_refusal(reason.clone())?;
    }
    response["_meta"] = json!({"stateengine.dev/refusal_reason": &reason});
    state.permission_refusal = Some(PermissionRefusal { request, reason });
    Ok(())
}
