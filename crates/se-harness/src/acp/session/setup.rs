//! Session opening, non-interactive `authenticate` retry, required-mode
//! enforcement, model selection, and `thought_level` configuration.
use super::mode::{MODE_LAUNCH_RECOVERY, finish_mode_switch, mode_err};
use super::*;
use crate::acp::config_options::{
    SelectConfigOption, SelectOptionKind, SelectedModel, verify_select_option_applied,
};

/// Non-interactive ACP `authenticate` fallback attempted once when
/// `session/new` or `session/load` fails with `-32000` (authentication required).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OpenAuth<'a> {
    #[default]
    None,
    /// Retry with `method_id` only when `initialize.authMethods` advertises it.
    Advertised(&'a str),
    /// Retry with `method_id` even when `initialize.authMethods` omits it
    /// (for example Grok Build, which omits `"xai.api_key"` unless an API base
    /// URL flag is passed).
    AllowUnadvertised(&'a str),
}

/// Parameters for opening or resuming an ACP session.
pub struct OpenRequest<'a> {
    pub cwd: &'a str,
    pub mcp_servers: Vec<Value>,
    pub previous: Option<(&'a str, Vec<CapturedMessage>)>,
    pub required_mode: &'a str,
    pub unadvertised_http_mcp: bool,
    pub auth_method: OpenAuth<'a>,
}

struct PreparedOpen {
    method: &'static str,
    params: Value,
    retry_auth: Option<String>,
    previous_id: Option<String>,
    retry_replay: Option<Vec<CapturedMessage>>,
}

impl Session {
    /// The caller supplies native absolute cwd and its protected MCP descriptor.
    /// Loading requires the full previously committed text projection, not a new session fallback.
    pub async fn open(
        &self,
        cwd: &str,
        mcp_servers: Vec<Value>,
        previous: Option<(&str, Vec<CapturedMessage>)>,
        required_mode: &str,
        unadvertised_http_mcp: bool,
        cx: CallContext,
    ) -> Result<String> {
        self.open_with_request(
            OpenRequest {
                cwd,
                mcp_servers,
                previous,
                required_mode,
                unadvertised_http_mcp,
                auth_method: OpenAuth::None,
            },
            cx,
        )
        .await
    }

    /// Open or resume a session, optionally retrying once after non-interactive
    /// ACP `authenticate` when the agent answers `-32000` (authentication required)
    /// and `request.auth_method` permits the fallback.
    pub async fn open_with_request(
        &self,
        request: OpenRequest<'_>,
        cx: CallContext,
    ) -> Result<String> {
        let until = crate::acp::connection::until(&cx)?;
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "original admission deadline expired"))?;
        let target_mode = if request.required_mode.is_empty() {
            None
        } else {
            Some(valid_id(request.required_mode)?.to_owned())
        };
        let cwd = request.cwd;
        let prepared = self.prepare_open(request)?;
        if let Err(reason) = self.client.bind(cwd, until).await {
            self.reset_idle_if_opening()?;
            return Err(failure(
                "ACP workspace",
                format!("{reason}; no session was requested"),
            ));
        }
        let call_cx = match remaining(&cx, until) {
            Ok(call_cx) => call_cx,
            Err(err) => {
                self.reset_idle_if_opening()?;
                return Err(err);
            }
        };
        let first = self
            .connection
            .request(prepared.method, prepared.params.clone(), call_cx)
            .await;
        if let Err(err) = first {
            self.retry_open_with_auth(prepared, err, &cx, until).await?;
        }
        self.synchronize(until).await?;
        let conversation = {
            let state = self.lock()?;
            ready(&state)?;
            state
                .open
                .conversation()
                .map(str::to_owned)
                .ok_or_else(|| {
                    failure(
                        "ACP session",
                        "session response did not establish its identity",
                    )
                })?
        };
        if let Some(required) = target_mode.clone() {
            self.enforce_required_mode(required, &conversation, &cx, until)
                .await?;
        }
        self.enforce_manual_permissions(target_mode.as_deref(), &conversation, &cx, until)
            .await?;
        Ok(conversation)
    }

    fn prepare_open(&self, request: OpenRequest<'_>) -> Result<PreparedOpen> {
        match request.auth_method {
            OpenAuth::None => {}
            OpenAuth::Advertised(method_id) | OpenAuth::AllowUnadvertised(method_id) => {
                valid_id(method_id)?;
            }
        }
        let mut state = self.lock()?;
        ready(&state)?;
        if state.handshake != Handshake::Initialized || !matches!(state.open, OpenPhase::Idle) {
            return Err(failure(
                "ACP session",
                "initialize one unused connection before opening",
            ));
        }
        if request
            .mcp_servers
            .iter()
            .any(|v| v.get("type").and_then(Value::as_str) == Some("http"))
            && !http_mcp_allowed(&state, request.unadvertised_http_mcp)
        {
            return Err(failure(
                "ACP MCP",
                "The agent did not advertise authenticated HTTP MCP support. Set unadvertised_http_mcp = true in the selected [harnesses.NAME] entry to accept this agent's unadvertised HTTP MCP, or configure command and arguments in the selected [harnesses.NAME] entry, or providers.acp.command and acp.arguments for a legacy agent, to an ACP v1 agent with HTTP MCP support, then retry launch.",
            ));
        }
        let retry_auth = match request.auth_method {
            OpenAuth::None => None,
            OpenAuth::Advertised(method_id) => state
                .auth_methods
                .iter()
                .any(|advertised| advertised == method_id)
                .then(|| method_id.to_owned()),
            OpenAuth::AllowUnadvertised(method_id) => Some(method_id.to_owned()),
        };
        let (method, params, provisional_conversation, loading, previous_id, retry_replay) =
            match request.previous {
                Some((id, expected)) => {
                    if state
                        .capabilities
                        .get("loadSession")
                        .and_then(Value::as_bool)
                        != Some(true)
                    {
                        return Err(failure(
                            "ACP resume",
                            "The agent does not advertise loadSession. Omit --resume to start a separate conversation, or configure an agent that can load the saved conversation. No new input was offered.",
                        ));
                    }
                    valid_id(id)?;
                    let retry_replay = retry_auth.is_some().then(|| expected.clone());
                    (
                        "session/load",
                        json!({"sessionId":id,"cwd":request.cwd,"mcpServers":request.mcp_servers}),
                        Some(id.to_owned()),
                        Some(normalize_expected(expected)),
                        Some(id.to_owned()),
                        retry_replay,
                    )
                }
                None => {
                    let mut params = json!({"cwd":request.cwd,"mcpServers":request.mcp_servers});
                    if state
                        .capabilities
                        .get("_meta")
                        .and_then(|meta| meta.get("cognition.ai/persistOnCreate"))
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        params["_meta"] = json!({"cognition.ai/persistOnCreate": true});
                    }
                    ("session/new", params, None, None, None, None)
                }
            };
        let initial_manual = self.initial_manual_permissions(&state);
        if initial_manual
            == ManualPermissionsPolicy::Negotiating(ManualApprovalKind::CopilotAllowAll)
        {
            crate::acp::config_options::reject_copilot_autopilot_for_non_bypass(
                (!request.required_mode.is_empty()).then_some(request.required_mode),
                None,
            )?;
        }
        state.attached_stateengine_server =
            crate::acp::permission::attached_stateengine_server(&request.mcp_servers);
        reset_open_negotiation(&mut state, initial_manual);
        state.open = OpenPhase::Opening {
            provisional_conversation,
            loading,
            auth_retry_allowed: retry_auth.is_some(),
        };
        Ok(PreparedOpen {
            method,
            params,
            retry_auth,
            previous_id,
            retry_replay,
        })
    }

    fn initial_manual_permissions(&self, state: &State) -> ManualPermissionsPolicy {
        state.manual_approval_kind().map_or(
            ManualPermissionsPolicy::Unconstrained,
            ManualPermissionsPolicy::Negotiating,
        )
    }

    fn reset_idle_if_opening(&self) -> Result<()> {
        let mut state = self.lock()?;
        if matches!(state.open, OpenPhase::Opening { .. }) {
            state.open = OpenPhase::Idle;
            reset_open_negotiation(&mut state, ManualPermissionsPolicy::Unconstrained);
        }
        Ok(())
    }

    fn fail_and_return(&self, err: SeError) -> SeError {
        match self.fail(err.body.clone()) {
            Ok(()) => err,
            Err(poison) => poison,
        }
    }

    async fn retry_open_with_auth(
        &self,
        prepared: PreparedOpen,
        err: SeError,
        cx: &CallContext,
        until: tokio::time::Instant,
    ) -> Result<()> {
        let Some(auth_id) = prepared.retry_auth else {
            return Err(err);
        };
        if !crate::acp::wire::is_auth_required_error(&err) {
            return Err(err);
        }
        self.synchronize(until).await?;
        ready(&*self.lock()?)?;
        let auth_cx = remaining(cx, until)?;
        if let Err(auth_err) = self
            .connection
            .request("authenticate", json!({"methodId": auth_id}), auth_cx)
            .await
        {
            return Err(self.fail_and_return(failure(
                "ACP authentication",
                format!(
                    "Automatic ACP authentication via {auth_id:?} failed: {}",
                    auth_err.body.message()
                ),
            )));
        }
        self.synchronize(until).await?;
        let retry_cx = remaining(cx, until)?;
        {
            let mut state = self.lock()?;
            ready(&state)?;
            let initial_manual = self.initial_manual_permissions(&state);
            reset_open_negotiation(&mut state, initial_manual);
            state.open = OpenPhase::Opening {
                provisional_conversation: prepared.previous_id,
                loading: prepared.retry_replay.map(normalize_expected),
                auth_retry_allowed: false,
            };
        }
        self.connection
            .request(prepared.method, prepared.params, retry_cx)
            .await?;
        Ok(())
    }

    async fn enforce_required_mode(
        &self,
        required: String,
        conversation: &str,
        cx: &CallContext,
        until: tokio::time::Instant,
    ) -> Result<()> {
        let (current, available) = {
            let mut state = self.lock()?;
            ready(&state)?;
            if state.duplicate_mode_option {
                drop(state);
                return Err(self.fail_and_return(mode_err(format!(
                    "Configured native mode {required:?}, but the agent advertised duplicate mode config options. {MODE_LAUNCH_RECOVERY}"
                ))));
            }
            if let Some(active) = state.mode_mirror.as_ref() {
                let mirror = active.kind;
                let Some(expected) = mirror.expected_for(&required) else {
                    let modes = state.available_modes.clone();
                    drop(state);
                    return Err(self.fail_and_return(mode_err(format!(
                        "Configured native mode {required:?}, which has no known mapping for mode config option {:?} (available modes: {modes:?}). {MODE_LAUNCH_RECOVERY}",
                        mirror.id()
                    ))));
                };
                if state.current_mode.as_deref() == Some(required.as_str()) {
                    if active.value.as_deref() != Some(expected) {
                        let got = active.value.clone();
                        drop(state);
                        return Err(self.fail_and_return(mode_err(format!(
                            "Configured native mode {required:?}, but mode config option {:?} reported {got:?} (expected {expected:?}). {MODE_LAUNCH_RECOVERY}",
                            mirror.id()
                        ))));
                    }
                    state.mode_policy = ModePolicy::Enforced { required };
                    return Ok(());
                }
            } else if state.current_mode.as_deref() == Some(required.as_str()) {
                state.mode_policy = ModePolicy::Enforced { required };
                return Ok(());
            }
            if let Some(modes) = state.available_modes.as_ref()
                && !modes.iter().any(|m| m == &required)
            {
                let cur = state.current_mode.clone();
                let modes = modes.clone();
                drop(state);
                return Err(self.fail_and_return(mode_err(format!(
                    "Configured native mode {required:?}, but the agent reported {cur:?} (available modes: {modes:?}). {MODE_LAUNCH_RECOVERY}"
                ))));
            }
            state.mode_policy = ModePolicy::Switching {
                target: required.clone(),
                saw_mismatch: None,
            };
            (state.current_mode.clone(), state.available_modes.clone())
        };
        let switch_cx = match remaining(cx, until) {
            Ok(switch_cx) => switch_cx,
            Err(err) => return Err(self.fail_and_return(err)),
        };
        let switched = self
            .connection
            .request(
                "session/set_mode",
                json!({"sessionId": conversation, "modeId": required}),
                switch_cx,
            )
            .await;
        match switched {
            Ok(result) => {
                if let Err(err) = self.synchronize(until).await {
                    return Err(self.fail_and_return(err));
                }
                let outcome = {
                    let mut state = self.lock()?;
                    ready(&state)?;
                    finish_mode_switch(&mut state, &result, required)
                };
                outcome.map_err(|err| self.fail_and_return(err))
            }
            Err(err) => {
                let detail = if crate::acp::wire::is_protocol_error(
                    &err,
                    crate::acp::wire::METHOD_NOT_FOUND_CODE,
                ) {
                    format!(
                        "Configured native mode {required:?}, but the agent reported {current:?} and does not support ACP session/set_mode. {MODE_LAUNCH_RECOVERY}"
                    )
                } else {
                    format!(
                        "Configured native mode {required:?}, but the agent reported {current:?} (available modes: {available:?}) and rejected session/set_mode: {}. {MODE_LAUNCH_RECOVERY}",
                        err.body.message()
                    )
                };
                Err(self.fail_and_return(mode_err(detail)))
            }
        }
    }

    async fn enforce_manual_permissions(
        &self,
        required_mode: Option<&str>,
        conversation: &str,
        cx: &CallContext,
        until: tokio::time::Instant,
    ) -> Result<()> {
        use crate::acp::config_options as co;
        let (kind, switches) = {
            let mut state = self.lock()?;
            ready(&state)?;
            let Some(kind) = state.manual_approval_kind() else {
                return Ok(());
            };
            if kind == ManualApprovalKind::CopilotAllowAll
                && let Err(err) = check_manual_approval_mode(kind, &state, required_mode)
            {
                drop(state);
                return Err(self.fail_and_return(err));
            }
            if matches!(
                kind,
                ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly
            ) && let Err(err) = co::reject_amp_conflicting_mode(kind, required_mode, None)
            {
                drop(state);
                return Err(self.fail_and_return(err));
            }
            let slot = state.manual_approval.clone();
            match co::plan_manual_approval_open(kind, &mut state.manual_permissions, &slot) {
                Ok(switches) => {
                    if switches.is_empty()
                        && kind != ManualApprovalKind::CopilotAllowAll
                        && let Err(err) = check_manual_approval_mode(kind, &state, required_mode)
                    {
                        drop(state);
                        return Err(self.fail_and_return(err));
                    }
                    (kind, switches)
                }
                Err(err) => {
                    drop(state);
                    return Err(self.fail_and_return(err));
                }
            }
        };
        if switches.is_empty() {
            return Ok(());
        }
        for (config_id, expected) in switches {
            {
                let mut state = self.lock()?;
                ready(&state)?;
                if state.manual_approval != co::ManualApprovalSlot::Ambiguous {
                    state.manual_approval = co::ManualApprovalSlot::Absent;
                }
            }
            let set_cx = remaining(cx, until).map_err(|err| self.fail_and_return(err))?;
            let params =
                json!({"sessionId": conversation, "configId": config_id, "value": expected});
            self.connection
                .request("session/set_config_option", params, set_cx)
                .await
                .map_err(|err| {
                    self.fail_and_return(co::manual_approval_switch_rejected(
                        kind,
                        config_id,
                        expected,
                        &err.body.message(),
                    ))
                })?;
            self.synchronize(until)
                .await
                .map_err(|err| self.fail_and_return(err))?;
            let step_ok = {
                let state = self.lock()?;
                ready(&state)?;
                co::verify_manual_approval_step(kind, config_id, expected, &state.manual_approval)
            };
            step_ok.map_err(|err| self.fail_and_return(err))?;
        }
        let outcome = {
            let mut state = self.lock()?;
            ready(&state)?;
            let mode_ok = check_manual_approval_mode(kind, &state, required_mode);
            mode_ok.and_then(|()| {
                let slot = state.manual_approval.clone();
                co::finish_manual_approval_switch(kind, &mut state.manual_permissions, &slot)
            })
        };
        outcome.map_err(|err| self.fail_and_return(err))
    }

    pub async fn set_model(&self, model: &str, cx: CallContext) -> Result<()> {
        valid_id(model)?;
        let until = crate::acp::connection::until(&cx)?;
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "original admission deadline expired"))?;
        let conversation = {
            let mut state = self.lock()?;
            ready(&state)?;
            let id = state
                .open
                .conversation()
                .map(str::to_owned)
                .ok_or_else(|| {
                    failure("ACP model", "open a conversation before setting its model")
                })?;
            state.selected_model = None;
            id
        };
        if let Err(err) = self
            .connection
            .request(
                "session/set_model",
                json!({"sessionId": conversation, "modelId": model}),
                remaining(&cx, until).map_err(|err| self.fail_and_return(err))?,
            )
            .await
        {
            if crate::acp::wire::is_protocol_error(&err, crate::acp::wire::METHOD_NOT_FOUND_CODE) {
                self.synchronize(until)
                    .await
                    .map_err(|err| self.fail_and_return(err))?;
                let slot = {
                    let state = self.lock()?;
                    ready(&state)?;
                    state.model_option.clone()
                };
                let spec = SelectOptionKind::Model
                    .resolve_slot(slot, model)
                    .map_err(|err| self.fail_and_return(err))?;
                self.apply_select_option(
                    &conversation,
                    model,
                    &spec,
                    SelectOptionKind::Model,
                    &cx,
                    until,
                )
                .await?;
                let mut state = self.lock()?;
                ready(&state)?;
                state.selected_model = Some(SelectedModel::new(Some(spec.id), model));
                return Ok(());
            }
            return Err(self.fail_and_return(err));
        }
        self.synchronize(until)
            .await
            .map_err(|err| self.fail_and_return(err))?;
        let mut state = self.lock()?;
        ready(&state)?;
        if state.model_option.current_value() == Some(model) {
            state.selected_model = Some(SelectedModel::new(
                state.model_option.id().map(str::to_owned),
                model,
            ));
        }
        Ok(())
    }

    pub async fn set_reasoning_effort(&self, effort: &str, cx: CallContext) -> Result<()> {
        valid_id(effort)?;
        let until = crate::acp::connection::until(&cx)?;
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "original admission deadline expired"))?;
        let (conversation, slot) = {
            let state = self.lock()?;
            ready(&state)?;
            let id = state
                .open
                .conversation()
                .map(str::to_owned)
                .ok_or_else(|| {
                    failure(
                        "ACP reasoning_effort",
                        "open a conversation before setting its reasoning effort",
                    )
                })?;
            (id, state.thought_level.clone())
        };
        let spec = SelectOptionKind::ThoughtLevel
            .resolve_slot(slot, effort)
            .map_err(|err| self.fail_and_return(err))?;
        self.apply_select_option(
            &conversation,
            effort,
            &spec,
            SelectOptionKind::ThoughtLevel,
            &cx,
            until,
        )
        .await?;
        let state = self.lock()?;
        ready(&state)?;
        if let Some(selected) = state.selected_model.as_ref() {
            let expected = selected.expected.as_str();
            let actual = selected.observed.as_deref();
            if actual != Some(expected) {
                let err = failure(
                    "ACP model",
                    format!(
                        "Setting reasoning_effort {effort:?} changed the selected model from {expected:?} to {actual:?}. Choose a compatible model and reasoning_effort pair, then retry launch."
                    ),
                );
                drop(state);
                return Err(self.fail_and_return(err));
            }
        }
        Ok(())
    }

    async fn apply_select_option(
        &self,
        conversation: &str,
        value: &str,
        spec: &SelectConfigOption,
        kind: SelectOptionKind,
        cx: &CallContext,
        until: tokio::time::Instant,
    ) -> Result<()> {
        kind.precheck_spec(spec, value)
            .map_err(|err| self.fail_and_return(err))?;
        let result = self
            .connection
            .request(
                "session/set_config_option",
                json!({"sessionId": conversation, "configId": spec.id, "value": value}),
                remaining(cx, until).map_err(|err| self.fail_and_return(err))?,
            )
            .await
            .map_err(|err| self.fail_and_return(kind.map_rpc_error(spec, value, err)))?;
        self.synchronize(until)
            .await
            .map_err(|err| self.fail_and_return(err))?;
        let state = self.lock()?;
        ready(&state)?;
        let observed = match kind {
            SelectOptionKind::Model => &state.model_option,
            SelectOptionKind::ThoughtLevel => &state.thought_level,
        };
        verify_select_option_applied(&result, &spec.id, value, observed, kind).map_err(|err| {
            drop(state);
            self.fail_and_return(err)
        })
    }
}

fn reset_open_negotiation(state: &mut State, manual_permissions: ManualPermissionsPolicy) {
    state.current_mode = None;
    state.mode_mirror = None;
    state.duplicate_mode_option = false;
    state.manual_approval = ManualApprovalSlot::Absent;
    state.manual_permissions = manual_permissions;
}

fn check_manual_approval_mode(
    kind: ManualApprovalKind,
    state: &State,
    required_mode: Option<&str>,
) -> Result<()> {
    use crate::acp::config_options as co;
    match kind {
        ManualApprovalKind::CopilotAllowAll => {
            if state.duplicate_mode_option {
                Err(mode_err(format!(
                    "Copilot advertised duplicate mode config options under a non-bypass profile. {MODE_LAUNCH_RECOVERY}"
                )))
            } else {
                co::reject_copilot_autopilot_for_non_bypass(
                    required_mode,
                    state.current_mode.as_deref(),
                )
            }
        }
        ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly => {
            co::reject_amp_conflicting_mode(kind, required_mode, state.current_mode.as_deref())
        }
        ManualApprovalKind::ClineAutoApprove => Ok(()),
    }
}
