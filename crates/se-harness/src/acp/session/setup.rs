//! Session opening, non-interactive `authenticate` retry, required-mode
//! enforcement, model selection, and `thought_level` configuration.
use super::*;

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
        if let Some(required) = target_mode {
            self.enforce_required_mode(required, &conversation, &cx, until)
                .await?;
        }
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
                None => (
                    "session/new",
                    json!({"cwd":request.cwd,"mcpServers":request.mcp_servers}),
                    None,
                    None,
                    None,
                    None,
                ),
            };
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

    fn reset_idle_if_opening(&self) -> Result<()> {
        let mut state = self.lock()?;
        if matches!(state.open, OpenPhase::Opening { .. }) {
            state.open = OpenPhase::Idle;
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
            if state.current_mode.as_deref() == Some(required.as_str()) {
                state.mode_policy = ModePolicy::Enforced { required };
                return Ok(());
            }
            if let Some(modes) = state.available_modes.as_ref()
                && !modes.iter().any(|m| m == &required)
            {
                let err = failure(
                    "ACP policy",
                    format!(
                        "Configured native mode {required:?}, but the agent reported {:?} (available modes: {modes:?}). Select an advertised mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, to use its default, then retry launch. No input was offered.",
                        state.current_mode
                    ),
                );
                drop(state);
                return Err(self.fail_and_return(err));
            }
            if let Some(disjoint) = state.disjoint_config_mode.as_mut() {
                disjoint.observed_during_switch = None;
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
                if let Err(err) = outcome {
                    return Err(self.fail_and_return(err));
                }
                Ok(())
            }
            Err(err) => {
                let detail = if crate::acp::wire::is_protocol_error(
                    &err,
                    crate::acp::wire::METHOD_NOT_FOUND_CODE,
                ) {
                    format!(
                        "Configured native mode {required:?}, but the agent reported {current:?} and does not support ACP session/set_mode. Select its reported mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, to use its default, then retry launch. No input was offered."
                    )
                } else {
                    format!(
                        "Configured native mode {required:?}, but the agent reported {current:?} (available modes: {available:?}) and rejected session/set_mode: {}. Select an advertised mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, then retry launch. No input was offered.",
                        err.body.message()
                    )
                };
                Err(self.fail_and_return(failure("ACP policy", detail)))
            }
        }
    }

    pub async fn set_model(&self, model: &str, cx: CallContext) -> Result<()> {
        valid_id(model)?;
        let until = crate::acp::connection::until(&cx)?;
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "original admission deadline expired"))?;
        let conversation = {
            let state = self.lock()?;
            ready(&state)?;
            state
                .open
                .conversation()
                .map(str::to_owned)
                .ok_or_else(|| {
                    failure("ACP model", "open a conversation before setting its model")
                })?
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
                return Err(self.fail_and_return(failure(
                    "ACP model",
                    format!(
                        "The selected harness does not support ACP session/set_model for model {model:?}. Omit --model to use its native default, or configure a {{model}} argv slot or model_environment in its harness descriptor, then retry launch."
                    ),
                )));
            }
            return Err(self.fail_and_return(err));
        }
        self.synchronize(until)
            .await
            .map_err(|err| self.fail_and_return(err))?;
        ready(&*self.lock()?)?;
        Ok(())
    }

    pub async fn set_reasoning_effort(&self, effort: &str, cx: CallContext) -> Result<()> {
        valid_id(effort)?;
        let until = crate::acp::connection::until(&cx)?;
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "original admission deadline expired"))?;
        let (conversation, spec) = {
            let state = self.lock()?;
            ready(&state)?;
            let conversation = state
                .open
                .conversation()
                .map(str::to_owned)
                .ok_or_else(|| {
                    failure(
                        "ACP reasoning_effort",
                        "open a conversation before setting its reasoning effort",
                    )
                })?;
            let Some(spec) = state.thought_level.clone() else {
                drop(state);
                return Err(self.fail_and_return(failure(
                    "ACP reasoning_effort",
                    format!(
                        "The selected harness does not advertise a thought_level config option for reasoning_effort {effort:?}. Clear it with `se config set agent.<AGENT>.reasoning_effort null` to use the harness default, then retry launch."
                    ),
                )));
            };
            (conversation, spec)
        };
        let result = match self
            .connection
            .request(
                "session/set_config_option",
                json!({"sessionId": conversation, "configId": spec.id, "value": effort}),
                remaining(&cx, until).map_err(|err| self.fail_and_return(err))?,
            )
            .await
        {
            Ok(result) => result,
            Err(err) => {
                let message = if crate::acp::wire::is_protocol_error(
                    &err,
                    crate::acp::wire::METHOD_NOT_FOUND_CODE,
                ) {
                    format!(
                        "The selected harness does not support ACP session/set_config_option for reasoning_effort {effort:?}. Clear it with `se config set agent.<AGENT>.reasoning_effort null` to use the harness default, then retry launch."
                    )
                } else if !spec.choices.is_empty() {
                    format!(
                        "The agent rejected reasoning_effort {effort:?} (advertised values: {:?}): {}. Select one of those values or clear reasoning_effort with `se config set agent.<AGENT>.reasoning_effort null`, then retry launch.",
                        spec.choices,
                        err.body.message()
                    )
                } else {
                    return Err(self.fail_and_return(err));
                };
                return Err(self.fail_and_return(failure("ACP reasoning_effort", message)));
            }
        };
        if let Err(err) = self.synchronize(until).await {
            return Err(self.fail_and_return(err));
        }
        let state = self.lock()?;
        ready(&state)?;
        verify_thought_level_applied(&result, &spec.id, effort, state.thought_level.as_ref())
            .map_err(|err| {
                drop(state);
                self.fail_and_return(err)
            })
    }
}

fn verify_thought_level_applied(
    result: &Value,
    config_id: &str,
    effort: &str,
    observed: Option<&ThoughtLevelOption>,
) -> Result<()> {
    let response_entry = result
        .get("configOptions")
        .and_then(Value::as_array)
        .and_then(|options| {
            options
                .iter()
                .take(64)
                .find(|v| v.get("id").and_then(Value::as_str) == Some(config_id))
        });
    let response_current = response_entry
        .and_then(|entry| entry.get("currentValue").and_then(Value::as_str))
        .and_then(|v| valid_id(v).ok());
    let observed_current = observed
        .filter(|spec| spec.id == config_id)
        .and_then(|spec| spec.current_value.as_deref());
    let choices: Vec<&str> = response_entry
        .and_then(|entry| entry.get("options").and_then(Value::as_array))
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|opt| opt.get("value").and_then(Value::as_str))
        .filter_map(|v| valid_id(v).ok())
        .collect();
    let advertised: Vec<&str> = if !choices.is_empty() {
        choices
    } else {
        observed
            .map(|spec| spec.choices.iter().map(String::as_str).collect())
            .unwrap_or_default()
    };
    if response_current != Some(effort) || observed_current != Some(effort) {
        let reported = response_current.or(observed_current);
        return Err(failure(
            "ACP reasoning_effort",
            format!(
                "Configured reasoning_effort {effort:?}, but the agent reported {reported:?} (advertised values: {advertised:?}). Select one of those values or clear reasoning_effort with `se config set agent.<AGENT>.reasoning_effort null`, then retry launch."
            ),
        ));
    }
    Ok(())
}

fn observe_mode(state: &mut State, mode: Option<&str>) -> Result<()> {
    if let Some(mode) = mode {
        valid_id(mode)?;
    }
    match &mut state.mode_policy {
        ModePolicy::Unconstrained => {}
        ModePolicy::Switching {
            target,
            saw_mismatch,
        } => {
            if mode != Some(target.as_str()) {
                *saw_mismatch = Some(mode.map(str::to_owned));
            }
        }
        ModePolicy::Enforced { required } => {
            if mode != Some(required.as_str()) {
                return Err(failure(
                    "ACP policy",
                    format!(
                        "Configured native mode {:?}, but the agent changed to {:?}. The original input remains owned; inspect its captured outcome before stopping normally. Update or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, for the next launch.",
                        Some(required.as_str()),
                        mode
                    ),
                ));
            }
        }
    }
    state.current_mode = mode.map(str::to_owned);
    Ok(())
}

pub(super) fn update_mode(state: &mut State, update: &Value) -> Result<()> {
    let mode = update.get("currentModeId").and_then(Value::as_str);
    observe_mode(state, mode)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ModeOptionPolicy {
    ObserveOnly,
    Enforce,
}

pub(super) struct ConfigModeDetail {
    pub id: String,
    pub current_value: Option<String>,
    pub choices: Vec<String>,
}

pub(super) enum ConfigModeOption {
    Absent,
    Present(ConfigModeDetail),
}

fn finish_mode_switch(state: &mut State, result: &Value, required: String) -> Result<()> {
    let response_mode = result
        .pointer("/modes/currentModeId")
        .and_then(Value::as_str);
    if let Some(got) = response_mode
        && got != required
    {
        return Err(failure(
            "ACP policy",
            format!(
                "Configured native mode {required:?}, but the agent reported {got:?} after session/set_mode. Select its reported mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, then retry launch. No input was offered."
            ),
        ));
    }
    if let ModePolicy::Switching {
        saw_mismatch: Some(drifted),
        ..
    } = &state.mode_policy
    {
        return Err(failure(
            "ACP policy",
            format!(
                "Configured native mode {required:?}, but the agent emitted mode {drifted:?} during session/set_mode. Select its reported mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, then retry launch. No input was offered."
            ),
        ));
    }
    if let Some(disjoint) = state.disjoint_config_mode.as_mut() {
        match disjoint.observed_during_switch.take() {
            Some(None) => {
                let id = disjoint.id.clone();
                return Err(failure(
                    "ACP policy",
                    format!(
                        "Configured native mode {required:?}, but the agent cleared mode config option {id:?} during session/set_mode."
                    ),
                ));
            }
            Some(Some(val)) => disjoint.expected = Some(val),
            None => disjoint.expected = None,
        }
    }
    state.current_mode = Some(required.clone());
    state.mode_policy = ModePolicy::Enforced { required };
    Ok(())
}

pub(super) fn is_disjoint_mode_namespace(
    mode: &str,
    available_modes: Option<&[String]>,
    config_mode: &ConfigModeDetail,
) -> bool {
    let Some(avail) = available_modes else {
        return false;
    };
    let Some(current) = config_mode.current_value.as_deref() else {
        return false;
    };
    !avail.is_empty()
        && !config_mode.choices.is_empty()
        && avail.iter().any(|a| a == mode)
        && config_mode.choices.iter().any(|c| c == current)
        && !config_mode
            .choices
            .iter()
            .any(|c| avail.iter().any(|a| a == c))
}

fn observe_disjoint_config_mode(state: &mut State, value: Option<&str>) -> Result<()> {
    if let Some(v) = value {
        valid_id(v)?;
    }
    let Some(disjoint) = state.disjoint_config_mode.as_mut() else {
        return Ok(());
    };
    match &state.mode_policy {
        ModePolicy::Unconstrained => {
            disjoint.expected = value.map(str::to_owned);
        }
        ModePolicy::Switching { .. } => {
            disjoint.observed_during_switch = Some(value.map(str::to_owned));
        }
        ModePolicy::Enforced { required } => {
            let Some(observed) = value else {
                return Err(failure(
                    "ACP policy",
                    format!(
                        "Configured native mode {required:?}, but the agent cleared mode config option {:?}.",
                        disjoint.id
                    ),
                ));
            };
            match disjoint.expected.as_deref() {
                None => disjoint.expected = Some(observed.to_owned()),
                Some(expected) if expected == observed => {}
                Some(expected) => {
                    return Err(failure(
                        "ACP policy",
                        format!(
                            "Configured native mode {required:?}, but mode config option {:?} changed from {expected:?} to {observed:?}.",
                            disjoint.id
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn parse_select_choices(entry: &Value) -> Vec<String> {
    entry
        .get("options")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|opt| opt.get("value").and_then(Value::as_str))
        .filter_map(|v| valid_id(v).ok().map(str::to_owned))
        .collect()
}

fn parse_strict_mode_choices(entry: &Value) -> Vec<String> {
    let Some(items) = entry.get("options").and_then(Value::as_array) else {
        return Vec::new();
    };
    if items.is_empty() || items.len() > 64 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(v) = item.get("value").and_then(Value::as_str) else {
            return Vec::new();
        };
        let Ok(valid) = valid_id(v) else {
            return Vec::new();
        };
        out.push(valid.to_owned());
    }
    out
}

pub(super) fn update_config_options(
    state: &mut State,
    container: &Value,
    policy: ModeOptionPolicy,
) -> Result<ConfigModeOption> {
    let Some(options) = container.get("configOptions").and_then(Value::as_array) else {
        return Ok(ConfigModeOption::Absent);
    };
    let mut found_thought = None;
    let mut found_mode = ConfigModeOption::Absent;
    for entry in options.iter().take(64) {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let category = entry.get("category").and_then(Value::as_str);
        if found_thought.is_none()
            && (category == Some("thought_level") || id == "thought_level")
            && let Ok(valid) = valid_id(id)
        {
            let current_value = entry
                .get("currentValue")
                .and_then(Value::as_str)
                .and_then(|v| valid_id(v).ok())
                .map(str::to_owned);
            found_thought = Some(ThoughtLevelOption {
                id: valid.to_owned(),
                current_value,
                choices: parse_select_choices(entry),
            });
        }
        if category == Some("mode") || id == "mode" {
            if !matches!(found_mode, ConfigModeOption::Absent) {
                return Err(failure(
                    "ACP session",
                    "response configOptions contains duplicate mode entries",
                ));
            }
            found_mode = ConfigModeOption::Present(ConfigModeDetail {
                id: id.to_owned(),
                current_value: entry
                    .get("currentValue")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                choices: parse_strict_mode_choices(entry),
            });
        }
    }
    state.thought_level = found_thought;
    if policy == ModeOptionPolicy::Enforce {
        match &found_mode {
            ConfigModeOption::Present(mode) => {
                if state
                    .disjoint_config_mode
                    .as_ref()
                    .is_some_and(|d| d.id == mode.id)
                {
                    observe_disjoint_config_mode(state, mode.current_value.as_deref())?;
                } else {
                    observe_mode(state, mode.current_value.as_deref())?;
                }
            }
            ConfigModeOption::Absent if state.disjoint_config_mode.is_some() => {
                observe_disjoint_config_mode(state, None)?;
            }
            ConfigModeOption::Absent => {}
        }
    }
    Ok(found_mode)
}
