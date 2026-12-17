//! Session opening, non-interactive `authenticate` retry, required-mode
//! enforcement, model selection, and `thought_level` configuration.
use super::mode::{
    MODE_LAUNCH_RECOVERY, finish_mode_switch, matches_select_option, mode_err,
    parse_select_option_values,
};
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
                let spec = {
                    let state = self.lock()?;
                    ready(&state)?;
                    state.model_option.clone()
                };
                let Some(spec) = spec else {
                    return Err(self.fail_and_return(failure(
                        "ACP model",
                        format!(
                            "The selected harness does not support ACP session/set_model and advertised no model config option for model {model:?}. Omit --model to use its native default, or configure a {{model}} argv slot or model_environment in its harness descriptor, then retry launch."
                        ),
                    )));
                };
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
                state.selected_model = Some(model.to_owned());
                return Ok(());
            }
            return Err(self.fail_and_return(err));
        }
        self.synchronize(until)
            .await
            .map_err(|err| self.fail_and_return(err))?;
        let mut state = self.lock()?;
        ready(&state)?;
        if state
            .model_option
            .as_ref()
            .and_then(|o| o.current_value.as_deref())
            == Some(model)
        {
            state.selected_model = Some(model.to_owned());
        }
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
        let Some(spec) = spec else {
            return Err(self.fail_and_return(failure(
                "ACP reasoning_effort",
                format!(
                    "The selected harness does not advertise a thought_level config option for reasoning_effort {effort:?}. Clear it with `se config set agent.<AGENT>.reasoning_effort null` to use the harness default, then retry launch."
                ),
            )));
        };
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
        if let Some(expected) = state.selected_model.as_deref() {
            let actual = state
                .model_option
                .as_ref()
                .and_then(|o| o.current_value.as_deref());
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
        if kind == SelectOptionKind::Model {
            if !spec.choices_complete {
                return Err(self.fail_and_return(failure(
                    kind.subject(),
                    format!(
                        "The agent advertised an incomplete or invalid model config option and cannot verify model {value:?}. {}",
                        kind.recovery()
                    ),
                )));
            }
            if !spec.choices.iter().any(|choice| choice == value) {
                return Err(self.fail_and_return(failure(
                    kind.subject(),
                    format!(
                        "The agent does not advertise model {value:?} (advertised values: {}). {}",
                        format_choices(&spec.choices),
                        kind.recovery()
                    ),
                )));
            }
        }
        let result = match self
            .connection
            .request(
                "session/set_config_option",
                json!({"sessionId": conversation, "configId": spec.id, "value": value}),
                remaining(cx, until).map_err(|err| self.fail_and_return(err))?,
            )
            .await
        {
            Ok(result) => result,
            Err(err) => {
                let msg = if crate::acp::wire::is_protocol_error(
                    &err,
                    crate::acp::wire::METHOD_NOT_FOUND_CODE,
                ) {
                    format!(
                        "The selected harness does not support ACP {} for {} {value:?}. {}",
                        kind.unsupported_rpc(),
                        kind.label(),
                        kind.recovery()
                    )
                } else if !spec.choices.is_empty() {
                    format!(
                        "The agent rejected {} {value:?} (advertised values: {}): {}. {}",
                        kind.label(),
                        format_choices(&spec.choices),
                        err.body.message(),
                        kind.recovery()
                    )
                } else {
                    return Err(self.fail_and_return(err));
                };
                return Err(self.fail_and_return(failure(kind.subject(), msg)));
            }
        };
        self.synchronize(until)
            .await
            .map_err(|err| self.fail_and_return(err))?;
        let state = self.lock()?;
        ready(&state)?;
        let observed = match kind {
            SelectOptionKind::Model => state.model_option.as_ref(),
            SelectOptionKind::ThoughtLevel => state.thought_level.as_ref(),
        };
        verify_select_option_applied(&result, &spec.id, value, observed, kind).map_err(|err| {
            drop(state);
            self.fail_and_return(err)
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SelectOptionKind {
    Model,
    ThoughtLevel,
}

impl SelectOptionKind {
    const fn subject(self) -> &'static str {
        match self {
            Self::Model => "ACP model",
            Self::ThoughtLevel => "ACP reasoning_effort",
        }
    }
    const fn category(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::ThoughtLevel => "thought_level",
        }
    }
    const fn label(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::ThoughtLevel => "reasoning_effort",
        }
    }
    const fn unsupported_rpc(self) -> &'static str {
        match self {
            Self::Model => "session/set_model or session/set_config_option",
            Self::ThoughtLevel => "session/set_config_option",
        }
    }
    const fn recovery(self) -> &'static str {
        match self {
            Self::Model => {
                "Select an advertised model or omit --model to use the harness default, then retry launch."
            }
            Self::ThoughtLevel => {
                "Select one of those values or clear reasoning_effort with `se config set agent.<AGENT>.reasoning_effort null`, then retry launch."
            }
        }
    }
}

fn format_choices(choices: &[String]) -> String {
    const CAP: usize = 32;
    let shown: Vec<&str> = choices.iter().take(CAP).map(String::as_str).collect();
    if choices.len() > CAP {
        format!("{shown:?} ({} total)", choices.len())
    } else {
        format!("{shown:?}")
    }
}

fn verify_select_option_applied(
    result: &Value,
    config_id: &str,
    expected: &str,
    observed: Option<&SelectConfigOption>,
    kind: SelectOptionKind,
) -> Result<()> {
    let response_entry = result
        .get("configOptions")
        .and_then(Value::as_array)
        .and_then(|options| {
            options.iter().take(64).find(|entry| {
                entry.get("id").and_then(Value::as_str) == Some(config_id)
                    && matches_select_option(config_id, entry, kind.category())
            })
        });
    let response_current = response_entry
        .and_then(|entry| entry.get("currentValue").and_then(Value::as_str))
        .and_then(|v| valid_id(v).ok());
    let observed_current = observed
        .filter(|spec| spec.id == config_id)
        .and_then(|spec| spec.current_value.as_deref());
    let (choices, _) = response_entry
        .map(parse_select_option_values)
        .unwrap_or_default();
    let advertised = if !choices.is_empty() {
        format_choices(&choices)
    } else {
        observed
            .map(|spec| format_choices(&spec.choices))
            .unwrap_or_else(|| "[]".into())
    };
    if response_current != Some(expected) || observed_current != Some(expected) {
        let reported = response_current.or(observed_current);
        return Err(failure(
            kind.subject(),
            format!(
                "Configured {} {expected:?}, but the agent reported {reported:?} (advertised values: {advertised}). {}",
                kind.label(),
                kind.recovery()
            ),
        ));
    }
    Ok(())
}
