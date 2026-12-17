//! Session opening, non-interactive `authenticate` retry, required-mode
//! enforcement, model selection, and `thought_level` configuration.
use super::*;

/// Parameters for opening or resuming an ACP session.
pub struct OpenRequest<'a> {
    pub cwd: &'a str,
    pub mcp_servers: Vec<Value>,
    pub previous: Option<(&'a str, Vec<CapturedMessage>)>,
    pub required_mode: &'a str,
    pub unadvertised_http_mcp: bool,
    pub auth_method: Option<&'a str>,
}

struct PreparedOpen {
    method: &'static str,
    params: Value,
    retry_auth: Option<String>,
    previous_id: Option<String>,
    previous_replay: Option<Vec<CapturedMessage>>,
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
                auth_method: None,
            },
            cx,
        )
        .await
    }

    /// Open or resume a session, optionally retrying once after non-interactive
    /// ACP `authenticate` when the agent answers `-32000` (authentication required)
    /// and advertises `request.auth_method`.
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
            self.clear_opening_state();
            return Err(failure(
                "ACP workspace",
                format!("{reason}; no session was requested"),
            ));
        }
        let first = self
            .connection
            .request(
                prepared.method,
                prepared.params.clone(),
                remaining(&cx, until)?,
            )
            .await;
        if let Err(err) = first {
            self.retry_open_with_auth(&prepared, err, &cx, until)
                .await?;
        }
        self.synchronize(until).await?;
        let conversation = {
            let state = self.lock()?;
            ready(&state)?;
            state.conversation.clone().ok_or_else(|| {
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
        if let Some(method_id) = request.auth_method {
            valid_id(method_id)?;
        }
        let previous_id = request.previous.as_ref().map(|(id, _)| (*id).to_owned());
        let previous_replay = request.previous.map(|(_, expected)| expected);
        let mut state = self.lock()?;
        ready(&state)?;
        if state.handshake != Handshake::Initialized
            || state.opening
            || state.conversation.is_some()
        {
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
        let retry_auth = request
            .auth_method
            .filter(|m| state.auth_methods.iter().any(|advertised| advertised == m))
            .map(str::to_owned);
        state.auth_retry_allowed = retry_auth.is_some();
        state.opening = true;
        let (method, params) = match (&previous_id, &previous_replay) {
            (Some(id), Some(expected)) => {
                if state
                    .capabilities
                    .get("loadSession")
                    .and_then(Value::as_bool)
                    != Some(true)
                {
                    state.opening = false;
                    state.auth_retry_allowed = false;
                    return Err(failure(
                        "ACP resume",
                        "The agent does not advertise loadSession. Omit --resume to start a separate conversation, or configure an agent that can load the saved conversation. No new input was offered.",
                    ));
                }
                valid_id(id)?;
                state.provisional_conversation = Some(id.clone());
                state.loading = Some(normalize_expected(expected.clone()));
                (
                    "session/load",
                    json!({"sessionId":id,"cwd":request.cwd,"mcpServers":request.mcp_servers}),
                )
            }
            _ => (
                "session/new",
                json!({"cwd":request.cwd,"mcpServers":request.mcp_servers}),
            ),
        };
        Ok(PreparedOpen {
            method,
            params,
            retry_auth,
            previous_id,
            previous_replay,
        })
    }

    fn clear_opening_state(&self) {
        if let Ok(mut state) = self.lock() {
            state.opening = false;
            state.loading = None;
            state.provisional_conversation = None;
            state.auth_retry_allowed = false;
        }
    }

    async fn retry_open_with_auth(
        &self,
        prepared: &PreparedOpen,
        err: SeError,
        cx: &CallContext,
        until: tokio::time::Instant,
    ) -> Result<()> {
        let Some(auth_id) = prepared.retry_auth.as_deref() else {
            return Err(err);
        };
        if !crate::acp::wire::is_protocol_error(&err, crate::acp::wire::AUTH_REQUIRED_CODE) {
            return Err(err);
        }
        self.synchronize(until).await?;
        ready(&*self.lock()?)?;
        self.connection
            .request(
                "authenticate",
                json!({"methodId": auth_id}),
                remaining(cx, until)?,
            )
            .await?;
        self.synchronize(until).await?;
        {
            let mut state = self.lock()?;
            ready(&state)?;
            state.auth_retry_allowed = false;
            state.opening = true;
            if let (Some(id), Some(expected)) = (&prepared.previous_id, &prepared.previous_replay) {
                state.provisional_conversation = Some(id.clone());
                state.loading = Some(normalize_expected(expected.clone()));
            }
        }
        self.connection
            .request(
                prepared.method,
                prepared.params.clone(),
                remaining(cx, until)?,
            )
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
                state.required_mode = Some(required);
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
                let _ = self.fail(err.body.clone());
                return Err(err);
            }
            state.switching_mode = true;
            state.observed_mode_during_switch = None;
            (state.current_mode.clone(), state.available_modes.clone())
        };
        let switched = self
            .connection
            .request(
                "session/set_mode",
                json!({"sessionId": conversation, "modeId": required}),
                remaining(cx, until)?,
            )
            .await;
        match switched {
            Ok(result) => {
                self.synchronize(until).await?;
                let mut state = self.lock()?;
                state.switching_mode = false;
                ready(&state)?;
                let reported = result
                    .pointer("/modes/currentModeId")
                    .and_then(Value::as_str)
                    .or(state.observed_mode_during_switch.as_deref());
                if let Some(got) = reported
                    && got != required
                {
                    let err = failure(
                        "ACP policy",
                        format!(
                            "Configured native mode {required:?}, but the agent reported {got:?} after session/set_mode. Select its reported mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, then retry launch. No input was offered."
                        ),
                    );
                    drop(state);
                    let _ = self.fail(err.body.clone());
                    return Err(err);
                }
                state.current_mode = Some(required.clone());
                state.required_mode = Some(required);
                Ok(())
            }
            Err(err) => {
                if let Ok(mut state) = self.lock() {
                    state.switching_mode = false;
                }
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
                let policy_err = failure("ACP policy", detail);
                let _ = self.fail(policy_err.body.clone());
                Err(policy_err)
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
            state.conversation.clone().ok_or_else(|| {
                failure("ACP model", "open a conversation before setting its model")
            })?
        };
        if let Err(err) = self
            .connection
            .request(
                "session/set_model",
                json!({"sessionId": conversation, "modelId": model}),
                remaining(&cx, until)?,
            )
            .await
        {
            if crate::acp::wire::is_protocol_error(&err, crate::acp::wire::METHOD_NOT_FOUND_CODE) {
                return Err(failure(
                    "ACP model",
                    format!(
                        "The selected harness does not support ACP session/set_model for model {model:?}. Omit --model to use its native default, or configure a {{model}} argv slot or model_environment in its harness descriptor, then retry launch."
                    ),
                ));
            }
            return Err(err);
        }
        self.synchronize(until).await?;
        ready(&*self.lock()?)?;
        Ok(())
    }

    pub async fn set_reasoning_effort(&self, effort: &str, cx: CallContext) -> Result<()> {
        valid_id(effort)?;
        let until = crate::acp::connection::until(&cx)?;
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "original admission deadline expired"))?;
        let (conversation, config_id) = {
            let state = self.lock()?;
            ready(&state)?;
            let conversation = state.conversation.clone().ok_or_else(|| {
                failure(
                    "ACP reasoning_effort",
                    "open a conversation before setting its reasoning effort",
                )
            })?;
            let config_id = state.thought_level_config_id.clone().ok_or_else(|| {
                failure(
                    "ACP reasoning_effort",
                    format!(
                        "The selected harness does not advertise a thought_level config option for reasoning_effort {effort:?}. Clear it with `se config set agent.<AGENT>.reasoning_effort null` to use the harness default, then retry launch."
                    ),
                )
            })?;
            (conversation, config_id)
        };
        let result = match self
            .connection
            .request(
                "session/set_config_option",
                json!({"sessionId": conversation, "configId": config_id, "value": effort}),
                remaining(&cx, until)?,
            )
            .await
        {
            Ok(result) => result,
            Err(err) => {
                if crate::acp::wire::is_protocol_error(
                    &err,
                    crate::acp::wire::METHOD_NOT_FOUND_CODE,
                ) {
                    return Err(failure(
                        "ACP reasoning_effort",
                        format!(
                            "The selected harness does not support ACP session/set_config_option for reasoning_effort {effort:?}. Clear it with `se config set agent.<AGENT>.reasoning_effort null` to use the harness default, then retry launch."
                        ),
                    ));
                }
                return Err(err);
            }
        };
        self.synchronize(until).await?;
        ready(&*self.lock()?)?;
        if let Some(options) = result.get("configOptions").and_then(Value::as_array)
            && let Some(entry) = options
                .iter()
                .find(|v| v.get("id").and_then(Value::as_str) == Some(config_id.as_str()))
            && let Some(current) = entry.get("currentValue").and_then(Value::as_str)
            && current != effort
        {
            let choices: Vec<&str> = entry
                .get("options")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|opt| opt.get("value").and_then(Value::as_str))
                .collect();
            return Err(failure(
                "ACP reasoning_effort",
                format!(
                    "Configured reasoning_effort {effort:?}, but the agent reported {current:?} (advertised values: {choices:?}). Select one of those values or clear reasoning_effort with `se config set agent.<AGENT>.reasoning_effort null`, then retry launch."
                ),
            ));
        }
        Ok(())
    }
}
