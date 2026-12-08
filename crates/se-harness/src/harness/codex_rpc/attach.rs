//! One real initialize/thread handshake, before or after console exec. Native
//! readiness and C3 stay with the coordinator; this never invents a ProcessRecord.
use super::*;
use crate::startup_timing::{Phase, Timing};

impl CodexHarness {
    pub fn attach_timed<'a>(
        &'a self,
        request: HarnessAttach,
        cx: CallContext,
        timing: &'a mut Timing,
    ) -> HostFuture<'a, LaunchOutcome> {
        Box::pin(async move {
            self.attach_transport(
                &request.request,
                request.transport,
                request.record.lifecycle,
                cx,
                timing,
            )
            .await
        })
    }

    pub async fn attach_transport(
        &self,
        request: &HarnessRequest,
        transport: ProviderTransport,
        lifecycle: se_types::LifecycleId,
        cx: CallContext,
        timing: &mut Timing,
    ) -> Result<LaunchOutcome> {
        let until = std::time::Instant::now() + cx.timeout;
        let left = || until.saturating_duration_since(std::time::Instant::now());
        timing.advance(Phase::Transport);
        let provider = self
            .probed
            .lock()
            .map_err(|_| poisoned())?
            .as_ref()
            .map(|qualified| qualified.version.clone())
            .ok_or_else(|| {
                SeError::invalid("Codex attach", "an actual successful executable probe")
            })?;
        let socket = self.socket(request)?;
        let login = self
            .load_agent_login(&request.identity.session, until)
            .await?;
        let binding = self
            .connect(
                transport,
                socket.as_deref(),
                request.mode == se_proc::LaunchMode::Window,
                None,
                &login,
                &cx,
            )
            .await?;
        if let Some(socket) = &socket {
            let socket = socket.clone();
            let record = self
                .directory(&request.identity.session)?
                .join("codex-runtime.json");
            let session = request.identity.session.clone();
            let deadline = crate::Deadline::idle()?.stage(left())?;
            let validated = self.pool.run_owned(&deadline, move || {
                Self::validate_socket(&socket, &record, &session)
            });
            // A refused endpoint must not leave the connection's readers behind,
            // and closing them spends only what remains of the attach deadline.
            if let Err(error) = validated.await {
                let _ = close(&binding, &context(cx.generation, left())).await;
                return Err(error);
            }
        }
        let cx = context(cx.generation, left());
        timing.advance(Phase::Initialize);
        let handshake = tokio::time::timeout(cx.timeout, async {
            binding
                .request("initialize", input::initialize(), &cx)
                .await?;
            binding.notify("initialized", json!({}), &cx).await?;
            #[cfg(windows)]
            let named = self
                .windows_sandbox_selection(request, &login, until)
                .await?;
            #[cfg(windows)]
            self.confirm_windows_sandbox(&binding, named, &cx).await?;
            timing.advance(Phase::Thread);
            self.prepare_thread(request, &binding, socket.as_deref(), &cx, until)
                .await
        })
        .await
        .unwrap_or_else(|_| {
            Err(incompatible(
                "provider handshake exceeded the original readiness deadline",
                "Inspect the retained lifecycle and retry only after its cleanup.",
            ))
        });
        let (conversation, forked_from) = match handshake {
            Ok(thread) => thread,
            Err(error) => {
                // Exclude connection teardown from the failed readiness phase.
                timing.freeze();
                let _ = close(&binding, &cx).await;
                return Err(error);
            }
        };
        timing.advance(Phase::Publication);
        Ok(LaunchOutcome {
            witness: BindingWitness {
                identity: request.identity.clone(),
                conversation,
                forked_from,
                lifecycle,
                provider,
            },
            binding: HarnessBinding::new(binding),
        })
    }

    async fn load_agent_login(
        &self,
        session: &se_types::SessionId,
        until: std::time::Instant,
    ) -> Result<PathBuf> {
        let path = self.directory(session)?.join(LOGIN_RECORD);
        let session = session.clone();
        let deadline = crate::Deadline::idle()?
            .stage(until.saturating_duration_since(std::time::Instant::now()))?;
        let recorded = self
            .pool
            .run_owned(&deadline, move || Self::read_agent_login(&path, &session))
            .await?;
        se_core::scope::require_present(
            recorded,
            "Codex login record",
            "Relaunch the agent; its launch did not record a Codex login.",
        )
    }

    #[cfg(windows)]
    async fn windows_sandbox_selection(
        &self,
        request: &HarnessRequest,
        login: &Path,
        until: std::time::Instant,
    ) -> Result<Option<windows_sandbox::Implementation>> {
        if !matches!(
            request.policy.writes,
            se_proc::WritePolicy::Workspace { .. }
        ) {
            return Ok(None);
        }
        let login = login.to_path_buf();
        let deadline = crate::Deadline::idle()?
            .stage(until.saturating_duration_since(std::time::Instant::now()))?;
        let choice = self
            .pool
            .run_owned(&deadline, move || windows_sandbox::user_choice(&login))
            .await?;
        Ok(Some(
            choice.unwrap_or(windows_sandbox::Implementation::DEFAULT),
        ))
    }

    async fn prepare_thread(
        &self,
        request: &HarnessRequest,
        binding: &Binding,
        socket: Option<&Path>,
        cx: &CallContext,
        until: std::time::Instant,
    ) -> Result<(ProviderSessionId, Option<ProviderSessionId>)> {
        let resolved = self.resolved(request)?;
        let plan = self.plan(request, &resolved, socket);
        let (method, mut params) = self.thread(&plan)?;
        // The thread's StateEngine server must not meet the user's own servers:
        // the login's registration is switched off, and the host's takes a free name.
        let read = json!({"cwd": params["cwd"].clone()});
        let effective = match binding.request_classified("config/read", read, cx).await {
            Ok(effective) => {
                se_mcp::client::codex_fit(&effective, &mut params["config"])?;
                Some(effective)
            }
            // Older Codex cannot report its configuration; keep the default name.
            Err(failure) if failure.code == Some(-32601) => None,
            Err(failure) => return Err(failure.error),
        };
        // Project instructions join, never replace, the user's own.
        input::developer_instructions(effective.as_ref(), &mut params)?;
        // A saved thread its shared app-server cannot resume with this
        // launch's configuration continues as a fork under a new thread ID.
        // Settling and the thread request share what is left of the launch.
        let left = || until.saturating_duration_since(std::time::Instant::now());
        let saved = (method == "thread/resume")
            .then(|| params["threadId"].as_str().map(str::to_owned))
            .flatten();
        let fork = match &saved {
            Some(thread) => matches!(
                super::settle::settle(binding, thread, cx.generation, left()).await,
                super::settle::Resumable::Fork
            ),
            None => false,
        };
        let response = if fork {
            let reply = binding
                .request("thread/fork", params, &context(cx.generation, left()))
                .await
                .map_err(|failure| super::settle::fork_refused(&failure.to_string()))?;
            // Codex itself must attest the lineage: a new thread forked from
            // exactly the saved one. Refusing here names the fork as the
            // cause; verify_thread repeats the check because it is the gate
            // every thread reply passes before it becomes the conversation.
            let parent = reply
                .pointer("/thread/forkedFromId")
                .and_then(Value::as_str);
            let child = reply.pointer("/thread/id").and_then(Value::as_str);
            if parent != saved.as_deref() || child.is_none() || child == saved.as_deref() {
                return Err(super::settle::fork_refused(
                    "Codex did not report a new thread forked from the saved one",
                ));
            }
            reply
        } else {
            binding
                .request(method, params, &context(cx.generation, left()))
                .await?
        };
        let forked_from = match (fork, &saved) {
            (true, Some(thread)) => Some(ProviderSessionId::new(thread.clone())?),
            _ => None,
        };
        let conversation = input::verify_thread(&plan, &response, forked_from.as_ref())?;
        binding.state.lock().map_err(|_| poisoned())?.conversation = Some(conversation.clone());
        if let Some(path) = response.pointer("/thread/path").and_then(Value::as_str) {
            *binding.rollout.lock().map_err(|_| poisoned())? =
                Some(NativePath::from_local(PathBuf::from(path))?);
        }
        // Project instructions persist as the thread's developer instructions.
        let text = crate::harness::with_seat_prompt(
            self.configuration.atlas.enabled,
            None,
            request.initial_input.as_str(),
        );
        let mut initial = input::turn(&plan, &conversation, &se_types::Body::new(text)?)?;
        initial["clientUserMessageId"] = json!(format!(
            "se-{}",
            se_types::hex_lower(&Sha256::digest(request.key.as_str().as_bytes()))
        ));
        *binding.initial.lock().await = Some(initial);
        Ok((conversation, forked_from))
    }
}
