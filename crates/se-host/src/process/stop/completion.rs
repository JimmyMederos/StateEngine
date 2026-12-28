//! Durable terminal publication, file retirement and native custody release.
use super::*;
use crate::state_files::{Acquisition, AcquisitionRetry};

#[derive(Clone)]
enum CleanupFile {
    SessionPin(se_types::SessionId, [u8; 32]),
    Launch(std::path::PathBuf, [u8; 32]),
}
impl CleanupFile {
    fn label(&self) -> &'static str {
        match self {
            Self::SessionPin(..) => "revoked session pin removal",
            Self::Launch(..) => "launch file cleanup",
        }
    }
    // Only acquisition errors reach the outer result and its retry policy.
    // Mutation failures remain public errors and are never replayed here.
    fn remove(
        &self,
        state: &se_proc::NativeStateFiles,
    ) -> std::result::Result<Result<()>, se_proc::StateFileError> {
        Ok(match self {
            Self::SessionPin(session, digest) => {
                se_proc::SessionPinRemoval::acquire(state, session)?
                    .remove(*digest)
                    .map_err(|e| error(self.label(), e))
            }
            Self::Launch(path, digest) => match se_proc::OwnedFile::open(path)? {
                Some(file) => file.remove(*digest).map_err(|e| error(self.label(), e)),
                None => Ok(()),
            },
        })
    }
}

impl LaunchCoordinator {
    async fn retire_process_state(
        &self,
        work: &mut Work,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        let previous = self.head(work, deadline).await?;
        let (retained, from) = match &previous.current.body {
            EventBody::ProcessRegistered { identity, initial } => (identity, *initial),
            EventBody::ProcessTransition { identity, to, .. } => (identity, *to),
            _ => {
                return Err(se_core::scope::unreadable(
                    "exit publication",
                    "wrong retained process event",
                ));
            }
        };
        let checkpoint =
            se_proc::decode_checkpoint(retained.custody.format_version, &retained.custody.record)
                .map_err(|e| error("retained native checkpoint", e))?;
        let event = if from == ProcessState::Exited {
            let CheckpointKind::Exit {
                witness: previous_witness,
                ..
            } = checkpoint.checkpoint
            else {
                return Err(error(
                    "exit cleanup retry",
                    "terminal projection lacks its native witness",
                ));
            };
            if previous_witness.lifecycle != witness.lifecycle
                || previous_witness.scope != witness.scope
            {
                return Err(error(
                    "exit cleanup retry",
                    "fresh witness differs from the retained scope",
                ));
            }
            previous.current.header.event.clone()
        } else {
            let source = match checkpoint.checkpoint {
                CheckpointKind::Reservation(v) => CheckpointSource::Reservation(v),
                CheckpointKind::Scope(v) => CheckpointSource::Scope(v),
                CheckpointKind::Root(v) => CheckpointSource::Root(v),
                CheckpointKind::Process(v) => CheckpointSource::Process(v),
                _ => {
                    return Err(se_core::scope::unreadable(
                        "exit publication",
                        "retained source is already terminal",
                    ));
                }
            };
            let root = match &witness.root {
                se_proc::RootWitness::Identified { expected, .. } => Some(expected),
                _ => None,
            };
            let (argv, boot) = match &retained.instance {
                se_store::RecordedIdentity::Present(value) => {
                    (*value.fields().argv_sha256.as_bytes(), &value.fields().boot)
                }
                _ => ([0; 32], &self.options.epoch.owner.fields().boot),
            };
            let identity = native_record::identity_meta(
                &work.meta,
                CheckpointKind::Exit {
                    source: Box::new(source),
                    witness: witness.clone(),
                },
                root.map(|root| (root, argv)),
                Some(witness.guarantee),
                boot,
            )?;
            self.change(
                work,
                crate::reboot::exit_reason(witness, "exited"),
                identity,
                (from, ProcessState::Exited),
                deadline,
            )
            .await?
        };
        work.custody.published = Some(event);
        work.retirement.process_retired = true;
        work.custody.record_witness(witness.clone());
        Ok(())
    }

    pub(in crate::process) async fn finish(
        &self,
        work: &mut Work,
        witness: se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        if !work.retirement.session_retired {
            self.revoke_credentials(work, deadline).await?;
        }
        if work.meta.provider == se_store::Provider::Grapt {
            self.settle_grapt(work, &witness, deadline).await?;
        }
        // ACP has no disk transcript; without its live connection, retire with incomplete capture.
        if work.custody.reconciled()
            && !witness.ended_by_reboot()
            && !work.retirement.session_retired
            && !work.capture.service_lost
            && !(work.meta.provider == se_store::Provider::Acp && work.binding.is_none())
        {
            self.flush_capture(work, deadline).await.map_err(|failure| {
                let repair = self
                    .stop_in_home(&work.meta.agent.id, &work.meta.project.id)
                    .map(|command| command.command)
                    .unwrap_or_else(|| se_core::ops::AgentCommand::HOME_UNAVAILABLE.into());
                error(
                    "recovered final capture",
                    format!(
                        "{failure}; session and original transcript remain pending, not retired. Restore access to the original transcript and protected binding, then retry: {repair}"
                    ),
                )
            })?;
        }
        if !work.retirement.process_retired {
            self.retire_process_state(work, &witness, deadline).await?;
        }
        if !work.retirement.session_retired {
            let reason = crate::reboot::exit_reason(&witness, "native scope exit witnessed");
            self.retire_session(work, reason, deadline).await?;
        } else if work.capture.failure().is_some()
            && let Err(error) = self.flush_capture(work, deadline).await
            && work.capture.failure().is_none()
        {
            return Err(error);
        }
        if work.session.activated()
            && let Err(failure) = self.notify_initial_task(work, deadline).await
        {
            diagnostic!(
                "Initial task exit notice failed for {}: {}",
                work.meta.session,
                failure.code().as_str()
            );
        }
        self.retire_files(work, deadline).await?;
        if work.meta.provider == se_store::Provider::Grapt {
            self.grapt_client_closed(work, &witness, deadline).await?;
        }
        self.release_owned(work, witness, deadline).await
    }

    pub(in crate::process) async fn release_owned(
        &self,
        work: &mut Work,
        witness: se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        if !work.custody.reconciled() {
            let native = self.native.clone();
            let process = work.process.clone().ok_or_else(|| {
                se_core::scope::unreadable("native release", "owned reference is absent")
            })?;
            self.on_pool(deadline, move || {
                native
                    .release(&process, &witness)
                    .map_err(|e| error("witnessed native release", e))
            })
            .await?;
        }
        work.custody.complete_release();
        work.session.deactivate();
        work.binding = None;
        #[cfg(unix)]
        {
            work.pty_bridge = None;
        }
        if work.meta.provider == se_store::Provider::Grapt {
            self.grapt.retire(&work.meta.session)?;
        }
        #[cfg(feature = "remote")]
        {
            work.remote_live = None;
        }
        work.process = None;
        // Native exit nudges may already have been consumed by the stop waiter.
        // Wake a sleeping monitor to observe release, retaining a permit if it
        // has not registered its next wait yet.
        work.wake.event.notify_waiters();
        work.wake.event.notify_one();
        Ok(())
    }
    pub(in crate::process) async fn close_transport(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<()> {
        if let Some(binding) = &work.binding {
            self.harness_for(work.meta.provider)?
                .close_binding(binding, call(self.store.generation, deadline)?)
                .await?;
        }
        if let owned::Launch::Fresh(start) = &mut work.launch
            && let Some(transport) = &start.pending_transport
        {
            self.io
                .close(transport, call(self.store.generation, deadline)?)
                .await?;
            start.pending_transport = None;
        }
        Ok(())
    }

    pub(in crate::process) async fn retire_files(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<()> {
        if work.meta.capture
            && work.session.activated()
            // A release never waits for capture its owner's receipt reports failed.
            && !(work.custody.releasing() && work.capture.failure().is_some())
            && let Some(binding) = work
                .binding
                .as_ref()
                .and_then(|binding| binding.get::<crate::harness::acp::Binding>())
            && let Err(pending) = binding.require_capture_settled()
        {
            return Err(work
                .capture
                .failure()
                .cloned()
                .map_or(pending, se_types::SeError::from));
        }
        self.retire_capture(work, deadline).await?;
        if !work.cleanup.known {
            self.restore_cleanup(work, deadline).await?;
        }
        self.close_transport(work, deadline).await?;
        let home = self.options.home.clone();
        let session = work.meta.session.clone();
        let codex = self.codex.clone();
        let is_codex = work.meta.provider == se_store::Provider::Codex;
        // Retain one absolute cleanup bound across every file, leaving time to
        // deliver a busy refusal before the caller's end-to-end request expires.
        let at = deadline.at();
        let cleanup_deadline = at.checked_sub(Duration::from_secs(1)).unwrap_or(at);
        let state = self
            .on_pool(deadline, move || {
                let state = se_proc::NativeStateFiles::open(&home)
                    .map_err(|e| error("session cleanup state", e))?;
                if is_codex {
                    codex.retire_socket(&session)?;
                }
                Ok(Arc::new(state))
            })
            .await?;
        let pin = work.cleanup.pin_file_hash;
        let files = work.cleanup.files.clone();
        let removals = pin
            .map(|pin| CleanupFile::SessionPin(work.meta.session.clone(), pin))
            .into_iter()
            .chain(files.into_iter().map(|(p, d)| CleanupFile::Launch(p, d)));
        for removal in removals {
            let mut retry = AcquisitionRetry::new(cleanup_deadline);
            loop {
                let (state, operation) = (state.clone(), removal.clone());
                let (next, attempt) = self
                    .on_pool(deadline, move || {
                        let result = retry.acquire(|| operation.remove(&state));
                        Ok((retry, result))
                    })
                    .await?;
                retry = next;
                match attempt
                    .map_err(|failure| failure.into_public(|e| error(removal.label(), e)))?
                {
                    Acquisition::Ready(result) => {
                        result?;
                        break;
                    }
                    Acquisition::Wait(delay) => tokio::time::sleep(delay).await,
                }
            }
        }
        Ok(())
    }
}
