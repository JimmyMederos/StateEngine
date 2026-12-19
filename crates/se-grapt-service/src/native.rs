//! Reuse the process arena's preparation, exec and exit barriers for auxiliary
//! processes. Every returned reference is retained before another await.
use super::*;
use se_proc::{
    CheckpointKind, CheckpointSource, LaunchProgress, LaunchStart, ProcessRuntime, RecoverySource,
    StartIdentity as NativeStart, StopObservation,
};
use se_types::StartIdentity as StoredStart;
use std::ffi::OsString;

/// Coordinates and policy for launching one auxiliary Grapt process.
pub struct AuxiliaryLaunch {
    pub auxiliary: Auxiliary,
    pub executable: se_proc::NativeExecutableInvocation,
    pub arguments: Vec<OsString>,
    pub cwd: PathBuf,
    pub policy: se_proc::LaunchPolicy,
    pub withhold_ssh_agent: bool,
    pub input: Option<se_types::Secret>,
}

pub(crate) async fn sleep_poll_interval(deadline: &Deadline) -> Result<()> {
    tokio::time::sleep(
        deadline
            .remaining()?
            .min(std::time::Duration::from_millis(25)),
    )
    .await;
    Ok(())
}

impl<H: HostPort> Coordinator<'_, H> {
    pub(crate) async fn run_blocking<T: Send + 'static>(
        &self,
        deadline: &Deadline,
        op: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.0.run_blocking(deadline, op).await
    }
    pub(crate) async fn run_native<T: Send + 'static>(
        &self,
        deadline: &Deadline,
        op: impl FnOnce(&NativeProcessRuntime) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let native = self.0.native().clone();
        self.run_blocking(deadline, move || op(&native)).await
    }
    pub(crate) async fn observe_grapt_birth(
        &self,
        service: &Service,
        deadline: &Deadline,
    ) -> Result<u32> {
        if let Some(restart) = &service.restart {
            let expected = restart.identity.clone();
            if expected.boot != self.0.epoch().owner.fields().boot {
                return Err(error(
                    "Grapt restarted service",
                    "the replacement belongs to an earlier system boot",
                ));
            }
            let machine = self.0.owner().machine.clone();
            return self
                .run_blocking(deadline, move || {
                    let pid = se_proc::ProcessId(expected.pid.get());
                    let observed = se_proc::read_process(machine, pid)
                        .map_err(|failure| error("Grapt restarted service", failure))?;
                    let se_proc::ProcessRead::Present(observed) = observed else {
                        return Err(error(
                            "Grapt restarted service",
                            "the observed replacement process is no longer present",
                        ));
                    };
                    let matches = match (&observed.identity.start, &expected.started) {
                        (
                            NativeStart::Linux { start_ticks: a },
                            StoredStart::Linux { start_ticks: b },
                        ) => a == b,
                        (
                            NativeStart::Windows {
                                creation_filetime: a,
                            },
                            StoredStart::Windows {
                                creation_filetime: b,
                            },
                        ) => *a == b.get(),
                        (
                            NativeStart::MacOs {
                                seconds: a,
                                microseconds: a_us,
                            },
                            StoredStart::Macos {
                                start_seconds: b,
                                start_micros: b_us,
                            },
                        ) => a == b && a_us == b_us,
                        _ => false,
                    };
                    if !matches || observed.state != se_proc::NativeState::Running {
                        return Err(error(
                            "Grapt restarted service",
                            "the original replacement process is no longer running",
                        ));
                    }
                    Ok(pid.0)
                })
                .await;
        }
        let pid = match service
            .journal
            .service
            .as_ref()
            .map(|checkpoint| &checkpoint.checkpoint)
        {
            Some(CheckpointKind::Process(record)) => record.root.pid.0,
            _ => {
                return Err(error(
                    "Grapt native custody",
                    "original service process is not retained",
                ));
            }
        };
        let owner = service
            .process
            .clone()
            .ok_or_else(|| error("Grapt native custody", "original service owner is absent"))?;
        self.run_native(deadline, move |native| {
            let observed = native
                .observe(&owner)
                .map_err(|failure| error("Grapt native custody", failure))?;
            if !matches!(observed.root, se_proc::ProcessObservation::Live(_)) {
                return Err(error(
                    "Grapt native custody",
                    "original native service is not live",
                ));
            }
            Ok(pid)
        })
        .await
    }
    pub async fn start_grapt_auxiliary(
        &self,
        service: &mut Service,
        launch: AuxiliaryLaunch,
        deadline: &Deadline,
    ) -> Result<se_proc::ProcessRecord> {
        let AuxiliaryLaunch {
            auxiliary,
            executable,
            arguments,
            cwd,
            policy,
            withhold_ssh_agent,
            input,
        } = launch;
        let withhold_ssh_agent =
            withhold_ssh_agent || matches!(policy.writes, se_proc::WritePolicy::ReadOnly { .. });
        let reservation = self
            .reserve_grapt_auxiliary(service, auxiliary, deadline)
            .await?;
        let environment = self
            .grapt_auxiliary_environment(service, auxiliary, withhold_ssh_agent, deadline)
            .await?;
        let image_path = executable.original_path().to_owned();
        let spec = se_proc::LaunchSpec {
            executable_custody: Some(executable),
            lifecycle: reservation.lifecycle.clone(),
            generation: self.0.epoch().generation,
            executable: image_path,
            arguments,
            cwd,
            environment: se_proc::Environment {
                entries: environment,
            },
            stdio: se_proc::StandardIo {
                stdin: None,
                stdout: None,
                stderr: None,
            },
            mode: se_proc::LaunchMode::HeadlessConsole,
            window: None,
            policy,
            deadline: deadline.at(),
            notifications: service.wake.clone(),
        };
        let prepared = self
            .run_native(deadline, move |native| {
                native
                    .prepare_launch(reservation, spec)
                    .map_err(port::prepare_error)
            })
            .await?;
        *service.owner_mut(auxiliary) = Some(Arc::new(prepared.process));
        service.checkpoint(auxiliary, CheckpointKind::Scope(prepared.checkpoint))?;
        service.persist(self.0, deadline).await?;
        let prepared = self
            .bind_grapt_auxiliary_stdio(service, auxiliary, prepared.prepared, input, deadline)
            .await?;
        let ticket = self
            .run_native(deadline, move |native| {
                match native.begin_launch(prepared) {
                    LaunchStart::Pending { ticket, .. } => Ok(ticket),
                    LaunchStart::Failed(failure) => {
                        Err(error("Grapt auxiliary launch", failure.error))
                    }
                }
            })
            .await?;
        self.await_grapt_auxiliary_launch(service, auxiliary, ticket, deadline)
            .await
    }
    async fn reserve_grapt_auxiliary(
        &self,
        service: &mut Service,
        auxiliary: Auxiliary,
        deadline: &Deadline,
    ) -> Result<se_proc::LaunchReservation> {
        if service.journal.auxiliary(auxiliary).is_some() {
            return Err(error(
                "Grapt auxiliary retry",
                "reconcile the original native checkpoint before creating another process",
            ));
        }
        let mut bytes = [0; 10];
        se_proc::fill_entropy(&mut bytes).map_err(|e| error("Grapt lifecycle entropy", e))?;
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| error("Grapt launch clock", e))?;
        let lifecycle = se_types::LifecycleId::from_parts(created_at.as_millis() as u64, bytes)?;
        let mut nonce = [0; 16];
        se_proc::fill_entropy(&mut nonce).map_err(|e| error("Grapt scope entropy", e))?;
        let reservation = se_proc::LaunchReservation {
            format_version: 1,
            lifecycle,
            host: self.0.host_id(),
            owner: self.0.owner().clone(),
            generation: self.0.epoch().generation,
            scope_nonce: nonce,
            parent: if cfg!(windows) {
                se_proc::ReservationParent::Windows
            } else if cfg!(target_os = "macos") {
                se_proc::ReservationParent::MacOs
            } else {
                se_proc::ReservationParent::LinuxTracked
            },
            created_at_unix_ns: created_at.as_nanos(),
        };
        service.checkpoint(auxiliary, CheckpointKind::Reservation(reservation.clone()))?;
        service.persist(self.0, deadline).await?;
        Ok(reservation)
    }
    async fn grapt_auxiliary_environment(
        &self,
        service: &Service,
        auxiliary: Auxiliary,
        withhold_ssh_agent: bool,
        deadline: &Deadline,
    ) -> Result<Vec<(OsString, OsString)>> {
        let mut environment = se_harness::grapt_process::provider_environment();
        strip_ssh_agent(&mut environment, withhold_ssh_agent);
        let scratch = service
            .journal
            .profile
            .to_local()?
            .with_extension("scratch");
        let private_scratch = scratch.clone();
        self.run_blocking(deadline, move || {
            se_proc::NativeStateFiles::create(&private_scratch)
                .map(|_| ())
                .map_err(|e| error("Grapt private temporary directory", e))
        })
        .await?;
        environment.retain(|(key, _)| {
            !key.to_str().is_some_and(|key| {
                ["TMPDIR", "TMP", "TEMP"]
                    .iter()
                    .any(|name| key.eq_ignore_ascii_case(name))
            })
        });
        for name in ["TMPDIR", "TMP", "TEMP"] {
            environment.push((name.into(), scratch.as_os_str().to_owned()));
        }
        if auxiliary == Auxiliary::Service {
            let policy = service
                .journal
                .profile
                .to_local()?
                .join("host-policy.json")
                .into_os_string();
            // Grapt reads GRAPT_CONFIG; releases from before its rename read only SECODE_CONFIG.
            environment.push(("GRAPT_CONFIG".into(), policy.clone()));
            environment.push(("SECODE_CONFIG".into(), policy));
        }
        Ok(environment)
    }
    async fn bind_grapt_auxiliary_stdio(
        &self,
        service: &mut Service,
        auxiliary: Auxiliary,
        prepared: se_proc::PreparedLaunch,
        input: Option<se_types::Secret>,
        deadline: &Deadline,
    ) -> Result<se_proc::PreparedLaunch> {
        let owner = service
            .owner(auxiliary)
            .clone()
            .ok_or_else(|| error("Grapt auxiliary streams", "native reference absent"))?;
        let io = self.0.io().clone();
        let identity = se_harness::SessionIdentity {
            project: service.journal.project.clone(),
            agent: service.journal.agent.clone(),
            session: service.journal.session.clone(),
        };
        let runtime = self.0.runtime_handle();
        let streams = self
            .run_blocking(deadline, move || {
                let _entered = runtime.enter();
                io.open(&owner, &identity)
            })
            .await?;
        let prepared = self
            .run_native(deadline, move |native| {
                native
                    .bind_stdio(&prepared, streams.child)
                    .map_err(|e| error("Grapt auxiliary stream binding", e))?;
                Ok(prepared)
            })
            .await?;
        let output = diagnostic::Output::new(
            self.0.io().clone(),
            streams.host,
            self.0.generation(),
            self.0.home().join("secode-diagnostics").join(format!(
                "{}.json",
                service.journal.checkpoint_lifecycle(auxiliary)?
            )),
        );
        *service.output_mut(auxiliary) = Some(output.clone());
        output.start().await;
        if let Some(input) = input {
            output.write_input(&input, deadline).await?;
        }
        output.finish_input(deadline).await?;
        Ok(prepared)
    }
    async fn await_grapt_auxiliary_launch(
        &self,
        service: &mut Service,
        auxiliary: Auxiliary,
        mut ticket: se_proc::LaunchTicket,
        deadline: &Deadline,
    ) -> Result<se_proc::ProcessRecord> {
        loop {
            let (returned, progress) = self
                .run_native(deadline, move |native| {
                    let progress = native
                        .poll_launch(&ticket)
                        .map_err(|e| error("Grapt auxiliary progress", e))?;
                    Ok((ticket, progress))
                })
                .await?;
            ticket = returned;
            match progress {
                LaunchProgress::AwaitingExecCommit(root) => {
                    service.checkpoint(auxiliary, CheckpointKind::Root(*root))?;
                    service.persist(self.0, deadline).await?;
                    ticket = self
                        .run_native(deadline, move |native| {
                            native
                                .authorize_exec(&ticket)
                                .map_err(|e| error("Grapt auxiliary exec", e))?;
                            Ok(ticket)
                        })
                        .await?;
                }
                LaunchProgress::Started(success) => {
                    service
                        .checkpoint(auxiliary, CheckpointKind::Process(success.record.clone()))?;
                    service.persist(self.0, deadline).await?;
                    return Ok(success.record);
                }
                LaunchProgress::Failed(failure) => {
                    return Err(error("Grapt auxiliary launch", failure.error));
                }
                LaunchProgress::Pending => port::wait_wake(&service.wake, deadline).await?,
            }
        }
    }
    /// Interrupt is a native dispatch, never a closure claim. Force, if needed,
    /// is recorded by the caller separately from graceful cancellation.
    pub(crate) async fn stop_grapt_auxiliary(
        &self,
        service: &mut Service,
        auxiliary: Auxiliary,
        force: bool,
        deadline: &Deadline,
    ) -> Result<se_proc::StopWitness> {
        let owner = service
            .owner(auxiliary)
            .clone()
            .ok_or_else(|| error("Grapt auxiliary stop", "retained native reference absent"))?;
        let process = owner.clone();
        let observed = self
            .run_native(deadline, move |native| {
                native
                    .witness_exit(&process)
                    .map_err(|e| error("Grapt auxiliary exit", e))
            })
            .await?;
        if let StopObservation::Complete(witness) = observed {
            self.retire_grapt_auxiliary(service, auxiliary, &witness, deadline)
                .await?;
            return Ok(*witness);
        }
        let generation = self.0.epoch().generation;
        let at = deadline.at();
        let mut attempt = self
            .run_native(deadline, move |native| {
                let prepared = native
                    .prepare_stop(&owner, generation, at)
                    .map_err(|e| error("Grapt auxiliary stop preparation", e))?;
                if force {
                    native.request_stop(prepared)
                } else {
                    native.request_interrupt(prepared)
                }
                .map_err(|e| error("Grapt auxiliary cancellation", e))
            })
            .await?;
        attempt
            .dispatch
            .map_err(|e| error("Grapt auxiliary dispatch", e))?;
        loop {
            let (ticket, observed) = self
                .run_native(deadline, move |native| {
                    let observed = native
                        .witness_stop(&attempt.ticket)
                        .map_err(|e| error("Grapt auxiliary exit", e))?;
                    Ok((attempt.ticket, observed))
                })
                .await?;
            if let StopObservation::Complete(witness) = observed {
                self.retire_grapt_auxiliary(service, auxiliary, &witness, deadline)
                    .await?;
                return Ok(*witness);
            }
            attempt = se_proc::StopAttempt {
                ticket,
                dispatch: Ok(se_proc::StopDispatch::Requested),
            };
            // Recovered auxiliaries have no original child wait subscription.
            // Re-observe their exact retained stop ticket within this explicit
            // cancellation window instead of waiting for a lost parent wake.
            sleep_poll_interval(deadline).await?;
        }
    }
    pub(crate) async fn retire_grapt_auxiliary(
        &self,
        service: &mut Service,
        auxiliary: Auxiliary,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        self.drain_grapt_auxiliary(service, auxiliary, deadline)
            .await?;
        let checkpoint = service
            .journal
            .auxiliary(auxiliary)
            .as_ref()
            .ok_or_else(|| error("Grapt auxiliary retirement", "checkpoint absent"))?;
        let source = if let CheckpointKind::Exit {
            source,
            witness: original,
        } = &checkpoint.checkpoint
        {
            if original.lifecycle != witness.lifecycle || original.scope != witness.scope {
                return Err(error(
                    "Grapt auxiliary release retry",
                    "fresh exit differs from original retained scope",
                ));
            }
            (**source).clone()
        } else {
            match custody::source(checkpoint)? {
                RecoverySource::Reservation(v) => CheckpointSource::Reservation(*v),
                RecoverySource::Prepared(v) => CheckpointSource::Scope(*v),
                RecoverySource::RootPrepared(v) => CheckpointSource::Root(*v),
                RecoverySource::Record(v) => CheckpointSource::Process(*v),
            }
        };
        service.checkpoint(
            auxiliary,
            CheckpointKind::Exit {
                source: Box::new(source),
                witness: witness.clone(),
            },
        )?;
        service.persist(self.0, deadline).await?;
        let owner = service
            .owner(auxiliary)
            .clone()
            .ok_or_else(|| error("Grapt auxiliary release", "native reference absent"))?;
        let copied = witness.clone();
        self.run_native(deadline, move |native| {
            native
                .release(&owner, &copied)
                .map_err(|e| error("Grapt auxiliary release", e))
        })
        .await?;
        *service.owner_mut(auxiliary) = None;
        Ok(())
    }
    pub(crate) async fn drain_grapt_auxiliary(
        &self,
        service: &Service,
        auxiliary: Auxiliary,
        deadline: &Deadline,
    ) -> Result<()> {
        let output = service.output(auxiliary).clone();
        if let Some(output) = output {
            output.close(deadline).await?;
            let save_deadline = deadline.clone();
            self.run_blocking(deadline, move || output.save::<H>(&save_deadline))
                .await?;
        }
        Ok(())
    }
}

fn strip_ssh_agent(environment: &mut Vec<(OsString, OsString)>, withhold: bool) {
    if withhold {
        environment.retain(|(key, _)| !key.eq_ignore_ascii_case(se_harness::SSH_AGENT_SOCKET));
    }
}

#[cfg(test)]
mod ssh_agent_tests {
    use super::*;

    #[test]
    fn locked_grapt_auxiliary_environment_strips_every_ssh_agent_spelling() {
        let mut env = vec![
            (OsString::from("SSH_AUTH_SOCK"), OsString::from("/sock-1")),
            (OsString::from("ssh_auth_sock"), OsString::from("/sock-2")),
            (OsString::from("PATH"), OsString::from("/usr/bin")),
        ];
        strip_ssh_agent(&mut env, true);
        assert_eq!(
            env,
            vec![(OsString::from("PATH"), OsString::from("/usr/bin"))]
        );
    }
}
