//! Client cancellation and authenticated execution settlement are separate from
//! service retirement. A native exit alone never closes a vendor execution.
use super::*;
use se_proc::ProcessRuntime;
use serde_json::json;

impl<H: HostPort> Coordinator<'_, H> {
    pub async fn settle_grapt(
        &self,
        work: &mut impl GraptWork,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        if self.observe_grapt_service_loss(work, deadline).await? {
            return Ok(());
        }
        let Some(managed) = work.grapt().cloned() else {
            if matches!(witness.root, se_proc::RootWitness::NoChildCreated)
                || (work.session_retired() && work.capture_flushed())
            {
                return Ok(());
            }
            return Err(error(
                "Grapt execution settlement",
                "original authenticated service control is unavailable; client exit alone cannot close vendor execution or capture",
            ));
        };
        let qualified = managed.current()?;
        qualified.binding(&managed.session, deadline).await?;
        qualified
            .control
            .request(
                reqwest::Method::POST,
                &["api", "session", &managed.session, "interrupt"],
                Some(&json!({})),
                deadline,
            )
            .await?;
        let held = qualified.binding(&managed.session, deadline).await?;
        if held.status == se_harness::grapt_process::NoticeStatus::Ready {
            return Err(error(
                "Grapt execution settlement",
                "native mail is not held",
            ));
        }
        if !matches!(witness.root, se_proc::RootWitness::NoChildCreated) {
            let accepted = qualified
                .control
                .acceptance(
                    &qualified.service,
                    &managed.session,
                    &managed.initial_input,
                    deadline,
                )
                .await?;
            let Some(accepted) = accepted.data else {
                return Err(error(
                    "Grapt original input",
                    "client is absent but original admission remains null; retain pending/no-replay",
                ));
            };
            let slot = self
                .0
                .services()
                .get(work.project_id(), work.agent_id(), deadline)
                .await?
                .ok_or_else(|| error("Grapt input reconciliation", "private custody absent"))?;
            let service = lock_service(&slot, deadline).await?;
            accepted.require_initial_hash(
                &managed.session,
                &managed.initial_input,
                service.journal.initial_sha256,
            )?;
        }
        loop {
            let active = qualified
                .control
                .read(&["api", "session", "active"], deadline)
                .await?;
            let active = active["data"]
                .as_object()
                .ok_or_else(|| error("Grapt active executions", "complete session map absent"))?;
            if !active.contains_key(&managed.session) {
                break;
            }
            tokio::time::sleep(
                deadline
                    .remaining()?
                    .min(std::time::Duration::from_millis(25)),
            )
            .await;
        }
        qualified
            .control
            .request(
                reqwest::Method::POST,
                &["api", "session", &managed.session, "reconcile"],
                Some(&json!({})),
                deadline,
            )
            .await?;
        qualified.binding(&managed.session, deadline).await?;
        Ok(())
    }
    pub async fn shutdown_grapt(&self, deadline: &Deadline) -> Result<Vec<String>> {
        if let Some(failure) = self
            .0
            .services()
            .1
            .lock()
            .map_err(|_| error("Grapt custody inventory", "poisoned inventory state"))?
            .as_ref()
        {
            return Ok(vec![format!(
                "Grapt service inventory remains unproved: {failure}"
            )]);
        }
        let slots = self.shutdown_slots(deadline).await?;
        let mut stopping = slots.iter().map(|slot| async {
                let mut service = lock_service(slot, deadline).await?;
                if self.0.is_job_unsettled(&service.journal.project, &service.journal.agent)? {
                    return Err(error("Grapt service shutdown", "original client or capture cleanup remains pending; service retained"));
                }
                if service.journal.lost && service.restart.is_none() {
                    return self.retire_lost_grapt_service(&mut service, deadline).await;
                }
                if service.journal.initial_offered == InitialInputIntent::Recorded
                    && !service.journal.client_closed.as_ref().is_some_and(|closed| closed.capture_complete)
                {
                    return Err(error("Grapt service shutdown", "original input or final capture remains unresolved; its authenticated source service is retained"));
                }
                if service.restart.is_some() {
                    return self.release_restarted_seat(&mut service, deadline).await;
                }
                for auxiliary in Auxiliary::ALL {
                    if service.owner(auxiliary).is_none()
                        && service.journal.auxiliary(auxiliary).as_ref().is_some_and(|checkpoint|
                            !matches!(checkpoint.checkpoint, se_proc::CheckpointKind::Exit { .. })) {
                        self.recover_grapt_auxiliary(&mut service, auxiliary, deadline).await?;
                    }
                }
                // A service may have died after final client capture. Prove
                // its native scope closed before skipping the dead endpoint;
                // failed HTTP alone never grants registration retirement.
                if let Some(owner) = service.process.clone() {
                    let native = self.0.native().clone();
                    let observed = self.0.run_blocking(deadline, move || {
                        native.witness_exit(&owner).map_err(|e| error("Grapt service exit", e))
                    }).await?;
                    if let se_proc::StopObservation::Complete(witness) = observed {
                        self.retire_grapt_auxiliary(&mut service, Auxiliary::Service, &witness, deadline).await?;
                    }
                }
                if service.control.is_some() && service.process.is_some() {
                    self.observe_grapt_birth(&service, deadline).await?;
                    // A recovered service can precede session identity publication.
                    // That permits authenticated service cleanup, never session effects.
                    if service.journal.unprovisioned() {
                        let control = service.control.clone().ok_or_else(|| error("Grapt service shutdown", "authenticated cleanup control is absent"))?;
                        control.require_unprovisioned_idle(deadline).await?;
                    } else {
                        service.current()?.require_idle(&service.journal.vendor_session, deadline).await?;
                    }
                    self.observe_grapt_birth(&service, deadline).await?;
                }
                for auxiliary in Auxiliary::ALL {
                    let live = service.owner(auxiliary).is_some();
                    if !live { continue; }
                    let graceful = deadline.stage(std::time::Duration::from_secs(5))?;
                    if let Err(original) = self.stop_grapt_auxiliary(&mut service, auxiliary, false, &graceful).await {
                        service.journal.stop_failure = Some(format!("Graceful auxiliary shutdown was unconfirmed; native forced fallback requested: {original}"));
                        service.persist(self.0, deadline).await?;
                        self.stop_grapt_auxiliary(&mut service, auxiliary, true, deadline).await.map_err(|force| force.with_cause(original))?;
                    }
                }
                for checkpoint in Auxiliary::ALL.into_iter().filter_map(|key| service.journal.auxiliary(key).as_ref()) {
                    if !matches!(&checkpoint.checkpoint, se_proc::CheckpointKind::Exit { witness, .. } if witness.scope_exit.exit_basis.is_some()) {
                        return Err(error("Grapt service retirement", "an original auxiliary checkpoint has no native empty-scope witness; missing retained handles are not absence"));
                    }
                }
                self.retire_grapt_registration(&mut service, deadline).await?;
                let profile = service.journal.profile.to_local()?;
                self.0.run_blocking(deadline, move || {
                    match std::fs::symlink_metadata(&profile) {
                        Err(cause) if cause.kind()==std::io::ErrorKind::NotFound => return Ok(()),
                        Err(cause) => return Err(error("Grapt service profile retirement",cause)),
                        Ok(_) => (),
                    }
                    let _files = se_proc::NativeProfileFiles::open(&profile).map_err(|e| error("Grapt service retirement", e))?;
                    // Registration is non-secret vendor metadata beneath the
                    // protected private profile; its public file mode need not
                    // match the host's owner-only credential mode.
                    if se_proc::NativeSourcePin::open(&profile.join("registration")).map_err(|e| error("Grapt registration retirement", e))?.is_some() { return Err(error("Grapt service retirement", "native processes exited but registration is still present; preserve the private profile for reconciliation")); }
                    Ok(())
                }).await?;
                service.live.invalidate()?;
                service.journal.retired=true;
                service.persist(self.0,deadline).await
        }).collect::<futures_util::stream::FuturesUnordered<_>>();
        use futures_util::StreamExt;
        let mut pending = Vec::new();
        while let Some(result) = stopping.next().await {
            if let Err(error) = result {
                pending.push(format!("Grapt private service: {error}"));
            }
        }
        Ok(pending)
    }
    async fn shutdown_slots(&self, deadline: &Deadline) -> Result<Vec<ServiceSlot>> {
        let services = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline.at()),
            self.0.services().0.lock(),
        )
        .await
        .map_err(|_| error("Grapt service shutdown", "a retained preparation is busy"))?;
        let slots = services.values().cloned().collect::<Vec<_>>();
        drop(services);
        Ok(slots)
    }
    async fn release_restarted_seat(
        &self,
        service: &mut Service,
        deadline: &Deadline,
    ) -> Result<()> {
        if let Some(restart) = &service.restart {
            if !restart.reply_sent {
                return Err(error(
                    "Grapt service shutdown",
                    "stop incomplete: the restart reply has not been delivered",
                ));
            }
            let control = restart.control.clone();
            let project = service.journal.project.clone();
            let agent = service.journal.agent.clone();
            loop {
                match control.release_restart(&project, &agent, deadline).await {
                    Ok(()) => break,
                    Err(_)
                        if deadline
                            .remaining()
                            .is_ok_and(|left| left > std::time::Duration::from_millis(300)) =>
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                    Err(_) => {
                        return Err(error(
                            "Grapt service shutdown",
                            format!(
                                "stop incomplete: seat {agent} was not released; retry shutdown after its supervisor makes control available"
                            ),
                        ));
                    }
                }
            }
            service.live.invalidate()?;
            if let Some(owner) = service.process.clone() {
                let native = self.0.native().clone();
                let observed_owner = owner.clone();
                let witness = self.0.run_blocking(deadline, move || {
                    let observed = native.witness_exit(&observed_owner).map_err(|cause| error("superseded Grapt scope", cause))?;
                    let se_proc::StopObservation::Complete(witness) = observed else {
                        return Err(error("superseded Grapt scope", "the original native scope is not yet empty; retain its custody and retry shutdown"));
                    };
                    if witness.scope_exit.exit_basis.is_none() {
                        return Err(error("superseded Grapt scope", "the original native scope has no empty-scope witness"));
                    }
                    Ok(witness)
                }).await?;
                self.drain_grapt_auxiliary(service, Auxiliary::Service, deadline)
                    .await?;
                let native = self.0.native().clone();
                self.0
                    .run_blocking(deadline, move || {
                        native
                            .release(&owner, &witness)
                            .map_err(|cause| error("superseded Grapt scope", cause))
                    })
                    .await?;
                service.process = None;
            }
            service.journal.retired = true;
            return service.persist(self.0, deadline).await;
        }
        Err(error("Grapt service shutdown", "restart custody is absent"))
    }
}
