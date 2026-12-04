//! Recover the private service before recovering its clients. Retained endpoint
//! text grants no authority until native birth and authenticated incarnation join.
use super::*;
use se_harness::secode_process::Control;
use se_proc::{CheckpointKind, CheckpointSource, ProcessRuntime, RecoveryOutcome};

impl<H: HostPort> Coordinator<'_, H> {
    pub async fn recover_secode_services(&self, deadline: &Deadline) -> Result<Vec<String>> {
        let home = self.0.home().to_path_buf();
        let custody_deadline = deadline.clone();
        let inventory = match self
            .0
            .run_blocking(deadline, move || inventory::<H>(&home, &custody_deadline))
            .await
        {
            Ok(inventory) => inventory,
            Err(failure) => {
                let reason = failure.to_string();
                *self.0.services().1.lock().map_err(|_| {
                    error("SE Code custody inventory", "poisoned inventory state")
                })? = Some(reason.clone());
                return Ok(vec![reason]);
            }
        };
        let mut retained = Vec::new();
        let mut services = self.0.services().0.lock().await;
        for (path, journal, digest) in inventory {
            let key = (journal.project.clone(), journal.agent.clone());
            if services.contains_key(&key) {
                continue;
            }
            let mut service = Service::new(journal, path);
            service.digest = Some(digest);
            let slot = Arc::new(tokio::sync::Mutex::new(service));
            services.insert(key.clone(), slot.clone());
            retained.push((key, slot));
        }
        drop(services);
        // A nonresponsive service spends its own recovery window; other
        // agents retain time for native client reconciliation at startup.
        let mut recovering = retained.iter().map(|(key, slot)| async {
            let mut service = lock_service(slot, deadline).await?;
            let result = match deadline.stage(std::time::Duration::from_secs(5)) {
                Ok(bound) => self.recover_secode_service(&mut service, &bound).await,
                Err(error) => Err(error),
            };
            Ok::<_, se_types::SeError>(if let Err(error) = result {
                let failure = format!(
                    "private SE Code service for agent {}: {error}; no replacement service or input was created",
                    key.1
                );
                service.failure = Some(failure.clone());
                Some(failure)
            } else { None })
        }).collect::<futures_util::stream::FuturesUnordered<_>>();
        use futures_util::StreamExt;
        let mut failures = Vec::new();
        while let Some(result) = recovering.next().await {
            match result {
                Ok(Some(failure)) => failures.push(failure),
                Ok(None) => (),
                Err(error) => failures.push(error.to_string()),
            }
        }
        Ok(failures)
    }
    /// Reconcile the exact published checkpoint, including a reservation whose
    /// native preparation refused. Missing handles alone never prove absence.
    pub(crate) async fn recover_secode_auxiliary(
        &self,
        service: &mut Service,
        auxiliary: Auxiliary,
        deadline: &Deadline,
    ) -> Result<()> {
        let checkpoint = service.journal.auxiliary(auxiliary).clone();
        let Some(checkpoint) = checkpoint else {
            return Ok(());
        };
        let native = self.0.native().clone();
        let source = match &checkpoint.checkpoint {
            CheckpointKind::Exit { source, .. } => recovery_source(source),
            _ => custody::source(&checkpoint)?,
        };
        let generation = self.0.epoch().generation;
        let outcome = self
            .0
            .run_blocking(deadline, move || {
                let plan = native
                    .plan_recovery(source)
                    .map_err(|e| error("SE Code native recovery plan", e))?;
                native
                    .recover(plan, generation)
                    .map_err(|e| error("SE Code native recovery", e))
            })
            .await?;
        match outcome {
            RecoveryOutcome::Recovered { process, record } => {
                *service.owner_mut(auxiliary) = Some(Arc::new(process));
                if matches!(checkpoint.checkpoint, CheckpointKind::Exit { .. }) {
                    return Err(error(
                        "SE Code service recovery",
                        "a terminal checkpoint has a live native scope; retain custody for explicit reconciliation",
                    ));
                }
                service.checkpoint(auxiliary, CheckpointKind::Process(*record))?;
                service.persist(self.0, deadline).await?;
            }
            RecoveryOutcome::PendingScope {
                process,
                checkpoint,
            } => {
                *service.owner_mut(auxiliary) = Some(Arc::new(process));
                service.checkpoint(auxiliary, CheckpointKind::Scope(*checkpoint))?;
                service.persist(self.0, deadline).await?;
            }
            RecoveryOutcome::Exited(witness) => {
                // Recovery proves present absence, but cannot recover an
                // old parent's wait status. Keep the already witnessed
                // initializer result rather than replacing it with
                // NotOurChild and making every later launch refuse.
                if matches!(checkpoint.checkpoint, CheckpointKind::Exit { .. }) {
                    return Ok(());
                }
                let source = match checkpoint.checkpoint {
                    CheckpointKind::Reservation(v) => Box::new(CheckpointSource::Reservation(v)),
                    CheckpointKind::Scope(v) => Box::new(CheckpointSource::Scope(v)),
                    CheckpointKind::Root(v) => Box::new(CheckpointSource::Root(v)),
                    CheckpointKind::Process(v) => Box::new(CheckpointSource::Process(v)),
                    _ => {
                        return Err(error(
                            "SE Code native recovery",
                            "unsupported original checkpoint",
                        ));
                    }
                };
                service.checkpoint(
                    auxiliary,
                    CheckpointKind::Exit {
                        source,
                        witness: *witness,
                    },
                )?;
                service.persist(self.0, deadline).await?;
            }
            RecoveryOutcome::Unproved { error: failure, .. } => {
                return Err(error("SE Code native recovery unproved", failure));
            }
            RecoveryOutcome::ReleasedOwnership(_) => {
                return Err(error(
                    "SE Code native recovery",
                    "released ownership does not grant service control",
                ));
            }
        }
        Ok(())
    }
    async fn resolve_recovered_endpoint(
        &self,
        service: &mut Service,
        profile: &std::path::Path,
        deadline: &Deadline,
    ) -> Result<String> {
        if let Some(endpoint) = &service.journal.endpoint {
            return Ok(endpoint.clone());
        }
        if service.journal.initial_offered == InitialInputIntent::Recorded {
            return Err(error(
                "SE Code service recovery",
                "input was attempted without a retained endpoint; preserve pending/no-replay",
            ));
        }
        let path = profile.to_path_buf();
        let ready = self
            .0
            .run_blocking(deadline, move || prepare::ready(&path))
            .await?
            .ok_or_else(|| {
                error(
                    "SE Code service recovery",
                    "original live service has no readiness receipt",
                )
            })?;
        let pid = match service.journal.service.as_ref().map(|c| &c.checkpoint) {
            Some(CheckpointKind::Process(record)) => record.root.pid.0,
            _ => {
                return Err(error(
                    "SE Code service recovery",
                    "original service birth is not published",
                ));
            }
        };
        if ready["pid"].as_u64() != Some(u64::from(pid)) {
            return Err(error(
                "SE Code service recovery",
                "readiness PID differs from the recovered original birth",
            ));
        }
        let endpoint = ready["observed_endpoint"]
            .as_str()
            .ok_or_else(|| error("SE Code service recovery", "readiness endpoint absent"))?
            .to_owned();
        service.journal.endpoint = Some(endpoint.clone());
        service.persist(self.0, deadline).await?;
        Ok(endpoint)
    }
    async fn recover_secode_service(
        &self,
        service: &mut Service,
        deadline: &Deadline,
    ) -> Result<()> {
        if service.journal.retired && service.journal.restart.is_some() {
            return Ok(());
        }
        self.0.restore_restart_state(service, deadline).await?;
        for auxiliary in Auxiliary::ALL {
            if auxiliary == Auxiliary::Service && service.restart.is_some() {
                continue;
            }
            self.recover_secode_auxiliary(service, auxiliary, deadline)
                .await?;
            if service
                .journal
                .auxiliary(auxiliary)
                .as_ref()
                .is_some_and(|checkpoint| matches!(checkpoint.checkpoint, CheckpointKind::Scope(_)))
            {
                return Err(error(
                    "SE Code pre-exec recovery",
                    "original scope is retained; finish its cleanup before another launch",
                ));
            }
        }
        if service.restart.is_some() || service.process.is_none() {
            return Ok(());
        }
        if service
            .journal
            .capability_repair
            .as_ref()
            .is_some_and(|repair| repair.put_attempted)
        {
            return self.restore_secode_capability(service, deadline).await;
        }
        let profile = service.journal.profile.to_local()?;
        let endpoint = self
            .resolve_recovered_endpoint(service, &profile, deadline)
            .await?;
        let control = Arc::new(
            self.0
                .run_blocking(deadline, move || Control::open(&profile, &endpoint))
                .await?,
        );
        if service.journal.unprovisioned() {
            let health = control.read(&["api", "health"], deadline).await?;
            if health.is_null() {
                return Err(error(
                    "SE Code service recovery",
                    "authenticated health is empty",
                ));
            }
            // No original client input was authorized. Retain cleanup control
            // without inventing a qualified session or an input acceptance.
            service.control = Some(control);
            return Ok(());
        }
        let identity = service.journal.identity.as_ref().ok_or_else(|| {
            error(
                "SE Code service recovery",
                "original incarnation was not published",
            )
        })?;
        let binding = control
            .binding(&service.journal.vendor_session, deadline)
            .await?;
        identity.require_same(&binding.service)?;
        let checkpoint = service
            .journal
            .service
            .as_ref()
            .ok_or_else(|| error("SE Code service recovery", "native checkpoint absent"))?;
        if !matches!(checkpoint.checkpoint, CheckpointKind::Process(_)) {
            return Err(error(
                "SE Code service recovery",
                "live process publication absent",
            ));
        }
        service.control = Some(control);
        Ok(())
    }
    pub async fn restore_secode_work(
        &self,
        work: &mut impl SecodeWork,
        deadline: &Deadline,
    ) -> Result<()> {
        if self.observe_secode_service_loss(work, deadline).await? {
            return Ok(());
        }
        let slot = self
            .0
            .services()
            .get(work.project_id(), work.agent_id(), deadline)
            .await?
            .ok_or_else(|| {
                error(
                    "SE Code client recovery",
                    "original private service journal absent",
                )
            })?;
        let mut service = lock_service(&slot, deadline).await?;
        self.0.adopt_restart(&mut service, deadline).await?;
        if let Some(failure) = &service.failure {
            return Err(error("SE Code client recovery", failure));
        }
        if service.journal.session != *work.session()
            || (work.activated()
                && !matches!(&work.conversation(), se_types::Read::Present {value} if value.as_str()==service.journal.vendor_session))
        {
            return Err(error(
                "SE Code client recovery",
                "original engine/vendor session differs",
            ));
        }
        let current = service.current()?;
        let control = current.control.clone();
        let identity = service.journal.identity.clone().ok_or_else(|| {
            error(
                "SE Code client recovery",
                "original service incarnation absent",
            )
        })?;
        let record = recovered_service_record(&service)?;
        current
            .binding(&service.journal.vendor_session, deadline)
            .await?;
        verify_recovered_acceptance(&control, &current, &service, work.activated(), deadline)
            .await?;
        if !work.activated() {
            work.set_conversation(se_types::Read::Present {
                value: se_types::ProviderSessionId::new(service.journal.vendor_session.clone())?,
            });
        }
        *work.secode_mut() = Some(Prepared {
            control,
            service: identity,
            live: service.live.clone(),
            profile: service.journal.profile.clone(),
            process: self.0.native_instance(
                &record.root,
                record.argv_sha256,
                &self.0.epoch().owner.fields().boot,
            )?,
            session: service.journal.vendor_session.clone(),
            initial_input: service.journal.initial_input.clone(),
        });
        work.set_capture_source(Some(se_core::ops::process_commit::session_credential_id(
            work.session(),
            "capture-source",
        )?));
        if let Some(prepared) = work.secode().cloned() {
            *work.binding_mut() = Some(self.0.secode_harness().recover(prepared));
        }
        Ok(())
    }
}
fn recovered_service_record(service: &Service) -> Result<&se_proc::ProcessRecord> {
    let checkpoint = &service
        .journal
        .service
        .as_ref()
        .ok_or_else(|| {
            error(
                "SE Code client recovery",
                "service native checkpoint absent",
            )
        })?
        .checkpoint;
    match checkpoint {
        se_proc::CheckpointKind::Process(record) => Ok(record),
        se_proc::CheckpointKind::Exit { source, .. } if service.restart.is_some() => {
            match source.as_ref() {
                se_proc::CheckpointSource::Process(record) => Ok(record),
                _ => Err(error(
                    "SE Code client recovery",
                    "original service record is unavailable",
                )),
            }
        }
        _ => Err(error(
            "SE Code client recovery",
            "service process is not live",
        )),
    }
}
async fn verify_recovered_acceptance(
    control: &Control,
    current: &se_harness::secode_process::QualifiedControl,
    service: &Service,
    activated: bool,
    deadline: &Deadline,
) -> Result<()> {
    let accepted = control
        .acceptance(
            &current.service,
            &service.journal.vendor_session,
            &service.journal.initial_input,
            deadline,
        )
        .await?;
    match accepted.data {
        Some(data) => data.require_initial_hash(
            &service.journal.vendor_session,
            &service.journal.initial_input,
            service.journal.initial_sha256,
        ),
        None if activated => Err(error(
            "SE Code client recovery",
            "the activated original input is absent; preserve pending/no-replay",
        )),
        None => Ok(()),
    }
}
pub(crate) fn recovery_source(source: &CheckpointSource) -> se_proc::RecoverySource {
    match source {
        CheckpointSource::Reservation(v) => {
            se_proc::RecoverySource::Reservation(Box::new(v.clone()))
        }
        CheckpointSource::Scope(v) => se_proc::RecoverySource::Prepared(Box::new(v.clone())),
        CheckpointSource::Root(v) => se_proc::RecoverySource::RootPrepared(Box::new(v.clone())),
        CheckpointSource::Process(v) => se_proc::RecoverySource::Record(Box::new(v.clone())),
    }
}
pub(crate) fn inventory<H: HostPort>(
    home: &std::path::Path,
    deadline: &Deadline,
) -> Result<Vec<(PathBuf, Journal, [u8; 32])>> {
    let result = journals::<H>(home, deadline, Artifacts::Retain)?;
    inventory_slots(home, &result)?;
    Ok(result)
}

/// How the journal inventory treats native unpublished siblings.
#[derive(Clone, Copy)]
pub(crate) enum Artifacts {
    /// Open and read each one, as recovery must before it proceeds.
    Retain,
    /// Pass over each by name and type, including the directories a macOS
    /// replacement stages. A launch is journaled before any process exists,
    /// so no sibling holds custody the published journal lacks, and a live
    /// writer's staging is never opened under its lock.
    Skip,
}

/// Every published journal under `home`, each fully validated.
pub(crate) fn journals<H: HostPort>(
    home: &std::path::Path,
    deadline: &Deadline,
    artifacts: Artifacts,
) -> Result<Vec<(PathBuf, Journal, [u8; 32])>> {
    let root = home.join("secode");
    match std::fs::symlink_metadata(&root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(cause) => return Err(error("SE Code custody inventory", cause)),
        Ok(_) => (),
    }
    let files = se_proc::NativeStateFiles::open(&root)
        .map_err(|e| error("SE Code custody inventory", e))?;
    // Names come from the held, verified directory, never a second lookup of
    // its pathname, so an empty listing is that directory's own.
    let names = files
        .list_names(&root)
        .map_err(|e| error("SE Code custody inventory", e))?;
    let mut result = Vec::new();
    for path in names {
        let name = path.file_name().unwrap_or_default();
        let artifact = match artifacts {
            Artifacts::Retain => port::retain_recovery_artifact(&path)?,
            // The entry's own type: a link is never followed or skipped.
            Artifacts::Skip => match std::fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    metadata.is_file() && se_proc::NativeStateFiles::is_recovery_artifact(name)
                        || metadata.is_dir()
                            && se_proc::NativeStateFiles::is_directory_artifact(name)
                }
                // A writer's own sibling may be gone once it finishes.
                Err(cause)
                    if cause.kind() == std::io::ErrorKind::NotFound
                        && (se_proc::NativeStateFiles::is_recovery_artifact(name)
                            || se_proc::NativeStateFiles::is_directory_artifact(name)) =>
                {
                    true
                }
                Err(cause) => return Err(error("SE Code custody inventory", cause)),
            },
        };
        if artifact {
            // Only the published journal can authorize native recovery.
            continue;
        }
        if path.extension().is_none_or(|extension| extension != "json") {
            return Err(error(
                "SE Code custody inventory",
                "unrecognized retained entry; preserve it for owner reconciliation",
            ));
        }
        let (journal, digest) = Journal::read_with_digest::<H>(&path, deadline)?
            .ok_or_else(|| error("SE Code custody inventory", "listed journal disappeared"))?;
        if Journal::path(home, &journal.project, &journal.agent) != path
            || Journal::profile(home, &journal.project, &journal.agent)
                != journal.profile.to_local()?
        {
            return Err(error(
                "SE Code custody inventory",
                "journal coordinates differ from the protected service path",
            ));
        }
        result.push((path, journal, digest));
    }
    Ok(result)
}
fn inventory_slots(
    home: &std::path::Path,
    journals: &[(PathBuf, Journal, [u8; 32])],
) -> Result<()> {
    let root = home.join("secode-profiles");
    match std::fs::symlink_metadata(&root) {
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(cause) => return Err(error("SE Code private service slots", cause)),
        Ok(_) => (),
    }
    let _files = se_proc::NativeStateFiles::open(&root)
        .map_err(|e| error("SE Code private service slots", e))?;
    for (count, entry) in std::fs::read_dir(&root)
        .map_err(|e| error("SE Code private service slots", e))?
        .enumerate()
    {
        if count >= 4096 {
            return Err(error(
                "SE Code private service slots",
                "slot inventory exceeds 4096 entries; completeness is unproved",
            ));
        }
        let path = entry
            .map_err(|e| error("SE Code private service slots", e))?
            .path();
        if !journals.iter().any(|(_, journal, _)| {
            Journal::profile(home, &journal.project, &journal.agent).parent()
                == Some(path.as_path())
        }) {
            return Err(error(
                "SE Code private service slots",
                "a retained slot has no published custody journal; preserve it for owner reconciliation",
            ));
        }
        se_proc::NativeStateFiles::open(&path)
            .map_err(|e| error("SE Code private service slot", e))?;
    }
    Ok(())
}
