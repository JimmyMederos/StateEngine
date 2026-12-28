//! Private profile bootstrap and authenticated service readiness. Effects stay
//! under the accepted client reservation and their original journal identities.
use super::*;
use se_harness::grapt_process::{
    Acceptance, Control, ImagePair, Images, ServiceIdentity, initial_input, vendor_session,
};
use se_proc::{CheckpointKind, ProcessRuntime, StopObservation};
use sha2::{Digest, Sha256};

struct SelectedImageInfo {
    resume_supported: bool,
    server_sha256: se_types::Sha256,
}

impl<H: HostPort> Coordinator<'_, H> {
    pub(crate) async fn grapt_server_invocation(
        &self,
        images: &Arc<std::sync::Mutex<Images>>,
        context: &'static str,
        deadline: &Deadline,
    ) -> Result<se_proc::NativeExecutableInvocation> {
        let selected = images.clone();
        self.host
            .run_blocking(deadline, move || {
                selected
                    .lock()
                    .map_err(|_| error(context, "poisoned custody"))?
                    .server_invocation()
            })
            .await
    }
    pub async fn prepare_grapt(
        &self,
        admission: &se_store::Admission,
        model: &mut Option<String>,
        request: &se_harness::HarnessRequest,
        images: &ImagePair,
        deadline: &Deadline,
    ) -> Result<Prepared> {
        let slot = self
            .launch_shutdown
            .readiness(self.acquire_grapt_slot(request, deadline))
            .await?;
        let mut service = self
            .launch_shutdown
            .readiness(lock_service(&slot, deadline))
            .await?;
        if let Some(failure) = &service.failure
            && !service.journal.retired
        {
            return Err(error("Grapt retained service", failure));
        }
        if service.journal.session != request.identity.session {
            self.replace_grapt_session(&mut service, admission, request, deadline)
                .await?;
        }
        service.persist(self.host, deadline).await?;
        let profile = service.journal.profile.to_local()?;
        let resume_supported = images.resume_supported();
        let images = images.pins().clone();
        let checked_images = images.clone();
        let image_info = self
            .host
            .run_blocking(deadline, move || {
                let mut images = checked_images
                    .lock()
                    .map_err(|_| error("Grapt executable custody", "poisoned selected images"))?;
                images.validate()?;
                Ok(SelectedImageInfo {
                    resume_supported,
                    server_sha256: images.server_sha256(),
                })
            })
            .await?;
        self.launch_shutdown.require_startup()?;
        self.ensure_grapt_bootstrap(&mut service, request, &profile, &images, deadline)
            .await?;
        self.configure_grapt(&mut service, request, &images, deadline)
            .await?;
        self.launch_shutdown.require_startup()?;
        let service_record = self
            .ensure_grapt_service_process(
                &mut service,
                request,
                &profile,
                &images,
                &image_info,
                deadline,
            )
            .await?;
        let control = self
            .connect_grapt_control(&mut service, &profile, &service_record, deadline)
            .await?;
        let registration = self
            .launch_shutdown
            .readiness(self.grapt_readiness(&service, images, deadline))
            .await?;
        self.remember_grapt_registration(&mut service, &registration, deadline)
            .await?;
        // The input lookup is authenticated and carries the service's full
        // incarnation even before the original input has been offered.
        *model = Some(
            self.provision_grapt(&mut service, request, &registration, deadline)
                .await?,
        );
        let identity = self
            .confirm_grapt_identity(&mut service, &control, &registration, deadline)
            .await?;
        let prepared = Prepared {
            control,
            service: identity,
            live: service.live.clone(),
            profile: service.journal.profile.clone(),
            process: self.host.native_instance(
                &service_record.root,
                service_record.argv_sha256,
                &self.epoch.owner.fields().boot,
            )?,
            session: service.journal.vendor_session.clone(),
            initial_input: service.journal.initial_input.clone(),
        };
        Ok(prepared)
    }
    async fn acquire_grapt_slot(
        &self,
        request: &se_harness::HarnessRequest,
        deadline: &Deadline,
    ) -> Result<Arc<tokio::sync::Mutex<Service>>> {
        let key = (
            request.identity.project.clone(),
            request.identity.agent.clone(),
        );
        let mut services = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline.at()),
            self.services.0.lock(),
        )
        .await
        .map_err(|_| {
            error(
                "Grapt service custody",
                "another retained preparation is busy",
            )
        })?;
        if let Some(slot) = services.get(&key) {
            return Ok(slot.clone());
        }
        if services
            .values()
            .filter(|slot| {
                slot.try_lock().map_or(true, |service| {
                    service.auxiliaries.iter().any(|slot| slot.owner.is_some())
                        || service.failure.is_some()
                })
            })
            .count()
            >= self.maximum_sessions as usize
        {
            return Err(error(
                "Grapt service budget",
                "stop a retained private service before creating another",
            ));
        }
        let path = Journal::path(self.home, &key.0, &key.1);
        let profile = Journal::profile(self.home, &key.0, &key.1);
        let read_path = path.clone();
        let custody_deadline = deadline.clone();
        if self
            .host
            .run_blocking(deadline, move || {
                Journal::read::<H>(&read_path, &custody_deadline)
            })
            .await?
            .is_some()
        {
            return Err(error(
                "Grapt service recovery",
                "the original private journal must be reconciled at runtime startup before another service can be created",
            ));
        }
        let slot = Arc::new(tokio::sync::Mutex::new(new_grapt_service(
            request, path, profile,
        )?));
        services.insert(key, slot.clone());
        Ok(slot)
    }
    async fn ensure_grapt_bootstrap(
        &self,
        service: &mut Service,
        request: &se_harness::HarnessRequest,
        profile: &std::path::Path,
        images: &Arc<std::sync::Mutex<Images>>,
        deadline: &Deadline,
    ) -> Result<()> {
        if service.journal.bootstrap.is_none() {
            let server = self
                .grapt_server_invocation(images, "Grapt bootstrap image", deadline)
                .await?;
            let mut arguments = vec![
                "init-profile".into(),
                "--service".into(),
                profile.as_os_str().to_owned(),
            ];
            if let Some(seed) = &self.configuration.providers.grapt.seed_profile {
                arguments.extend(["--from".into(), seed.into()]);
            }
            self.start_grapt_auxiliary(
                service,
                AuxiliaryLaunch {
                    auxiliary: Auxiliary::Bootstrap,
                    executable: server,
                    arguments,
                    cwd: request.cwd.to_local()?,
                    policy: request.policy.clone(),
                    withhold_ssh_agent: request.withholds_ssh_agent(),
                    input: None,
                },
                deadline,
            )
            .await?;
        }
        if !matches!(
            service.journal.bootstrap.as_ref().map(|v| &v.checkpoint),
            Some(CheckpointKind::Exit { .. })
        ) {
            self.wait_grapt_bootstrap_exit(service, deadline).await?;
        }
        if !matches!(
            service.journal.bootstrap.as_ref().map(|c| &c.checkpoint),
            Some(CheckpointKind::Exit { witness, .. }) if root_exited_zero(&witness.root)
        ) {
            return Err(error(
                "Grapt profile bootstrap",
                "the original initializer has no successful native exit; preserve its bounded diagnostics and private profile",
            ));
        }
        Ok(())
    }
    async fn wait_grapt_bootstrap_exit(
        &self,
        service: &mut Service,
        deadline: &Deadline,
    ) -> Result<()> {
        loop {
            self.launch_shutdown.require_startup()?;
            let owner = service
                .owner(Auxiliary::Bootstrap)
                .clone()
                .ok_or_else(|| error("Grapt bootstrap", "native initializer reference absent"))?;
            let observed = self
                .run_native(deadline, move |native| {
                    native
                        .witness_exit(&owner)
                        .map_err(|e| error("Grapt bootstrap exit", e))
                })
                .await?;
            if let StopObservation::Complete(witness) = observed {
                let success = root_exited_zero(&witness.root);
                self.retire_grapt_auxiliary(service, Auxiliary::Bootstrap, &witness, deadline)
                    .await?;
                if !success {
                    return Err(error(
                        "Grapt profile bootstrap",
                        format!(
                            "initializer did not exit successfully; bounded private diagnostic: {}; no retry was made",
                            service
                                .output(Auxiliary::Bootstrap)
                                .as_ref()
                                .map(|output| output.path().display().to_string())
                                .unwrap_or_else(|| "unavailable after runtime recovery".into())
                        ),
                    ));
                }
                return Ok(());
            }
            // A native exit nudge can precede the final scope/wait-status
            // observation. Recheck within the original deadline even when
            // there is no second notification for the completed child.
            self.launch_shutdown
                .readiness(native::sleep_poll_interval(deadline))
                .await?;
        }
    }
    async fn ensure_grapt_service_process(
        &self,
        service: &mut Service,
        request: &se_harness::HarnessRequest,
        profile: &std::path::Path,
        images: &Arc<std::sync::Mutex<Images>>,
        image_info: &SelectedImageInfo,
        deadline: &Deadline,
    ) -> Result<se_proc::ProcessRecord> {
        if service.journal.service.is_some()
            && service.journal.server_sha256 != Some(image_info.server_sha256)
        {
            return Err(error(
                "Grapt private service image",
                "the retained service differs from the qualified server",
            ));
        }
        if service.journal.service.is_none() {
            service.register_image(image_info.server_sha256, image_info.resume_supported);
            service.persist(self.host, deadline).await?;
            let arguments = vec![
                "serve-service".into(),
                "--service".into(),
                profile.as_os_str().to_owned(),
                "--port".into(),
                "0".into(),
                "--external-host".into(),
            ];
            let server = self
                .grapt_server_invocation(images, "Grapt service image", deadline)
                .await?;
            self.start_grapt_auxiliary(
                service,
                AuxiliaryLaunch {
                    auxiliary: Auxiliary::Service,
                    executable: server,
                    arguments,
                    cwd: request.cwd.to_local()?,
                    policy: request.policy.clone(),
                    withhold_ssh_agent: request.withholds_ssh_agent(),
                    input: None,
                },
                deadline,
            )
            .await?;
        }
        match service.journal.service.as_ref().map(|v| &v.checkpoint) {
            Some(CheckpointKind::Process(record)) => Ok(record.clone()),
            _ => Err(error(
                "Grapt private service",
                "original process is not ready; reconcile its native checkpoint",
            )),
        }
    }
    async fn connect_grapt_control(
        &self,
        service: &mut Service,
        profile: &std::path::Path,
        service_record: &se_proc::ProcessRecord,
        deadline: &Deadline,
    ) -> Result<Arc<Control>> {
        if let Some(control) = &service.control {
            return Ok(control.clone());
        }
        let control = loop {
            self.launch_shutdown.require_startup()?;
            let path = profile.to_path_buf();
            let ready = self
                .host
                .run_blocking(deadline, move || ready(&path))
                .await?;
            let owner = service
                .process()
                .cloned()
                .ok_or_else(|| error("Grapt service readiness", "owned process absent"))?;
            let observed = self
                .run_native(deadline, move |native| {
                    native
                        .observe(&owner)
                        .map_err(|e| error("Grapt service readiness", e))
                })
                .await?;
            if !matches!(observed.root, se_proc::ProcessObservation::Live(_)) {
                return Err(error(
                    "Grapt service readiness",
                    "the original service exited before authenticated readiness",
                ));
            }
            if let Some(ready) = ready {
                if ready["pid"].as_u64() != Some(u64::from(service_record.root.pid.0)) {
                    return Err(error(
                        "Grapt ready receipt",
                        "receipt PID differs from retained service birth",
                    ));
                }
                let endpoint = ready["observed_endpoint"]
                    .as_str()
                    .ok_or_else(|| error("Grapt ready receipt", "endpoint absent"))?
                    .to_owned();
                let path = profile.to_path_buf();
                let origin = endpoint.clone();
                let control = Arc::new(
                    self.host
                        .run_blocking(deadline, move || Control::open(&path, &origin))
                        .await?,
                );
                let health = self
                    .launch_shutdown
                    .readiness(control.read(&["api", "health"], deadline))
                    .await?;
                if health.is_null() {
                    return Err(error("Grapt authenticated health", "empty health response"));
                }
                service.journal.endpoint = Some(endpoint);
                service.persist(self.host, deadline).await?;
                break control;
            }
            self.launch_shutdown
                .readiness(native::sleep_poll_interval(deadline))
                .await?;
        };
        service.control = Some(control.clone());
        Ok(control)
    }
    async fn confirm_grapt_identity(
        &self,
        service: &mut Service,
        control: &Control,
        registration: &readiness::Registration,
        deadline: &Deadline,
    ) -> Result<ServiceIdentity> {
        let receipt = control
            .read(
                &[
                    "api",
                    "session",
                    &service.journal.vendor_session,
                    "input",
                    &service.journal.initial_input,
                ],
                deadline,
            )
            .await?;
        let receipt: Acceptance = serde_json::from_value(receipt)
            .map_err(|e| error("Grapt original input readback", e))?;
        let identity = receipt.service;
        identity.validate()?;
        registration.require_same(&identity)?;
        record_grapt_identity(service, identity.clone())?;
        service.persist(self.host, deadline).await?;
        Ok(identity)
    }
}
pub(crate) fn record_grapt_identity(
    service: &mut Service,
    identity: ServiceIdentity,
) -> Result<()> {
    if let Some(original) = &service.journal.identity {
        original.require_same(&identity)?;
    }
    service.journal.identity = Some(identity);
    Ok(())
}
fn root_exited_zero(root: &se_proc::RootWitness) -> bool {
    matches!(
        root,
        se_proc::RootWitness::Identified {
            status: se_proc::ExitStatus::Code(0),
            ..
        }
    )
}
fn new_grapt_service(
    request: &se_harness::HarnessRequest,
    path: PathBuf,
    profile: PathBuf,
) -> Result<Service> {
    let session = vendor_session(request)?;
    let initial = initial_input(request);
    let journal = Journal {
        version: 1,
        retired: false,
        lost: false,
        stop_failure: None,
        project: request.identity.project.clone(),
        agent: request.identity.agent.clone(),
        profile: NativePath::from_local(profile)?,
        session: request.identity.session.clone(),
        vendor_session: session,
        initial_input: initial,
        initial_sha256: se_types::Sha256::from_bytes(
            Sha256::digest(request.initial_input.as_str().as_bytes()).into(),
        ),
        initial_offered: InitialInputIntent::Unrecorded,
        session_create_attempted: false,
        policy_sha256: None,
        previous_policy_sha256: None,
        client_closed: None,
        resume_release: None,
        input_free_resume: ResumeSupport::Unavailable,
        notice: None,
        restart: None,
        bootstrap: None,
        service: None,
        retirement: None,
        registration: None,
        server_sha256: None,
        endpoint: None,
        identity: None,
        capability_repair: None,
    };
    Ok(Service::new(journal, path))
}
pub fn ready(profile: &std::path::Path) -> Result<Option<serde_json::Value>> {
    let _files = se_proc::NativeProfileFiles::open(profile)
        .map_err(|e| error("Grapt profile custody", e))?;
    // The vendor's public receipt is not a secret file. Its owner-only parent
    // and native read pin protect its identity without requiring private mode.
    let path = profile.join("serve-ready.json");
    let Some(mut file) =
        se_proc::NativeSourcePin::open(&path).map_err(|e| error("Grapt ready read", e))?
    else {
        return Ok(None);
    };
    let bytes = file
        .read_at(0, 65537)
        .map_err(|e| error("Grapt ready read", e))?;
    if bytes.bytes.len() > 65536 || !bytes.end_of_file {
        return Err(error("Grapt ready read", "receipt exceeds 64 KiB"));
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes.bytes).map_err(|e| error("Grapt ready read", e))?;
    file.validate_path(&path)
        .map_err(|e| error("Grapt ready readback", e))?;
    if !se_types::Provider::Grapt.owns_schema(value["schema"].as_str(), "product.ready.v2")
        || value["operation"] != "serve"
    {
        return Err(error(
            "Grapt ready receipt",
            "unsupported schema or operation",
        ));
    }
    Ok(Some(value))
}
