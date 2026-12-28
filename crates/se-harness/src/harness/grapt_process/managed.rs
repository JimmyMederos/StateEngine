//! Provider planning and stream attachment only. The launch coordinator owns
//! profile bootstrap, the service process, durable intent and native effects.
use super::*;
use crate::Deadline;
use crate::harness::binding::{AdapterBinding, Observation, Signal, StopPolicy};
use crate::{CallContext, Harness, HarnessBinding, HarnessRequest, HostFuture, ProviderIoPlatform};
use se_types::{NativePath, Read, Result};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
};

/// One qualified service for every lifecycle consumer. Original capture and
/// input coordinates remain immutable in Managed and in their journals.
#[derive(Clone)]
pub struct QualifiedControl {
    pub control: Arc<Control>,
    pub service: ServiceIdentity,
    repaired: Option<NoticeBinding>,
}
impl QualifiedControl {
    pub async fn require_idle(&self, session: &str, deadline: &Deadline) -> Result<()> {
        self.binding(session, deadline).await?;
        self.control.require_idle(deadline).await?;
        self.binding(session, deadline).await?;
        Ok(())
    }

    pub async fn require_session_idle(&self, session: &str, deadline: &Deadline) -> Result<()> {
        if session.is_empty() {
            return Err(binding_error("Grapt conversation id is absent"));
        }
        let before = self.binding(session, deadline).await?;
        before.require_bound()?;
        self.control.require_idle(deadline).await?;
        self.control
            .require_no_pending_permissions(session, deadline)
            .await?;
        let after = self.binding(session, deadline).await?;
        NoticeBinding::verify_idle_pair(session, &before, &after)
    }

    pub async fn binding(&self, session: &str, deadline: &Deadline) -> Result<NoticeBinding> {
        let current = self.control.binding(session, deadline).await?;
        self.service.require_same(&current.service)?;
        if let Some(repaired) = &self.repaired
            && (repaired.session_id != current.session_id
                || repaired.target_id != current.target_id
                || repaired.binding != current.binding)
        {
            return Err(binding_error("target changed after credential repair"));
        }
        Ok(current)
    }
}

#[derive(Clone, Default)]
pub struct LiveBinding(Arc<RwLock<BindingState>>);
#[derive(Default)]
enum BindingState {
    #[default]
    Original,
    Repaired(Box<QualifiedControl>),
    Unavailable,
}
impl LiveBinding {
    pub fn resolve(
        &self,
        control: Arc<Control>,
        service: ServiceIdentity,
    ) -> Result<QualifiedControl> {
        let state = self
            .0
            .read()
            .map_err(|_| binding_error("poisoned custody"))?;
        match &*state {
            BindingState::Repaired(current) => Ok(current.as_ref().clone()),
            BindingState::Original => Ok(QualifiedControl {
                control,
                service,
                repaired: None,
            }),
            BindingState::Unavailable => Err(binding_error(
                "unqualified binding; retain input pending reconciliation",
            )),
        }
    }
    pub fn publish(&self, control: Arc<Control>, repair: &CapabilityRepair) -> Result<()> {
        let binding = repair
            .owned_binding()
            .ok_or_else(|| binding_error("confirmed repair is absent"))?;
        self.replace(BindingState::Repaired(Box::new(QualifiedControl {
            control,
            service: binding.service.clone(),
            repaired: Some(binding.clone()),
        })))
    }
    pub fn publish_restart(&self, control: Arc<Control>, binding: NoticeBinding) -> Result<()> {
        binding.require_bound()?;
        self.replace(BindingState::Repaired(Box::new(QualifiedControl {
            control,
            service: binding.service.clone(),
            repaired: Some(binding),
        })))
    }
    pub fn invalidate(&self) -> Result<()> {
        self.replace(BindingState::Unavailable)
    }
    fn replace(&self, current: BindingState) -> Result<()> {
        *self
            .0
            .write()
            .map_err(|_| binding_error("poisoned custody"))? = current;
        Ok(())
    }
}

fn binding_error(reason: &str) -> se_types::SeError {
    unreadable("Grapt current binding", reason)
}

#[derive(Clone)]
pub struct Managed {
    pub control: Arc<Control>,
    pub service: ServiceIdentity,
    pub live: LiveBinding,
    pub profile: NativePath,
    pub process: se_types::ProcessInstance,
    pub session: String,
    pub initial_input: String,
}
impl Managed {
    pub fn current(&self) -> Result<QualifiedControl> {
        self.live
            .resolve(self.control.clone(), self.service.clone())
    }
}
#[derive(Clone)]
pub struct ImagePair {
    pins: Arc<Mutex<Images>>,
    provider: crate::ProviderVersion,
    resume_supported: bool,
}
impl ImagePair {
    pub fn pins(&self) -> &Arc<Mutex<Images>> {
        &self.pins
    }
    pub fn executable(&self) -> &NativePath {
        &self.provider.executable
    }
    pub fn resume_supported(&self) -> bool {
        self.resume_supported
    }
}

pub struct GraptHarness {
    io: Arc<dyn ProviderIoPlatform>,
    home: PathBuf,
    maximum: usize,
    images: Mutex<BTreeMap<PathBuf, ImagePair>>,
    prepared: Mutex<BTreeMap<se_types::SessionId, (Managed, crate::ProviderVersion)>>,
}
pub struct Binding {
    pub managed: Managed,
    pub completion: stream::Completion,
    pub diagnostics: Mutex<stream::Diagnostics>,
    pub(super) io: Arc<dyn ProviderIoPlatform>,
    pub(super) transport: crate::ProviderTransport,
    pub(super) drains: tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}
impl GraptHarness {
    pub fn new(io: Arc<dyn ProviderIoPlatform>, home: PathBuf, maximum: u32) -> Self {
        Self {
            io,
            home,
            maximum: maximum as usize,
            images: Mutex::default(),
            prepared: Mutex::default(),
        }
    }
    fn images(&self, path: &std::path::Path) -> Result<ImagePair> {
        self.images
            .lock()
            .map_err(|_| unreadable("Grapt executable custody", "poisoned image registry"))?
            .get(path)
            .cloned()
            .ok_or_else(|| incompatible("selected CLI has no completed capability probe"))
    }
    pub async fn probe_images(
        &self,
        request: crate::ProbeRequest,
        cx: CallContext,
    ) -> Result<ImagePair> {
        let deadline = crate::Deadline::idle()?.stage(cx.timeout)?;
        let command = request.command;
        let resolved = command.clone();
        let previous = self
            .images
            .lock()
            .map_err(|_| unreadable("Grapt image probe", "poisoned image registry"))?
            .get(&command)
            .cloned();
        let images = tokio::task::spawn_blocking(move || {
            if let Some(previous) = previous {
                let pins = previous.pins;
                let reusable = pins
                    .lock()
                    .map_err(|_| unreadable("Grapt image probe", "poisoned image custody"))?
                    .reusable(&resolved)?;
                if reusable {
                    return Ok(pins);
                }
            }
            Images::open(&resolved).map(|images| Arc::new(Mutex::new(images)))
        })
        .await
        .map_err(|e| unreadable("Grapt image probe", e))??;
        let selected = images.clone();
        let server = tokio::task::spawn_blocking(move || {
            selected
                .lock()
                .map_err(|_| unreadable("Grapt image probe", "poisoned image custody"))?
                .server_invocation()
        })
        .await
        .map_err(|e| unreadable("Grapt image probe", e))??;
        let capabilities = probe::capabilities(server, &deadline).await?;
        let resume_supported = probe::supports_resume(&capabilities);
        let selected = images.clone();
        let cli = tokio::task::spawn_blocking(move || {
            selected
                .lock()
                .map_err(|_| unreadable("Grapt image probe", "poisoned image custody"))?
                .cli_invocation()
        })
        .await
        .map_err(|e| unreadable("Grapt image probe", e))??;
        let executable = cli.original_path().to_owned();
        let version = probe::version(cli, &deadline).await?;
        let pins = tokio::task::spawn_blocking(move || {
            images
                .lock()
                .map_err(|_| binding_error("poisoned image custody"))?
                .validate()?;
            Ok::<_, se_types::SeError>(images)
        })
        .await
        .map_err(|e| unreadable("Grapt image readback", e))??;
        let images = ImagePair {
            pins,
            provider: provider_version(executable, version)?,
            resume_supported,
        };
        let mut registry = self
            .images
            .lock()
            .map_err(|_| unreadable("Grapt image probe", "poisoned image registry"))?;
        if registry.len() >= self.maximum && !registry.contains_key(&command) {
            return Err(unreadable(
                "Grapt image probe",
                "finite image registry is full",
            ));
        }
        registry.insert(command, images.clone());
        Ok(images)
    }

    pub fn launch_invocation(
        &self,
        request: &HarnessRequest,
        images: &ImagePair,
    ) -> Result<crate::ProviderInvocation> {
        Ok(crate::ProviderInvocation {
            executable: images.executable().clone(),
            arguments: vec![
                "run".into(),
                "--service".into(),
                self.profile(request).into_os_string(),
                "--session".into(),
                session(request)?.into(),
                "--stdin".into(),
                "--jsonl".into(),
                "--resident".into(),
                "--input-id".into(),
                input(request).into(),
            ],
            environment: se_proc::Environment {
                entries: super::provider_environment(),
            },
        })
    }

    pub fn register(
        &self,
        session: &se_types::SessionId,
        prepared: Managed,
        images: &ImagePair,
    ) -> Result<()> {
        let mut values = self
            .prepared
            .lock()
            .map_err(|_| unreadable("Grapt preparation", "poisoned binding registry"))?;
        if values.contains_key(session) || values.len() >= self.maximum {
            return Err(unreadable(
                "Grapt preparation",
                "original preparation or finite capacity is already retained",
            ));
        }
        values.insert(session.clone(), (prepared, images.provider.clone()));
        Ok(())
    }
    pub fn retire(&self, session: &se_types::SessionId) -> Result<()> {
        self.prepared
            .lock()
            .map_err(|_| unreadable("Grapt preparation", "poisoned binding registry"))?
            .remove(session);
        Ok(())
    }
    pub fn recover(&self, managed: Managed) -> HarnessBinding {
        HarnessBinding::new(Arc::new(Binding {
            managed,
            completion: stream::Completion::default(),
            diagnostics: Mutex::new(stream::Diagnostics {
                recovered: true,
                ..Default::default()
            }),
            io: self.io.clone(),
            transport: crate::ProviderTransport::console(),
            drains: tokio::sync::Mutex::default(),
        }))
    }
    pub fn profile(&self, request: &HarnessRequest) -> PathBuf {
        super::private_profile(
            &self.home,
            &request.identity.project,
            &request.identity.agent,
        )
    }
}
fn provider_version(executable: PathBuf, version: String) -> Result<crate::ProviderVersion> {
    Ok(crate::ProviderVersion {
        kind: crate::HarnessKind::Grapt,
        executable: NativePath::from_local(executable)?,
        version,
        protocol: "resident-jsonl+authenticated-control-v1".into(),
    })
}

pub fn session(request: &HarnessRequest) -> Result<String> {
    match &request.resume {
        Read::Present { value } => Ok(value.to_string()),
        Read::Absent { .. } => {
            let bytes = request.identity.session.canonical_bytes()?.ok_or_else(|| {
                unreadable(
                    "Grapt session reservation",
                    "a fresh launch requires its canonical UUID identity",
                )
            })?;
            Ok(format!("ses_{}", se_types::hex_lower(&bytes)))
        }
        Read::Unknown { what } => Err(unreadable("Grapt saved session", what)),
        Read::Unreadable { reason, .. } => Err(unreadable("Grapt saved session", reason)),
    }
}
pub fn input(request: &HarnessRequest) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(request.key.as_str().as_bytes());
    format!("msg_{}", se_types::hex_lower(&digest[..16]))
}
pub fn bound(binding: &HarnessBinding) -> Result<&Arc<Binding>> {
    binding
        .get::<crate::grapt_process::Binding>()
        .ok_or_else(|| unreadable("Grapt binding", "retained external-service binding absent"))
}
impl Harness for GraptHarness {
    fn recover<'a>(
        &'a self,
        request: crate::HarnessRecovery<'a>,
        _cx: CallContext,
    ) -> HostFuture<'a, HarnessBinding> {
        Box::pin(async move {
            let binding = request.retained.ok_or_else(|| {
                unreadable("Grapt provider recovery", "original binding absent")
                    .with_recovery_reason(se_types::RecoveryPendingReason::ProviderGone)
            })?;
            Ok(GraptHarness::recover(self, bound(binding)?.managed.clone()))
        })
    }
    fn transcript_path(&self, _binding: &HarnessBinding) -> Result<Option<std::path::PathBuf>> {
        Ok(None)
    }
    fn kind(&self) -> crate::HarnessKind {
        crate::HarnessKind::Grapt
    }
    fn probe<'a>(
        &'a self,
        request: crate::ProbeRequest,
        cx: CallContext,
    ) -> HostFuture<'a, crate::ProviderVersion> {
        Box::pin(async move {
            let command = request.command.clone();
            let images = self.probe_images(request, cx).await?;
            let mut provider = images.provider;
            provider.executable = NativePath::from_local(command)?;
            Ok(provider)
        })
    }
    fn configuration<'a>(
        &'a self,
        request: &'a HarnessRequest,
        _: crate::CallContext,
    ) -> crate::HostFuture<'a, crate::ConfigPlan> {
        Box::pin(async move {
            if request.mode != se_proc::LaunchMode::HeadlessConsole {
                return Err(incompatible(
                    "managed Grapt requires a headless native console cancellation path",
                ));
            }
            if request.initial_input.as_str().len() > 262144 {
                return Err(incompatible("initial UTF-8 input exceeds 256 KiB"));
            }
            session(request)?;
            Ok(crate::ConfigPlan {
                edits: Vec::new(),
                ephemeral_files: Vec::new(),
            })
        })
    }
    fn invocation<'a>(
        &'a self,
        request: &'a HarnessRequest,
        _: CallContext,
    ) -> HostFuture<'a, crate::ProviderInvocation> {
        Box::pin(async move {
            let images = self.images(&request.executable.to_local()?)?;
            self.launch_invocation(request, &images)
        })
    }
    fn attach<'a>(
        &'a self,
        attach: crate::HarnessAttach,
        retained: &'a mut Option<HarnessBinding>,
        cx: crate::CallContext,
    ) -> crate::HostFuture<'a, crate::LaunchOutcome> {
        Box::pin(async move {
            let (managed, provider) = self
                .prepared
                .lock()
                .map_err(|_| unreadable("Grapt attach", "poisoned preparation registry"))?
                .get(&attach.request.identity.session)
                .cloned()
                .ok_or_else(|| {
                    unreadable(
                        "Grapt attach",
                        "coordinator has not prepared the original private service",
                    )
                })?;
            if managed.session != session(&attach.request)?
                || managed.initial_input != input(&attach.request)
            {
                return Err(unreadable(
                    "Grapt attach",
                    "prepared service coordinates differ from original launch",
                ));
            }
            let binding = Arc::new(Binding {
                managed,
                completion: stream::Completion::default(),
                diagnostics: Mutex::default(),
                io: self.io.clone(),
                transport: attach.transport,
                drains: tokio::sync::Mutex::default(),
            });
            *retained = Some(HarnessBinding::new(binding.clone()));
            stream::start(&binding, cx.generation).await;
            let deadline = crate::Deadline::idle()?.stage(cx.timeout)?;
            let text = attach.request.initial_input.as_str();
            let write = binding
                .io
                .write(
                    &binding.transport,
                    text.as_bytes().to_vec(),
                    copy(&cx, &deadline)?,
                )
                .await;
            let close = binding
                .io
                .finish_input(&binding.transport, copy(&cx, &deadline)?)
                .await;
            let write_failure = initial_write_failure(write, close, text);
            await_initial_acceptance(&binding, write_failure, text, &deadline).await?;
            let notice = binding
                .managed
                .control
                .binding(&binding.managed.session, &deadline)
                .await?;
            binding.managed.service.require_same(&notice.service)?;
            notice.require_ready()?;
            Ok(crate::LaunchOutcome {
                witness: crate::BindingWitness {
                    identity: attach.request.identity,
                    conversation: se_types::ProviderSessionId::new(
                        binding.managed.session.clone(),
                    )?,
                    forked_from: None,
                    lifecycle: attach.record.lifecycle,
                    provider,
                },
                binding: retained
                    .take()
                    .ok_or_else(|| unreadable("Grapt attach", "retained transport disappeared"))?,
            })
        })
    }
    fn graceful_stop<'a>(
        &'a self,
        binding: &'a HarnessBinding,
        cx: crate::CallContext,
    ) -> crate::HostFuture<'a, crate::ProviderInterrupt> {
        Box::pin(async move {
            let binding = bound(binding)?;
            let current = binding.managed.current()?;
            let deadline = crate::Deadline::idle()?.stage(cx.timeout)?;
            current.binding(&binding.managed.session, &deadline).await?;
            current
                .control
                .request(
                    hyper::Method::POST,
                    &["api", "session", &binding.managed.session, "interrupt"],
                    Some(&serde_json::json!({})),
                    &deadline,
                )
                .await?;
            let held = current.binding(&binding.managed.session, &deadline).await?;
            if held.status == NoticeStatus::Ready {
                return Err(unreadable(
                    "Grapt stop fence",
                    "native mail remains eligible after interrupt",
                ));
            }
            Ok(crate::ProviderInterrupt { unconfirmed_cleanup: None, conversation: se_types::ProviderSessionId::new(binding.managed.session.clone())?, requested: true, vendor_event: Read::Absent { checked: "authenticated hold is separate from native client cancellation and execution settlement".into() } })
        })
    }
    fn close_binding<'a>(
        &'a self,
        binding: &'a HarnessBinding,
        cx: crate::CallContext,
    ) -> crate::HostFuture<'a, ()> {
        Box::pin(async move { stream::close(bound(binding)?, &cx).await })
    }
}
fn initial_write_failure(
    write: Result<crate::StreamWrite>,
    close: Result<()>,
    text: &str,
) -> Option<se_types::SeError> {
    // A write failure, including a partial write, has no replay path.
    // Original keyed readback is the only acceptance authority.
    let write_failure =
        match write {
            Ok(written)
                if written.completed_bytes as usize == text.len() && written.failure.is_none() =>
            {
                None
            }
            Ok(written) => Some(written.failure.map(se_types::SeError::from).unwrap_or_else(
                || unreadable("Grapt initial stdin", "partial write; pending/no-replay"),
            )),
            Err(error) => Some(error),
        };
    match (write_failure, close) {
        (Some(write), Err(close)) => Some(close.with_cause(write)),
        (failure, Ok(())) => failure,
        (None, Err(close)) => Some(close),
    }
}

async fn await_initial_acceptance(
    binding: &Arc<Binding>,
    mut write_failure: Option<se_types::SeError>,
    text: &str,
    deadline: &crate::Deadline,
) -> Result<()> {
    loop {
        let receipt = binding
            .managed
            .control
            .acceptance(
                &binding.managed.service,
                &binding.managed.session,
                &binding.managed.initial_input,
                deadline,
            )
            .await
            .map_err(|read| match write_failure.take() {
                Some(original) => read.with_cause(original),
                None => read,
            })?;
        match receipt.verify_initial(
            &binding.managed.service,
            &binding.managed.session,
            &binding.managed.initial_input,
            text,
        )? {
            Read::Present { .. } => break,
            Read::Absent { .. } if write_failure.is_some() => {
                return Err(write_failure
                    .unwrap_or_else(|| unreadable("Grapt initial input", "pending/no-replay")));
            }
            Read::Absent { .. } => {
                tokio::time::sleep(
                    deadline
                        .remaining()?
                        .min(std::time::Duration::from_millis(25)),
                )
                .await
            }
            _ => {
                return Err(unreadable(
                    "Grapt initial input",
                    "unreadable keyed acceptance; pending/no-replay",
                ));
            }
        }
    }
    if let Some(failure) = write_failure {
        return Err(unreadable(
            "Grapt initial stdin",
            "original keyed input is accepted, but writing or closing its original stdin failed; acceptance is retained and must not be replayed",
        ).with_cause(failure));
    }
    Ok(())
}

fn copy(cx: &crate::CallContext, deadline: &crate::Deadline) -> Result<crate::CallContext> {
    Ok(crate::CallContext {
        generation: cx.generation,
        cancellation: cx.cancellation.clone(),
        timeout: deadline.remaining()?,
    })
}

impl AdapterBinding for Arc<Binding> {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn provider(&self) -> se_types::Provider {
        se_types::Provider::Grapt
    }
    fn arm(&self, wake: &Arc<tokio::sync::Notify>) -> Result<()> {
        self.completion.arm(wake)
    }
    fn observe(&self, _capture: bool) -> Observation {
        let changed = self.completion.take();
        let failure = match self.diagnostics.lock() {
            Ok(diagnostics) => diagnostics.failure.clone(),
            Err(_) => Some(unreadable("Grapt stream state", "poisoned diagnostics").body),
        };
        Observation {
            mail_pending: changed,
            capture_pending: changed,
            failure,
            ..Default::default()
        }
    }
    fn live_idle(&self) -> crate::harness::binding::LiveIdle {
        use crate::harness::binding::LiveIdle;
        match self.diagnostics.lock() {
            Ok(diagnostics) if diagnostics.failure.is_none() => LiveIdle::Idle,
            Ok(_) => LiveIdle::Uncertain("Grapt stream reported a failure"),
            Err(_) => LiveIdle::Uncertain("Grapt stream diagnostics are unreadable"),
        }
    }
    fn stop_policy(&self) -> StopPolicy {
        StopPolicy {
            signal: Some(Signal::Interrupt),
            ..Default::default()
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod image_pair_tests {
    use super::*;
    use std::{error::Error, fs, path::Path};
    type Check = std::result::Result<(), Box<dyn Error>>;

    #[test]
    fn replacing_the_registry_entry_keeps_the_selected_invocation_and_both_pins() -> Check {
        use sha2::{Digest, Sha256};

        let home = crate::test_directory::private_case_directory()?.cleanup_on_drop();
        let first = package(home.as_ref(), "first", "/bin/true")?;
        let next = package(home.as_ref(), "next", "/bin/false")?;
        let harness = GraptHarness::new(Arc::new(crate::UnixProviderIo), home.to_path_buf(), 2);
        let command = home.join("wrapper");
        let request = request(home.as_ref(), &command)?;
        let replace = |images| {
            harness
                .images
                .lock()
                .map_err(|_| binding_error("test image registry poisoned"))?
                .insert(command.clone(), images);
            Ok::<_, se_types::SeError>(())
        };
        replace(first)?;
        let selected = harness.images(&command)?;
        let invocation = harness.launch_invocation(&request, &selected)?;
        replace(next)?;
        let current = harness.images(&command)?;
        assert!(!Arc::ptr_eq(selected.pins(), current.pins()));

        let mut images = selected
            .pins()
            .lock()
            .map_err(|_| "selected image custody poisoned")?;
        let cli = images.cli_invocation()?;
        let server = images.server_invocation()?;
        assert_eq!(invocation.executable.to_local()?, cli.original_path());
        assert_eq!(cli.original_path(), home.join("first/secode"));
        assert_eq!(server.original_path(), home.join("first/secode-server"));
        let expected = Sha256::digest(fs::read(server.original_path())?).into();
        assert_eq!(
            images.server_sha256(),
            se_types::Sha256::from_bytes(expected)
        );
        assert_ne!(
            images.server_sha256(),
            current
                .pins()
                .lock()
                .map_err(|_| "new image pair poisoned")?
                .server_sha256()
        );
        Ok(())
    }

    fn package(
        home: &Path,
        version: &str,
        image: &str,
    ) -> std::result::Result<ImagePair, Box<dyn Error>> {
        let root = home.join(version);
        fs::create_dir(&root)?;
        let cli = root.join("secode");
        fs::copy(image, &cli)?;
        fs::copy(image, root.join("secode-server"))?;
        let pins = Arc::new(Mutex::new(Images::open(&cli)?));
        Ok(ImagePair {
            pins,
            provider: provider_version(cli, version.into())?,
            resume_supported: true,
        })
    }

    fn request(home: &Path, command: &Path) -> std::result::Result<HarnessRequest, Box<dyn Error>> {
        Ok(HarnessRequest {
            permissions: Default::default(),
            resolved: se_config::config_policy::ResolvedProfile {
                name: "default".into(),
                sandbox: se_config::config_policy::EffectiveSandbox::WorkspaceWrite,
                approval: se_config::config_policy::Approval::OnRequest,
                network: false,
                bypass: false,
                preset: se_config::config_policy::Preset::Default,
            },
            identity: crate::SessionIdentity {
                project: se_types::ProjectId::from_parts(1, [1; 10])?,
                agent: se_types::AgentId::from_parts(1, [2; 10])?,
                session: se_types::SessionId::from_parts(1, [3; 10])?,
            },
            executable: NativePath::from_local(command.to_path_buf())?,
            cwd: NativePath::from_local(home.to_path_buf())?,
            profile: se_store::Profile {
                provider: se_store::Provider::Grapt,
                permission: se_store::PermissionProfile::ReadOnly,
                named_profile: "default".into(),
                provider_settings: Default::default(),
                model: None,
                effort: None,
                harness: None,
                external: false,
            },
            policy: se_proc::LaunchPolicy {
                containment: se_proc::ContainmentRequirement::BestAvailable,
                writes: se_proc::WritePolicy::ReadOnly {
                    scratch: home.to_path_buf(),
                },
                network: se_proc::NetworkPolicy::Offline,
                hardening: se_proc::OptionalHardening::Off,
            },
            mode: se_proc::LaunchMode::HeadlessConsole,
            resume: Read::Absent {
                checked: "fresh test launch".into(),
            },
            transcript_roots: vec![],
            replay: None,
            initial_input: se_types::Body::new("image pair test")?,
            launch_credential: se_types::Secret::new(vec![1; 32])?,
            mcp_bearer: se_types::Secret::new(vec![2; 32])?,
            key: se_types::IdempotencyKey::new("image-pair-test")?,
            sign_in: None,
            agent_role: None,
            project_instructions: None,
        })
    }
}
