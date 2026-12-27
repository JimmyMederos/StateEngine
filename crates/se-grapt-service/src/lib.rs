//! Coordinator-owned private Grapt services. Provider adapters cannot spawn them.
mod capability;
mod capture;
pub mod custody;
mod diagnostic;
mod lost;
pub mod mail;
mod native;
mod permission;
mod port;
mod prepare;
mod provision;
mod readiness;
mod recovery;
mod replacement;
mod resume;
mod retirement;
mod status;
mod stop;

pub use capture::MessageRead;
pub use native::AuxiliaryLaunch;
pub use port::{
    Capture, Client, HostPort, JournalIo, NoticeWork, PortFuture, Recovery, Wake, call_context,
    prepare_error, retain_recovery_artifact, wait_wake,
};
pub use prepare::ready;
pub use se_harness::grapt_process::Managed as Prepared;

use custody::{InitialInputIntent, Journal, RestartJournal, ResumeSupport};
use port::error;
use se_harness::{
    Deadline, HarnessKind, ProbeRequest, ProviderIoPlatform, ProviderStream, SessionIdentity,
    StreamRead,
};
use se_proc::NativeProcessRuntime;
use se_types::{NativePath, Result};
use std::{path::PathBuf, sync::Arc};

/// Borrow the host resources directly. Only effects requiring host code
/// cross the port, so no service operation owns the supervisor.
pub struct Coordinator<'a, H: HostPort> {
    pub host: &'a H,
    pub services: &'a Services,
    pub native: &'a Arc<NativeProcessRuntime>,
    pub io: &'a Arc<dyn ProviderIoPlatform>,
    pub grapt_harness: &'a Arc<se_harness::grapt_process::GraptHarness>,
    pub owner: &'a se_proc::ProcessIdentity,
    pub host_id: se_proc::HostInstanceId,
    pub home: &'a std::path::Path,
    pub epoch: &'a se_types::HostEpoch,
    pub generation: se_types::Generation,
    pub configuration: &'a se_config::config_policy::ConfigFile,
    pub http_port: u16,
    pub maximum_sessions: u32,
}

impl<H: HostPort> Coordinator<'_, H> {
    async fn slot(&self, client: Client<'_>, deadline: &Deadline) -> Result<Option<ServiceSlot>> {
        self.services
            .get(client.project, client.agent, deadline)
            .await
    }
}

pub type ServiceSlot = Arc<tokio::sync::Mutex<Service>>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Auxiliary {
    Bootstrap,
    Service,
    Retirement,
}

impl Auxiliary {
    const ALL: [Self; 3] = [Self::Bootstrap, Self::Service, Self::Retirement];
}

#[derive(Clone)]
struct PendingSave {
    journal: Journal,
    expected: Option<[u8; 32]>,
}

pub struct PendingRestart {
    pub key: String,
    pub control: Arc<se_harness::grapt_process::Control>,
    pub identity: se_store::CredentialRestart,
    pub session_hash: [u8; 32],
}

pub struct RestartControl {
    pending: PendingRestart,
    pub(crate) reply_sent: bool,
    pub(crate) mail_notified: bool,
    pub(crate) adopted: bool,
}

impl RestartControl {
    pub fn control(&self) -> &Arc<se_harness::grapt_process::Control> {
        &self.pending.control
    }

    pub fn identity(&self) -> &se_store::CredentialRestart {
        &self.pending.identity
    }

    pub fn adopted(&self) -> bool {
        self.adopted
    }

    pub fn reply_sent(&self) -> bool {
        self.reply_sent
    }

    pub fn session_hash(&self) -> [u8; 32] {
        self.pending.session_hash
    }

    pub fn restart_key(&self) -> &str {
        &self.pending.key
    }
}

pub struct Service {
    pub(crate) restart: Option<RestartControl>,
    pub(crate) journal: Journal,
    path: PathBuf,
    digest: Option<[u8; 32]>,
    pending_save: Option<PendingSave>,
    wake: Arc<Wake>,
    bootstrap: Option<Arc<se_proc::OwnedProcess>>,
    pub(crate) process: Option<Arc<se_proc::OwnedProcess>>,
    retirement: Option<Arc<se_proc::OwnedProcess>>,
    bootstrap_output: Option<Arc<diagnostic::Output>>,
    service_output: Option<Arc<diagnostic::Output>>,
    retirement_output: Option<Arc<diagnostic::Output>>,
    pub(crate) control: Option<Arc<se_harness::grapt_process::Control>>,
    pub(crate) failure: Option<String>,
    capability_failure: Option<String>,
    pub(crate) live: se_harness::grapt_process::LiveBinding,
    pub(crate) capability_check_at: Option<tokio::time::Instant>,
}

#[derive(Default)]
pub struct Services(
    pub  tokio::sync::Mutex<
        std::collections::BTreeMap<(se_types::ProjectId, se_types::AgentId), ServiceSlot>,
    >,
    pub std::sync::Mutex<Option<String>>,
);

impl Services {
    pub async fn get(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        deadline: &Deadline,
    ) -> Result<Option<ServiceSlot>> {
        let services =
            tokio::time::timeout_at(tokio::time::Instant::from_std(deadline.at()), self.0.lock())
                .await
                .map_err(|_| error("Grapt custody", "service registry is busy"))?;
        Ok(services.get(&(project.clone(), agent.clone())).cloned())
    }
}

pub async fn lock_service<'a>(
    slot: &'a ServiceSlot,
    deadline: &Deadline,
) -> Result<tokio::sync::MutexGuard<'a, Service>> {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline.at()), slot.lock())
        .await
        .map_err(|_| error("Grapt custody", "this agent's retained service is busy"))
}

impl Service {
    pub fn new(journal: Journal, path: PathBuf) -> Self {
        Self {
            restart: None,
            journal,
            path,
            digest: None,
            pending_save: None,
            wake: Arc::new(Wake::default()),
            bootstrap: None,
            process: None,
            retirement: None,
            bootstrap_output: None,
            service_output: None,
            retirement_output: None,
            control: None,
            failure: None,
            capability_failure: None,
            live: Default::default(),
            capability_check_at: None,
        }
    }

    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    pub fn restart(&self) -> Option<&RestartControl> {
        self.restart.as_ref()
    }

    pub fn process(&self) -> Option<&Arc<se_proc::OwnedProcess>> {
        self.process.as_ref()
    }

    pub fn register_image(&mut self, digest: se_types::Sha256, resume_supported: bool) {
        self.journal.input_free_resume = ResumeSupport::from(resume_supported);
        self.journal.server_sha256 = Some(digest);
        self.journal.retired = false;
    }

    async fn begin_restart_journal<H: JournalIo>(
        &mut self,
        host: &H,
        restart_key: &str,
        deadline: &Deadline,
    ) -> Result<()> {
        if self.journal.restart.as_ref().map(|r| r.key.as_str()) != Some(restart_key) {
            self.journal.restart = Some(RestartJournal {
                key: restart_key.to_owned(),
                effect: None,
                reply_sent: false,
                settled: false,
            });
            self.persist(host, deadline).await?;
        }
        Ok(())
    }

    /// Record a newly accepted restart challenge, invalidating the prior live
    /// binding and persisting the superseded restart key before arming the
    /// replacement control.
    pub async fn register_restart<H: JournalIo>(
        &mut self,
        host: &H,
        pending: PendingRestart,
        deadline: &Deadline,
    ) -> Result<()> {
        let same_restart = self
            .restart
            .as_ref()
            .is_some_and(|old| old.restart_key() == pending.key);
        if !same_restart {
            self.live.invalidate()?;
        }
        self.begin_restart_journal(host, &pending.key, deadline)
            .await?;
        if !same_restart {
            self.install_restart(pending, false);
        }
        Ok(())
    }

    /// Reconstruct pending restart challenge state from committed credential
    /// heads after a host restart.
    pub async fn restore_restart<H: JournalIo>(
        &mut self,
        host: &H,
        pending: PendingRestart,
        deadline: &Deadline,
    ) -> Result<()> {
        self.begin_restart_journal(host, &pending.key, deadline)
            .await?;
        self.live.invalidate()?;
        let sent = self.journal.restart.as_ref().is_some_and(|r| r.reply_sent);
        self.install_restart(pending, sent);
        Ok(())
    }

    fn install_restart(&mut self, pending: PendingRestart, reply_sent: bool) {
        self.restart = Some(RestartControl {
            pending,
            reply_sent,
            mail_notified: false,
            adopted: false,
        });
        self.capability_check_at = None;
    }

    /// Mark the matching restart's rebind reply as durably sent and clear any
    /// cached capability check timer.
    pub async fn mark_restart_reply_sent<H: JournalIo>(
        &mut self,
        host: &H,
        restart_key: &str,
        deadline: &Deadline,
    ) -> Result<()> {
        let mut saved = Ok(());
        if self
            .restart
            .as_ref()
            .is_some_and(|restart| restart.restart_key() == restart_key)
        {
            if let Some(restart) = self.journal.restart.as_mut()
                && !restart.reply_sent
            {
                restart.reply_sent = true;
                saved = self.persist(host, deadline).await;
            }
            if let Some(restart) = self.restart.as_mut() {
                restart.reply_sent = true;
            }
            self.capability_check_at = None;
        }
        saved
    }

    /// Publish a verified replacement control and binding into `live` and mark
    /// the restart adopted together so the two states cannot diverge.
    pub fn publish_adopted_restart(
        &mut self,
        control: Arc<se_harness::grapt_process::Control>,
        binding: se_harness::grapt_process::NoticeBinding,
    ) -> Result<()> {
        self.live.publish_restart(control, binding)?;
        if let Some(restart) = self.restart.as_mut() {
            restart.adopted = true;
        }
        Ok(())
    }

    fn active_restart_mut(&mut self) -> Result<&mut RestartJournal> {
        self.journal
            .restart
            .as_mut()
            .ok_or_else(|| error("Grapt restart custody", "no active restart recorded"))
    }

    /// Persist the in-flight or discovered restart notice effect before settling it.
    pub async fn record_restart_effect<H: JournalIo>(
        &mut self,
        host: &H,
        effect: se_store::RecordId,
        deadline: &Deadline,
    ) -> Result<()> {
        let restart = self.active_restart_mut()?;
        if restart.effect != Some(effect) {
            restart.effect = Some(effect);
            self.persist(host, deadline).await?;
        }
        Ok(())
    }

    /// Clear any pending pre-restart notice, persist `restart_settled`, and
    /// mark unread mail notification armed for the adopted restart.
    pub async fn settle_restart_mail<H: JournalIo>(
        &mut self,
        host: &H,
        deadline: &Deadline,
    ) -> Result<()> {
        self.active_restart_mut()?.settled = true;
        self.journal.notice = None;
        self.persist(host, deadline).await?;
        if let Some(restart) = self.restart.as_mut() {
            restart.mail_notified = true;
        }
        Ok(())
    }

    /// Mark unread mail notification armed once for an already-settled restart,
    /// returning `true` only on the first transition.
    pub fn mark_restart_mail_notified(&mut self) -> bool {
        if let Some(restart) = self.restart.as_mut()
            && !restart.mail_notified
        {
            restart.mail_notified = true;
            return true;
        }
        false
    }

    pub fn current(&self) -> Result<se_harness::grapt_process::QualifiedControl> {
        self.live.resolve(
            self.control
                .clone()
                .or_else(|| {
                    self.restart
                        .as_ref()
                        .filter(|restart| restart.adopted)
                        .map(|restart| restart.control().clone())
                })
                .ok_or_else(|| error("Grapt current binding", "authenticated control is absent"))?,
            self.journal
                .identity
                .clone()
                .ok_or_else(|| error("Grapt current binding", "original identity is absent"))?,
        )
    }

    pub async fn persist<H: JournalIo>(&mut self, host: &H, deadline: &Deadline) -> Result<()> {
        // Reconcile the exact previous bytes before later cleanup changes the
        // journal. Publication may have succeeded while its readback failed.
        self.persist_pending(host, deadline).await?;
        self.pending_save = Some(PendingSave {
            journal: self.journal.clone(),
            expected: self.digest,
        });
        self.persist_pending(host, deadline).await
    }

    pub async fn persist_pending<H: JournalIo>(
        &mut self,
        host: &H,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some(pending) = self.pending_save.clone() else {
            return Ok(());
        };
        let path = self.path.clone();
        let custody_deadline = deadline.clone();
        self.digest = Some(
            host.run_blocking(deadline, move || {
                pending
                    .journal
                    .save::<H>(&path, pending.expected, &custody_deadline)
            })
            .await?,
        );
        self.pending_save = None;
        Ok(())
    }

    fn checkpoint(&mut self, auxiliary: Auxiliary, kind: se_proc::CheckpointKind) -> Result<()> {
        let checkpoint = self.journal.checkpoint(kind)?;
        *self.journal.auxiliary_mut(auxiliary) = Some(checkpoint);
        Ok(())
    }

    fn owner(&self, auxiliary: Auxiliary) -> &Option<Arc<se_proc::OwnedProcess>> {
        match auxiliary {
            Auxiliary::Bootstrap => &self.bootstrap,
            Auxiliary::Service => &self.process,
            Auxiliary::Retirement => &self.retirement,
        }
    }

    fn owner_mut(&mut self, auxiliary: Auxiliary) -> &mut Option<Arc<se_proc::OwnedProcess>> {
        match auxiliary {
            Auxiliary::Bootstrap => &mut self.bootstrap,
            Auxiliary::Service => &mut self.process,
            Auxiliary::Retirement => &mut self.retirement,
        }
    }

    fn output(&self, auxiliary: Auxiliary) -> &Option<Arc<diagnostic::Output>> {
        match auxiliary {
            Auxiliary::Bootstrap => &self.bootstrap_output,
            Auxiliary::Service => &self.service_output,
            Auxiliary::Retirement => &self.retirement_output,
        }
    }

    fn output_mut(&mut self, auxiliary: Auxiliary) -> &mut Option<Arc<diagnostic::Output>> {
        match auxiliary {
            Auxiliary::Bootstrap => &mut self.bootstrap_output,
            Auxiliary::Service => &mut self.service_output,
            Auxiliary::Retirement => &mut self.retirement_output,
        }
    }
}

/// Direct down/uninstall must recover auxiliary custody even if no client
/// process remains in the ordinary session inventory.
pub fn grapt_recovery_required<H: JournalIo>(
    home: &std::path::Path,
    deadline: &Deadline,
) -> Result<bool> {
    Ok(recovery::inventory::<H>(home, deadline)?
        .iter()
        .any(|(_, journal, _)| !journal.retired))
}

/// Every auxiliary checkpoint (bootstrap, service, retirement) that the SE
/// Code journals under `home` hold, for the owner ancestry inventory. Each
/// published journal is validated as strictly as for recovery, and an
/// unreadable one or an unrecognized entry refuses; recovery-only siblings
/// and service slots are left to recovery.
pub fn owner_checkpoints<H: JournalIo>(
    home: &std::path::Path,
    deadline: &Deadline,
) -> Result<Vec<se_proc::Checkpoint>> {
    Ok(auxiliary_checkpoints(recovery::journals::<H>(
        home,
        deadline,
        recovery::Artifacts::Skip,
    )?))
}

/// The same checkpoints read through the complete recovery inventory: every
/// retained sibling is read, and a private service slot with no published
/// journal refuses as unproved custody. For a caller that must prove no
/// helper can still run, such as removal with no store.
pub fn recovery_checkpoints<H: JournalIo>(
    home: &std::path::Path,
    deadline: &Deadline,
) -> Result<Vec<se_proc::Checkpoint>> {
    Ok(auxiliary_checkpoints(recovery::inventory::<H>(
        home, deadline,
    )?))
}

fn auxiliary_checkpoints(
    journals: Vec<(std::path::PathBuf, Journal, [u8; 32])>,
) -> Vec<se_proc::Checkpoint> {
    journals
        .into_iter()
        .flat_map(|(_, journal, _)| {
            Auxiliary::ALL
                .into_iter()
                .filter_map(|auxiliary| journal.auxiliary(auxiliary).clone())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Why no Grapt service can start on this operating system, or none when it
/// can. Launch preflight and the harness list both answer from here.
pub fn platform_refusal() -> Option<se_types::details::FeatureUnavailable> {
    cfg!(windows).then(|| se_types::details::FeatureUnavailable {
        subject: "headless Grapt services on Windows".into(),
        reason: "private profile-directory protection is not yet qualified".into(),
        next_step: "Run headless Grapt on Linux. On Windows, use a Claude or Codex agent; for a new project, run se init --provider codex after signing in to Codex.".into(),
    })
}

impl<H: HostPort> Coordinator<'_, H> {
    pub async fn grapt_input_intent(
        &self,
        identity: &SessionIdentity,
        deadline: &Deadline,
    ) -> Result<()> {
        let slot = self
            .services
            .get(&identity.project, &identity.agent, deadline)
            .await?
            .ok_or_else(|| error("Grapt input intent", "original service absent"))?;
        let mut service = lock_service(&slot, deadline).await?;
        if service.journal.session != identity.session
            || service.journal.initial_offered == InitialInputIntent::Recorded
        {
            return Err(error(
                "Grapt input intent",
                "original offer is already attempted or belongs to another session; reconcile its key without replay",
            ));
        }
        service.journal.initial_offered = InitialInputIntent::Recorded;
        service.persist(self.host, deadline).await
    }

    pub async fn preflight_grapt(
        &self,
        plan: &se_core::ops::agent_launch::LaunchPlan,
        deadline: &Deadline,
    ) -> Result<se_harness::grapt_process::ImagePair> {
        if let Some(refusal) = platform_refusal() {
            return Err(se_types::SeError::new(
                se_types::Detail::FeatureUnavailable(refusal),
            ));
        }
        if !plan.input.detach {
            return Err(se_harness::grapt_process::incompatible(
                "managed Grapt currently requires --detach for its owned headless launch",
            ));
        }
        if plan.resolved.bypass && !plan.resolved.network {
            return Err(se_harness::grapt_process::incompatible(
                "the named bypass profile disables the sandbox and cannot enforce offline shell access; select a sandboxed profile or explicitly enable network in that named bypass profile",
            ));
        }
        let git_write = self
            .configuration
            .profiles
            .get(&plan.profile.named_profile)
            .is_some_and(|profile| profile.git_write);
        if !matches!(
            plan.resolved.approval,
            se_config::config_policy::Approval::Never
        ) {
            return Err(se_harness::grapt_process::incompatible(
                "this headless host has no interactive approval transport; select a saved profile with approval = never",
            ));
        }
        if let Some(failure) = self
            .services
            .1
            .lock()
            .map_err(|_| error("Grapt custody inventory", "poisoned inventory state"))?
            .as_ref()
        {
            return Err(error("Grapt custody inventory", failure));
        }
        let executable = self.host.resolve_grapt_provider(deadline).await?;
        let images = self
            .grapt_harness
            .probe_images(
                ProbeRequest {
                    kind: HarnessKind::Grapt,
                    command: executable,
                },
                port::call_context(self.generation, deadline)?,
            )
            .await?;
        if matches!(
            plan.resolved.sandbox,
            se_config::config_policy::EffectiveSandbox::WorkspaceWrite
        ) && !git_write
        {
            let selected = images.pins().clone();
            let server = self
                .host
                .run_blocking(deadline, move || {
                    selected
                        .lock()
                        .map_err(|_| error("Grapt sandbox capability", "poisoned custody"))?
                        .server_invocation()
                })
                .await?;
            se_harness::grapt_process::sandbox::require_capability(server, deadline).await?;
        }
        if !plan.replayed
            && matches!(plan.conversation, se_types::Read::Present { .. })
            && !images.resume_supported()
        {
            return Err(se_harness::grapt_process::incompatible(
                "the selected service has no qualified input-free release of a human-stop hold; retain the saved session, or explicitly omit --resume for a different conversation",
            ));
        }
        Ok(images)
    }
}
