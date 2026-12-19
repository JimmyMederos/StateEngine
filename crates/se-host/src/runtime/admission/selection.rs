//! Apply the CLI's routing selections to an authenticated caller: a project
//! selection may only bind an Owner to one project, and `--as <seat>` may only
//! narrow the verified Owner to one registered external seat.
use super::*;

impl AdmissionContext {
    /// Only an operation request narrows to a seat. A dedicated route (seat
    /// control, event subscription, adoption, remote Owner, hook) never reads
    /// `--as`, so carrying one fails closed instead of running as the Owner.
    pub(in crate::runtime) fn refuse_act_as_off_operation(
        selections: Option<&serde_json::Value>,
    ) -> Result<()> {
        let act_as = selections
            .and_then(|selections| selections.get("act_as"))
            .is_some_and(|value| !value.is_null());
        if act_as {
            return Err(SeError::invalid(
                "--as",
                "an agent operation; this request runs as the Owner or its session, so drop --as",
            ));
        }
        Ok(())
    }

    pub(super) fn apply_selections(
        &self,
        phase: se_store::ReadPhase,
        admission: &mut Admission,
        meta: &se_core::registry::OpMeta,
        selections: Option<&CliSelections>,
        (peer, presence): (&PeerProof, Option<&OwnerPresence>),
    ) -> Result<se_store::ReadPhase> {
        let Some(selections) = selections else {
            return Ok(phase);
        };
        if let Some(project) = &selections.project {
            match (&admission.actor, &admission.scope) {
                (Actor::Agent(_), Scope::Project(bound)) if bound != project => {
                    return super::super::executor::close_read(
                        Err(SeError::invalid(
                            "CLI project selection",
                            "the authenticated session's exact project",
                        )),
                        phase.close(),
                    );
                }
                (Actor::Human(_), _) => admission.scope = Scope::Project(project.clone()),
                (Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_), _) => (),
            }
        }
        let Some(seat) = &selections.act_as else {
            return Ok(phase);
        };
        let checked = (|| {
            let op = format!("{} --as", meta.name);
            if !matches!(admission.actor, Actor::Human(_)) {
                return Err(SeError::new(se_types::Detail::OwnerRequired(
                    se_types::details::OwnerRequired { op },
                )));
            }
            OwnerPresence::require_owner_cli(presence, peer, &op)?;
            se_core::external_seat::check_operation(meta.name)?;
            match &admission.scope {
                Scope::Project(project) => Ok(project.clone()),
                Scope::Registry => Err(SeError::new(se_types::Detail::ProjectRequired(
                    se_types::details::ProjectRequired { choices: vec![] },
                ))),
            }
        })();
        let project = match checked {
            Ok(project) => project,
            Err(error) => return super::super::executor::close_read(Err(error), phase.close()),
        };
        let (phase, resolved) = phase
            .with_snapshot(se_core::admission::read_scope(admission), |snapshot| {
                se_core::external_seat::resolve(snapshot, seat, true)
            })
            .map_err(|error| store_error(&error))?;
        let narrowed = resolved.and_then(|(agent, _, _)| {
            let session = if se_core::external_seat::admits_without_session(meta.name) {
                None
            } else {
                let now_us = super::super::start::now_unix_micros()?;
                self.external
                    .active_lease(&project, &agent, now_us)?
                    .map(|lease| lease.session_id)
            };
            se_core::external_seat::narrow(meta, admission, agent, session)
        });
        match narrowed {
            Ok(narrowed) => {
                *admission = narrowed;
                Ok(phase)
            }
            Err(error) => super::super::executor::close_read(Err(error), phase.close()),
        }
    }
}

impl AdmissionContext {
    /// Non-blocking snapshot of the latest validated in-memory configuration.
    pub(crate) fn configuration_snapshot(
        &self,
    ) -> Result<Option<se_config::config_policy::ConfigFile>> {
        self.live_config.snapshot()
    }

    /// Blocking refresh of `config.toml` from disk; must only run on blocking threads.
    pub(crate) fn refresh_configuration(
        &self,
    ) -> Result<Option<se_config::config_policy::ConfigFile>> {
        self.live_config
            .refresh_from_disk(&self.state_directory, self.custody.get().map(Arc::as_ref))
    }

    /// Build a writer-enqueue policy fence serialized against live configuration reloads.
    pub(crate) fn policy_fence(
        &self,
        fallback: se_config::config_policy::ConfigFile,
        verify: crate::runtime::store::PolicyVerifier,
    ) -> crate::runtime::store::LaunchPolicyFence {
        crate::runtime::store::LaunchPolicyFence {
            live: self.live_config.clone(),
            state_dir: self.state_directory.clone(),
            custody: self.custody.get().cloned(),
            fallback,
            verify,
        }
    }

    pub(super) fn kernel(
        &self,
        facts: se_core::dispatch::CallFacts,
    ) -> Result<se_core::dispatch::Kernel> {
        self.kernel_with_reload(facts, false)
    }

    pub(super) fn kernel_with_reload(
        &self,
        facts: se_core::dispatch::CallFacts,
        allow_stale_on_reload_error: bool,
    ) -> Result<se_core::dispatch::Kernel> {
        let kernel =
            se_core::dispatch::Kernel::new(facts)?.with_command_home(&self.state_directory);
        let loaded = match self.refresh_configuration() {
            Ok(cfg) => cfg,
            Err(_) if allow_stale_on_reload_error => self.configuration_snapshot()?,
            Err(error) => return Err(error),
        };
        match loaded {
            Some(configuration) => {
                let mut kernel = kernel.with_configuration(configuration)?;
                let origin = self
                    .live_config
                    .file()?
                    .or_else(|| self.configuration_file.clone());
                if let Some(file) = origin {
                    kernel = kernel.with_config_origin(format!("config.toml {}", file.display()));
                }
                Ok(kernel)
            }
            None => Ok(kernel),
        }
    }
}
