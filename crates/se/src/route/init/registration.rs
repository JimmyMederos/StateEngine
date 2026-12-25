//! Finish the separate registry/project setup admissions and read their effects.
use super::*;
pub(super) struct Plan<'a> {
    pub input: &'a ProjectInit,
    pub repository: &'a repository::Repository,
    pub configuration: &'a se_config::config_policy::ConfigFile,
    pub human_only: bool,
}
pub(super) struct SetupStore<'a> {
    pub store: &'a mut SqliteDirect,
    pub lease: &'a DirectLease,
    pub committed: bool,
}
pub(super) fn finish(
    cx: &Bootstrap,
    plan: Plan<'_>,
    observed: &owner::FileOwner,
    store: &mut SqliteDirect,
    lease: &DirectLease,
    changed: Vec<String>,
) -> Result<(AnyOutput, bool)> {
    let mut setup = SetupStore {
        store,
        lease,
        committed: false,
    };
    match finish_inner(cx, plan, observed, &mut setup, changed) {
        Ok(output) => Ok((output, setup.committed)),
        Err(error) if setup.committed => Err(error.with_committed(se_types::ErrorCommitted::Yes)),
        Err(error) => Err(error),
    }
}
fn finish_inner(
    cx: &Bootstrap,
    plan: Plan<'_>,
    observed: &owner::FileOwner,
    setup: &mut SetupStore<'_>,
    mut changed: Vec<String>,
) -> Result<AnyOutput> {
    let (input, repository, configuration) = (plan.input, plan.repository, plan.configuration);
    let inventory = owner::inventory(setup.store, &setup.lease.files)?;
    let human = setup_owner(inventory.owners.as_slice())?;
    let mut admission = Admission {
        actor: Actor::Human(human.clone()),
        scope: Scope::Registry,
        session: None,
        generation: 1,
    };
    if ensure_owner(setup, &admission, input, "registry-owner", &mut changed)? {
        changed.push("registered the home owner".into());
    }
    let root = NativePath::from_local(repository.path.clone())?;
    let mut snap = super::super::select::open_snapshot(setup.store, &admission)?;
    let found = project::find_registered_project(&mut snap, input, &repository.name, &root);
    let found = execute::finish_read(found, snap.close().map_err(|e| store_error(&e)))?;
    let created = found.is_none();
    let id = match found {
        Some(id) => id,
        None => register_project(setup, &admission, input, repository, root, &mut changed)?,
    };
    // Record the git identity for future `se project move` verification.
    // Non-fatal: a repository without commits records nothing, and init never
    // fails because its move marker could not be written.
    record_git_identity(repository, &id, created, &mut changed);
    admission.scope = Scope::Project(id.clone());
    let phase = format!("project-owner-{id}");
    if ensure_owner(setup, &admission, input, &phase, &mut changed)? {
        changed.push("registered the project owner".into());
    }
    if !created {
        verify_existing_agent(setup.store, &admission, input)?;
    }
    let (port, config_changed) = if input.no_config_write.is_skip() {
        (configuration.runtime.listen_port.unwrap_or(0), false)
    } else {
        crate::route::home_config::listener_port(
            cx,
            &setup.lease.files,
            observed.os_owner(),
            configuration,
        )?
    };
    let (agent, agent_created) =
        setup_initial_agent(&plan, config_changed, setup, &admission, &mut changed)?;
    warn_other_agent_profiles(
        setup.store,
        &admission,
        configuration,
        &agent.id,
        input.preset,
        &mut changed,
    )?;
    let mut snap = super::super::select::open_snapshot(setup.store, &admission)?;
    let meta = project::read_project_metadata(&mut snap, &id);
    let (metadata, project_name) =
        execute::finish_read(meta, snap.close().map_err(|e| store_error(&e)))?;
    let command = AgentCommand::launch_in_home(&agent.id, &cx.home, &id, true)
        .ok_or_else(|| scope::unreadable("first launch command", AgentCommand::HOME_UNAVAILABLE))?;
    Ok(project::build_init_output(
        project::InitOutputParts {
            id,
            outcome: outcome(created, repository),
            project_name,
            metadata,
            row: agent,
            agent_created,
            human,
            os_user: observed.os_owner().into(),
            home: cx.home.display().to_string(),
            repo_root: repository.path.display().to_string(),
            git: repository.git.clone(),
            import_hint: import_hint(repository),
            native_server_port: port,
            idempotency_key: input.idempotency_key.clone(),
            changed,
            next: super::super::command_hint::next(command, "Launch your first agent"),
        },
        configuration,
    )?
    .into())
}
fn setup_owner(owners: &[HumanId]) -> Result<HumanId> {
    match owners {
        [owner] => Ok(owner.clone()),
        [] => HumanId::from_bytes(
            execute::facts()?
                .message
                .canonical_bytes()?
                .ok_or_else(|| SeError::invalid("owner identity", "fresh canonical UUID"))?,
        ),
        _ => Err(scope::unreadable(
            "setup owner",
            "multiple durable owners cannot be resolved automatically",
        )),
    }
}
/// Register the admission's actor as an owner of its scope unless present;
/// true when this call registered it.
fn ensure_owner(
    setup: &mut SetupStore<'_>,
    admission: &Admission,
    input: &ProjectInit,
    phase: &str,
    changed: &mut Vec<String>,
) -> Result<bool> {
    if present(setup.store, admission, admission.actor.clone())? {
        return Ok(false);
    }
    let kernel = Kernel::new(execute::facts()?)?;
    let mut snap = super::super::select::open_snapshot(setup.store, admission)?;
    let batch = project::owner(
        &kernel,
        project::phase_key(&input.idempotency_key, phase)?,
        &mut Cx {
            read: &mut snap,
            admission,
        },
    );
    snap.close().map_err(|e| store_error(&e))?;
    let receipt = append(setup.store, setup.lease, batch?, changed)?;
    if receipt.state == se_store::CommitState::Committed {
        setup.committed = true;
    }
    Ok(true)
}
fn register_project(
    setup: &mut SetupStore<'_>,
    admission: &Admission,
    input: &ProjectInit,
    repository: &repository::Repository,
    root: NativePath,
    changed: &mut Vec<String>,
) -> Result<ProjectId> {
    let id = ProjectId::from_bytes(
        execute::facts()?
            .message
            .canonical_bytes()?
            .ok_or_else(|| SeError::invalid("project identity", "fresh canonical UUID"))?,
    )?;
    let kernel = Kernel::new(execute::facts()?)?;
    let mut snap = super::super::select::open_snapshot(setup.store, admission)?;
    let canonical_key = serde_json::to_vec(&root)
        .map_err(|e| scope::unreadable("repository native identity", &e.to_string()))?;
    let batch = project::register(
        &kernel,
        input,
        id.clone(),
        repository.name.clone(),
        vec![se_store::Root {
            path: root,
            canonical_key,
        }],
        &mut Cx {
            read: &mut snap,
            admission,
        },
    );
    snap.close().map_err(|e| store_error(&e))?;
    let receipt = append(setup.store, setup.lease, batch?, changed)?;
    if receipt.state == se_store::CommitState::Committed {
        setup.committed = true;
    }
    let mut snap = super::super::select::open_snapshot(setup.store, admission)?;
    let event = project::committed_registration(
        &receipt,
        &mut Cx {
            read: &mut snap,
            admission,
        },
    );
    let project = execute::finish_read(event, snap.close().map_err(|e| store_error(&e)))?;
    if receipt.state == se_store::CommitState::Committed {
        changed.push("registered the project".into());
    }
    Ok(project)
}
pub(super) fn record_git_identity(
    repository: &repository::Repository,
    id: &ProjectId,
    created: bool,
    changed: &mut Vec<String>,
) {
    if let Some(view) = &repository.git
        && let Some(head) = &view.head
    {
        match super::super::git_identity::record(
            &repository.path,
            &id.to_string(),
            head,
            &view.branch,
        ) {
            Ok(path) if created => changed.push(format!(
                "recorded the git identity for future moves in {}",
                path.display()
            )),
            Ok(_) => {}
            Err(e) => {
                let note = match e.body.detail() {
                    se_types::Detail::SourceUnreadable(detail) => detail.reason.clone(),
                    _ => "the marker write failed".into(),
                };
                changed.push(format!(
                    "could not record the git identity for future moves: {note}"
                ))
            }
        }
    }
}
pub(super) fn import_hint(repository: &repository::Repository) -> Option<String> {
    let node_source = repository.path.join(".stateengine/projects.jsonl");
    if cfg!(feature = "import") {
        match se_proc::NativeSourcePin::open(&node_source) {
            Ok(Some(_)) => {
                Some("Node history detected. Preserve an immutable source copy, then run se import --from-node PATH.".into())
            }
            Ok(None) => None,
            Err(error) => {
                Some(format!("Node history could not be inspected: {error}; preserve its source before importing."))
            }
        }
    } else {
        None
    }
}
fn outcome(created: bool, repository: &repository::Repository) -> InitOutcome {
    if created {
        if repository.nonempty || repository.git.is_some() {
            InitOutcome::Adopted
        } else {
            InitOutcome::Created
        }
    } else {
        InitOutcome::AlreadyPresent
    }
}

fn verify_existing_agent(
    store: &mut SqliteDirect,
    admission: &Admission,
    input: &ProjectInit,
) -> Result<()> {
    let mut snap = super::super::select::open_snapshot(store, admission)?;
    let existing = project::find_saved_agent(&mut snap, &input.agent);
    let existing = execute::finish_read(existing, snap.close().map_err(|e| store_error(&e)))?;
    let Some(agent_id) = existing else {
        return Ok(());
    };
    let mut snap = super::super::select::open_snapshot(store, admission)?;
    let row = project::read_saved_agent(
        &mut Cx {
            read: &mut snap,
            admission,
        },
        &agent_id,
    );
    let row = execute::finish_read(row, snap.close().map_err(|e| store_error(&e)))?;
    project::verify_saved_agent(&row, input)
}

fn warn_other_agent_profiles(
    store: &mut SqliteDirect,
    admission: &Admission,
    configuration: &se_config::config_policy::ConfigFile,
    agent_id: &AgentId,
    preset: Option<se_config::config_policy::Preset>,
    changed: &mut Vec<String>,
) -> Result<()> {
    let Some(preset) = preset else {
        return Ok(());
    };
    let mut snap = super::super::select::open_snapshot(store, admission)?;
    let warning = project::other_agent_profile_warning(
        &mut Cx {
            read: &mut snap,
            admission,
        },
        configuration,
        agent_id,
        preset,
    );
    if let Some(warning) = execute::finish_read(warning, snap.close().map_err(|e| store_error(&e)))?
    {
        changed.push(warning);
    }
    Ok(())
}

fn setup_initial_agent(
    plan: &Plan<'_>,
    config_changed: bool,
    setup: &mut SetupStore<'_>,
    admission: &Admission,
    changed: &mut Vec<String>,
) -> Result<(AgentRow, bool)> {
    let (agent, agent_created, profile_updated) = agent_setup::initial_agent(
        plan.input,
        setup,
        admission,
        plan.configuration,
        plan.human_only,
    )?;
    if agent_created {
        changed.push("created the initial saved agent".into());
    }
    if profile_updated {
        changed.push(format!(
            "updated {} permission profile to {}",
            agent.name, agent.profile
        ));
    }
    if config_changed {
        changed.push("persisted the setup configuration".into());
    }
    Ok((agent, agent_created))
}
