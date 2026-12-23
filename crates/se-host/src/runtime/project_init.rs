//! Live project registration through a running host's authoritative writer.
//! Shares setup policy with direct CLI setup via `se_core::ops::project`.
use super::{
    CommittedWrite, ExecutionContext, executor, failure::WriteIdentity, start::allocate_facts,
    submit,
};
use crate::client::lease::Deadline;
use se_config::config_policy::ConfigFile;
use se_core::{
    admission::{HumanTerminal, read_scope},
    commit::{Cx, OpStep},
    dispatch::Kernel,
    ops::{
        AgentCommand, AgentOutcome, AnyOp, AnyOutput, InitOutcome, NextStep, ProjectInit,
        inputs::Validate, project,
    },
    scope,
    store_error::store_error,
};
use se_store::{Actor, Admission, CommitState, Root, Scope, Snapshot};
use se_types::{
    AgentId, EventId, HumanId, IdempotencyKey, NativePath, ProjectId, Read, Result, SeError,
};
use std::path::PathBuf;

fn write_identity(batch: &se_store::AtomicBatch, operation: &'static str) -> WriteIdentity {
    WriteIdentity {
        operation,
        natural_key: None,
        key: batch.request.as_ref().map(|r| r.key.clone()),
        natural_events: if batch.request.is_none() {
            batch
                .events
                .iter()
                .map(|e| e.header.event.clone())
                .collect()
        } else {
            Vec::new()
        },
    }
}

async fn with_snapshot<T, F>(
    context: &ExecutionContext,
    admission: &Admission,
    deadline: &Deadline,
    work: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&mut se_store::SqliteSnapshot, &Admission) -> Result<T> + Send + 'static,
{
    let admission = admission.clone();
    context
        .run_foreground(deadline, move |ctx| {
            let phase = executor::checked_pooled_phase(&ctx.reads, ctx.generation)?;
            let mut snap = phase
                .into_snapshot(read_scope(&admission))
                .map_err(|e| store_error(&e))?;
            let result = work(&mut snap, &admission);
            executor::close_read(result, snap.close())
        })
        .await
}

struct InitEnv<'a> {
    context: &'a ExecutionContext,
    admission: &'a Admission,
    terminal: &'a HumanTerminal,
    deadline: &'a Deadline,
}

async fn run_kernel_op(
    env: &InitEnv<'_>,
    op_name: &'static str,
    op: AnyOp,
    config: ConfigFile,
    progress: &mut InitProgress,
) -> Result<AnyOutput> {
    let terminal = env.terminal.clone();
    let planned = with_snapshot(
        env.context,
        env.admission,
        env.deadline,
        move |snap, admission| {
            let plan_kernel = Kernel::new(allocate_facts()?)?.with_configuration(config)?;
            match plan_kernel.plan(
                op,
                &mut Cx {
                    read: snap,
                    admission,
                },
                &terminal,
            )? {
                OpStep::Complete(output) => Ok(Ok(output)),
                OpStep::Commit { batch, then } => Ok(Err((batch, then, plan_kernel))),
                _ => Err(scope::unreadable(
                    op_name,
                    "setup operation did not return a commit plan",
                )),
            }
        },
    )
    .await?;
    match planned {
        Ok(output) => Ok(output),
        Err((batch, then, plan_kernel)) => {
            let identity = write_identity(&batch, op_name);
            let receipt = submit::submit(env.context, batch, &identity, env.deadline).await?;
            progress.events.extend(receipt.events.iter().cloned());
            with_snapshot(
                env.context,
                env.admission,
                env.deadline,
                move |snap, admission| {
                    plan_kernel.committed(
                        then,
                        receipt,
                        &mut Cx {
                            read: snap,
                            admission,
                        },
                    )
                },
            )
            .await
        }
    }
}

#[derive(Clone, Default)]
struct InitProgress {
    changed: Vec<String>,
    events: Vec<EventId>,
}

impl InitProgress {
    fn wrap_error(&self, error: SeError, id: Option<&ProjectId>, key: &IdempotencyKey) -> SeError {
        let mut committed = self.events.clone();
        if let se_types::Detail::CommittedResponseUnavailable(known) = error.body.detail() {
            for event in &known.committed_events {
                if !committed.contains(event) {
                    committed.push(event.clone());
                }
            }
        }
        if committed.is_empty() {
            return error;
        }
        let uncertain = matches!(
            error.body.detail(),
            se_types::Detail::CommitOutcomeUnknown(_)
        );
        let mut wrapped = CommittedWrite {
            operation: "project.init".into(),
            key: Some(key.clone()),
            natural_events: Vec::new(),
            committed_events: committed.clone(),
        }
        .response_error(error);
        let scope_note = id
            .map(|project| format!(" for project {project}"))
            .unwrap_or_default();
        let steps = if self.changed.is_empty() {
            format!("{} confirmed event(s)", committed.len())
        } else {
            self.changed.join(", ")
        };
        let later_state = if uncertain {
            "A later setup phase ended with an uncertain commit outcome (not in the confirmed list)."
        } else {
            "A later setup step failed after those writes committed."
        };
        wrapped.body = wrapped.body.with_remedy(se_types::Remedy {
            text: format!(
                "Earlier setup writes already committed{scope_note} ({steps}; confirmed events: {}). {later_state} Resolve the failure and retry `se init` with the exact same `--key {key}` to resume.",
                committed.iter().map(EventId::as_str).collect::<Vec<_>>().join(", "),
            ),
            command: None,
        });
        wrapped
    }
}

fn resolve_root_and_name(input: &ProjectInit) -> Result<(NativePath, PathBuf, String)> {
    let (root, repo_path) = match (&input.native_root, &input.repo) {
        (Some(root), _) => (root.clone(), root.to_local()?),
        (None, Some(repo)) => {
            let path = PathBuf::from(repo);
            (NativePath::from_local(path.clone())?, path)
        }
        (None, None) => {
            return Err(SeError::invalid(
                "repository path",
                "an explicit repository path for live registration",
            ));
        }
    };
    let project_name = input
        .resolved_name
        .clone()
        .or_else(|| input.name.clone())
        .or_else(|| {
            repo_path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| SeError::invalid("project name", "a validated project name"))?;
    Ok((root, repo_path, project_name))
}

async fn ensure_project(
    context: &ExecutionContext,
    admission: &Admission,
    input: &ProjectInit,
    project_name: &str,
    root: &NativePath,
    deadline: &Deadline,
    progress: &mut InitProgress,
) -> Result<(ProjectId, bool)> {
    let (reg_input, reg_name, reg_root) = (input.clone(), project_name.to_owned(), root.clone());
    let planned =
        with_snapshot(context, admission, deadline, move |snap, admission| {
            if let Some(existing) =
                project::find_registered_project(snap, &reg_input, &reg_name, &reg_root)?
            {
                return Ok(Ok(existing));
            }
            let id =
                ProjectId::from_bytes(allocate_facts()?.message.canonical_bytes()?.ok_or_else(
                    || SeError::invalid("project identity", "fresh canonical UUID"),
                )?)?;
            let plan_kernel = Kernel::new(allocate_facts()?)?;
            let canonical_key = serde_json::to_vec(&reg_root)
                .map_err(|e| scope::unreadable("repository native identity", &e.to_string()))?;
            let batch = project::register(
                &plan_kernel,
                &reg_input,
                id,
                reg_name,
                vec![Root {
                    path: reg_root,
                    canonical_key,
                }],
                &mut Cx {
                    read: snap,
                    admission,
                },
            )?;
            Ok(Err(batch))
        })
        .await?;
    match planned {
        Ok(existing) => Ok((existing, false)),
        Err(batch) => {
            let identity = write_identity(&batch, "project.init");
            let receipt = submit::submit(context, batch, &identity, deadline).await?;
            let committed_new = receipt.state == CommitState::Committed;
            progress.events.extend(receipt.events.iter().cloned());
            let id = with_snapshot(context, admission, deadline, move |snap, admission| {
                project::committed_registration(
                    &receipt,
                    &mut Cx {
                        read: snap,
                        admission,
                    },
                )
            })
            .await?;
            if committed_new {
                progress.changed.push("registered the project".into());
            }
            Ok((id, true))
        }
    }
}

async fn ensure_project_owner(
    context: &ExecutionContext,
    project_admission: &Admission,
    input: &ProjectInit,
    id: &ProjectId,
    deadline: &Deadline,
    progress: &mut InitProgress,
) -> Result<()> {
    let owner_key = project::phase_key(&input.idempotency_key, &format!("project-owner-{id}"))?;
    let maybe_batch = with_snapshot(
        context,
        project_admission,
        deadline,
        move |snap, admission| {
            match snap
                .principal(admission.actor.clone())
                .map_err(|e| store_error(&e))?
            {
                Read::Present { .. } => return Ok(None),
                Read::Absent { .. } => {}
                Read::Unreadable { source, reason, .. } => {
                    return Err(scope::unreadable(&source, &reason));
                }
                Read::Unknown { what } => return Err(scope::unreadable("setup principal", &what)),
            }
            let plan_kernel = Kernel::new(allocate_facts()?)?;
            let batch = project::owner(
                &plan_kernel,
                owner_key,
                &mut Cx {
                    read: snap,
                    admission,
                },
            )?;
            Ok(Some(batch))
        },
    )
    .await?;
    if let Some(batch) = maybe_batch {
        let identity = write_identity(&batch, "project.init.owner");
        let receipt = submit::submit(context, batch, &identity, deadline).await?;
        progress.events.extend(receipt.events.iter().cloned());
        progress.changed.push("registered the project owner".into());
    }
    Ok(())
}

async fn ensure_initial_agent(
    env: &InitEnv<'_>,
    input: &ProjectInit,
    configuration: &ConfigFile,
    progress: &mut InitProgress,
) -> Result<(AgentId, bool)> {
    let name = input.agent.clone();
    if let Some(existing) =
        with_snapshot(env.context, env.admission, env.deadline, move |snap, _| {
            project::find_saved_agent(snap, &name)
        })
        .await?
    {
        return Ok((existing, false));
    }
    let output = run_kernel_op(
        env,
        "agent.create",
        project::initial_agent_op(input)?,
        configuration.clone(),
        progress,
    )
    .await?;
    let AnyOutput::AgentCreate(value) = output else {
        return Err(scope::unreadable(
            "initial agent",
            "atomic identity/profile creation did not return its receipt",
        ));
    };
    let created = value.value.outcome == AgentOutcome::Created;
    if created {
        progress
            .changed
            .push("created the initial saved agent".into());
    }
    Ok((value.value.agent.id, created))
}

async fn read_final_state(
    context: &ExecutionContext,
    project_admission: &Admission,
    id: &ProjectId,
    agent_id: &AgentId,
    deadline: &Deadline,
) -> Result<(se_store::ProjectionRecord, String, se_core::ops::AgentRow)> {
    let (read_id, read_agent) = (id.clone(), agent_id.clone());
    with_snapshot(
        context,
        project_admission,
        deadline,
        move |snap, admission| {
            let (metadata, project_name) = project::read_project_metadata(snap, &read_id)?;
            let row = project::read_saved_agent(
                &mut Cx {
                    read: snap,
                    admission,
                },
                &read_agent,
            )?;
            Ok((metadata, project_name, row))
        },
    )
    .await
}

struct FinalizeArgs {
    id: ProjectId,
    created: bool,
    project_name: String,
    metadata: se_store::ProjectionRecord,
    row: se_core::ops::AgentRow,
    agent_created: bool,
    human: HumanId,
    home: PathBuf,
    repo_path: PathBuf,
    key: IdempotencyKey,
    progress: InitProgress,
}

fn finish_output(
    args: FinalizeArgs,
    configuration: &ConfigFile,
) -> Result<(AnyOutput, Option<CommittedWrite>)> {
    let next = AgentCommand::launch_in_home(&args.row.id, &args.home, &args.id, true)
        .map(|command| NextStep {
            text: "Launch your first agent".into(),
            command: command.command,
            argv: command.argv,
        })
        .ok_or_else(|| scope::unreadable("first launch command", AgentCommand::HOME_UNAVAILABLE))?;
    let output = project::build_init_output(
        project::InitOutputParts {
            id: args.id,
            outcome: if args.created {
                InitOutcome::Created
            } else {
                InitOutcome::AlreadyPresent
            },
            project_name: args.project_name,
            metadata: args.metadata,
            row: args.row,
            agent_created: args.agent_created,
            human: args.human,
            os_user: String::new(),
            home: args.home.display().to_string(),
            repo_root: args.repo_path.display().to_string(),
            git: None,
            import_hint: None,
            native_server_port: 0,
            idempotency_key: args.key.clone(),
            changed: args.progress.changed,
            next,
        },
        configuration,
    )?
    .into();
    let committed = (!args.progress.events.is_empty()).then(|| CommittedWrite {
        operation: "project.init".into(),
        key: Some(args.key),
        natural_events: Vec::new(),
        committed_events: args.progress.events,
    });
    Ok((output, committed))
}

struct InitTarget<'a> {
    human: &'a HumanId,
    input: &'a ProjectInit,
    project_name: &'a str,
    root: &'a NativePath,
}

async fn verify_existing_agent_before_config(
    context: &ExecutionContext,
    admission: &Admission,
    target: &InitTarget<'_>,
    deadline: &Deadline,
) -> Result<()> {
    let (reg_input, reg_name, reg_root) = (
        target.input.clone(),
        target.project_name.to_owned(),
        target.root.clone(),
    );
    let existing_project = with_snapshot(context, admission, deadline, move |snap, _| {
        project::find_registered_project(snap, &reg_input, &reg_name, &reg_root)
    })
    .await?;
    let Some(project_id) = existing_project else {
        return Ok(());
    };
    let project_admission = Admission {
        actor: Actor::Human(target.human.clone()),
        scope: Scope::Project(project_id),
        session: None,
        generation: admission.generation,
    };
    let agent_name = target.input.agent.clone();
    let existing_agent = with_snapshot(context, &project_admission, deadline, move |snap, _| {
        project::find_saved_agent(snap, &agent_name)
    })
    .await?;
    let Some(agent_id) = existing_agent else {
        return Ok(());
    };
    let row = with_snapshot(
        context,
        &project_admission,
        deadline,
        move |snap, admission| {
            project::read_saved_agent(
                &mut Cx {
                    read: snap,
                    admission,
                },
                &agent_id,
            )
        },
    )
    .await?;
    project::verify_saved_agent(&row, target.input)
}

async fn prepare_configuration(
    context: &ExecutionContext,
    admission: &Admission,
    target: &InitTarget<'_>,
    kernel: &Kernel,
    deadline: &Deadline,
    progress: &mut InitProgress,
) -> Result<ConfigFile> {
    verify_existing_agent_before_config(context, admission, target, deadline).await?;
    let base = kernel.configuration().cloned().unwrap_or_default();
    crate::harness_setup::preset::prepare_init_configuration(
        context,
        admission,
        target.input,
        base,
        deadline,
        &mut progress.changed,
    )
    .await
}

fn active_session_profile(
    context: &ExecutionContext,
    project_admission: &Admission,
    agent: &se_types::AgentId,
) -> Result<crate::ActiveSessionProfile> {
    match (&project_admission.scope, context.custody.get()) {
        (Scope::Project(project), Some(custody)) => custody.active_session_profile(project, agent),
        _ => Ok(crate::ActiveSessionProfile::None),
    }
}

fn live_profile_clause(
    active: &Result<crate::ActiveSessionProfile>,
    saved: &str,
    changed: bool,
) -> Option<String> {
    match active {
        Ok(crate::ActiveSessionProfile::None) => None,
        Ok(crate::ActiveSessionProfile::Running(live)) if live != saved => Some(format!(
            " (applies at next launch; the running session is still {live})"
        )),
        Ok(crate::ActiveSessionProfile::Running(_)) if changed => Some(
            " (applies at next launch; the running session keeps its launch-time permissions until restarted)".into(),
        ),
        Ok(crate::ActiveSessionProfile::Running(_)) => None,
        Ok(crate::ActiveSessionProfile::RunningUnknown) if changed => Some(
            " (applies at next launch; the running session keeps its launch-time permissions until restarted)".into(),
        ),
        Ok(crate::ActiveSessionProfile::RunningUnknown) => Some(
            " (launch-time profile unrecorded; the running session keeps its launch-time permissions until restarted)".into(),
        ),
        Err(_) => Some(
            " (running session profile unreadable; any running session keeps its launch-time permissions until restarted)".into(),
        ),
    }
}

async fn sync_initial_agent_profile(
    env: &InitEnv<'_>,
    input: &ProjectInit,
    row: se_core::ops::AgentRow,
    configuration: &ConfigFile,
    progress: &mut InitProgress,
) -> Result<(se_core::ops::AgentRow, bool)> {
    let Some(target_profile) = input.requested_profile() else {
        return Ok((row, false));
    };
    let (row_check, config_check, check_profile) = (
        row.clone(),
        configuration.clone(),
        target_profile.to_owned(),
    );
    let needs_sync = with_snapshot(
        env.context,
        env.admission,
        env.deadline,
        move |snap, admission| {
            project::agent_profile_needs_sync(
                &mut Cx {
                    read: snap,
                    admission,
                },
                &config_check,
                &row_check,
                &check_profile,
            )
        },
    )
    .await?;
    if !needs_sync {
        return Ok((row, false));
    }
    let op = project::initial_agent_profile_op(&row.id, input, target_profile)?;
    match run_kernel_op(env, "config.set", op, configuration.clone(), progress).await? {
        AnyOutput::ConfigSet(_) => {
            let active = active_session_profile(env.context, env.admission, &row.id);
            let note = live_profile_clause(&active, target_profile, true).unwrap_or_default();
            progress.changed.push(format!(
                "updated {} permission profile to {}{note}",
                row.name, target_profile
            ));
        }
        _ => {
            return Err(scope::unreadable(
                "initial agent profile",
                "atomic preset profile update did not return its receipt",
            ));
        }
    }
    let agent_id = row.id.clone();
    let updated = with_snapshot(
        env.context,
        env.admission,
        env.deadline,
        move |snap, admission| {
            project::read_saved_agent(
                &mut Cx {
                    read: snap,
                    admission,
                },
                &agent_id,
            )
        },
    )
    .await?;
    Ok((updated, true))
}

async fn sync_and_warn_preset(
    env: &InitEnv<'_>,
    input: &ProjectInit,
    (row, agent_created): (se_core::ops::AgentRow, bool),
    configuration: &ConfigFile,
    progress: &mut InitProgress,
) -> Result<se_core::ops::AgentRow> {
    let (row, synced) = if agent_created {
        (row, false)
    } else {
        sync_initial_agent_profile(env, input, row, configuration, progress).await?
    };
    if !agent_created && !synced {
        let active = active_session_profile(env.context, env.admission, &row.id);
        if let Some(note) = live_profile_clause(&active, &row.profile, false) {
            progress.changed.push(format!(
                "note: {} permission profile is {}{note}",
                row.name, row.profile
            ));
        }
    }
    if let Some(preset) = input.preset {
        let (updated, config_for_warn) = (row.id.clone(), configuration.clone());
        if let Some(warning) = with_snapshot(
            env.context,
            env.admission,
            env.deadline,
            move |snap, admission| {
                project::other_agent_profile_warning(
                    &mut Cx {
                        read: snap,
                        admission,
                    },
                    &config_for_warn,
                    &updated,
                    preset,
                )
            },
        )
        .await?
        {
            progress.changed.push(warning);
        }
    }
    Ok(row)
}

fn project_scope(human: &HumanId, id: &ProjectId, generation: u64) -> Admission {
    Admission {
        actor: Actor::Human(human.clone()),
        scope: Scope::Project(id.clone()),
        session: None,
        generation,
    }
}

fn require_registry_owner(admission: &Admission) -> Result<HumanId> {
    match (&admission.actor, admission.session.is_none()) {
        (Actor::Human(owner), true) if admission.scope == Scope::Registry => Ok(owner.clone()),
        (Actor::Human(_), _)
        | (Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_), _) => {
            Err(SeError::new(se_types::Detail::OwnerRequired(
                se_types::details::OwnerRequired {
                    op: "project.init".into(),
                },
            )))
        }
    }
}

pub(super) async fn execute(
    context: ExecutionContext,
    mut input: ProjectInit,
    admission: Admission,
    kernel: Kernel,
    terminal: HumanTerminal,
    deadline: &Deadline,
) -> Result<(AnyOutput, Option<CommittedWrite>)> {
    let human = require_registry_owner(&admission)?;
    input.validate()?;
    let base_config = kernel.configuration().cloned().unwrap_or_default();
    crate::harness_setup::preset::normalize_init_harness(&base_config, &mut input)?;
    let (root, repo_path, project_name) = resolve_root_and_name(&input)?;
    let mut progress = InitProgress::default();
    let target = InitTarget {
        human: &human,
        input: &input,
        project_name: &project_name,
        root: &root,
    };
    let configuration = prepare_configuration(
        &context,
        &admission,
        &target,
        &kernel,
        deadline,
        &mut progress,
    )
    .await?;
    let (id, created) = ensure_project(
        &context,
        &admission,
        &input,
        &project_name,
        &root,
        deadline,
        &mut progress,
    )
    .await
    .map_err(|err| progress.wrap_error(err, None, &input.idempotency_key))?;
    let project_admission = project_scope(&human, &id, admission.generation);
    ensure_project_owner(
        &context,
        &project_admission,
        &input,
        &id,
        deadline,
        &mut progress,
    )
    .await
    .map_err(|err| progress.wrap_error(err, Some(&id), &input.idempotency_key))?;
    let env = InitEnv {
        context: &context,
        admission: &project_admission,
        terminal: &terminal,
        deadline,
    };
    let (agent_id, agent_created) =
        ensure_initial_agent(&env, &input, &configuration, &mut progress)
            .await
            .map_err(|err| progress.wrap_error(err, Some(&id), &input.idempotency_key))?;
    let (metadata, project_name, row) =
        read_final_state(&context, &project_admission, &id, &agent_id, deadline)
            .await
            .map_err(|err| progress.wrap_error(err, Some(&id), &input.idempotency_key))?;
    project::verify_saved_agent(&row, &input)
        .map_err(|err| progress.wrap_error(err, Some(&id), &input.idempotency_key))?;
    let row = sync_and_warn_preset(
        &env,
        &input,
        (row, agent_created),
        &configuration,
        &mut progress,
    )
    .await
    .map_err(|err| progress.wrap_error(err, Some(&id), &input.idempotency_key))?;
    let key = input.idempotency_key.clone();
    let final_id = id.clone();
    finish_output(
        FinalizeArgs {
            id,
            created,
            project_name,
            metadata,
            row,
            agent_created,
            human,
            home: context.state_directory,
            repo_path,
            key: key.clone(),
            progress: progress.clone(),
        },
        &configuration,
    )
    .map_err(|err| progress.wrap_error(err, Some(&final_id), &key))
}
