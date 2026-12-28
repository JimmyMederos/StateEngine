//! Find or create the initial saved identity, update its preset if requested, then read it back.
use super::*;
pub(super) fn initial_agent(
    input: &ProjectInit,
    setup: &mut registration::SetupStore<'_>,
    admission: &Admission,
    configuration: &se_config::config_policy::ConfigFile,
    human_only: bool,
) -> Result<(AgentRow, bool, bool)> {
    let mut snap = super::super::select::open_snapshot(setup.store, admission)?;
    let found = project::find_saved_agent(&mut snap, &input.agent);
    let found = execute::finish_read(found, snap.close().map_err(|e| store_error(&e)))?;
    let (agent, created) = match found {
        Some(agent) => (agent, false),
        None => match run_direct(
            project::initial_agent_op(input)?,
            "setup creates a safe saved identity without claiming human presence",
            human_only,
            setup,
            admission,
            configuration,
        )? {
            AnyOutput::AgentCreate(value) => (
                value.value.agent.id,
                value.value.outcome == AgentOutcome::Created,
            ),
            _ => {
                return Err(scope::unreadable(
                    "initial agent",
                    "atomic identity/profile creation did not return its receipt",
                ));
            }
        },
    };
    let mut row = read_saved_agent(setup.store, admission, &agent)?;
    project::verify_saved_agent(&row, input)?;
    let mut profile_updated = false;
    let target_profile = input.requested_profile();
    let needs_sync = if !created && let Some(target_profile) = target_profile {
        let mut snap = super::super::select::open_snapshot(setup.store, admission)?;
        let res = project::agent_profile_needs_sync(
            &mut Cx {
                read: &mut snap,
                admission,
            },
            configuration,
            &row,
            target_profile,
        );
        execute::finish_read(res, snap.close().map_err(|e| store_error(&e)))?
    } else {
        false
    };
    if let Some(target_profile) = target_profile
        && needs_sync
    {
        match run_direct(
            project::initial_agent_profile_op(&agent, input, target_profile)?,
            "setup updates a safe preset profile without claiming human presence",
            human_only,
            setup,
            admission,
            configuration,
        )? {
            AnyOutput::ConfigSet(_) => {}
            _ => {
                return Err(scope::unreadable(
                    "initial agent profile",
                    "atomic preset profile update did not return its receipt",
                ));
            }
        }
        row = read_saved_agent(setup.store, admission, &agent)?;
        profile_updated = true;
    }
    Ok((row, created, profile_updated))
}
fn read_saved_agent(
    store: &mut SqliteDirect,
    admission: &Admission,
    agent: &AgentId,
) -> Result<AgentRow> {
    let mut snap = super::super::select::open_snapshot(store, admission)?;
    let row = project::read_saved_agent(
        &mut Cx {
            read: &mut snap,
            admission,
        },
        agent,
    );
    execute::finish_read(row, snap.close().map_err(|e| store_error(&e)))
}
fn run_direct(
    op: AnyOp,
    reason: &str,
    human_only: bool,
    setup: &mut registration::SetupStore<'_>,
    admission: &Admission,
    configuration: &se_config::config_policy::ConfigFile,
) -> Result<AnyOutput> {
    let kernel = Kernel::new(execute::facts()?)?.with_configuration(configuration.clone())?;
    let terminal = if human_only {
        se_core::admission::HumanTerminal::OutsideAgentTree
    } else {
        se_core::admission::HumanTerminal::Refused {
            reason: reason.into(),
        }
    };
    let selections = CliSelections::default();
    match crate::route::direct::execute(
        setup.store,
        setup.lease,
        crate::route::direct::DirectCall {
            admission,
            terminal: &terminal,
            kernel: &kernel,
            op,
            selections: &selections,
            prior_write: true,
        },
    )? {
        crate::route::direct::Outcome::Complete(output) => Ok(output),
        crate::route::direct::Outcome::Committed { output, .. } => {
            setup.committed = true;
            Ok(output)
        }
        crate::route::direct::Outcome::Custody(_) => Err(scope::unreadable(
            "initial agent",
            "setup operation unexpectedly returned a custody plan",
        )),
    }
}
