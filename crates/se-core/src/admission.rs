//! Checks verified adapter observations. DTOs never supply actor or terminal authority.
use crate::registry::{Auth, Effect, Feature, OpMeta, Scope as OpScope};
use se_store::{Actor, Admission, Scope};
use se_types::{Detail, Result, SeError, details};

/// Produced by native same-user/ancestor inspection, not by isatty or an argv flag.
#[derive(Clone, Debug)]
pub enum HumanTerminal {
    OutsideAgentTree,
    Refused { reason: String },
}

/// An owner-approved external seat runs every operation a launched agent may:
/// [`authorize`] still refuses Owner commands, and each operation's own grant
/// and control checks apply. The lease must also bind one project session.
pub fn authorize_external_seat(meta: &OpMeta, admission: &Admission) -> Result<()> {
    authorize(meta, admission)?;
    if !matches!(
        (&admission.actor, &admission.scope, &admission.session),
        (Actor::Agent(_), Scope::Project(_), Some(_))
    ) {
        return Err(SeError::invalid(
            "external seat authority",
            "an active project-scoped external agent session",
        ));
    }
    Ok(())
}

/// Operations that never need a human terminal may tolerate a live host's
/// in-flight launch custody. The caller's ancestry is still checked against
/// every published agent tree and every pending root, and a pending child that
/// could already be runnable still refuses. Only presence stays unproved, so
/// operations that require it keep strict custody.
pub fn allows_live_pending_custody(meta: &OpMeta) -> bool {
    meta.human_only == crate::registry::HumanPolicy::Never
}

/// Whether an unbound guest (no session or seat) may run this operation: a
/// read that needs no identity, an Atlas read, or one of the project reads a
/// guest is shown. MCP discovery advertises a guest exactly these.
pub fn guest_callable(meta: &OpMeta) -> bool {
    meta.effect == Effect::Read
        && (meta.anonymous
            || (meta.feature == Feature::Atlas && meta.auth == Auth::Either)
            || matches!(
                meta.name,
                "project.status" | "captain.show" | "history.event_read"
            ))
}

/// Check principal, session and scope binding. Kernel::plan separately applies
/// the operation's presence policy to the verified HumanTerminal observation.
pub fn authorize(meta: &OpMeta, admission: &Admission) -> Result<()> {
    if matches!(admission.actor, Actor::Guest) && !guest_callable(meta) {
        return Err(SeError::new(Detail::SessionRequired(
            details::SessionRequired {
                op: meta.name.into(),
            },
        )));
    }
    if matches!(admission.actor, Actor::Remote(_)) {
        return Err(SeError::invalid(
            "delegated authority",
            "the closed remote list/watch/send exposure, never local Owner or session operations",
        ));
    }
    match (&admission.actor, meta.auth) {
        (Actor::Agent(_), Auth::Owner) => {
            return Err(SeError::new(Detail::OwnerRequired(
                details::OwnerRequired {
                    op: meta.name.into(),
                },
            )));
        }
        (Actor::Human(_), Auth::Session) => {
            return Err(SeError::new(Detail::SessionRequired(
                details::SessionRequired {
                    op: meta.name.into(),
                },
            )));
        }
        (Actor::Agent(_), Auth::Session | Auth::Either)
        | (Actor::Human(_), Auth::Owner | Auth::Either)
        | (
            Actor::Remote(_) | Actor::Guest | Actor::Chief(_),
            Auth::Owner | Auth::Session | Auth::Either,
        ) => (),
    }
    match (&admission.actor, &admission.scope, &admission.session) {
        (Actor::Agent(_), Scope::Project(_), Some(_)) => (),
        // Only `external_seat::narrow` builds a session-less agent: the
        // verified Owner acting as an external seat, for the operations that
        // need no live session.
        (Actor::Agent(_), Scope::Project(_), None)
            if crate::external_seat::admits_without_session(meta.name) => {}
        (Actor::Agent(_), Scope::Project(_), None) => {
            return Err(SeError::new(Detail::SessionRequired(
                details::SessionRequired {
                    op: meta.name.into(),
                },
            )));
        }
        (Actor::Guest, Scope::Project(_), None) => (),
        // Only the host mints this, for the Chief of Staff's directives on
        // one attached project, after checking who called.
        (Actor::Chief(_), Scope::Project(_), None) if crate::chief::directs(meta.name) => (),
        (Actor::Human(_), _, None) => (),
        (Actor::Agent(_) | Actor::Guest | Actor::Chief(_), Scope::Registry, _)
        | (Actor::Guest | Actor::Chief(_) | Actor::Human(_), _, Some(_))
        | (Actor::Chief(_), Scope::Project(_), None)
        | (Actor::Remote(_), _, _) => return Err(SeError::new(Detail::CapabilityInvalid(details::CapabilityInvalid {subject:"admitted principal".into(),reason:"actor, project scope and session binding disagree".into(),next_step:"Reconnect with the launched session credential; owner commands require a verified owner terminal.".into()}))),
    }
    if matches!(meta.scope, OpScope::Project | OpScope::Session)
        && !matches!(admission.scope, Scope::Project(_))
    {
        return Err(SeError::new(Detail::ProjectRequired(
            details::ProjectRequired { choices: vec![] },
        )));
    }
    Ok(())
}

/// Effective operation metadata (`config.get` for `delegation.*` is
/// home-scoped while saved agent settings remain project-scoped).
pub fn effective_meta(op: &crate::ops::AnyOp) -> OpMeta {
    let mut meta = *op.meta();
    if matches!(op, crate::ops::AnyOp::ConfigGet(input) if input.key.starts_with("delegation.")) {
        meta.scope = OpScope::Home;
    }
    meta
}

pub fn require_human_terminal(
    op: &str,
    admission: &Admission,
    terminal: &HumanTerminal,
) -> Result<()> {
    if !matches!(admission.actor, Actor::Human(_)) {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired { op: op.into() },
        )));
    }
    match terminal {
        HumanTerminal::OutsideAgentTree => Ok(()),
        HumanTerminal::Refused { reason } => Err(SeError::new(Detail::HumanTerminalRequired(
            details::HumanTerminalRequired {
                op: op.into(),
                reason: reason.clone(),
            },
        ))),
    }
}

/// [`authorize`], then each call's presence and owner policy, once before
/// any batch or custody plan; direct and hosted adapters supply `terminal`.
pub fn admit_call(
    op: &crate::ops::AnyOp,
    admission: &Admission,
    terminal: &HumanTerminal,
    configuration: Option<&se_config::config_policy::ConfigFile>,
) -> Result<()> {
    authorize(&effective_meta(op), admission)?;
    if op.requires_human_terminal_with(configuration)? {
        require_human_terminal(op.meta().name, admission, terminal)?;
    }
    if op.requires_owner()? {
        require_owner(op.meta().name, admission)?;
    }
    Ok(())
}

/// A Human admission exists only after the native check placed the caller
/// outside every StateEngine agent tree, so the owner's own standalone agent
/// qualifies and a managed seat, admitted as its Agent, never does.
pub fn require_owner(op: &str, admission: &Admission) -> Result<()> {
    match admission.actor {
        Actor::Human(_) => Ok(()),
        Actor::Agent(_) | Actor::Guest | Actor::Remote(_) | Actor::Chief(_) => Err(SeError::new(
            Detail::OwnerRequired(details::OwnerRequired { op: op.into() }),
        )),
    }
}

pub fn read_scope(admission: &Admission) -> se_store::ReadScope {
    let visibility = match &admission.actor {
        Actor::Human(_) => se_store::Visibility::Owner,
        Actor::Agent(agent) => se_store::Visibility::SelfOnly(agent.clone()),
        Actor::Remote(_) => se_store::Visibility::None,
        Actor::Guest => se_store::Visibility::Guest,
        Actor::Chief(chief) => se_store::Visibility::Chief(chief.clone()),
    };
    se_store::ReadScope {
        admission: admission.clone(),
        visibility,
    }
}

/// Native observations for file-only owner work before a product HumanId exists.
/// There is no serde implementation: these are adapter facts, never CLI arguments.
#[derive(Clone, Debug)]
pub enum AgentTreeCheck {
    Outside,
    Inside {
        record: String,
    },
    /// Only a vanished persistent Windows job relates the caller to a record:
    /// the caller is in some job, so it may be one of that agent's survivors.
    UnobservablePersistentJob {
        record: String,
    },
    Unreadable {
        reason: String,
    },
}
/// Why an owner operation refused a caller related to a recorded agent only by
/// a vanished persistent Windows job, and how the owner recovers. Shared by
/// the CLI owner check and the host's IPC owner check.
pub const UNOBSERVABLE_PERSISTENT_JOB_REMEDY: &str = "A recorded agent's persistent Windows job can no longer be observed, and this process runs inside a Windows job, so it may be one of that agent's surviving descendants. Run the command from a process outside every Windows job, for example a Command Prompt opened from the Run dialog (Win+R, then cmd). Or restart Windows: no descendant survives a restart, and the host retires the earlier boot's record when it next starts.";
#[derive(Clone, Debug)]
pub struct OwnerObservations {
    pub os_owner: String,
    pub agent_tree: AgentTreeCheck,
    pub stdin_console: bool,
    pub stdout_console: bool,
    pub provider_marker: bool,
}
pub fn authorize_file_owner(
    op: &str,
    expected_owner: &str,
    session_present: bool,
    human_only: bool,
    observed: &OwnerObservations,
) -> Result<()> {
    if session_present {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired { op: op.into() },
        )));
    }
    if observed.os_owner.is_empty() {
        return Err(SeError::new(Detail::SourceUnreadable(
            details::SourceUnreadable {
                subject: "native OS owner".into(),
                reason: "owner identity was not established".into(),
                next_step: "Retry in your own terminal after restoring native identity access."
                    .into(),
            },
        )));
    }
    if observed.os_owner != expected_owner {
        return Err(SeError::new(Detail::OsUserMismatch(
            details::OsUserMismatch {
                expected: expected_owner.into(),
                actual: observed.os_owner.clone(),
            },
        )));
    }
    match &observed.agent_tree {
        AgentTreeCheck::Inside {..}=>return Err(SeError::new(Detail::OwnerRequired(details::OwnerRequired {op:op.into()}))),
        AgentTreeCheck::UnobservablePersistentJob { .. } => {
            let mut refusal = SeError::new(Detail::OwnerRequired(details::OwnerRequired { op: op.into() }));
            refusal.body = refusal.body.with_remedy(se_types::Remedy {
                text: UNOBSERVABLE_PERSISTENT_JOB_REMEDY.into(),
                command: None,
            });
            return Err(refusal);
        }
        AgentTreeCheck::Unreadable {reason}=>return Err(SeError::new(Detail::SourceUnreadable(details::SourceUnreadable {subject:"native agent ancestry".into(),reason:reason.clone(),next_step:"Restore access or let the runtime resolve its recorded custody; missing endpoint information is not proof of no agents.".into()}))),
        AgentTreeCheck::Outside=>(),
    }
    if human_only
        && !(observed.stdin_console && observed.stdout_console && !observed.provider_marker)
    {
        return Err(SeError::new(Detail::HumanTerminalRequired(
            details::HumanTerminalRequired {
                op: op.into(),
                reason: format!(
                    "stdin_console={}, stdout_console={}, provider_marker={}; this operation requires a human terminal outside any coding-agent environment",
                    observed.stdin_console, observed.stdout_console, observed.provider_marker
                ),
            },
        )));
    }
    Ok(())
}
