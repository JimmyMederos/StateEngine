//! One reading of a project projection row: a repository project, the
//! coordination home, or a removed project. Every event kind is named here, so
//! adding one forces this fold to decide whether it can head a project row.
use se_store::{EventBody, ProjectionRecord, Root};
use se_types::{HumanId, ProjectId};

/// What a project row currently is, with its registered Owner.
#[derive(Clone, Debug)]
pub enum ProjectRow {
    /// An active repository project at its latest name and roots. Its ID comes
    /// from its registration: project rows are registry-scoped.
    Repository {
        project: ProjectId,
        owner: HumanId,
        name: String,
        roots: Vec<Root>,
    },
    /// The data home's rootless coordination home; never a repository.
    CoordinationHome { owner: HumanId, name: String },
    /// A removed repository project. It keeps its registered Owner.
    Removed { owner: HumanId },
}

impl ProjectRow {
    pub fn owner(&self) -> &HumanId {
        match self {
            Self::Repository { owner, .. }
            | Self::CoordinationHome { owner, .. }
            | Self::Removed { owner } => owner,
        }
    }
}

/// One project's current row from an open snapshot; absent or contradictory
/// rows are named refusals, never a guess.
pub fn current<S: se_store::Snapshot>(
    snapshot: &mut S,
    project: se_types::ProjectId,
    subject: &str,
) -> se_types::Result<ProjectRow> {
    let record = crate::scope::require_present(
        snapshot
            .project(project)
            .map_err(|e| crate::store_error::store_error(&e))?,
        subject,
        "Relaunch the agent in a registered project.",
    )?;
    read(&record).map_err(|why| crate::scope::unreadable(subject, why))
}

/// Visit every active project record in an Owner-visibility snapshot's
/// complete paged inventory, read under `budget`. An incomplete, stalled or
/// over-long inventory is a named refusal, never a partial answer.
pub fn each_project<S: se_store::Snapshot>(
    snapshot: &mut S,
    subject: &str,
    budget: fn(Option<se_types::Cursor>) -> se_types::Result<se_store::ReadBudget>,
    mut visit: impl FnMut(&ProjectionRecord) -> se_types::Result<()>,
) -> se_types::Result<()> {
    let refuse = |why| crate::scope::unreadable(subject, why);
    let mut after = None;
    for _ in 0..64 {
        let page = snapshot
            .projects(budget(after)?)
            .map_err(|e| crate::store_error::store_error(&e))?;
        page.items().iter().try_for_each(&mut visit)?;
        match page.next() {
            Some(_) if page.items().is_empty() => return Err(refuse("nonprogressing inventory")),
            Some(next) => after = Some(next.clone()),
            None if page.window().complete() => return Ok(()),
            None => return Err(refuse("finite window is incomplete")),
        }
    }
    Err(refuse(
        "more than 6400 projects; select one project explicitly",
    ))
}

/// The IDs of every active repository project named `name`, so a caller can
/// prove its bound project is the only one rather than guess between two
/// folders that share a name.
pub fn repositories_named<S: se_store::Snapshot>(
    snapshot: &mut S,
    name: &str,
) -> se_types::Result<Vec<se_types::ProjectId>> {
    let mut named = Vec::new();
    let budget = crate::ops::stop_plan::budget;
    each_project(snapshot, "registered project names", budget, |record| {
        match read(record)
            .map_err(|why| crate::scope::unreadable("registered project names", why))?
        {
            ProjectRow::Repository {
                project,
                name: found,
                ..
            } if found == name => named.push(project),
            ProjectRow::Repository { .. }
            | ProjectRow::CoordinationHome { .. }
            | ProjectRow::Removed { .. } => {}
        }
        Ok(())
    })?;
    Ok(named)
}

/// Fold a project row from its original and current events. The error names
/// why the row is not a project row at all, never a fallback guess.
pub fn read(record: &ProjectionRecord) -> Result<ProjectRow, &'static str> {
    let original = record.original.as_deref().unwrap_or(&record.current);
    fold(&original.body, &record.current.body)
}

/// Fold a row's original and current event bodies.
pub fn fold<T>(
    original: &EventBody<T>,
    current: &EventBody<T>,
) -> Result<ProjectRow, &'static str> {
    match (row_event(original), row_event(current)) {
        (RowEvent::Registered { project, owner, .. }, current) => {
            let (project, owner) = (project.clone(), owner.clone());
            match current {
                RowEvent::Registered { name, roots, .. } | RowEvent::Updated { name, roots } => {
                    Ok(ProjectRow::Repository {
                        project,
                        owner,
                        name: name.to_owned(),
                        roots: roots.to_vec(),
                    })
                }
                RowEvent::Moved { name, to } => Ok(ProjectRow::Repository {
                    project,
                    owner,
                    name: name.to_owned(),
                    roots: vec![to.clone()],
                }),
                RowEvent::Removed => Ok(ProjectRow::Removed { owner }),
                RowEvent::HomeCreated { .. } | RowEvent::NotProjectRow => {
                    Err("a registered project row has a contradictory latest event")
                }
            }
        }
        (RowEvent::HomeCreated { .. }, RowEvent::HomeCreated { owner, name }) => {
            Ok(ProjectRow::CoordinationHome {
                owner: owner.clone(),
                name: name.to_owned(),
            })
        }
        (RowEvent::HomeCreated { .. }, _) => {
            Err("the coordination home row has a contradictory latest event")
        }
        (
            RowEvent::Updated { .. }
            | RowEvent::Moved { .. }
            | RowEvent::Removed
            | RowEvent::NotProjectRow,
            _,
        ) => Err("original project registration is unavailable"),
    }
}

enum RowEvent<'a> {
    Registered {
        project: &'a ProjectId,
        owner: &'a HumanId,
        name: &'a str,
        roots: &'a [Root],
    },
    Updated {
        name: &'a str,
        roots: &'a [Root],
    },
    Moved {
        name: &'a str,
        to: &'a Root,
    },
    Removed,
    HomeCreated {
        owner: &'a HumanId,
        name: &'a str,
    },
    NotProjectRow,
}

fn row_event<T>(body: &EventBody<T>) -> RowEvent<'_> {
    use EventBody::*;
    match body {
        ProjectRegistered {
            project,
            owner,
            name,
            roots,
            ..
        } => RowEvent::Registered {
            project,
            owner,
            name,
            roots,
        },
        ProjectUpdated { name, roots, .. } => RowEvent::Updated { name, roots },
        ProjectMoved { name, to, .. } => RowEvent::Moved { name, to },
        ProjectRemoved { .. } => RowEvent::Removed,
        CoordinationHomeCreated { owner, name, .. } => RowEvent::HomeCreated { owner, name },
        ChannelRecorded { .. }
        | RemoteSecurity { .. }
        | RemoteMessageAttributed { .. }
        | RemoteLaunchAttributed { .. }
        | RemoteDelegateAttributed { .. }
        | RemoteMailboxRecorded { .. }
        | ProjectCaptainChanged { .. }
        | CaptainMessageRouted { .. }
        | ChiefDesignated { .. }
        | ProjectAttached { .. }
        | ProjectAttachmentRevoked { .. }
        | ChiefDirectiveRouted { .. }
        | AssignmentOpened { .. }
        | AssignmentTransitioned { .. }
        | PrincipalRegistered { .. }
        | PrincipalRenamed { .. }
        | PrincipalRoleUpdated { .. }
        | AgentRetired { .. }
        | AgentMoved { .. }
        | AliasImported { .. }
        | ProfileSaved { .. }
        | GrantRecorded { .. }
        | SessionPrepared { .. }
        | SessionActivated { .. }
        | SessionEnded { .. }
        | SessionRevoked { .. }
        | CredentialIssued { .. }
        | CredentialActivated { .. }
        | CredentialRotated { .. }
        | CredentialRevoked { .. }
        | MessageSent { .. }
        | WorkMessageSent { .. }
        | MessageDelivered { .. }
        | MessageRead { .. }
        | MessageDismissed { .. }
        | MessageSuperseded { .. }
        | DecisionProposed { .. }
        | DecisionRatified { .. }
        | DecisionRejected { .. }
        | DecisionRetracted { .. }
        | DecisionSuperseded { .. }
        | SessionTurn { .. }
        | SessionTurnPublished { .. }
        | CaptureSource { .. }
        | CaptureProgress { .. }
        | CaptureVerified { .. }
        | CaptureFailed { .. }
        | CaptureSuppressed { .. }
        | ProcessRegistered { .. }
        | ProcessTransition { .. }
        | WorkingStateSet { .. }
        | CursorRecorded { .. }
        | CursorAcknowledged { .. }
        | EffectRequested { .. }
        | EffectOffered { .. }
        | EffectSettled { .. }
        | IntegrationRecorded { .. }
        | RuntimeOwnerEstablished { .. }
        | RuntimeHandoverRecorded { .. }
        | BackupRecorded { .. }
        | ImportStarted { .. }
        | ImportProgress { .. }
        | ImportFinished { .. }
        | ImportUnreadable { .. }
        | LegacyRetained { .. }
        | TurnErased { .. }
        | MessageErased { .. }
        | ErasureRequested { .. }
        | ErasureCompleted { .. }
        | RecoveryRecorded { .. } => RowEvent::NotProjectRow,
    }
}

#[cfg(test)]
#[path = "project_row_tests.rs"]
mod tests;
