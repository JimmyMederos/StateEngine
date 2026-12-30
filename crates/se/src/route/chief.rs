//! `se chief launch | resume | stop`: the Owner's controls for the Chief of
//! Staff's process. They resolve the coordination home and its Chief of Staff
//! from the Owner's own read, then run as the ordinary agent launch or stop
//! in the home's scope, so every launch, resume and stop rule still applies.
use super::select;
use crate::bootstrap::Bootstrap;
use se_core::{ops::AnyOp, store_error::store_error};
use se_store::{Actor, Admission, Scope, Snapshot, SqliteReader, SqliteSnapshot};
use se_types::{AgentId, Detail, ProjectId, Read, Result, SeError, details};

fn is_control(op: &AnyOp) -> bool {
    matches!(
        op,
        AnyOp::ChiefLaunch(_) | AnyOp::ChiefResume(_) | AnyOp::ChiefStop(_)
    )
}

fn refused(reason: &str, next_step: &str) -> SeError {
    SeError::new(Detail::CapabilityInvalid(details::CapabilityInvalid {
        subject: "Chief of Staff".into(),
        reason: reason.into(),
        next_step: next_step.into(),
    }))
}

/// The agent operation a `se chief` control runs, aimed at the coordination
/// home: the admission names the home, and the forwarded selections follow it.
fn control(
    op: AnyOp,
    admission: &mut Admission,
    snapshot: &mut SqliteSnapshot,
    selections: &mut se_core::ops::CliSelections,
) -> Result<AnyOp> {
    let name = op.meta().name;
    if !matches!(
        (&admission.actor, &admission.session),
        (Actor::Human(_), None)
    ) {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired { op: name.into() },
        )));
    }
    let coordination = match snapshot.coordination().map_err(|e| store_error(&e))? {
        Read::Present { value } => value,
        Read::Unknown { what } => return Err(se_core::scope::unreadable("Chief of Staff", &what)),
        Read::Absent { checked } => {
            return Err(se_core::scope::unreadable("Chief of Staff", &checked));
        }
        Read::Unreadable { source, reason, .. } => {
            return Err(se_core::scope::unreadable(&source, &reason));
        }
    };
    let Some((home, chief)) = coordination
        .home
        .and_then(|home| home.chief.map(|chief| (home.project, chief.agent)))
    else {
        return Err(refused(
            "this data home has no Chief of Staff",
            "Run se chief init, then retry.",
        ));
    };
    admission.scope = Scope::Project(home);
    selections.agent = Some(chief.to_string());
    Ok(match op {
        AnyOp::ChiefLaunch(se_core::ops::ChiefLaunch(mut launch))
        | AnyOp::ChiefResume(se_core::ops::ChiefResume(mut launch)) => {
            launch.owner_agent = Some(chief.to_string());
            AnyOp::AgentLaunch(launch)
        }
        AnyOp::ChiefStop(se_core::ops::ChiefStop(mut stop)) => {
            stop.owner_agent = Some(chief.to_string());
            AnyOp::AgentStop(stop)
        }
        other => other,
    })
}

/// The operations StateEngine prints with the home's exact ID for the Chief
/// of Staff (launch, resume and stop receipts, and the read-only replies
/// history). Every other operation refuses that ID like any hidden project.
fn printed_for_chief(op: &AnyOp) -> bool {
    matches!(
        op,
        AnyOp::AgentLaunch(_)
            | AnyOp::AgentStop(_)
            | AnyOp::HistoryList(_)
            | AnyOp::HistorySearch(_)
    )
}

fn is_history(op: &AnyOp) -> bool {
    matches!(op, AnyOp::HistoryList(_) | AnyOp::HistorySearch(_))
}

fn is_owner_home_mail(op: &AnyOp) -> bool {
    matches!(
        op,
        AnyOp::MessageInbox(_)
            | AnyOp::MessageList(_)
            | AnyOp::MessageRead(_)
            | AnyOp::MessageDismiss(_)
            | AnyOp::MessageSend(_)
    )
}

fn coordination_home_id(snapshot: &mut SqliteSnapshot) -> Result<Option<ProjectId>> {
    match snapshot.coordination().map_err(|e| store_error(&e))? {
        Read::Present { value } => Ok(value.home.map(|home| home.project)),
        Read::Absent { .. } | Read::Unknown { .. } => Ok(None),
        Read::Unreadable { source, reason, .. } => {
            Err(se_core::scope::unreadable(&source, &reason))
        }
    }
}

/// Choose the admitted project, with the Chief of Staff's own rules first:
/// `--as <Chief of Staff>` without `-p`, and the Owner's printed commands
/// for it with its home's exact ID, act in its coordination home, which no
/// other project selector or folder names. Naming a project for its seat is
/// refused with the bare form.
pub(super) fn select_scope(
    cx: &Bootstrap,
    reader: &SqliteReader,
    snapshot: &mut SqliteSnapshot,
    caller: &mut super::admit::Caller,
    selections: &mut se_core::ops::CliSelections,
    op: &mut AnyOp,
) -> Result<()> {
    let admission = &mut caller.admission;
    if is_control(op) {
        let control_op = std::mem::replace(op, AnyOp::ChiefStatus(Default::default()));
        *op = control(control_op, admission, snapshot, selections)?;
        return Ok(());
    }
    // Only the Owner reads coordination facts; anyone else keeps the
    // ordinary selection and its own refusal.
    if !matches!(
        (&admission.actor, &admission.session),
        (Actor::Human(_), None)
    ) {
        return select::apply(cx, snapshot, admission, op);
    }
    let seat = cx.selections.act_as.as_deref();
    let chief_seat = match seat {
        Some(seat) => seat_in(reader, snapshot, admission, seat, &cx.cwd)?,
        None => None,
    };
    let chief_home = match (cx.project.as_deref(), cx.selections.agent.as_deref()) {
        (Some(project), Some(agent)) if printed_for_chief(op) => {
            seat_in(reader, snapshot, admission, agent, &cx.cwd)?
                .filter(|(home, _)| home.as_str() == project)
                .map(|(home, _)| home)
        }
        (Some(project), None) if is_history(op) || is_owner_home_mail(op) => {
            coordination_home_id(snapshot)?.filter(|home| home.as_str() == project)
        }
        (None, Some(agent)) if is_history(op) => {
            seat_in(reader, snapshot, admission, agent, &cx.cwd)?.map(|(home, _)| home)
        }
        _ => None,
    };
    match (&chief_seat, cx.project.is_some(), chief_home) {
        (Some((home, _)), false, _) => admission.scope = Scope::Project(home.clone()),
        (_, _, Some(home)) => admission.scope = Scope::Project(home),
        _ => select::apply(cx, snapshot, admission, op)?,
    }
    if let (Some((_, chief)), Some(seat), Scope::Project(project), true) =
        (&chief_seat, seat, &admission.scope, cx.project.is_some())
    {
        refuse_seat_project(reader, admission, project, seat, chief)?;
    }
    Ok(())
}

/// The coordination home and its Chief of Staff when `seat` names it, from
/// the Owner's own read of `home`: the bare `se mcp --as <chief>` form.
pub(crate) fn seat(
    home: &std::path::Path,
    seat: &str,
    cwd: &std::path::Path,
) -> Result<Option<(ProjectId, AgentId)>> {
    let (reader, admission) = select::owner_registry(home)?;
    let mut snapshot = select::open_snapshot(&reader, &admission)?;
    let read = seat_in(&reader, &mut snapshot, &admission, seat, cwd);
    super::execute::finish_read(read, snapshot.close().map_err(|e| store_error(&e)))
}

/// [`seat`] through an Owner snapshot that is already open. The exact ID
/// always names the Chief of Staff; its saved name does unless the project
/// containing `cwd` has its own agent of that name, which keeps its seat.
fn seat_in(
    reader: &SqliteReader,
    snapshot: &mut SqliteSnapshot,
    admission: &Admission,
    seat: &str,
    cwd: &std::path::Path,
) -> Result<Option<(ProjectId, AgentId)>> {
    let chief = match snapshot.coordination().map_err(|e| store_error(&e))? {
        Read::Present { value } => value
            .home
            .and_then(|home| home.chief.map(|chief| (home.project, chief))),
        // No home yet, or a store too old to hold one.
        Read::Absent { .. } | Read::Unknown { .. } => None,
        Read::Unreadable { source, reason, .. } => {
            return Err(se_core::scope::unreadable(&source, &reason));
        }
    };
    let Some((home, chief)) = chief else {
        return Ok(None);
    };
    if chief.agent.as_str() == seat {
        return Ok(Some((home, chief.agent)));
    }
    if chief.name != seat {
        return Ok(None);
    }
    if let Some(project) = select::cwd_project(snapshot, admission, cwd)?
        && project_has_seat(reader, admission, &project, seat)?
    {
        return Ok(None);
    }
    Ok(Some((home, chief.agent)))
}

/// Whether `project` has an active agent named or identified `seat`, read
/// by the Owner in that project. Store failures are reported, not "none".
/// The caller's own reader serves it, so a read-only caller stays read-only.
fn project_has_seat(
    reader: &SqliteReader,
    owner: &Admission,
    project: &ProjectId,
    seat: &str,
) -> Result<bool> {
    let mut admission = owner.clone();
    admission.scope = Scope::Project(project.clone());
    let mut snapshot = select::open_snapshot(reader, &admission)?;
    // An unknown agent name is the selector's usage refusal; anything else
    // is a read that confirmed nothing.
    let found = match se_core::external_seat::resolve(&mut snapshot, seat, false) {
        Ok(_) => Ok(true),
        Err(error) if error.code() == se_types::Code::UsageInvalidValue => Ok(false),
        Err(error) => Err(error),
    };
    super::execute::finish_read(found, snapshot.close().map_err(|e| store_error(&e)))
}

/// Refuse a project selector for the Chief of Staff's seat: it connects only
/// from its coordination home. A project's own agent with the same name is
/// that project's seat, not the Chief of Staff.
pub(crate) fn refuse_project(
    home: &std::path::Path,
    project: &ProjectId,
    seat: &str,
    chief: &AgentId,
) -> Result<()> {
    let (reader, owner) = select::owner_registry(home)?;
    refuse_seat_project(&reader, &owner, project, seat, chief)
}

/// [`refuse_project`] through an Owner reader that is already open.
fn refuse_seat_project(
    reader: &SqliteReader,
    owner: &Admission,
    project: &ProjectId,
    seat: &str,
    chief: &AgentId,
) -> Result<()> {
    if chief.as_str() == seat || !project_has_seat(reader, owner, project, seat)? {
        return Err(SeError::invalid(
            "--project",
            &format!(
                "no project for the Chief of Staff, which acts from its own coordination home: drop --project, for example se mcp --stdio --as {seat}"
            ),
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn project_seat_wins_over_chief_through_a_directory_alias()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::{fs, os::unix::fs::symlink};
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().simple().to_string());
    drop(super::files::Files::create(&root)?);
    let home = root.join("h");
    let repo = root.join("repo");
    let alias = root.join("alias");
    fs::create_dir(&repo)?;
    symlink(&repo, &alias)?;
    let run = |args: &[&str]| {
        let mut command = vec!["se".into(), "--home".into(), home.clone().into_os_string()];
        command.extend(args.iter().map(std::ffi::OsString::from));
        crate::run(command, super::execute::dispatch)
    };
    let path = repo.to_str().ok_or("repo")?;
    let init = [
        "init",
        "--repo",
        path,
        "--no-provider-mcp",
        "--agent",
        "boss",
    ];
    assert_eq!(run(&init)?, 0);
    assert_eq!(run(&["chief", "init", "--name", "boss"])?, 0);
    assert!(seat(&home, "boss", &root)?.is_some());
    let through_alias = seat(&home, "boss", &alias)?;
    fs::remove_dir_all(root)?;
    assert!(through_alias.is_none());
    Ok(())
}
