//! Reviewer check: retiring an ephemeral agent that still holds an assignment
//! must never make that assignment, the captain or the project unclosable.
//! Typed store events stand in for the native coordinator; nothing here
//! claims a real provider process.
use se_store::*;
use se_types::{AgentId, EventId, WorkAction, WorkAddressing};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

/// The floor message every assignment state carries. Its own identity is the
/// identity the opening assignment is recorded under.
fn floor(
    addressees: Vec<AgentId>,
    action: WorkAction,
    kind: &str,
    body: &str,
    refs: Vec<EventId>,
) -> Result<EventBody<InputText>, Box<dyn std::error::Error>> {
    Ok(EventBody::WorkMessageSent {
        message: message()?,
        work: WorkAddressing { action, addressees },
        kind: kind.into(),
        body: InputText::Inline(body.into()),
        refs,
        reply_to: None,
        quiet: false,
    })
}

/// One event batch whose first event carries `id` as its own identity.
fn with_identity(
    f: &Fixture,
    key: &str,
    id: EventId,
    bodies: Vec<EventBody<InputText>>,
) -> Result<AtomicBatch, Box<dyn std::error::Error>> {
    let mut batch = f.batch(f.owner_project(), Some(request(key)?), bodies)?;
    batch.events[0].header.event = id;
    Ok(batch)
}

/// Protects: a retired holder's assignment can still be closed, and the
/// project can still lose its captain and be removed afterwards.
#[test]
fn retiring_a_holder_leaves_its_work_closable() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let helper = agent()?;
    let witness = register_ephemeral_helper(&f, &mut d, &lease, &helper)?;
    change_captain(
        &f,
        &mut d,
        &lease,
        "captain",
        Some(Actor::Agent(f.a.clone())),
        Expected::Absent,
    )?;
    let opening = open_assignment(&f, &mut d, &lease, &helper)?;
    retire_helper(&f, &mut d, &lease, &helper)?;
    close_assignment(
        &f,
        &mut d,
        &lease,
        &helper,
        &opening,
        se_store::assignment::AssignmentTransition::Done,
    )?;
    change_captain(&f, &mut d, &lease, "clear", None, revision(1)?)?;
    remove_project(&f, &mut d, &lease, witness)?;
    let mut read = d.snapshot(ReadScope {
        admission: f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        visibility: Visibility::Owner,
    })?;
    let head = present(read.project(f.project.clone())?)?;
    assert!(matches!(
        head.current.body,
        EventBody::ProjectRemoved { project: ref id, .. } if id == &f.project
    ));
    read.close()?;
    d.close()?;
    Ok(())
}

/// Register the ephemeral helper the assignment will hold; returns the
/// principal-registration witness a later project removal must carry.
fn register_ephemeral_helper(
    f: &Fixture,
    d: &mut SqliteDirect,
    lease: &Lease,
    helper: &AgentId,
) -> Result<EventId, Box<dyn std::error::Error>> {
    let registered = d.append(
        f.batch(
            f.owner_project(),
            Some(request("helper")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(helper.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: Some(Actor::Agent(f.a.clone())),
                name: "Helper".into(),
                role: String::new(),
                ephemeral: Some(EphemeralSpec {
                    one_shot: false,
                    ttl_seconds: 3600,
                    idle_ttl: false,
                    worktree: None,
                }),
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    Ok(registered.primary_event)
}

/// Appoint or clear the project captain under one request key.
fn change_captain(
    f: &Fixture,
    d: &mut SqliteDirect,
    lease: &Lease,
    key: &str,
    captain: Option<Actor>,
    expected: Expected,
) -> Result<(), Box<dyn std::error::Error>> {
    d.append(
        f.batch(
            f.owner_project(),
            Some(request(key)?),
            vec![EventBody::ProjectCaptainChanged {
                project: f.project.clone(),
                captain,
                expected,
            }],
        )?,
        lease,
    )?;
    Ok(())
}

/// Open the assignment the helper will hold and return its event identity.
fn open_assignment(
    f: &Fixture,
    d: &mut SqliteDirect,
    lease: &Lease,
    helper: &AgentId,
) -> Result<EventId, Box<dyn std::error::Error>> {
    let opening = event()?;
    d.append(
        with_identity(
            f,
            "open",
            opening.clone(),
            vec![
                floor(
                    vec![helper.clone()],
                    WorkAction::Assign,
                    "task",
                    "Take this work.",
                    vec![],
                )?,
                EventBody::AssignmentOpened {
                    project: f.project.clone(),
                    assignment: opening.clone(),
                    assignee: helper.clone(),
                    captain: Some(Actor::Agent(f.a.clone())),
                    floor_event: opening.clone(),
                    expected: Expected::Absent,
                },
            ],
        )?,
        lease,
    )?;
    Ok(opening)
}

/// Expire the assignment's holder.
fn retire_helper(
    f: &Fixture,
    d: &mut SqliteDirect,
    lease: &Lease,
    helper: &AgentId,
) -> Result<(), Box<dyn std::error::Error>> {
    d.append(
        f.batch(
            f.owner_project(),
            Some(request("retire")?),
            vec![EventBody::AgentRetired {
                agent: helper.clone(),
                reason: RetirementReason::Expired,
                final_session: None,
            }],
        )?,
        lease,
    )?;
    Ok(())
}

/// Close the held assignment. The outcome of held work is recorded in a floor
/// message naming its retired assignee, so retirement can never strand it.
fn close_assignment(
    f: &Fixture,
    d: &mut SqliteDirect,
    lease: &Lease,
    helper: &AgentId,
    opening: &EventId,
    action: se_store::assignment::AssignmentTransition,
) -> Result<(), Box<dyn std::error::Error>> {
    let closing = event()?;
    let (work, kind) = match action {
        se_store::assignment::AssignmentTransition::Done => (WorkAction::Notify, "done"),
        se_store::assignment::AssignmentTransition::HandBack => (WorkAction::Return, "handoff"),
        se_store::assignment::AssignmentTransition::Accept
        | se_store::assignment::AssignmentTransition::Block => {
            return Err("only a closing action settles held work".into());
        }
    };
    d.append(
        with_identity(
            f,
            "close",
            closing.clone(),
            vec![
                floor(
                    vec![helper.clone(), f.a.clone()],
                    work,
                    kind,
                    "Closed by the project owner.",
                    vec![opening.clone()],
                )?,
                EventBody::AssignmentTransitioned {
                    assignment: opening.clone(),
                    action,
                    captain: Some(Actor::Agent(f.a.clone())),
                    floor_event: closing,
                    expected: revision(1)?,
                },
            ],
        )?,
        lease,
    )?;
    Ok(())
}

/// Remove the project as its owner, carrying the registration witness.
fn remove_project(
    f: &Fixture,
    d: &mut SqliteDirect,
    lease: &Lease,
    witness: EventId,
) -> Result<(), Box<dyn std::error::Error>> {
    d.append(
        f.batch(
            f.admission(
                Scope::Project(f.project.clone()),
                Actor::Human(f.owner.clone()),
            ),
            Some(request("remove")?),
            vec![EventBody::ProjectRemoved {
                project: f.project.clone(),
                expected: revision(1)?,
                witnesses: vec![witness],
                preserved: vec!["User files and immutable history retained".into()],
            }],
        )?,
        lease,
    )?;
    Ok(())
}

/// Protects: the allowance is only for held work. A retired agent with no
/// assignment still takes no new work mail.
#[test]
fn a_retired_agent_with_no_assignment_takes_no_work() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let helper = agent()?;
    d.append(
        f.batch(
            f.owner_project(),
            Some(request("helper")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(helper.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: Some(Actor::Agent(f.a.clone())),
                name: "Helper".into(),
                role: String::new(),
                ephemeral: Some(EphemeralSpec {
                    one_shot: false,
                    ttl_seconds: 3600,
                    idle_ttl: false,
                    worktree: None,
                }),
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    d.append(
        f.batch(
            f.owner_project(),
            Some(request("retire")?),
            vec![EventBody::AgentRetired {
                agent: helper.clone(),
                reason: RetirementReason::Expired,
                final_session: None,
            }],
        )?,
        &*lease,
    )?;
    let error = d
        .append(
            f.batch(
                f.owner_project(),
                Some(request("work")?),
                vec![floor(
                    vec![helper],
                    WorkAction::Assign,
                    "task",
                    "New work.",
                    vec![],
                )?],
            )?,
            &*lease,
        )
        .err()
        .ok_or("a retired agent took new work")?;
    assert!(
        error.cause.contains("retired"),
        "unexpected refusal: {}",
        error.cause
    );
    d.close()?;
    Ok(())
}

/// Protects: retiring a holder never makes it a target for new work, and never
/// makes the work it already holds unclosable. Both closing actions are proven
/// because a retiree may finish its work or hand it back.
#[test]
fn a_retired_holder_refuses_new_work_and_can_still_close() -> Check {
    for action in [
        se_store::assignment::AssignmentTransition::Done,
        se_store::assignment::AssignmentTransition::HandBack,
    ] {
        held_work(action)?;
    }
    Ok(())
}

fn held_work(action: se_store::assignment::AssignmentTransition) -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let helper = agent()?;
    let witness = register_ephemeral_helper(&f, &mut d, &lease, &helper)?;
    change_captain(
        &f,
        &mut d,
        &lease,
        "captain",
        Some(Actor::Agent(f.a.clone())),
        Expected::Absent,
    )?;
    let held = open_assignment(&f, &mut d, &lease, &helper)?;
    retire_helper(&f, &mut d, &lease, &helper)?;
    // The only floor an opening may carry is `Assign`/"task", which is not a
    // closing message, so a retiree is refused before the opening itself lands.
    let second = event()?;
    let opened = d
        .append(
            with_identity(
                &f,
                "second-opening",
                second.clone(),
                vec![
                    floor(
                        vec![helper.clone()],
                        WorkAction::Assign,
                        "task",
                        "A second assignment must be refused.",
                        vec![],
                    )?,
                    EventBody::AssignmentOpened {
                        project: f.project.clone(),
                        assignment: second.clone(),
                        assignee: helper.clone(),
                        captain: Some(Actor::Agent(f.a.clone())),
                        floor_event: second,
                        expected: Expected::Absent,
                    },
                ],
            )?,
            &*lease,
        )
        .err()
        .ok_or("a retired holder took a second assignment")?;
    assert!(
        opened.cause.contains("retired"),
        "unexpected second-assignment refusal: {}",
        opened.cause
    );
    let asked = d
        .append(
            f.batch(
                f.owner_project(),
                Some(request("new-work")?),
                vec![floor(
                    vec![helper.clone()],
                    WorkAction::Question,
                    "question",
                    "A question is new work, not a settlement of held work.",
                    vec![],
                )?],
            )?,
            &*lease,
        )
        .err()
        .ok_or("a retired holder took new work mail")?;
    assert!(
        asked.cause.contains("retired"),
        "unexpected work-mail refusal: {}",
        asked.cause
    );
    close_assignment(&f, &mut d, &lease, &helper, &held, action)?;
    change_captain(&f, &mut d, &lease, "clear", None, revision(1)?)?;
    remove_project(&f, &mut d, &lease, witness)?;
    d.close()?;
    Ok(())
}
