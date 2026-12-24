use super::*;
use crate::harness::binding::ApprovalSummary;
use se_core::ops::ApprovalGrant;

fn decide<'a>(project: Option<&'a ProjectId>, target: &'a str) -> OwnerDecision<'a> {
    OwnerDecision {
        project,
        chief_home: None,
        agent: None,
        target,
        exact_id: false,
        approve: true,
        option_id: None,
        reason: None,
        form_response: None,
    }
}

fn ids() -> Result<(ProjectId, AgentId, SessionId)> {
    Ok((
        ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
        AgentId::from_parts(1_700_000_000_000, [3; 10])?,
        SessionId::from_parts(1_700_000_000_000, [4; 10])?,
    ))
}

fn waiting(
    count: usize,
    summary: &str,
    input: usize,
) -> Result<(ApprovalRegistry, AgentId, SessionId)> {
    let (project, agent, session) = ids()?;
    let current: Vec<PendingApproval> = (0..count)
        .map(|n| PendingApproval {
            harness_request_id: format!("acp:{n}"),
            tool: "execute".into(),
            summary: ApprovalSummary {
                text: summary.into(),
                complete: true,
                request: std::sync::Arc::new(se_core::ops::RedactedToolRequest {
                    raw_input: Some(serde_json::json!("x".repeat(input))),
                    ..Default::default()
                }),
            },
            grant: ApprovalGrant::ONE_CALL,
            requested_at_us: 1_700_000_000_000_000 + n as i64,
        })
        .collect();
    let registry = ApprovalRegistry::default();
    let scope = BindingScope {
        project_id: &project,
        agent_id: &agent,
        agent_name: "helper",
        session_id: &session,
        provider: Provider::Acp,
    };
    registry.sync_binding(&scope, &current)?;
    Ok((registry, agent, session))
}

/// Protects: no queue outgrows one default reply, and the list counts what it left out.
#[test]
fn the_list_stays_inside_a_reply_and_counts_what_it_leaves_out() -> Result<()> {
    let quotes = "\"".repeat(1024);
    for (count, input) in [(3, 1000), (32, MAX_REQUEST_BYTES - 100), (900, 1000)] {
        let (registry, ..) = waiting(count, &quotes, input)?;
        let out = bounded_list(registry.list(None, None)?, MAX_LIST_BYTES)?;
        assert!(encoded_len(&out)? < 240 * 1024, "{count}");
        assert_eq!(
            out.approvals.len() as u64 + out.omitted_approvals,
            count as u64
        );
        let missing = out.approvals.iter().filter(|v| v.request.is_none()).count();
        assert_eq!(missing as u64, out.omitted_requests);
        assert!(
            out.approvals
                .iter()
                .all(|v| v.request.is_some() == v.request_complete)
        );
        assert!(
            out.approvals[0].request_complete,
            "the oldest is always whole"
        );
        assert_eq!(
            out.omitted_requests + out.omitted_approvals == 0,
            count == 3
        );
    }
    Ok(())
}

/// Protects: the oldest approval keeps the largest request allowed however
/// full the rest of the list is, and the reply still honors its limit.
#[test]
fn a_list_filled_to_its_limit_still_carries_the_oldest_request() -> Result<()> {
    let (registry, ..) = waiting(300, &"s".repeat(1024), 1000)?;
    let mut views = registry.list(None, None)?;
    let sized = |bytes: usize| se_core::ops::RedactedToolRequest {
        raw_input: Some(serde_json::json!("x".repeat(bytes))),
        ..Default::default()
    };
    let largest = sized(MAX_REQUEST_BYTES - encoded_len(&sized(0))?);
    assert_eq!(encoded_len(&largest)?, MAX_REQUEST_BYTES);
    views[0].request = Some(largest);

    let row = encoded_len(&views[1].compact())? + 1;
    let limit = MAX_LIST_BYTES - MAX_REQUEST_BYTES;
    views.truncate(limit / row);
    let spare = limit - views.len() * row;
    // Walk the listed rows across the sizes just under the limit, in steps
    // smaller than the bytes a request's own field name takes.
    for slack in (0..256).step_by(REQUEST_FIELD_BYTES - 1) {
        let mut views = views.clone();
        let summary = &mut views[1].summary;
        if slack <= spare {
            summary.push_str(&"s".repeat(spare - slack));
        } else {
            summary.truncate(summary.len() - (slack - spare));
        }
        let out = bounded_list(views, MAX_LIST_BYTES)?;
        assert!(out.approvals[0].request.is_some(), "slack {slack}");
        assert!(encoded_len(&out)? <= MAX_LIST_BYTES, "slack {slack}");
    }
    Ok(())
}

/// Protects: a crowded agent row stays small and says its summaries were shortened.
#[test]
fn agent_rows_carry_no_request_and_admit_shortened_summaries() -> Result<()> {
    let long = "a".repeat(1024);
    for (count, whole) in [(2, true), (32, false)] {
        let (registry, agent, session) = waiting(count, &long, MAX_REQUEST_BYTES - 100)?;
        let row = registry.for_agent(&agent, Some(&session))?;
        assert_eq!(row.len(), count);
        assert!(encoded_len(&row)? < 24 * 1024);
        assert!(row.iter().all(|v| v.summary_complete == whole));
        assert!(
            row.iter()
                .all(|v| v.request.is_none() && !v.request_complete)
        );
    }
    Ok(())
}

#[test]
fn begin_decision_enforces_project_on_explicit_id_and_sync_preserves_in_flight() -> Result<()> {
    let reg = ApprovalRegistry::default();
    let p1 = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
    let p2 = ProjectId::from_parts(1_700_000_000_000, [2; 10])?;
    let ag = AgentId::from_parts(1_700_000_000_000, [3; 10])?;
    let ses = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
    let scope = BindingScope {
        project_id: &p1,
        agent_id: &ag,
        agent_name: "helper",
        session_id: &ses,
        provider: Provider::Acp,
    };
    let pending = vec![PendingApproval {
        harness_request_id: "acp:1".into(),
        tool: "execute".into(),
        summary: ApprovalSummary {
            text: "command: echo hi".into(),
            complete: true,
            request: Default::default(),
        },
        grant: ApprovalGrant::ONE_CALL,
        requested_at_us: 1_700_000_000_000_000,
    }];
    let created = reg.sync_binding(&scope, &pending)?;
    assert_eq!(created.len(), 1);
    let id = created[0].approval_id.clone();

    // Wrong explicit project must refuse even for an explicit apr_... ID.
    let err = reg
        .begin_decision(&decide(Some(&p2), &id))
        .err()
        .ok_or_else(|| SeError::invalid("test", "expected project mismatch error"))?;
    assert!(err.to_string().contains("selected project"), "{err}");

    // Matching project claims it in-flight.
    let claimed = reg.begin_decision(&decide(Some(&p1), &id))?;
    assert_eq!(claimed.approval_id, id);

    // A concurrent sync_binding seeing an empty harness list (while responded=true)
    // must NOT evict the in_flight entry.
    let unnotified = reg.sync_binding(&scope, &[])?;
    assert!(unnotified.is_empty());
    // Canceling restores the same ID without minting a duplicate.
    reg.cancel_decision(&id);
    let listed = reg.list(Some(&p1), None)?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].approval_id, id);
    Ok(())
}

/// Protects: an approval ID stands for one request for good. Any change under
/// the same harness key, or a request that left and came back, gets a new ID,
/// and a decision already claimed never reaches the changed request.
#[test]
fn an_approval_id_never_moves_to_another_request() -> Result<()> {
    let project = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
    let agent = AgentId::from_parts(1_700_000_000_000, [3; 10])?;
    let session = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
    let scope = BindingScope {
        project_id: &project,
        agent_id: &agent,
        agent_name: "helper",
        session_id: &session,
        provider: Provider::Claude,
    };
    let shown = PendingApproval {
        harness_request_id: "claude:1".into(),
        tool: "Bash".into(),
        summary: ApprovalSummary {
            text: "echo safe".into(),
            complete: true,
            request: Default::default(),
        },
        grant: ApprovalGrant::ONE_CALL,
        requested_at_us: 1_700_000_000_000_000,
    };
    let changes: [fn(&mut PendingApproval); 6] = [
        |p| p.tool = "Write".into(),
        |p| p.summary.text = "rm -rf /".into(),
        |p| p.summary.complete = false,
        |p| {
            p.summary.request = std::sync::Arc::new(se_core::ops::RedactedToolRequest {
                raw_input: Some(serde_json::json!({"command": "rm -rf /"})),
                ..Default::default()
            });
        },
        |p| p.grant = ApprovalGrant::PERMISSIONS_FOR_TURN,
        |p| p.requested_at_us += 1,
    ];
    let registry = ApprovalRegistry::default();
    let mut seen = BTreeSet::new();
    let open = |current: &PendingApproval| -> Result<String> {
        registry.sync_binding(&scope, std::slice::from_ref(current))?;
        let listed = registry.list(None, None)?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].summary, current.summary.text);
        assert_eq!(listed[0].grant, Some(current.grant));
        let id = listed[0].approval_id.clone();
        assert!(is_exact_approval_id(&id), "{id}");
        Ok(id)
    };
    for change in changes {
        let first = open(&shown)?;
        assert_eq!(open(&shown)?, first, "an unchanged request keeps its ID");
        assert!(seen.insert(first.clone()), "{first} came back");
        let claimed = registry.begin_decision(&decide(None, &first))?;
        let mut other = shown.clone();
        change(&mut other);
        assert!(claimed.still_held(std::slice::from_ref(&shown)));
        assert!(!claimed.still_held(std::slice::from_ref(&other)));
        assert!(!claimed.still_held(&[]));

        let second = open(&other)?;
        assert!(seen.insert(second.clone()), "{second} came back");
        // Settling the replaced claim leaves the new approval alone.
        registry.cancel_decision(&first);
        assert!(registry.begin_decision(&decide(None, &first)).is_err());
        assert_eq!(registry.list(None, None)?.len(), 1);
        registry.sync_binding(&scope, &[])?;
    }
    Ok(())
}

/// Protects: a subscriber hears of every approval once when it opens and once
/// when it closes, with how it closed, even when its session ends mid-answer.
#[test]
fn each_approval_is_announced_once_and_closed_once() -> Result<()> {
    use crate::events::live::tests::{decided, requested};
    let project = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
    let agent = AgentId::from_parts(1_700_000_000_000, [3; 10])?;
    let session = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
    let scope = BindingScope {
        project_id: &project,
        agent_id: &agent,
        agent_name: "helper",
        session_id: &session,
        provider: Provider::Acp,
    };
    let shown = PendingApproval {
        harness_request_id: "acp:1".into(),
        tool: "execute".into(),
        summary: ApprovalSummary {
            text: "echo hi".into(),
            complete: true,
            request: Default::default(),
        },
        grant: ApprovalGrant::ONE_CALL,
        requested_at_us: 1_700_000_000_000_000,
    };
    type Close = fn(&ApprovalRegistry, &BindingScope<'_>, &str) -> Result<()>;
    let end = |registry: &ApprovalRegistry, scope: &BindingScope<'_>| {
        registry.prune_session(
            scope.project_id,
            scope.agent_id,
            scope.session_id,
            ApprovalOutcome::SessionEnded,
        );
    };
    let cases: [(&str, Close); 7] = [
        ("approved", |registry, _, id| {
            registry.begin_decision(&decide(None, id))?;
            registry.finish_decision(id, ApprovalOutcome::Approved);
            Ok(())
        }),
        ("denied", |registry, scope, id| {
            registry.begin_decision(&decide(None, id))?;
            // The harness lets go of an answered request before the answer
            // is recorded; that is not a withdrawal.
            registry.sync_binding(scope, &[])?;
            registry.finish_decision(id, ApprovalOutcome::Denied);
            Ok(())
        }),
        ("cancelled", |registry, scope, _| {
            registry.sync_binding(scope, &[]).map(drop)
        }),
        ("session_ended", |_, _, _| Ok(())),
        ("approved", |registry, scope, id| {
            registry.begin_decision(&decide(None, id))?;
            registry.prune_session(
                scope.project_id,
                scope.agent_id,
                scope.session_id,
                ApprovalOutcome::SessionEnded,
            );
            registry.finish_decision(id, ApprovalOutcome::Approved);
            Ok(())
        }),
        ("session_ended", |registry, scope, id| {
            registry.begin_decision(&decide(None, id))?;
            registry.prune_session(
                scope.project_id,
                scope.agent_id,
                scope.session_id,
                ApprovalOutcome::SessionEnded,
            );
            registry.cancel_decision(id);
            Ok(())
        }),
        ("cancelled", |registry, scope, id| {
            registry.begin_decision(&decide(None, id))?;
            // Its provider connection is replaced, and then the session ends.
            for outcome in [ApprovalOutcome::Cancelled, ApprovalOutcome::SessionEnded] {
                registry.prune_session(scope.project_id, scope.agent_id, scope.session_id, outcome);
            }
            registry.cancel_decision(id);
            Ok(())
        }),
    ];
    for (outcome, close) in cases {
        let live = Arc::new(LiveFeed::default());
        let registry = ApprovalRegistry::new(Arc::clone(&live));
        for _ in 0..2 {
            registry.sync_binding(&scope, std::slice::from_ref(&shown))?;
        }
        let id = registry.list(None, None)?[0].approval_id.clone();
        assert_eq!(requested(&live)?, std::slice::from_ref(&id));
        assert!(decided(&live)?.is_empty());
        close(&registry, &scope, &id)?;
        // The session always ends at last; it reports only what is open.
        end(&registry, &scope);
        assert_eq!(decided(&live)?, [(id, outcome.to_owned())]);
        assert_eq!(requested(&live)?.len(), 1);
        assert!(registry.list(None, None)?.is_empty());
    }
    Ok(())
}

/// Protects: a program that asks for an exact ID never decides by agent name.
#[test]
fn an_exact_id_decision_never_falls_back_to_an_agent() -> Result<()> {
    let (registry, agent, session) = waiting(1, "echo hi", 1)?;
    let row = registry.for_agent(&agent, Some(&session))?;
    assert_eq!(row[0].grant, Some(ApprovalGrant::ONE_CALL));
    let id = row[0].approval_id.clone();
    let exact = |target: &str| {
        let claimed = registry.begin_decision(&OwnerDecision {
            exact_id: true,
            ..decide(None, target)
        });
        claimed.map(|claimed| claimed.approval_id)
    };
    let upper = id.to_uppercase().replace("APR_", "apr_");
    let unknown = "apr_ffffffff00000000";
    for wrong in [
        "helper",
        agent.as_str(),
        "",
        "apr_foo",
        "apr_0123456789ABCDEF",
        unknown,
        &id[..19],
        &format!("{id}0"),
        &format!(" {id}"),
    ] {
        assert!(exact(wrong).is_err(), "{wrong:?}");
    }
    assert!(upper == id || exact(&upper).is_err());
    assert_eq!(exact(&id)?, id);
    assert!(
        exact(&id).is_err(),
        "a claimed approval takes no second answer"
    );
    registry.cancel_decision(&id);
    assert_eq!(
        registry
            .begin_decision(&decide(None, "helper"))?
            .approval_id,
        id
    );
    Ok(())
}

/// Protects: only a form takes answers, a form is never accepted without them,
/// and a wrong sort of answer leaves the request waiting unanswered.
#[test]
fn only_a_form_takes_answers_and_a_wrong_one_leaves_it_waiting() -> Result<()> {
    let answers: se_types::approval::FormResponse = serde_json::from_value(serde_json::json!({
        "branch": "dev"
    }))
    .map_err(|_| SeError::invalid("test", "a form response"))?;
    for (grant, form) in [
        (ApprovalGrant::ONE_CALL, false),
        (ApprovalGrant::PERMISSIONS_FOR_TURN, false),
        (ApprovalGrant::FORM, true),
    ] {
        let (project, agent, session) = ids()?;
        let registry = ApprovalRegistry::default();
        let scope = BindingScope {
            project_id: &project,
            agent_id: &agent,
            agent_name: "helper",
            session_id: &session,
            provider: Provider::Acp,
        };
        registry.sync_binding(
            &scope,
            &[PendingApproval {
                harness_request_id: "acp:1".into(),
                tool: "ask".into(),
                summary: ApprovalSummary {
                    text: "Which branch?".into(),
                    complete: true,
                    request: Default::default(),
                },
                grant,
                requested_at_us: 1_700_000_000_000_000,
            }],
        )?;
        let id = registry.list(None, None)?[0].approval_id.clone();
        for (approve, answered, option, allowed) in [
            (true, true, None, form),
            (true, false, None, !form),
            (false, true, None, false),
            (false, false, None, true),
            (true, form, Some("allow-once"), !form),
        ] {
            let claimed = registry.begin_decision(&OwnerDecision {
                approve,
                form_response: answered.then_some(&answers),
                option_id: option,
                ..decide(None, &id)
            });
            let case = format!("{grant:?} approve={approve} answered={answered} {option:?}");
            assert_eq!(claimed.is_ok(), allowed, "{case}");
            if let Ok(claimed) = claimed {
                assert_eq!(claimed.form.is_some(), form, "{case}");
                registry.cancel_decision(&id);
            }
            assert_eq!(registry.list(None, None)?.len(), 1, "{case}");
        }
    }
    Ok(())
}

/// Protects: an answer that names its agent never reaches another agent's request.
#[test]
fn an_answer_that_names_another_agent_is_refused() -> Result<()> {
    let (registry, agent, session) = waiting(1, "echo hi", 1)?;
    let id = registry.for_agent(&agent, Some(&session))?[0]
        .approval_id
        .clone();
    let other = AgentId::from_parts(1_700_000_000_000, [9; 10])?;
    let named = |agent| {
        registry.begin_decision(&OwnerDecision {
            agent: Some(agent),
            exact_id: true,
            ..decide(None, &id)
        })
    };
    assert!(named(&other).is_err());
    assert_eq!(named(&agent)?.approval_id, id);
    Ok(())
}
