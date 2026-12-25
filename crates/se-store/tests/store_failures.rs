use se_store::*;
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/capture_fixture.rs"]
#[allow(
    dead_code,
    reason = "Failure cases share typed session/source fixtures."
)]
mod capture_fixture;

/// Protects: store reference failures — unknown message identifiers are a missing-reference refusal naming the identifier, never unreadable storage.
#[test]
fn unknown_message_mark_is_not_unreadable_storage() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let id = message()?;
    let error = direct
        .append(
            f.batch(
                f.owner_project(),
                None,
                vec![EventBody::MessageRead {
                    message: id.clone(),
                    recipient: Actor::Human(f.owner.clone()),
                }],
            )?,
            &*lease,
        )
        .err()
        .ok_or("unknown message mark committed")?;
    assert_eq!(error.code, StoreErrorCode::ReferenceMissing);
    assert!(
        error.cause.contains(id.as_str()),
        "missing-reference refusal omitted the caller's identifier: {error}"
    );
    Ok(())
}

/// Protects: store reference failures — a capture against an unknown source refuses as not-found and rolls back its turn/progress together.
#[test]
fn unknown_capture_source_is_not_unreadable_storage() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let sid = capture_fixture::session()?;
    let source = capture_fixture::record()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request(&format!("fixture-store_failures-48-{}", serial()))?),
            vec![
                capture_fixture::prepared(&f, &sid, &f.a),
                capture_fixture::activated(&sid)?,
            ],
        )?,
        &*lease,
    )?;
    let head = direct.info()?.head;
    let error = direct
        .append(
            capture_fixture::capture(&f, &sid, source, b"first", 0, 1, "absent-source")?,
            &*lease,
        )
        .err()
        .ok_or("unknown capture source committed")?;
    assert_eq!(error.code, StoreErrorCode::ReferenceMissing);
    assert!(
        error.cause.replace('-', "").to_ascii_lowercase().contains(
            &source
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
        "missing-reference refusal omitted the source id: {error}"
    );
    assert_eq!(direct.info()?.head, head);
    Ok(())
}

/// Protects: store marker scope — a real message addressed to B cannot be marked by A naming itself as recipient, and that refusal names the message rather than unreadable storage.
#[test]
fn marker_for_another_recipient_is_a_scoped_reference_refusal() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let id = message()?;
    direct.append(
        f.send(
            Actor::Agent(f.a.clone()),
            Actor::Agent(f.b.clone()),
            id.clone(),
            "for B",
            "recipient-setup",
        )?,
        &*lease,
    )?;
    let head = direct.info()?.head;
    let error = direct
        .append(
            f.batch(
                f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone())),
                None,
                vec![EventBody::MessageRead {
                    message: id.clone(),
                    recipient: Actor::Agent(f.a.clone()),
                }],
            )?,
            &*lease,
        )
        .err()
        .ok_or("foreign-recipient marker committed")?;
    assert!(
        matches!(
            error.code,
            StoreErrorCode::ReferenceMissing | StoreErrorCode::ScopeMismatch
        ),
        "recipient mismatch became unreadable storage: {error}"
    );
    assert!(
        error.cause.contains(id.as_str()),
        "recipient refusal omitted the message id: {error}"
    );
    assert_eq!(direct.info()?.head, head);
    Ok(())
}

fn seed_edited_acp_profile(
    f: &Fixture,
) -> Result<(se_types::AgentId, Profile, Profile), Box<dyn std::error::Error>> {
    let (mut direct, lease) = f.direct()?;
    // Seed earlier unrelated events so the target agent's principals.first_seq > 1.
    for index in 0..3 {
        direct.append(
            f.send(
                Actor::Agent(f.a.clone()),
                Actor::Agent(f.b.clone()),
                message()?,
                &format!("earlier event {index}"),
                &format!("profile-head-seed-{index}"),
            )?,
            &*lease,
        )?;
    }
    let target = agent()?;
    let initial = Profile {
        provider_settings: Default::default(),
        provider: Provider::Acp,
        harness: Some("h1".into()),
        model: None,
        permission: PermissionProfile::WorkspaceWrite,
        named_profile: "default".into(),
        effort: None,
        external: false,
    };
    let updated = Profile {
        harness: Some("h2".into()),
        ..initial.clone()
    };
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("profile-head-register")?),
            vec![
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(target.clone()),
                    kind: PrincipalKind::Agent,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: "profile-bounded".into(),
                    role: String::new(),
                    ephemeral: None,
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: target.clone(),
                    profile: initial.clone(),
                    expected: Expected::Absent,
                },
            ],
        )?,
        &*lease,
    )?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("profile-head-update")?),
            vec![EventBody::ProfileSaved {
                agent: target.clone(),
                profile: updated.clone(),
                expected: revision(1)?,
            }],
        )?,
        &*lease,
    )?;
    direct.close()?;
    Ok((target, initial, updated))
}

#[test]
fn profile_head_bounds_original_lookup_by_first_seq_and_refuses_missing_initial_event() -> Check {
    let f = Fixture::new()?;
    let (target, initial, updated) = seed_edited_acp_profile(&f)?;

    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let owner_scope = ReadScope {
        admission: f.owner_project(),
        visibility: Visibility::Owner,
    };
    let mut snap = reader.snapshot(owner_scope.clone())?;
    let head = present(snap.profile(target.clone())?)?;
    assert_eq!(head.revision.value.get(), 2);
    assert!(
        matches!(&head.current.body, EventBody::ProfileSaved { profile, .. } if profile == &updated),
        "expected updated profile as current"
    );
    let original = head.original.as_deref().ok_or("missing original profile")?;
    assert!(
        matches!(&original.body, EventBody::ProfileSaved { profile, .. } if profile == &initial),
        "expected initial profile as original"
    );
    let first_profile_seq = i64::try_from(original.position.sequence())?;
    snap.close()?;
    drop(reader);

    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    let plan: Vec<String> = db
        .prepare(
            "EXPLAIN QUERY PLAN SELECT e.seq FROM events e INDEXED BY events_scope_seq JOIN aux_data a ON a.event_seq=e.seq WHERE e.project_id=?1 AND e.seq>=COALESCE((SELECT first_seq FROM principals WHERE project_id=?1 AND principal_id=?3),0) AND e.seq<?4 AND e.kind='profile.saved' AND e.entity_revision=1 AND json_extract(a.facts,'$.agent')=?2 ORDER BY e.seq ASC LIMIT 1",
        )?
        .query_map(rusqlite::params![&[0u8; 16][..], target.as_str(), &[0u8; 16][..], 999i64], |r| {
            r.get::<_, String>(3)
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert!(
        plan.iter().any(|step| {
            step.contains("events_scope_seq") && step.contains("seq>?") && step.contains("seq<?")
        }),
        "profile_head query plan must bound seq on events_scope_seq: {plan:?}"
    );

    // Removing the initial revision-1 profile.saved event must surface as Unreadable,
    // never silently fall back to current.
    db.execute_batch(
        "DROP TRIGGER events_no_delete; DROP TRIGGER aux_data_no_delete; PRAGMA foreign_keys = OFF;",
    )?;
    db.execute(
        "DELETE FROM aux_data WHERE event_seq=?",
        [first_profile_seq],
    )?;
    db.execute("DELETE FROM events WHERE seq=?", [first_profile_seq])?;
    drop(db);

    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snap = reader.snapshot(owner_scope)?;
    let error = snap
        .profile(target)
        .err()
        .ok_or("missing initial profile.saved event was silently accepted")?;
    assert_eq!(error.code, StoreErrorCode::Unreadable, "{error}");
    snap.close()?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[path = "support/store_faults.rs"]
mod native_faults;
