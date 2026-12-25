//! A temporary agent's worktree is recorded with the agent itself, reads back
//! exactly, and leaves the record of an agent without one unchanged.
use se_store::*;
use se_types::{AgentId, NativePath};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

fn worktree(f: &Fixture, branch: &str, base_sha: &str) -> Case<DelegateWorktree> {
    Ok(DelegateWorktree {
        path: NativePath::from_local(f.home.join("worktrees").join("helper"))?,
        branch: branch.into(),
        base_sha: base_sha.into(),
    })
}

type Case<T> = Result<T, Box<dyn std::error::Error>>;

fn registration(
    f: &Fixture,
    child: &AgentId,
    worktree: Option<DelegateWorktree>,
) -> Case<AtomicBatch> {
    f.batch(
        f.owner_project(),
        Some(request(&format!("register-{}", serial()))?),
        vec![EventBody::PrincipalRegistered {
            principal: Actor::Agent(child.clone()),
            kind: PrincipalKind::Agent,
            owner: f.owner.clone(),
            created_by: Some(Actor::Agent(f.a.clone())),
            name: format!("helper-{}", serial()),
            role: "helper".into(),
            ephemeral: Some(EphemeralSpec {
                one_shot: true,
                ttl_seconds: 600,
                idle_ttl: false,
                worktree,
            }),
            expected: Expected::Absent,
        }],
    )
}

fn recorded(store: &SqliteDirect, f: &Fixture, child: &AgentId) -> Case<Option<DelegateWorktree>> {
    let mut read = store.snapshot(f.scoped(Visibility::Owner))?;
    let head = present(read.principal(Actor::Agent(child.clone()))?)?;
    read.close()?;
    match head.current.body {
        EventBody::PrincipalRegistered {
            ephemeral: Some(spec),
            ..
        } => Ok(spec.worktree),
        _ => Err("not a temporary agent".into()),
    }
}

fn principal_facts(f: &Fixture) -> Case<Vec<serde_json::Value>> {
    let db = rusqlite::Connection::open_with_flags(
        f.options.state_directory.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut rows = db.prepare(
        "SELECT a.facts FROM aux_data a JOIN events e ON e.seq=a.event_seq WHERE e.kind='principal.registered' ORDER BY e.seq",
    )?;
    let facts = rows
        .query_map([], |row| row.get::<_, String>(0))?
        .map(|row| Ok(serde_json::from_str(&row?)?))
        .collect::<Case<Vec<_>>>()?;
    Ok(facts)
}

#[test]
fn a_recorded_worktree_reads_back_and_changes_no_other_agent() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let (plain, isolated) = (agent()?, agent()?);
    let expected = worktree(&f, "se/delegate/helper", &"a1".repeat(20))?;
    store.append(registration(&f, &plain, None)?, &*lease)?;
    store.append(
        registration(&f, &isolated, Some(expected.clone()))?,
        &*lease,
    )?;
    assert_eq!(recorded(&store, &f, &plain)?, None);
    assert_eq!(recorded(&store, &f, &isolated)?, Some(expected));

    // A version from before worktrees reads only `ephemeral`, and rejects a
    // field it does not know there, so the worktree is stored beside it.
    let facts = principal_facts(&f)?;
    let [.., before, after] = facts.as_slice() else {
        return Err("both registrations should be stored".into());
    };
    let policy = serde_json::json!({"one_shot": true, "ttl_seconds": 600});
    assert_eq!(before["ephemeral"], policy);
    assert_eq!(before.get("ephemeral_worktree"), None);
    assert_eq!(after["ephemeral"], policy);
    assert_eq!(after["ephemeral_worktree"]["branch"], "se/delegate/helper");
    store.close()?;
    Ok(())
}

#[test]
fn a_worktree_outside_the_delegate_branches_or_without_a_commit_is_refused() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let commit = "0f".repeat(20);
    let long = format!("se/delegate/{}", "a".repeat(65));
    for (branch, base) in [
        ("main", commit.as_str()),
        ("se/delegate/", &commit),
        ("se/delegate/a/b", &commit),
        ("se/delegate/.", &commit),
        ("se/delegate/..", &commit),
        ("se/delegate/a\\b", &commit),
        ("se/delegate/a\u{7}", &commit),
        (&long, &commit),
        ("se/delegate/helper", "HEAD"),
        ("se/delegate/helper", &commit[..12]),
    ] {
        let child = agent()?;
        let batch = registration(&f, &child, Some(worktree(&f, branch, base)?))?;
        let refused = store
            .append(batch, &*lease)
            .err()
            .ok_or_else(|| format!("{branch} at {base} was recorded"))?;
        assert_eq!(
            refused.code,
            StoreErrorCode::EventInvalid,
            "{branch} {base}"
        );
    }
    store.close()?;
    Ok(())
}
