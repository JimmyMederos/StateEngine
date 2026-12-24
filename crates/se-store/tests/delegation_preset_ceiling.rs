//! SQLite write-transaction verification for the delegation preset ceiling:
//! - A ReadOnly parent cannot create, delegate, or reserve a WorkspaceWrite child.
//! - A concurrent parent profile revision change fails with RevisionConflict.
#![cfg(any(target_os = "linux", windows))]
use se_store::*;
use se_types::{AgentId, LifecycleId, Read};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/capture_fixture.rs"]
#[allow(dead_code, reason = "only session preparation helpers are used")]
mod capture;
#[path = "support/wave2_control_fixture.rs"]
#[allow(dead_code, reason = "only grant helpers are used")]
mod control;
#[path = "support/host_fixture.rs"]
#[allow(dead_code, reason = "only the host writer helpers are used")]
mod host_fixture;

type Boxed<T> = Result<T, Box<dyn std::error::Error>>;

struct Store {
    f: Fixture,
    writer: Option<SqliteWriter>,
    client: SqliteClient,
}

impl Store {
    fn new() -> Boxed<Self> {
        let f = Fixture::new()?;
        let (host, lease) = host_fixture::host(&f)?;
        let writer = host.start_writer(host_fixture::options(64)?, lease)?;
        let client = writer.client();
        let store = Self {
            f,
            writer: Some(writer),
            client,
        };
        store.owner_writes(vec![control::grant(&store.f.a, true, Expected::Absent)])?;
        Ok(store)
    }

    fn owner_writes(&self, bodies: Vec<EventBody<InputText>>) -> Boxed<()> {
        let request = request(&format!("ceiling-owner-{}", serial()))?;
        host_fixture::wait(self.client.submit(self.f.batch(
            self.f.owner_project(),
            Some(request),
            bodies,
        )?)?)??;
        Ok(())
    }

    fn profile_revision(&self, agent_id: &AgentId) -> Boxed<Revision> {
        let reader = present(SqliteFactory::open_reader(&self.f.options)?)?;
        let mut snap = reader.snapshot(self.f.scoped(Visibility::Owner))?;
        let saved = match snap.profile(agent_id.clone())? {
            Read::Present { value } => value,
            _ => return Err("expected saved profile".into()),
        };
        snap.close()?;
        Ok(saved.revision)
    }

    fn set_profile(
        &self,
        agent_id: &AgentId,
        permission: PermissionProfile,
        named: &str,
    ) -> Boxed<Revision> {
        let reader = present(SqliteFactory::open_reader(&self.f.options)?)?;
        let mut snap = reader.snapshot(self.f.scoped(Visibility::Owner))?;
        let expected = match snap.profile(agent_id.clone())? {
            Read::Present { value } => Expected::Revision(value.revision),
            Read::Absent { .. } => Expected::Absent,
            _ => return Err("unexpected profile read".into()),
        };
        snap.close()?;
        self.owner_writes(vec![EventBody::ProfileSaved {
            agent: agent_id.clone(),
            profile: Profile {
                provider: Provider::Claude,
                named_profile: named.into(),
                permission,
                provider_settings: Default::default(),
                harness: None,
                model: None,
                effort: None,
                external: false,
            },
            expected,
        }])?;
        self.profile_revision(agent_id)
    }

    fn create_child(
        &self,
        operation: &'static str,
        caller: &AgentId,
        permission: PermissionProfile,
        named: &str,
        parent_profile: Option<Revision>,
    ) -> Boxed<Result<AgentId, Box<StoreError>>> {
        let child = agent()?;
        let mut identity = request(&format!("ceiling-{operation}-{}", serial()))?;
        identity.intent.operation = operation;
        let mut batch = self.f.batch(
            self.f.admission(
                Scope::Project(self.f.project.clone()),
                Actor::Agent(caller.clone()),
            ),
            Some(identity),
            vec![
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(child.clone()),
                    kind: PrincipalKind::Agent,
                    owner: self.f.owner.clone(),
                    created_by: Some(Actor::Agent(caller.clone())),
                    name: child.as_str().into(),
                    role: "helper".into(),
                    ephemeral: Some(EphemeralSpec {
                        one_shot: operation == "delegate.start",
                        ttl_seconds: 600,
                        idle_ttl: false,
                        worktree: None,
                    }),
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: child.clone(),
                    profile: Profile {
                        provider: Provider::Claude,
                        named_profile: named.into(),
                        permission,
                        provider_settings: Default::default(),
                        harness: None,
                        model: None,
                        effort: None,
                        external: false,
                    },
                    expected: Expected::Absent,
                },
            ],
        )?;
        batch.delegated = Some(DelegatedWrite {
            max_active_children: 4,
            ttl_seconds: 3_600,
            max_depth: 2,
            launch_profile: None,
            parent_profile,
            allow_captain_owner_profiles: false,
        });
        Ok(host_fixture::wait(self.client.submit(batch)?)?.map(|_| child))
    }

    fn reserve_child(
        &self,
        caller: &AgentId,
        child: &AgentId,
        launch_profile: Revision,
        parent_profile: Option<Revision>,
    ) -> Boxed<Result<(), Box<StoreError>>> {
        let mut identity = request(&format!("ceiling-launch-{}", serial()))?;
        identity.intent.operation = "agent.launch";
        let session = capture::session()?;
        let mut prepared = capture::prepared(&self.f, &session, child);
        if let EventBody::SessionPrepared { native_ref, .. } = &mut prepared {
            *native_ref = fresh_reference(Provider::Claude, &session);
        }
        let mut batch = self.f.batch(
            self.f.admission(
                Scope::Project(self.f.project.clone()),
                Actor::Agent(caller.clone()),
            ),
            Some(identity),
            vec![prepared],
        )?;
        batch.delegated = Some(DelegatedWrite {
            max_active_children: 4,
            ttl_seconds: 3_600,
            max_depth: 2,
            launch_profile: Some(launch_profile),
            parent_profile,
            allow_captain_owner_profiles: false,
        });
        Ok(host_fixture::wait(self.client.submit(batch)?)?.map(|_| ()))
    }

    fn close(mut self) -> Boxed<()> {
        if let Some(writer) = self.writer.take() {
            drop(host_fixture::wait_drained(
                writer.drain(host_fixture::DRAIN_DEADLINE),
            )??);
        }
        Ok(())
    }
}

#[test]
fn sqlite_enforces_parent_permission_ceiling_and_revision_fence() -> Boxed<()> {
    let store = Store::new()?;
    let parent = store.f.a.clone();
    let initial_parent_rev =
        store.set_profile(&parent, PermissionProfile::WorkspaceWrite, "default")?;

    let child = store.create_child(
        "delegate.start",
        &parent,
        PermissionProfile::WorkspaceWrite,
        "default",
        Some(initial_parent_rev),
    )??;
    let child_rev = store.profile_revision(&child)?;

    let locked_parent_rev = store.set_profile(&parent, PermissionProfile::ReadOnly, "locked")?;
    for op in ["delegate.start", "agent.create"] {
        let err = store
            .create_child(
                op,
                &parent,
                PermissionProfile::ReadOnly,
                "locked",
                Some(initial_parent_rev),
            )?
            .err()
            .ok_or("stale parent revision must conflict")?;
        assert_eq!(err.code, StoreErrorCode::RevisionConflict, "{op}: {err:?}");
    }
    let launch_conflict = store
        .reserve_child(&parent, &child, child_rev, Some(initial_parent_rev))?
        .err()
        .ok_or("stale parent revision on launch must conflict")?;
    assert_eq!(launch_conflict.code, StoreErrorCode::RevisionConflict);

    for op in ["delegate.start", "agent.create"] {
        let err = store
            .create_child(
                op,
                &parent,
                PermissionProfile::WorkspaceWrite,
                "default",
                Some(locked_parent_rev),
            )?
            .err()
            .ok_or("ReadOnly parent must not create WorkspaceWrite child")?;
        assert_eq!(
            err.code,
            StoreErrorCode::CreatorControlRefused,
            "{op}: {err:?}"
        );
    }
    let launch_refused = store
        .reserve_child(&parent, &child, child_rev, Some(locked_parent_rev))?
        .err()
        .ok_or("ReadOnly parent must not launch WorkspaceWrite child")?;
    assert_eq!(launch_refused.code, StoreErrorCode::CreatorControlRefused);

    let locked_child = store.create_child(
        "delegate.start",
        &parent,
        PermissionProfile::ReadOnly,
        "locked",
        Some(locked_parent_rev),
    )??;
    let locked_child_rev = store.profile_revision(&locked_child)?;
    store.reserve_child(
        &parent,
        &locked_child,
        locked_child_rev,
        Some(locked_parent_rev),
    )??;

    // Missing parent revision must fail closed (e.g. captaincy changed after plan).
    let missing_on_launch = store
        .reserve_child(&parent, &locked_child, locked_child_rev, None)?
        .err()
        .ok_or("missing parent revision on launch must fail closed")?;
    assert_eq!(missing_on_launch.code, StoreErrorCode::RevisionConflict);
    let missing_on_delegate = store
        .create_child(
            "delegate.start",
            &parent,
            PermissionProfile::ReadOnly,
            "locked",
            None,
        )?
        .err()
        .ok_or("missing parent revision on delegate must fail closed")?;
    assert_eq!(missing_on_delegate.code, StoreErrorCode::RevisionConflict);

    store.close()
}

#[test]
fn sqlite_allows_full_bypass_child_only_when_parent_holds_full_bypass() -> Boxed<()> {
    let store = Store::new()?;
    let parent = store.f.a.clone();

    let ws_rev = store.set_profile(&parent, PermissionProfile::WorkspaceWrite, "default")?;
    for op in ["delegate.start", "agent.create"] {
        let err = store
            .create_child(
                op,
                &parent,
                PermissionProfile::NamedFullBypass,
                "full",
                Some(ws_rev),
            )?
            .err()
            .ok_or("WorkspaceWrite parent must not create NamedFullBypass child")?;
        assert_eq!(
            err.code,
            StoreErrorCode::CreatorControlRefused,
            "{op}: {err:?}"
        );
    }

    let full_rev = store.set_profile(&parent, PermissionProfile::NamedFullBypass, "full")?;
    let full_child = store.create_child(
        "delegate.start",
        &parent,
        PermissionProfile::NamedFullBypass,
        "full",
        Some(full_rev),
    )??;
    let full_child_rev = store.profile_revision(&full_child)?;
    store.reserve_child(&parent, &full_child, full_child_rev, Some(full_rev))??;

    // Narrowing the parent back to WorkspaceWrite must block launching the full child.
    let narrowed_rev = store.set_profile(&parent, PermissionProfile::WorkspaceWrite, "default")?;
    let err = store
        .reserve_child(&parent, &full_child, full_child_rev, Some(narrowed_rev))?
        .err()
        .ok_or("narrowed parent must not launch NamedFullBypass child")?;
    assert_eq!(err.code, StoreErrorCode::CreatorControlRefused);

    store.close()
}
