//! Nested temporary delegation in the writer: a temporary agent starts
//! helpers only below an authorizing root, within `max_depth`, inside its
//! ancestors' remaining lifetime and under one tree-wide active bound. Typed
//! store events stand in for native work; nothing here launches a provider.
#![cfg(any(target_os = "linux", windows))]
use se_store::*;
use se_types::{AgentId, LifecycleId, Read};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/wave2_control_fixture.rs"]
#[allow(dead_code, reason = "only grant helpers are used")]
mod control;
#[path = "support/host_fixture.rs"]
#[allow(dead_code, reason = "only the host writer helpers are used")]
mod host_fixture;

type Boxed<T> = Result<T, Box<dyn std::error::Error>>;

/// Delegation bounds one write carries, as the planner passes them.
#[derive(Clone, Copy)]
struct Policy {
    cap: u32,
    ttl: u32,
    max_depth: u32,
}

const DEFAULT: Policy = Policy {
    cap: 4,
    ttl: 3_600,
    max_depth: 2,
};

/// The real host writer, with the root agent `f.a` holding its create grant.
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
        store.owner_writes(vec![
            control::grant(&store.f.a, true, Expected::Absent),
            EventBody::ProfileSaved {
                agent: store.f.a.clone(),
                profile: Profile {
                    provider: Provider::Claude,
                    named_profile: "default".into(),
                    permission: PermissionProfile::WorkspaceWrite,
                    provider_settings: Default::default(),
                    harness: None,
                    model: None,
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            },
        ])?;
        Ok(store)
    }

    fn owner_writes(&self, bodies: Vec<EventBody<InputText>>) -> Boxed<()> {
        let request = request(&format!("nested-owner-{}", serial()))?;
        host_fixture::wait(self.client.submit(self.f.batch(
            self.f.owner_project(),
            Some(request),
            bodies,
        )?)?)??;
        Ok(())
    }

    /// A temporary external agent holding its create grant, as the Owner opens one.
    fn external_root(&self, idle_seconds: u32) -> Boxed<AgentId> {
        let root = agent()?;
        self.owner_writes(vec![
            EventBody::PrincipalRegistered {
                principal: Actor::Agent(root.clone()),
                kind: PrincipalKind::Agent,
                owner: self.f.owner.clone(),
                created_by: None,
                name: root.as_str().into(),
                role: String::new(),
                ephemeral: Some(EphemeralSpec {
                    one_shot: false,
                    ttl_seconds: idle_seconds,
                    idle_ttl: true,
                    worktree: None,
                }),
                expected: Expected::Absent,
            },
            EventBody::ProfileSaved {
                agent: root.clone(),
                profile: Profile {
                    provider: Provider::Claude,
                    named_profile: "default".into(),
                    permission: PermissionProfile::WorkspaceWrite,
                    provider_settings: Default::default(),
                    harness: None,
                    model: None,
                    effort: None,
                    external: true,
                },
                expected: Expected::Absent,
            },
            control::grant(&root, true, Expected::Absent),
        ])?;
        Ok(root)
    }

    /// `operation` from `caller`, registering one temporary child with `ttl`.
    fn create(
        &self,
        operation: &'static str,
        caller: &AgentId,
        ttl: u32,
        policy: Policy,
    ) -> Boxed<Result<AgentId, Box<StoreError>>> {
        let helper = EphemeralSpec {
            one_shot: true,
            ttl_seconds: ttl,
            idle_ttl: false,
            worktree: None,
        };
        self.create_with(operation, caller, helper, policy)
    }

    fn create_with(
        &self,
        operation: &'static str,
        caller: &AgentId,
        lifetime: EphemeralSpec,
        policy: Policy,
    ) -> Boxed<Result<AgentId, Box<StoreError>>> {
        let child = agent()?;
        let mut identity = request(&format!("nested-{operation}-{}", serial()))?;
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
                    ephemeral: Some(lifetime),
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: child.clone(),
                    profile: Profile {
                        provider: Provider::Claude,
                        named_profile: "default".into(),
                        permission: PermissionProfile::ReadOnly,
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
            max_active_children: policy.cap,
            ttl_seconds: policy.ttl,
            max_depth: policy.max_depth,
            launch_profile: None,
            parent_profile: Some(Revision {
                value: std::num::NonZeroU64::MIN,
            }),
            allow_captain_owner_profiles: false,
        });
        Ok(host_fixture::wait(self.client.submit(batch)?)?.map(|_| child))
    }

    fn delegate(
        &self,
        caller: &AgentId,
        policy: Policy,
    ) -> Boxed<Result<AgentId, Box<StoreError>>> {
        // Each level asks for less than the level above has left.
        let ttl = if caller == &self.f.a { 600 } else { 300 };
        self.create("delegate.start", caller, ttl, policy)
    }

    fn snapshot(&self, agent: &AgentId) -> Boxed<SqliteSnapshot> {
        let reader = present(SqliteFactory::open_reader(&self.f.options)?)?;
        Ok(reader.snapshot(self.f.self_scope(agent))?)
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

fn refused(result: Result<AgentId, Box<StoreError>>, cause: &str) -> Boxed<()> {
    let error = result
        .err()
        .ok_or_else(|| format!("the writer accepted a write it must refuse ({cause})"))?;
    assert_eq!(
        error.code,
        StoreErrorCode::CreatorControlRefused,
        "{error:?}"
    );
    assert!(error.cause.contains(cause), "{}", error.cause);
    Ok(())
}

fn now_us() -> Boxed<i64> {
    Ok(i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros(),
    )?)
}

/// Protects: a temporary external agent roots its own tree, so its helper sits
/// at depth 1, its own cap applies and nobody else's does; its helpers do not
/// inherit its idle lifetime; and only the Owner registers one, within bounds.
#[test]
fn a_temporary_external_agent_roots_its_own_tree() -> Boxed<()> {
    let store = Store::new()?;
    let one = Policy {
        cap: 1,
        max_depth: 1,
        ..DEFAULT
    };
    assert!(store.external_root(MAX_IDLE_TTL_SECONDS + 1).is_err());
    assert!(store.external_root(0).is_err());
    let root = store.external_root(1)?;
    let lineage = store.snapshot(&root)?.delegation_lineage(1, now_us()?)?;
    assert_eq!((lineage.depth, lineage.remaining_seconds), (0, None));

    let child = store.create("delegate.start", &root, 3_600, one)??;
    refused(store.delegate(&child, one)?, "depth limit is 1")?;
    refused(
        store.delegate(&root, one)?,
        "1 active agents across all its levels (limit 1)",
    )?;
    store.delegate(&store.f.a, one)??;

    let idle = EphemeralSpec {
        one_shot: false,
        ttl_seconds: 60,
        idle_ttl: true,
        worktree: None,
    };
    for caller in [&store.f.a, &root] {
        assert!(
            store
                .create_with("delegate.start", caller, idle.clone(), DEFAULT)?
                .is_err()
        );
    }
    store.close()
}

/// Protects: a temporary external agent controls others as a saved agent does:
/// what it created under its grant, and every saved agent as captain even
/// without one, but never another temporary external agent. Its retirement
/// ends both, even while its grant is still recorded.
#[test]
fn a_temporary_external_agent_controls_others_like_a_saved_agent() -> Boxed<()> {
    let store = Store::new()?;
    let (root, other) = (store.external_root(60)?, store.external_root(60)?);
    let helper = store.create("delegate.start", &root, 60, DEFAULT)??;
    let controls = |target: &AgentId| -> Boxed<bool> {
        match store.snapshot(&root)?.control_target(target.clone()) {
            Ok(target) => Ok(matches!(target, Read::Present { .. })),
            Err(error) => {
                assert_eq!(error.code, StoreErrorCode::CreatorControlRefused);
                Ok(false)
            }
        }
    };
    let saved = &store.f.b;
    assert!(controls(&helper)? && !controls(saved)?);

    store.owner_writes(vec![
        control::grant(&root, false, revision(1)?),
        EventBody::ProjectCaptainChanged {
            project: store.f.project.clone(),
            captain: Some(Actor::Agent(root.clone())),
            expected: Expected::Absent,
        },
    ])?;
    assert!(controls(saved)? && !controls(&other)? && !controls(&helper)?);

    store.owner_writes(vec![
        control::grant(&root, true, revision(2)?),
        EventBody::AgentRetired {
            agent: root.clone(),
            reason: RetirementReason::Cancelled,
            final_session: None,
        },
    ])?;
    assert!(!controls(&helper)? && !controls(saved)?);
    store.close()
}

/// Protects: depth counts temporary levels below the root; `max_depth` 2
/// admits depth 1 -> 2 and refuses 2 -> 3; `max_depth` 1 refuses 1 -> 2.
#[test]
fn nested_delegation_stops_at_the_configured_depth() -> Boxed<()> {
    let store = Store::new()?;
    let child = store.delegate(&store.f.a, DEFAULT)??;
    refused(
        store.delegate(
            &child,
            Policy {
                max_depth: 1,
                ..DEFAULT
            },
        )?,
        "depth limit is 1",
    )?;
    let grandchild = store.delegate(&child, DEFAULT)??;
    refused(store.delegate(&grandchild, DEFAULT)?, "depth limit is 2")?;
    let deeper = Policy {
        max_depth: 3,
        ..DEFAULT
    };
    let great = store.create("delegate.start", &grandchild, 100, deeper)??;
    refused(store.delegate(&great, deeper)?, "depth limit is 3")?;

    let now = now_us()?;
    let lineage = store.snapshot(&child)?.delegation_lineage(2, now)?;
    assert_eq!(lineage.depth, 1);
    assert_eq!(lineage.tree_active, 3);
    assert!(lineage.remaining_seconds.is_some_and(|left| left <= 600));
    let root = store.snapshot(&store.f.a)?.delegation_lineage(2, now)?;
    assert_eq!((root.depth, root.remaining_seconds), (0, None));
    let error = store
        .snapshot(&grandchild)?
        .delegation_lineage(2, now)
        .err()
        .ok_or("a depth-2 agent read as able to delegate under max_depth 2")?;
    assert!(error.cause.contains("depth limit is 2"), "{}", error.cause);
    store.close()
}

/// Protects: a temporary agent never creates a permanent agent, and the
/// writer refuses a write limit outside 1..=4.
#[test]
fn temporary_agents_cannot_create_agents_or_exceed_the_depth_ceiling() -> Boxed<()> {
    let store = Store::new()?;
    let child = store.delegate(&store.f.a, DEFAULT)??;
    refused(
        store.create("agent.create", &child, 60, DEFAULT)?,
        "saved, active agent",
    )?;
    for max_depth in [0, 5] {
        refused(
            store.delegate(
                &store.f.a,
                Policy {
                    max_depth,
                    ..DEFAULT
                },
            )?,
            "invalid delegated write limits",
        )?;
    }
    store.close()
}

/// Protects: revoking the root's create grant stops every level of its tree
/// from delegating and from controlling its helpers.
#[test]
fn revoking_the_root_grant_stops_its_whole_tree() -> Boxed<()> {
    let store = Store::new()?;
    let child = store.delegate(&store.f.a, DEFAULT)??;
    let grandchild = store.delegate(&child, DEFAULT)??;
    assert!(matches!(
        store.snapshot(&child)?.control_target(grandchild.clone())?,
        Read::Present { .. }
    ));
    store.owner_writes(vec![control::grant(&store.f.a, false, revision(1)?)])?;
    refused(store.delegate(&child, DEFAULT)?, "create grant")?;
    let error = store
        .snapshot(&child)?
        .control_target(grandchild)
        .err()
        .ok_or("a revoked root's helper kept control of its own helper")?;
    assert_eq!(error.code, StoreErrorCode::CreatorControlRefused);
    store.close()
}

/// Protects: a temporary agent controls only the temporary helpers it
/// created, never its creator, a sibling's helper or a saved seat.
#[test]
fn temporary_creators_control_only_their_own_helpers() -> Boxed<()> {
    let store = Store::new()?;
    let child = store.delegate(&store.f.a, DEFAULT)??;
    let sibling = store.delegate(&store.f.a, DEFAULT)??;
    let nephew = store.delegate(&sibling, DEFAULT)??;
    let grandchild = store.delegate(&child, DEFAULT)??;
    let mut snapshot = store.snapshot(&child)?;
    assert!(matches!(
        snapshot.control_target(grandchild.clone())?,
        Read::Present { .. }
    ));
    for target in [&nephew, &sibling, &store.f.a, &store.f.b] {
        let error = snapshot
            .control_target(target.clone())
            .err()
            .ok_or("a temporary agent controlled an agent it did not create")?;
        assert_eq!(error.code, StoreErrorCode::CreatorControlRefused);
    }
    let upward = store
        .snapshot(&grandchild)?
        .control_target(child)
        .err()
        .ok_or("a helper controlled its own creator")?;
    assert_eq!(upward.code, StoreErrorCode::CreatorControlRefused);
    store.close()
}

/// Protects: a helper never outlives a temporary ancestor; the writer refuses
/// a lifetime past the shortest remaining one on the chain.
#[test]
fn nested_helpers_stay_inside_their_ancestors_lifetime() -> Boxed<()> {
    let store = Store::new()?;
    let child = store.create("delegate.start", &store.f.a, 30, DEFAULT)??;
    refused(
        store.create("delegate.start", &child, 31, DEFAULT)?,
        "lifetime of at most",
    )?;
    let grandchild = store.create("delegate.start", &child, 20, DEFAULT)??;
    let left = store
        .snapshot(&child)?
        .delegation_lineage(2, now_us()?)?
        .remaining_seconds
        .ok_or("a temporary chain read without a remaining lifetime")?;
    assert!((1..=30).contains(&left), "{left}");
    drop(grandchild);

    let short = store.create("delegate.start", &store.f.a, 1, DEFAULT)??;
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    refused(store.delegate(&short, DEFAULT)?, "expired")?;
    store.close()
}

/// Protects: helpers at every level count against one tree-wide bound, so
/// nesting never multiplies `max_active_per_parent`.
#[test]
fn the_active_cap_counts_the_whole_tree() -> Boxed<()> {
    let store = Store::new()?;
    let capped = Policy { cap: 3, ..DEFAULT };
    let child = store.delegate(&store.f.a, capped)??;
    let grandchild = store.delegate(&child, capped)??;
    store.delegate(&store.f.a, capped)??;
    refused(store.delegate(&child, capped)?, "3 active agents")?;
    refused(store.delegate(&store.f.a, capped)?, "3 active agents")?;
    let lineage = store.snapshot(&child)?.delegation_lineage(2, now_us()?)?;
    assert_eq!(lineage.tree_active, 3);
    store.owner_writes(vec![EventBody::AgentRetired {
        agent: grandchild,
        reason: RetirementReason::Cancelled,
        final_session: None,
    }])?;
    store.delegate(&child, capped)??;
    store.close()
}
