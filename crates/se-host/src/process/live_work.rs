//! What this coordinator is doing for its agents, and the one moment it can
//! promise to take on nothing more.
use super::*;
use crate::runtime::LiveWork;
use se_core::ops::agent_launch::LaunchPlan;
use se_types::{AgentId, ProjectId};
use std::sync::{Mutex, Weak, atomic::Ordering};

/// A request that is live from its admission to its answer, though it may
/// qualify a harness or make a worktree long before it has a job, or never have
/// one. Stops and removals are kept as [`requests::Controls`] instead.
#[derive(Debug)]
pub(super) enum Operation {
    Launch {
        project: ProjectId,
        agent: AgentId,
    },
    /// Starting or cancelling a temporary agent.
    Delegation,
}

impl Operation {
    pub(super) fn launch(plan: &LaunchPlan) -> Self {
        Self::Launch {
            project: plan.project.id.clone(),
            agent: plan.agent.id.clone(),
        }
    }
}

/// Every operation whose guard somebody still holds.
#[derive(Default)]
pub(super) struct Operations(Mutex<Vec<Weak<Operation>>>);

impl LaunchCoordinator {
    /// Take on one operation. It is live until the last clone of the returned
    /// guard is dropped, also when its request is abandoned. A host that has
    /// begun to stop refuses it.
    pub(super) fn admit_operation(&self, operation: Operation) -> Result<Arc<Operation>> {
        let mut operations = self
            .operations
            .0
            .lock()
            .map_err(|_| error("launch admission", "poisoned registry"))?;
        if self.stopping.load(Ordering::Acquire) {
            return Err(error(
                "launch admission",
                "the host is joining its owned processes; reconnect after shutdown completes",
            ));
        }
        operations.retain(|held| held.strong_count() > 0);
        let operation = Arc::new(operation);
        operations.push(Arc::downgrade(&operation));
        Ok(operation)
    }

    /// True if a launch or takeover operation is currently admitted for `(project, agent)`.
    pub(super) fn has_in_flight_launch(
        &self,
        project: &ProjectId,
        agent: &AgentId,
    ) -> Result<bool> {
        let operations = self
            .operations
            .0
            .lock()
            .map_err(|_| error("launch activity", "poisoned registry"))?;
        Ok(operations.iter().filter_map(Weak::upgrade).any(|op| {
            matches!(
                &*op,
                Operation::Launch {
                    project: p,
                    agent: a,
                } if p == project && a == agent
            )
        }))
    }

    /// Everything live here. When that is nothing and `close` is set, launches,
    /// delegations, stops and removals are refused from the same moment, so
    /// nothing starts between this answer and the host stop it allows. Closing
    /// is final: the caller must go on to stop this host.
    ///
    /// Jobs, operations and controls stay locked until the answer stands, so an
    /// operation that hands over to a job or a control is seen as one of them.
    pub(super) fn live_work(&self, close: bool) -> Result<Vec<LiveWork>> {
        let poisoned = || error("live agent work", "poisoned registry");
        let jobs = self.jobs.0.lock().map_err(|_| poisoned())?;
        let mut live: Vec<_> = jobs
            .values()
            .filter(|job| !job.settled.load(Ordering::Acquire))
            .map(|job| LiveWork::Agent {
                project: job.target.0.clone(),
                agent: job.target.1.clone(),
            })
            .collect();
        live.extend(
            self.orphans
                .lock()
                .map_err(|_| poisoned())?
                .iter()
                .cloned()
                .map(|lifecycle| LiveWork::Unproved { lifecycle }),
        );
        let operations = self.operations.0.lock().map_err(|_| poisoned())?;
        let mut delegations = 0;
        for operation in operations.iter().filter_map(Weak::upgrade) {
            match &*operation {
                Operation::Launch { project, agent } => live.push(LiveWork::Agent {
                    project: project.clone(),
                    agent: agent.clone(),
                }),
                Operation::Delegation => delegations += 1,
            }
        }
        self.controls.while_held(|running| {
            let count = running + delegations;
            if count > 0 {
                live.push(LiveWork::Requests { count });
            }
            if close && live.is_empty() {
                self.stopping.store(true, Ordering::Release);
            }
        })?;
        Ok(live)
    }
}

#[cfg(all(test, feature = "listener", target_os = "linux"))]
pub(super) mod tests {
    use super::*;
    use crate::{CustodyExecutor as _, runtime::test_support::*};
    use se_core::{
        ops::{AgentLaunch, delegate, process_plan},
        ports::CustodyPlan,
    };
    use se_store::{Actor, Admission, DirectStore as _, EventBody, Expected, PrincipalKind, Root};
    use std::time::Duration;

    type Fallible<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    /// A saved agent in a project with a root; the fixture's own has none, so
    /// nothing could be launched there.
    pub(in crate::process) fn rooted_agent() -> Fallible<Fixture> {
        let mut f = Fixture::new()?;
        seed(&f)?;
        f.project = ProjectId::from_parts(1_700_000_000_000 + serial(), [73; 10])?;
        f.a = agent()?;
        let events = vec![
            EventBody::ProjectRegistered {
                project: f.project.clone(),
                name: "Rooted".into(),
                roots: vec![Root {
                    path: NativePath::from_local(f.home.clone())?,
                    canonical_key: f.home.to_string_lossy().as_bytes().to_vec(),
                }],
                owner: f.owner.clone(),
                history_from: None,
                expected: Expected::Absent,
            },
            EventBody::PrincipalRegistered {
                principal: Actor::Human(f.owner.clone()),
                kind: PrincipalKind::Human,
                owner: f.owner.clone(),
                created_by: None,
                name: "owner".into(),
                role: String::new(),
                ephemeral: None,
                expected: Expected::Absent,
            },
            process::helper(&f, &f.a, None),
            process::default_profile(&f.a),
        ];
        let (mut store, lease) = direct(&f)?;
        let saved = f.batch(f.owner_project(), Some(request("rooted-agent")?), events)?;
        store.append(saved, &*lease)?;
        store.close()?;
        Ok(f)
    }

    /// The Owner's plans to launch the agent and to delegate, as admission
    /// makes them.
    pub(in crate::process) async fn planned(
        coordinator: &LaunchCoordinator,
        admission: &Admission,
        agent: &AgentId,
    ) -> Fallible<(LaunchPlan, delegate::DelegateStartPlan)> {
        let configuration = coordinator.live_configuration();
        let launch: AgentLaunch = serde_json::from_value(serde_json::json!({
            "target_agent_id": agent, "task": "wait", "detach": true, "idempotency_key": "launch",
        }))?;
        let start: delegate::DelegateStart = serde_json::from_value(serde_json::json!({
            "task": "wait", "provider": "claude", "idempotency_key": "delegate",
        }))?;
        let plans = coordinator
            .store
            .plan(admission.clone(), &bound()?, None, move |kernel, cx| {
                let launch = process_plan::launch(kernel, launch, &configuration, cx)?;
                let start = delegate::plan_start(kernel, start, Some(&configuration), cx)?;
                Ok((launch, start))
            })
            .await?;
        Ok(plans)
    }

    #[test]
    fn shutdown_interrupts_queued_launch_and_delegation_without_unlocking_the_owner() -> Check {
        let f = rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            {
                let deadline = bound()?;
                let admission = coordinator.owner_project_admission(&f.project);
                let key = "queued-delegation".parse()?;
                let _agent = coordinator
                    .lock_agent_launch(&f.project, &f.a, &deadline)
                    .await?;
                let _request = coordinator
                    .lock_delegation(&admission, &key, &deadline)
                    .await?;
                let queued = async {
                    tokio::join!(
                        coordinator.lock_agent_launch(&f.project, &f.a, &deadline),
                        coordinator.lock_delegation(&admission, &key, &deadline)
                    )
                };
                tokio::pin!(queued);
                // Poll both waiters into the queues before firing shutdown.
                tokio::select! { biased;
                    _ = &mut queued => return Err("competing locks acquired".into()),
                    () = std::future::ready(()) => {}
                }
                coordinator.stop_startups(&deadline).await?;
                let (agent, request) = tokio::time::timeout(Duration::from_secs(1), queued).await?;
                for result in [agent, request] {
                    assert_eq!(
                        result.err().ok_or("acquired after shutdown")?.code(),
                        se_types::Code::Cancelled
                    );
                }
            }
            drop(coordinator);
            release_host(&f, host).await
        })
    }

    /// Protects: a launch, a delegation and a cancellation are live work before
    /// they have any job. A conditional stop spares each one; once they are
    /// over it closes the coordinator, which then takes on no other.
    #[test]
    fn requests_without_a_job_are_live_until_they_end() -> Check {
        let f = rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let admission = coordinator.owner_project_admission(&f.project);
            let (launch, start) = planned(&coordinator, &admission, &f.a).await?;
            let cancel = delegate::DelegateCancelPlan {
                project: f.project.clone(),
                agent: launch.agent.clone(),
                already_retired: false,
                external: true,
                final_session: None,
                idempotency_key: "cancel".parse()?,
            };

            // The launch and the cancellation wait for this seat to settle, and
            // the delegation for an earlier request with its key.
            let external = &coordinator.capability_admission.external;
            external.ensure_revoke_identity(&f.project, &f.a, &session::session()?, false)?;
            let _seat = external.agent_lock(&f.project, &f.a)?.lock_owned().await;
            let _earlier = coordinator
                .lock_delegation(&admission, &start.idempotency_key, &bound()?)
                .await?;
            let agent = LiveWork::Agent {
                project: f.project.clone(),
                agent: f.a.clone(),
            };
            let request = LiveWork::Requests { count: 1 };
            for (plan, live) in [
                (CustodyPlan::Launch(Box::new(launch.clone())), &agent),
                (CustodyPlan::DelegateStart(Box::new(start)), &request),
                (CustodyPlan::DelegateCancel(cancel), &request),
            ] {
                let deadline = bound()?;
                let mut waiting = coordinator.execute(plan, admission.clone(), &deadline);
                let early = tokio::time::timeout(Duration::from_millis(200), &mut waiting).await;
                assert!(early.is_err(), "it did not wait: {early:?}");
                assert!(
                    coordinator
                        .jobs
                        .0
                        .lock()
                        .map_err(|_| "poisoned")?
                        .is_empty()
                );
                assert_eq!(coordinator.live_work(true)?, std::slice::from_ref(live));
                drop(waiting);
                assert!(coordinator.live_work(false)?.is_empty());
            }

            // A write that outlives its request keeps the request live.
            let asked = coordinator.admit_operation(Operation::Delegation)?;
            let write = Arc::clone(&asked);
            drop(asked);
            assert_eq!(coordinator.live_work(true)?, [request]);
            drop(write);

            assert!(coordinator.live_work(true)?.is_empty());
            let plan = CustodyPlan::Launch(Box::new(launch));
            let late = coordinator.execute(plan, admission, &bound()?).await;
            let late = late.err().ok_or("a launch began in a closed host")?;
            assert!(
                late.to_string().contains("joining its owned processes"),
                "{late}"
            );
            assert!(coordinator.admit_operation(Operation::Delegation).is_err());
            drop(coordinator);
            release_host(&f, host).await
        })
    }
}
