//! Pre-reservation and writer-enqueue policy drift verification for launches
//! and delegated worker creation.
use se_core::ops::agent_launch::LaunchPlan;
use se_types::Result;

#[derive(Clone, Copy)]
enum DelegationCheck {
    None,
    OwnerSeat,
    Local,
    Remote,
}

enum ReviewCheck<'a> {
    None,
    Direct {
        revision: Option<se_store::Revision>,
        review: &'a se_types::remote::LaunchReview,
    },
    Worker {
        revision: Option<se_store::Revision>,
        anchor_profile: Option<&'a se_store::Profile>,
        anchor: &'a se_types::remote::LaunchReview,
        worker: Option<&'a se_types::remote::LaunchReview>,
    },
}

struct PlannedLaunchSnapshot<'a> {
    profile: &'a se_store::Profile,
    detach: bool,
    resolved: &'a se_config::config_policy::ResolvedProfile,
    git_write: bool,
    reviewed: ReviewCheck<'a>,
    delegation: DelegationCheck,
    is_remote: bool,
}

/// Refuse before reservation if a live configuration reload altered this
/// launch's planned profile permissions, reviewed remote access, or delegation
/// policy (`allow`, `remote_allow`, `max_preset`, captain owner profiles).
pub(crate) fn verify_launch_config_unchanged(
    plan: &LaunchPlan,
    live: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    let revision = match &plan.control.profile {
        se_types::Read::Present { value } => Some(value.revision),
        _ => None,
    };
    let reviewed = match &plan.remote_basis {
        Some(basis) if plan.delegated_from.is_some() => ReviewCheck::Worker {
            revision,
            anchor_profile: plan.remote_anchor_profile.as_ref(),
            anchor: &basis.review,
            worker: basis.worker_review.as_ref(),
        },
        Some(basis) => ReviewCheck::Direct {
            revision,
            review: &basis.review,
        },
        None => ReviewCheck::None,
    };
    let delegation = if plan
        .remote_basis
        .as_ref()
        .is_some_and(|b| b.child.is_some())
        || plan.delegated_from.is_some()
    {
        DelegationCheck::Remote
    } else {
        match plan.delegation() {
            se_core::ops::agent_launch::LaunchDelegation::None => DelegationCheck::None,
            se_core::ops::agent_launch::LaunchDelegation::OwnerSeat => DelegationCheck::OwnerSeat,
            se_core::ops::agent_launch::LaunchDelegation::Local => DelegationCheck::Local,
        }
    };
    check_launch_config_unchanged(
        &PlannedLaunchSnapshot {
            profile: &plan.profile,
            detach: plan.input.detach,
            resolved: &plan.resolved,
            git_write: plan.git_write.allowed(),
            reviewed,
            delegation,
            is_remote: plan.remote.is_some(),
        },
        live,
    )
}

/// Refuse worker creation at writer enqueue if live configuration revoked
/// delegation policy, lowered `max_preset`, granted Git writes to a worker that
/// gets its own worktree, or broadened the worker's profile past its anchor's
/// Owner-approved permissions.
pub(crate) fn verify_delegate_create_config(
    plan: &se_core::ops::delegate::DelegateStartPlan,
    actor: &se_store::Actor,
    live: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    let provider: se_config::config_policy::Provider = plan.stored_provider.into();
    let live_resolved = live.resolve_profile(&plan.named_profile, provider, true)?;
    if plan.worktree {
        se_core::ops::delegate::require_worktree_profile(live, &plan.named_profile)?;
    }
    if plan.remote.is_some() || !matches!(actor, se_store::Actor::Human(_)) {
        live.require_within_max_preset(live_resolved.preset, "delegate.start")?;
    }
    if let Some(origin) = &plan.remote {
        live.require_delegation_allowed(provider, &plan.named_profile, true)?;
        let worker_profile = se_store::Profile {
            provider_settings: Default::default(),
            provider: plan.stored_provider,
            model: plan.model.clone(),
            permission: plan.permission,
            harness: plan.harness.clone(),
            named_profile: plan.named_profile.clone(),
            effort: None,
            external: false,
        };
        check_remote_worker_create_config(
            &worker_profile,
            &origin.anchor_profile,
            &origin.review,
            origin.worker_access,
            live,
        )?;
    } else {
        match actor {
            se_store::Actor::Agent(_) => {
                live.require_delegation_allowed(provider, &plan.named_profile, false)?;
            }
            se_store::Actor::Human(_)
            | se_store::Actor::Remote(_)
            | se_store::Actor::Guest
            | se_store::Actor::Chief(_) => (),
        }
    }
    Ok(())
}

fn review_revision(profile: u64) -> Option<se_store::Revision> {
    std::num::NonZeroU64::new(profile).map(|value| se_store::Revision { value })
}

fn check_remote_worker_create_config(
    worker_profile: &se_store::Profile,
    anchor_profile: &se_store::Profile,
    anchor_review: &se_types::remote::LaunchReview,
    planned_worker_access: Option<se_types::remote::LaunchAccess>,
    live: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    let live_anchor = review_revision(anchor_review.profile)
        .map(|rev| se_core::remote::launch_review(live, rev, anchor_profile))
        .transpose()?;
    let live_access = se_core::remote::profile_access(live, worker_profile)?;
    if live_anchor.as_ref() != Some(anchor_review)
        || live_access.sandbox == se_types::remote::LaunchSandbox::FullAccess
        || !live_anchor
            .as_ref()
            .is_some_and(|a| a.access.admits(&live_access))
        || !anchor_review.access.admits(&live_access)
        || planned_worker_access.is_some_and(|planned| planned != live_access)
    {
        return Err(se_types::SeError::new(se_types::Detail::StateConflict(
            se_types::details::StateConflict {
                subject: "remote delegation".into(),
                reason: "the host configuration changed after this worker was planned, altering the anchor's or worker's effective permissions".into(),
                next_step: "Review the updated profile and retry with a new delegation key.".into(),
            },
        )));
    }
    Ok(())
}

fn check_launch_config_unchanged(
    planned: &PlannedLaunchSnapshot<'_>,
    live: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    let provider: se_config::config_policy::Provider = planned.profile.provider.into();
    let live_resolved =
        live.resolve_profile(&planned.profile.named_profile, provider, planned.detach)?;
    match planned.delegation {
        DelegationCheck::None => {
            if planned.is_remote {
                live.require_within_max_preset(live_resolved.preset, "agent.launch")?;
            }
        }
        DelegationCheck::OwnerSeat => {
            live.require_within_max_preset(live_resolved.preset, "agent.launch")?;
            if !live.delegation.allow_captain_owner_profiles {
                return Err(se_types::SeError::new(se_types::Detail::StateConflict(
                    se_types::details::StateConflict {
                        subject: "captain launch".into(),
                        reason: "allow_captain_owner_profiles was disabled after this launch was planned".into(),
                        next_step: "Enable [delegation].allow_captain_owner_profiles or launch this seat from an Owner terminal.".into(),
                    },
                )));
            }
        }
        DelegationCheck::Local => {
            se_core::ops::agent::require_delegated_profile(live, planned.profile, false)?;
        }
        DelegationCheck::Remote => {
            se_core::ops::agent::require_delegated_profile(live, planned.profile, true)?;
        }
    }
    let live_git_write = live
        .profiles
        .get(&planned.profile.named_profile)
        .is_some_and(|profile| profile.git_write);
    let drifted = live_resolved != *planned.resolved || live_git_write != planned.git_write;
    let review_drifted = match planned.reviewed {
        ReviewCheck::Direct {
            revision: Some(revision),
            review,
        } => se_core::remote::launch_review(live, revision, planned.profile)? != *review,
        ReviewCheck::Direct { revision: None, .. } => true,
        ReviewCheck::Worker {
            revision: Some(revision),
            anchor_profile: Some(anchor_profile),
            anchor,
            worker: Some(worker),
        } => {
            let live_anchor = review_revision(anchor.profile)
                .map(|rev| se_core::remote::launch_review(live, rev, anchor_profile))
                .transpose()?;
            let live_worker = se_core::remote::launch_review(live, revision, planned.profile)?;
            live_anchor.as_ref() != Some(anchor)
                || live_worker != *worker
                || live_worker.access.sandbox == se_types::remote::LaunchSandbox::FullAccess
                || !live_anchor
                    .as_ref()
                    .is_some_and(|a| a.access.admits(&live_worker.access))
                || !anchor.access.admits(&live_worker.access)
        }
        ReviewCheck::Worker { .. } => true,
        ReviewCheck::None => false,
    };
    if drifted || review_drifted {
        return Err(se_types::SeError::new(se_types::Detail::StateConflict(
            se_types::details::StateConflict {
                subject: if planned.is_remote {
                    "remote launch"
                } else {
                    "launch permissions"
                }
                .into(),
                reason: "the host configuration changed after this launch was planned, altering the profile's permissions".into(),
                next_step: if planned.is_remote {
                    "Review the updated profile with se remote permissions --name <saved-alias> --launch in a terminal, then retry with a new launch key."
                } else {
                    "Retry the launch so it is planned against the current configuration."
                }
                .into(),
            },
        )));
    }
    Ok(())
}

#[cfg(test)]
mod pinned_permission_tests {
    use super::*;
    use se_config::config_policy::{
        ApprovalMode, ConfigFile, EffectiveSandbox, Preset, Profile as ConfigProfile,
    };
    use se_store::{PermissionProfile, Profile, Provider, Revision};
    use se_types::Detail;

    fn worker_profile() -> Profile {
        Profile {
            provider: Provider::Claude,
            named_profile: "worker".into(),
            permission: PermissionProfile::WorkspaceWrite,
            provider_settings: Default::default(),
            harness: None,
            model: None,
            effort: None,
            external: false,
        }
    }

    fn base_config() -> ConfigFile {
        let mut cfg = ConfigFile::default();
        cfg.profiles
            .insert("worker".into(), ConfigProfile::for_preset(Preset::Default));
        cfg.delegation
            .remote_allow
            .push(se_config::config_policy::DelegationAllowEntry {
                provider: se_config::config_policy::Provider::Claude,
                profile: "worker".into(),
            });
        cfg
    }

    const REVISION: Revision = Revision {
        value: std::num::NonZeroU64::MIN,
    };

    /// A reviewed remote launch of the worker, as planned from one config.
    struct Planned {
        profile: Profile,
        resolved: se_config::config_policy::ResolvedProfile,
        review: se_types::remote::LaunchReview,
    }

    impl Planned {
        fn new(cfg: &ConfigFile) -> Result<Self> {
            let profile = worker_profile();
            Ok(Self {
                resolved: cfg.resolve_profile("worker", profile.provider.into(), true)?,
                review: se_core::remote::launch_review(cfg, REVISION, &profile)?,
                profile,
            })
        }

        fn snapshot(&self) -> PlannedLaunchSnapshot<'_> {
            PlannedLaunchSnapshot {
                profile: &self.profile,
                detach: true,
                resolved: &self.resolved,
                git_write: false,
                reviewed: ReviewCheck::Direct {
                    revision: Some(REVISION),
                    review: &self.review,
                },
                delegation: DelegationCheck::Remote,
                is_remote: true,
            }
        }
    }

    /// The default preset with one setting changed.
    fn default_with(change: impl FnOnce(&mut ConfigProfile)) -> ConfigProfile {
        let mut profile = ConfigProfile::for_preset(Preset::Default);
        change(&mut profile);
        profile
    }

    /// `cfg` with one profile replaced, as a live reload would leave it.
    fn reloaded(cfg: &ConfigFile, name: &str, profile: ConfigProfile) -> ConfigFile {
        let mut live = cfg.clone();
        live.profiles.insert(name.into(), profile);
        live
    }

    #[test]
    fn launch_preparation_pins_permissions_preserves_captain_and_bounds_workers() -> Result<()> {
        let planned_cfg = base_config();
        let planned = Planned::new(&planned_cfg)?;
        let resolved = &planned.resolved;
        let snapshot = planned.snapshot();
        check_launch_config_unchanged(&snapshot, &planned_cfg)?;
        let perms = crate::process::launch_util::launch_permissions_for(resolved, true);
        assert_eq!((perms.preset, perms.network), (Preset::Default, false));
        assert_eq!(perms.approval, ApprovalMode::NonInteractive);
        assert_eq!(resolved.sandbox, EffectiveSandbox::WorkspaceWrite);
        for broaden in [
            default_with(|p| p.network = true),
            default_with(|p| p.preset = Some(Preset::Full)),
            default_with(|p| p.git_write = true),
            ConfigProfile::for_preset(Preset::Full),
        ] {
            let drifted = reloaded(&planned_cfg, "worker", broaden);
            let refused = check_launch_config_unchanged(&snapshot, &drifted).err();
            assert!(refused.is_some_and(|e| matches!(e.body.detail(), Detail::StateConflict(_))));
        }
        let mut revoked_allow = planned_cfg.clone();
        revoked_allow.delegation.remote_allow.clear();
        assert!(check_launch_config_unchanged(&snapshot, &revoked_allow).is_err());
        let mut lowered_max = planned_cfg.clone();
        lowered_max.delegation.max_preset = Some(Preset::Locked);
        assert!(check_launch_config_unchanged(&snapshot, &lowered_max).is_err());
        Ok(())
    }

    #[test]
    fn captain_owner_seat_and_remote_worker_policy_bounds() -> Result<()> {
        let planned_cfg = base_config();
        let planned = Planned::new(&planned_cfg)?;
        let (profile, review) = (&planned.profile, &planned.review);
        // Captain OwnerSeat exception succeeds without [delegation].allow and refuses on revoke.
        let mut cap_cfg = planned_cfg.clone();
        cap_cfg.delegation.allow.clear();
        cap_cfg.delegation.allow_captain_owner_profiles = true;
        let captain_snap = PlannedLaunchSnapshot {
            reviewed: ReviewCheck::None,
            delegation: DelegationCheck::OwnerSeat,
            is_remote: false,
            ..planned.snapshot()
        };
        check_launch_config_unchanged(&captain_snap, &cap_cfg)?;
        cap_cfg.delegation.allow_captain_owner_profiles = false;
        assert!(check_launch_config_unchanged(&captain_snap, &cap_cfg).is_err());

        // Remote delegated worker must stay within anchor's live & reviewed permissions.
        let networked = || default_with(|p| p.network = true);
        let anchor_cfg = reloaded(&planned_cfg, "anchor", networked());
        let anchor_profile = Profile {
            named_profile: "anchor".into(),
            ..profile.clone()
        };
        let anchor_review = se_core::remote::launch_review(&anchor_cfg, REVISION, &anchor_profile)?;
        let worker_launch = |worker, live: &ConfigFile| {
            let worker_snap = PlannedLaunchSnapshot {
                reviewed: ReviewCheck::Worker {
                    revision: Some(REVISION),
                    anchor_profile: Some(&anchor_profile),
                    anchor: &anchor_review,
                    worker,
                },
                ..planned.snapshot()
            };
            check_launch_config_unchanged(&worker_snap, live)
        };
        let worker_create = |live: &ConfigFile| {
            let access = Some(review.access);
            check_remote_worker_create_config(
                profile,
                &anchor_profile,
                &anchor_review,
                access,
                live,
            )
        };
        worker_launch(Some(review), &anchor_cfg)?;
        // Narrowing only the anchor's network permission on disk must refuse at both fences even if worker is unchanged.
        let narrowed = ConfigProfile::for_preset(Preset::Default);
        let narrowed_anchor = reloaded(&anchor_cfg, "anchor", narrowed);
        assert!(worker_launch(Some(review), &narrowed_anchor).is_err());
        worker_create(&anchor_cfg)?;
        assert!(worker_create(&narrowed_anchor).is_err());
        // Broadening the worker's network permission must also refuse.
        let net_worker = reloaded(&anchor_cfg, "worker", networked());
        assert!(worker_launch(Some(review), &net_worker).is_err());
        assert!(worker_launch(None, &anchor_cfg).is_err());
        Ok(())
    }

    fn worktree_plan() -> Result<se_core::ops::delegate::DelegateStartPlan> {
        let at = 1_700_000_000_000;
        let owner = se_types::HumanId::from_parts(at, [2; 10])?;
        Ok(se_core::ops::delegate::DelegateStartPlan {
            project: se_types::Named {
                id: se_types::ProjectId::from_parts(at, [1; 10])?,
                name: "demo".into(),
            },
            creator: se_store::Actor::Human(owner.clone()),
            owner,
            cwd: se_types::NativePath::from_local(std::env::temp_dir())?,
            agent_id: se_types::AgentId::from_parts(at, [3; 10])?,
            name: "tmp-helper-0a1b2c3d".into(),
            role: "helper".into(),
            provider: se_types::Provider::Claude,
            stored_provider: Provider::Claude,
            harness: None,
            model: None,
            named_profile: "worker".into(),
            permission: PermissionProfile::WorkspaceWrite,
            ephemeral: se_store::EphemeralSpec {
                one_shot: true,
                ttl_seconds: 600,
                worktree: None,
            },
            worktree: true,
            max_active_per_parent: 4,
            max_depth: 1,
            parent_profile: None,
            composed_task: "work".into(),
            handoff_included: false,
            idempotency_key: se_types::IdempotencyKey::new("worktree-fence")?,
            normalized_intent: Default::default(),
            existing_agent: None,
            remote: None,
        })
    }

    #[test]
    fn a_worktree_worker_is_refused_once_its_profile_gains_git_writes() -> Result<()> {
        let mut plan = worktree_plan()?;
        verify_delegate_create_config(&plan, &plan.creator, &base_config())?;
        let git_write = default_with(|p| p.git_write = true);
        let live = reloaded(&base_config(), "worker", git_write);
        let refused = verify_delegate_create_config(&plan, &plan.creator, &live).err();
        assert!(refused.is_some_and(|error| {
            matches!(error.body.detail(), Detail::ConfigurationInvalid(found) if found.reason.contains("git_write"))
        }));
        // Without a worktree the same profile is an ordinary choice.
        plan.worktree = false;
        verify_delegate_create_config(&plan, &plan.creator, &live)
    }
}
