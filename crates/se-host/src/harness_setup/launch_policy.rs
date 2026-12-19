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
/// delegation policy, lowered `max_preset`, or broadened the worker's profile
/// past its anchor's Owner-approved permissions.
pub(crate) fn verify_delegate_create_config(
    plan: &se_core::ops::delegate::DelegateStartPlan,
    actor: &se_store::Actor,
    live: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    let provider: se_config::config_policy::Provider = plan.stored_provider.into();
    let live_resolved = live.resolve_profile(&plan.named_profile, provider, true)?;
    live.require_within_max_preset(live_resolved.preset, "delegate.start")?;
    match (&plan.remote, actor) {
        (Some(origin), _) => {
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
            let live_access = se_core::remote::profile_access(live, &worker_profile)?;
            if live_access.sandbox == se_types::remote::LaunchSandbox::FullAccess
                || !origin.review.access.admits(&live_access)
                || origin
                    .worker_access
                    .is_some_and(|planned| planned != live_access)
            {
                return Err(se_types::SeError::new(se_types::Detail::StateConflict(
                    se_types::details::StateConflict {
                        subject: "remote delegation".into(),
                        reason: "the host configuration changed after this worker was planned, widening its profile past the anchor's Owner-approved permissions".into(),
                        next_step: "Review the updated profile and retry with a new delegation key.".into(),
                    },
                )));
            }
        }
        (None, se_store::Actor::Agent(_)) => {
            live.require_delegation_allowed(provider, &plan.named_profile, false)?;
        }
        (None, _) => (),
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
    live.require_within_max_preset(live_resolved.preset, "agent.launch")?;
    match planned.delegation {
        DelegationCheck::None => (),
        DelegationCheck::OwnerSeat => {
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
            anchor,
            worker: Some(worker),
        } => {
            let live_worker = se_core::remote::launch_review(live, revision, planned.profile)?;
            live_worker != *worker
                || live_worker.access.sandbox == se_types::remote::LaunchSandbox::FullAccess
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

    #[test]
    fn launch_preparation_pins_permissions_preserves_captain_and_bounds_workers() -> Result<()> {
        let planned_cfg = base_config();
        let profile = worker_profile();
        let resolved = planned_cfg.resolve_profile("worker", profile.provider.into(), true)?;
        let revision = Revision {
            value: std::num::NonZeroU64::MIN,
        };
        let review = se_core::remote::launch_review(&planned_cfg, revision, &profile)?;
        let snapshot = PlannedLaunchSnapshot {
            profile: &profile,
            detach: true,
            resolved: &resolved,
            git_write: false,
            reviewed: ReviewCheck::Direct {
                revision: Some(revision),
                review: &review,
            },
            delegation: DelegationCheck::Remote,
            is_remote: true,
        };
        check_launch_config_unchanged(&snapshot, &planned_cfg)?;
        let perms = crate::process::launch_util::launch_permissions_for(&resolved, true);
        assert_eq!(
            (
                perms.preset,
                perms.network,
                perms.approval,
                resolved.sandbox
            ),
            (
                Preset::Default,
                false,
                ApprovalMode::NonInteractive,
                EffectiveSandbox::WorkspaceWrite,
            )
        );
        for broaden in [
            ConfigProfile {
                network: true,
                ..ConfigProfile::for_preset(Preset::Default)
            },
            ConfigProfile {
                preset: Some(Preset::Full),
                ..ConfigProfile::for_preset(Preset::Default)
            },
            ConfigProfile {
                git_write: true,
                ..ConfigProfile::for_preset(Preset::Default)
            },
            ConfigProfile::for_preset(Preset::Full),
        ] {
            let mut drifted = planned_cfg.clone();
            drifted.profiles.insert("worker".into(), broaden);
            let err = check_launch_config_unchanged(&snapshot, &drifted)
                .err()
                .ok_or_else(|| {
                    se_core::scope::unreadable("config drift", "config drift must refuse")
                })?;
            assert!(matches!(err.body.detail(), Detail::StateConflict(_)));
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
        let profile = worker_profile();
        let resolved = planned_cfg.resolve_profile("worker", profile.provider.into(), true)?;
        let revision = Revision {
            value: std::num::NonZeroU64::MIN,
        };
        let review = se_core::remote::launch_review(&planned_cfg, revision, &profile)?;
        let snapshot = PlannedLaunchSnapshot {
            profile: &profile,
            detach: true,
            resolved: &resolved,
            git_write: false,
            reviewed: ReviewCheck::Direct {
                revision: Some(revision),
                review: &review,
            },
            delegation: DelegationCheck::Remote,
            is_remote: true,
        };
        // Captain OwnerSeat exception succeeds without [delegation].allow and refuses on revoke.
        let mut cap_cfg = planned_cfg.clone();
        cap_cfg.delegation.allow.clear();
        cap_cfg.delegation.allow_captain_owner_profiles = true;
        let captain_snap = PlannedLaunchSnapshot {
            reviewed: ReviewCheck::None,
            delegation: DelegationCheck::OwnerSeat,
            is_remote: false,
            ..snapshot
        };
        check_launch_config_unchanged(&captain_snap, &cap_cfg)?;
        cap_cfg.delegation.allow_captain_owner_profiles = false;
        assert!(check_launch_config_unchanged(&captain_snap, &cap_cfg).is_err());

        // Remote delegated worker must stay within anchor's Owner-approved review.
        let worker_snap = PlannedLaunchSnapshot {
            reviewed: ReviewCheck::Worker {
                revision: Some(revision),
                anchor: &review,
                worker: Some(&review),
            },
            ..snapshot
        };
        check_launch_config_unchanged(&worker_snap, &planned_cfg)?;
        let mut net_worker = planned_cfg.clone();
        net_worker.profiles.insert(
            "worker".into(),
            ConfigProfile {
                network: true,
                ..ConfigProfile::for_preset(Preset::Default)
            },
        );
        assert!(check_launch_config_unchanged(&worker_snap, &net_worker).is_err());
        let missing_worker = PlannedLaunchSnapshot {
            reviewed: ReviewCheck::Worker {
                revision: Some(revision),
                anchor: &review,
                worker: None,
            },
            ..snapshot
        };
        assert!(check_launch_config_unchanged(&missing_worker, &planned_cfg).is_err());
        Ok(())
    }
}
