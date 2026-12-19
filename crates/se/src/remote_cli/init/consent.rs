//! Init's launch consent step: find the agent init set up in the destination's
//! inventory and allow this paired machine to start it, for exactly the saved
//! profile and permissions the destination reviews now.
use super::*;
use se_host::{client::lease::CALL_TIMEOUT, remote::LaunchPermissionChange};
use se_store::remote::{LaunchCandidate, launch_cursor_key};
use se_types::IdempotencyKey;

/// How init leaves the Owner's launch consent for its agent.
#[derive(Debug, PartialEq)]
pub(super) enum Consent {
    /// Already allowed for the agent's current profile and permissions.
    Current,
    Granted,
    /// Allowed before for an earlier profile or permissions, which no longer
    /// admit a launch; allowed again for the current ones.
    Renewed,
}

pub(super) async fn grant_launch_consent<H: OwnerCommands + 'static>(
    host: &'static H,
    context: &H::Context,
    alias: &str,
    remote: &RemoteProjectInit,
    cancelled: &Arc<AtomicBool>,
) -> Result<Consent> {
    let target = RemoteTarget {
        project: remote.project_id.clone(),
        agent: remote.agent_id.clone(),
    };
    let inventory = Deadline::new(LAUNCH_INVENTORY_TIMEOUT, Arc::clone(cancelled))?;
    let candidate = find_launch_candidate(&target, &inventory, async |after, bound: Deadline| {
        pair::bounded_request(
            host,
            context,
            OwnerInput::PairingLaunchPermissions {
                alias: alias.to_owned(),
                after,
                change: None,
            },
            bound.stage(CALL_TIMEOUT)?,
        )
        .await
        .map(|output| output.value)
    })
    .await?;

    let Some(allow) = needed_allow(&candidate)? else {
        return Ok(Consent::Current);
    };
    let key = IdempotencyKey::new(uuid::Uuid::new_v4().to_string())?;
    let receipt = pair::request(
        host,
        context,
        OwnerInput::PairingLaunchPermissions {
            alias: alias.to_owned(),
            after: None,
            change: Some(LaunchPermissionChange {
                target: target.clone(),
                allowed: true,
                expected_revision: allow.expected_revision,
                key,
                reviewed: Some(allow.reviewed),
            }),
        },
        Arc::clone(cancelled),
    )
    .await?;
    verify_grant_receipt(&receipt.value, &target)?;
    Ok(allow.outcome)
}

/// The allow init sends for its agent's current review.
pub(super) struct Allow {
    pub(super) expected_revision: Option<u64>,
    pub(super) reviewed: se_types::remote::LaunchReview,
    pub(super) outcome: Consent,
}

/// None when the destination's consent already covers the agent's current
/// profile and permissions. Consent given to earlier ones admits no launch,
/// so init renews it rather than report it active.
pub(super) fn needed_allow(candidate: &LaunchCandidate) -> Result<Option<Allow>> {
    let (expected_revision, outcome) = match &candidate.permission {
        Read::Present { .. } if candidate.consent_current() => return Ok(None),
        Read::Present { value } if value.allowed => {
            (Some(value.revision.value.get()), Consent::Renewed)
        }
        Read::Present { value } => (Some(value.revision.value.get()), Consent::Granted),
        Read::Absent { .. } => (None, Consent::Granted),
        _ => {
            return Err(SeError::invalid(
                "launch consent",
                "readable current launch consent on the destination",
            ));
        }
    };
    let reviewed = candidate.review.clone().ok_or_else(|| {
        SeError::invalid(
            "launch consent",
            "a destination configuration that resolves this agent's permissions; fix its config.toml, then run init again",
        )
    })?;
    Ok(Some(Allow {
        expected_revision,
        reviewed,
        outcome,
    }))
}

pub(super) const LAUNCH_INVENTORY_PAGES: usize = 256;
pub(super) const LAUNCH_INVENTORY_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(serde::Deserialize)]
struct LaunchCandidatePage {
    targets: Vec<LaunchCandidate>,
    more: bool,
    next: Option<RemoteTarget>,
}

pub(super) async fn find_launch_candidate(
    target: &RemoteTarget,
    bound: &Deadline,
    mut fetch: impl AsyncFnMut(Option<RemoteTarget>, Deadline) -> Result<serde_json::Value>,
) -> Result<LaunchCandidate> {
    let subject = "launch pairing permissions";
    let invalid = |expected| SeError::invalid(subject, expected);
    let cancelled = bound.cancelled();
    let mut after = None;
    let mut previous = None;
    for _ in 0..LAUNCH_INVENTORY_PAGES {
        bound.remaining()?;
        let value = tokio::select! {
            biased;
            () = tokio::time::sleep_until(bound.at().into()) => {
                cancelled.store(true, Ordering::Release);
                return Err(SeError::new(se_types::Detail::DeadlineExceeded(
                    se_types::details::DeadlineExceeded {
                        op: subject.into(),
                        deadline_ms: bound.budget().as_millis() as u64,
                    },
                )));
            }
            result = fetch(after.take(), bound.clone()) => result?,
        };
        bound.remaining()?;
        let page: LaunchCandidatePage = serde_json::from_value(value)
            .map_err(|_| invalid("a compatible destination agent inventory"))?;
        if page.more {
            let next = page
                .next
                .filter(|next| page.targets.last().is_some_and(|row| row.target == *next));
            let next =
                next.ok_or_else(|| invalid("a valid pagination cursor at the end of each page"))?;
            let order = launch_cursor_key(&next)?;
            if previous.is_some_and(|last| order <= last) {
                return Err(invalid("a strictly advancing pagination cursor"));
            }
            previous = Some(order);
            after = Some(next);
        }
        if let Some(found) = page.targets.into_iter().find(|row| row.target == *target) {
            return Ok(found);
        }
        if !page.more {
            return Err(invalid(
                "the initialized remote agent to appear in destination launch candidates",
            ));
        }
    }
    Err(invalid("a destination inventory within the 256-page limit"))
}

fn verify_grant_receipt(value: &serde_json::Value, expected: &RemoteTarget) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct ChangedReceipt {
        permission: PermissionPart,
        state: String,
    }
    #[derive(serde::Deserialize)]
    struct PermissionPart {
        target: RemoteTarget,
        allowed: bool,
    }
    let changed: ChangedReceipt =
        serde_json::from_value(value["changed"].clone()).map_err(|_| {
            SeError::invalid(
                "launch consent receipt",
                "a committed or replayed `changed` permission receipt from the destination",
            )
        })?;
    if changed.permission.target != *expected
        || !changed.permission.allowed
        || !matches!(changed.state.as_str(), "committed" | "replayed")
    {
        return Err(SeError::invalid(
            "launch consent receipt",
            "a confirmed allowed launch permission receipt for the requested target",
        ));
    }
    Ok(())
}
