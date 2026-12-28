//! In-memory pending claim and active external lease registry for one host generation.
//! Claims are bound to exact native peer/birth, connection nonce, host generation,
//! expiry, and (project_id, agent_id, scope), and are consumed at most once.
use super::*;
use se_types::{AgentId, Generation, ProjectId, Result, SeError, Secret, SessionId};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch};

mod live;
pub(crate) use live::ExternalAgentIdleState;
mod orphans;
pub(crate) use orphans::SeatWatch;

const MAX_PENDING_CLAIMS: usize = 64;

/// Delivered to the exact waiting bridge connection once approved by the Owner.
pub(crate) struct ClaimApprovalDelivery {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub session_id: SessionId,
    pub lease_generation: u64,
    pub expires_at_us: i64,
    pub secret: Arc<Secret>,
    /// Signalled when this exact lease is retired/revoked in `ExternalRegistry`
    /// so the parked bridge connection releases its activity guard immediately.
    pub retired: watch::Receiver<bool>,
}

/// Handle retained on the bridge's `ConnectionGrant` for its lifetime.
#[derive(Clone, Debug)]
pub(crate) struct PendingClaimHandle {
    pub claim_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub peer_binding: Vec<u8>,
    pub peer_executable: Option<String>,
    pub peer_image_sha256: [u8; 32],
    pub connection_nonce: [u8; 32],
    pub host_generation: Generation,
    pub expires_at_us: i64,
}

struct PendingClaimEntry {
    claim_id: String,
    project_id: ProjectId,
    agent_id: AgentId,
    agent_name: String,
    scope: String,
    peer_pid: u32,
    peer_executable: Option<String>,
    peer_image_sha256: [u8; 32],
    host_generation: Generation,
    expires_at: Instant,
    expires_at_us: i64,
    delivery: oneshot::Sender<ClaimApprovalDelivery>,
    bridge: Arc<Mutex<crate::runtime::admission::external::BridgeBinding>>,
}

impl PendingClaimEntry {
    fn require_open(&self, host_generation: Generation) -> Result<()> {
        if self.host_generation != host_generation {
            return Err(SeError::invalid(
                "external claim generation",
                "a claim opened against the current host generation",
            ));
        }
        if Instant::now() >= self.expires_at {
            return Err(SeError::invalid(
                "external claim",
                "an unexpired pending claim; reconnect the bridge to open a fresh claim",
            ));
        }
        Ok(())
    }
}

fn unknown_claim() -> SeError {
    SeError::invalid(
        "external claim",
        "an existing unexpired pending claim; run `se external list` to inspect open claims",
    )
}

struct ClaimReceiver {
    peer_binding: Vec<u8>,
    connection_nonce: [u8; 32],
    host_generation: Generation,
    expires_at: Instant,
    approved: bool,
    rx: oneshot::Receiver<ClaimApprovalDelivery>,
}

/// Read-only view of a pending claim before it is consumed.
pub(crate) struct PeekedClaim {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
}

/// One consumed claim ready for atomic store commit and secret delivery.
pub(crate) struct ConsumedClaim {
    pub claim_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub peer_pid: u32,
    pub peer_executable: Option<String>,
    pub peer_image_sha256: [u8; 32],
    pub delivery: oneshot::Sender<ClaimApprovalDelivery>,
    pub bridge: Arc<Mutex<crate::runtime::admission::external::BridgeBinding>>,
}

#[derive(Clone, Debug)]
pub(crate) struct ActiveLease {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub session_id: SessionId,
    pub credential_id: se_store::RecordId,
    pub lease_generation: u64,
    pub peer_pid: u32,
    pub peer_executable: Option<String>,
    pub peer_image_sha256: [u8; 32],
    pub host_generation: Generation,
    pub expires_at_us: i64,
    /// Set when an indeterminate approval or failed rollback must be reconciled
    /// against durable store state before the slot can be treated as healthy.
    pub cleanup_reason: Option<&'static str>,
    /// Original approval `WriteIdentity` retained while indeterminate so
    /// subsequent reconciliation retires it from `PendingWrites` once settled.
    pub pending_write: Option<crate::runtime::WriteIdentity>,
    /// True when the approval completion observer failed to join without a
    /// writer settlement witness, so an absent snapshot cannot assume the
    /// accepted writer command never committed.
    pub approval_observer_lost: bool,
    /// Notifies the parked bridge witness immediately when this lease is retired.
    pub retired: Arc<watch::Sender<bool>>,
    /// Turn state reported by the seat's runner; retired with the lease.
    pub activity: super::activity::ActivitySender,
}

#[derive(Clone, Debug)]
pub(crate) struct PendingRevocation {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub lease_generation: Option<u64>,
    pub owner_initiated: bool,
    pub identity: crate::runtime::WriteIdentity,
}

/// Tracks pending claims and active external seat leases for this host generation.
pub(crate) struct ExternalRegistry {
    next_lease_generation: AtomicU64,
    state: Mutex<RegistryState>,
    watch: orphans::Watch,
}

#[derive(Default)]
struct RegistryState {
    orphans: orphans::Orphans,
    pending: BTreeMap<String, PendingClaimEntry>,
    active: BTreeMap<(ProjectId, AgentId), ActiveLease>,
    receivers: BTreeMap<String, ClaimReceiver>,
    agent_locks: BTreeMap<(ProjectId, AgentId), Arc<tokio::sync::Mutex<()>>>,
    /// Pending revocation `WriteIdentity` keyed by exact durable `SessionId`,
    /// independent of whether an in-memory `ActiveLease` exists.
    pending_revocations: BTreeMap<SessionId, PendingRevocation>,
    /// Verified revocation outcome retained per `(ProjectId, AgentId)` after
    /// retiring the lease and `PendingWrites`, so an Owner `revoke_seat` retry
    /// can still report `revoked: true` even if an intervening read failed or
    /// managed launch reconciled the pending entry first.
    settled_revocations: BTreeMap<(ProjectId, AgentId), (SessionId, Option<u64>)>,
    /// Set while a stop asked for only if idle goes ahead: no claim opens and
    /// no seat is given, though what is left may still end.
    closing: bool,
}

impl Default for ExternalRegistry {
    fn default() -> Self {
        Self {
            next_lease_generation: AtomicU64::new(1),
            state: Mutex::new(RegistryState::default()),
            watch: orphans::Watch::default(),
        }
    }
}

fn retire_writes(
    pending: &crate::PendingWrites,
    lease: Option<&ActiveLease>,
    revocation: Option<&PendingRevocation>,
) -> Result<()> {
    if let Some(pending_id) = lease.and_then(|l| l.pending_write.as_ref()) {
        pending.resolve(pending_id)?;
    }
    if let Some(rev) = revocation {
        pending.resolve(&rev.identity)?;
    }
    Ok(())
}

/// Inputs required to open a pending external seat claim.
pub(crate) struct NewClaim {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub peer_binding: Vec<u8>,
    pub peer_pid: u32,
    pub peer_executable: Option<String>,
    pub peer_image_sha256: [u8; 32],
    pub connection_nonce: [u8; 32],
    pub host_generation: Generation,
    pub now_us: i64,
    pub bridge: Arc<Mutex<crate::runtime::admission::external::BridgeBinding>>,
}

impl ExternalRegistry {
    /// Per-`(project_id, agent_id)` async mutex serializing approve, revoke,
    /// expiry reconciliation, and fenced disconnect from preflight through publication.
    pub(crate) fn agent_lock(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
    ) -> Result<Arc<tokio::sync::Mutex<()>>> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard.agent_lock(project_id, agent_id))
    }

    /// The same lock, taken to give the agent a seat. Refused once this host
    /// closes, while [`Self::agent_lock`] still lets a seat end.
    pub(crate) fn approval_lock(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
    ) -> Result<Arc<tokio::sync::Mutex<()>>> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        guard.require_open()?;
        Ok(guard.agent_lock(project_id, agent_id))
    }

    pub(crate) fn allocate_lease_generation(&self) -> u64 {
        self.next_lease_generation.fetch_add(1, Ordering::AcqRel)
    }

    pub(crate) fn open_claim(&self, new: NewClaim) -> Result<PendingClaimHandle> {
        let NewClaim {
            project_id,
            agent_id,
            agent_name,
            peer_binding,
            peer_pid,
            peer_executable,
            peer_image_sha256,
            connection_nonce,
            host_generation,
            now_us,
            bridge,
        } = new;
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        guard.require_open()?;
        prune_expired(&mut guard);
        if guard.pending.len() >= MAX_PENDING_CLAIMS {
            return Err(SeError::invalid(
                "external seat claims",
                "fewer pending claims; approve or let stale claims expire before opening another",
            ));
        }
        let nonce = crate::client::auth::fresh_nonce()?;
        let claim_id = format!("claim_{}", se_types::hex_lower(&nonce[..16]));
        let expires_at = Instant::now() + Duration::from_secs(CLAIM_TTL_SECS);
        let expires_at_us = now_us
            .checked_add((CLAIM_TTL_SECS as i64) * 1_000_000)
            .ok_or_else(|| SeError::invalid("claim expiry", "clock overflow"))?;
        let (tx, rx) = oneshot::channel();
        let entry = PendingClaimEntry {
            claim_id: claim_id.clone(),
            project_id: project_id.clone(),
            agent_id: agent_id.clone(),
            agent_name: agent_name.clone(),
            scope: EXTERNAL_SEAT_SCOPE.to_owned(),
            peer_pid,
            peer_executable: peer_executable.clone(),
            peer_image_sha256,
            host_generation,
            expires_at,
            expires_at_us,
            delivery: tx,
            bridge,
        };
        let receiver = ClaimReceiver {
            peer_binding: peer_binding.clone(),
            connection_nonce,
            host_generation,
            expires_at,
            approved: false,
            rx,
        };
        guard.pending.insert(claim_id.clone(), entry);
        guard.receivers.insert(claim_id.clone(), receiver);
        Ok(PendingClaimHandle {
            claim_id,
            project_id,
            agent_id,
            agent_name,
            peer_binding,
            peer_executable,
            peer_image_sha256,
            connection_nonce,
            host_generation,
            expires_at_us,
        })
    }

    /// Take the waiting bridge's oneshot receiver, verifying exact peer/nonce/generation binding.
    /// Works even if the Owner already approved the claim before `ClaimWait` arrived.
    pub(crate) fn attach_waiter(
        &self,
        claim_id: &str,
        peer_binding: &[u8],
        connection_nonce: &[u8; 32],
        host_generation: Generation,
    ) -> Result<(oneshot::Receiver<ClaimApprovalDelivery>, Instant)> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        prune_expired(&mut guard);
        let receiver = guard.receivers.get(claim_id).ok_or_else(|| {
            SeError::invalid(
                "external claim",
                "an open unexpired pending claim for this connection",
            )
        })?;
        if receiver.peer_binding != peer_binding
            || receiver.connection_nonce != *connection_nonce
            || receiver.host_generation != host_generation
        {
            return Err(SeError::invalid(
                "external claim binding",
                "the exact bridge process, nonce, and host generation that opened this claim",
            ));
        }
        let receiver = guard.receivers.remove(claim_id).ok_or_else(|| {
            SeError::invalid(
                "external claim",
                "an open unexpired pending claim for this connection",
            )
        })?;
        Ok((receiver.rx, receiver.expires_at))
    }

    /// Inspect a pending claim without consuming it, verifying existence, generation, and expiry.
    pub(crate) fn peek_claim(
        &self,
        claim_id: &str,
        host_generation: Generation,
    ) -> Result<PeekedClaim> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        prune_expired(&mut guard);
        let entry = guard.pending.get(claim_id).ok_or_else(unknown_claim)?;
        entry.require_open(host_generation)?;
        Ok(PeekedClaim {
            project_id: entry.project_id.clone(),
            agent_id: entry.agent_id.clone(),
        })
    }

    /// Consume a pending claim at most once. Fails closed on absence, expiry, or generation mismatch.
    pub(crate) fn consume_claim(
        &self,
        claim_id: &str,
        host_generation: Generation,
    ) -> Result<ConsumedClaim> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        prune_expired(&mut guard);
        let entry = guard.pending.remove(claim_id).ok_or_else(unknown_claim)?;
        entry.require_open(host_generation)?;
        if let Some(receiver) = guard.receivers.get_mut(&entry.claim_id) {
            receiver.approved = true;
        }
        Ok(ConsumedClaim {
            claim_id: entry.claim_id,
            project_id: entry.project_id,
            agent_id: entry.agent_id,
            agent_name: entry.agent_name,
            peer_pid: entry.peer_pid,
            peer_executable: entry.peer_executable,
            peer_image_sha256: entry.peer_image_sha256,
            delivery: entry.delivery,
            bridge: entry.bridge,
        })
    }

    /// Cancel a pending claim and return any already-approved delivery that had
    /// not yet been collected by `ClaimWait` so the caller can durably revoke it.
    pub(crate) fn cancel_pending_claim(&self, claim_id: &str) -> Option<ClaimApprovalDelivery> {
        let mut guard = self.state.lock().ok()?;
        guard.pending.remove(claim_id);
        let mut receiver = guard.receivers.remove(claim_id)?;
        receiver.rx.try_recv().ok()
    }

    /// Record a seat that was given, or one left to reconcile. The latter is a
    /// debt to settle, so it is kept even while this host closes.
    pub(crate) fn record_active_lease(&self, lease: ActiveLease) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        if lease.cleanup_reason.is_none() {
            guard.require_open()?;
        }
        let key = (lease.project_id.clone(), lease.agent_id.clone());
        let new_session = lease.session_id.clone();
        let new_gen = lease.lease_generation;
        if lease.cleanup_reason.is_none() {
            guard.settled_revocations.remove(&key);
            guard.orphans.remove(&key);
        }
        if let Some(previous) = guard.active.insert(key, lease)
            && (previous.session_id != new_session || previous.lease_generation != new_gen)
        {
            previous.retired.send_replace(true);
        }
        Ok(())
    }

    pub(crate) fn take_settled_revocation(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
    ) -> Result<Option<(SessionId, Option<u64>)>> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard
            .settled_revocations
            .remove(&(project_id.clone(), agent_id.clone())))
    }

    /// Return the stable revocation `WriteIdentity` keyed by exact durable
    /// `SessionId` (independent of whether an in-memory `ActiveLease` exists),
    /// minting and storing it once so retries reuse the same key.
    pub(crate) fn ensure_revoke_identity(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
        owner_initiated: bool,
    ) -> Result<crate::runtime::WriteIdentity> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        if let Some(existing) = guard.pending_revocations.get_mut(session_id) {
            if owner_initiated {
                existing.owner_initiated = true;
            }
            return Ok(existing.identity.clone());
        }
        let lease_generation = guard
            .active
            .get(&(project_id.clone(), agent_id.clone()))
            .filter(|l| l.session_id == *session_id)
            .map(|l| l.lease_generation);
        let fresh = super::commit::fresh_revoke_identity(session_id)?;
        guard.pending_revocations.insert(
            session_id.clone(),
            PendingRevocation {
                project_id: project_id.clone(),
                agent_id: agent_id.clone(),
                session_id: session_id.clone(),
                lease_generation,
                owner_initiated,
                identity: fresh.clone(),
            },
        );
        Ok(fresh)
    }

    /// Snapshot pending revocation entries tracked for `(project_id, agent_id)`.
    pub(crate) fn pending_revocations_for_agent(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
    ) -> Result<Vec<PendingRevocation>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard
            .pending_revocations
            .values()
            .filter(|rev| rev.project_id == *project_id && rev.agent_id == *agent_id)
            .cloned()
            .collect())
    }

    /// True if `(project_id, agent_id)` has any pending revocation, expired
    /// lease, or reconciliation-required/observer-lost approval in the registry,
    /// even when no live external session row is currently visible in the store.
    pub(crate) fn has_reconcile_work_for_agent(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        now_us: i64,
    ) -> Result<bool> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        if guard
            .pending_revocations
            .values()
            .any(|rev| rev.project_id == *project_id && rev.agent_id == *agent_id)
        {
            return Ok(true);
        }
        Ok(guard
            .active
            .get(&(project_id.clone(), agent_id.clone()))
            .is_some_and(|lease| {
                lease.cleanup_reason.is_some()
                    || lease.approval_observer_lost
                    || lease.expires_at_us <= now_us
            }))
    }

    /// Remove a matching active lease and retire its approval write identity,
    /// leaving `pending_revocations` untouched so exact receipt settlement
    /// remains owned by `reconcile_pending_revocations_on_store`.
    pub(crate) fn remove_if_matching_and_retire(
        &self,
        pending: &crate::PendingWrites,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
        lease_generation: u64,
    ) -> Result<Option<ActiveLease>> {
        let removed = {
            let mut guard = self.state.lock().map_err(|_| poisoned())?;
            let key = (project_id.clone(), agent_id.clone());
            let removed = if guard.active.get(&key).is_some_and(|l| {
                l.session_id == *session_id && l.lease_generation == lease_generation
            }) {
                guard.active.remove(&key)
            } else {
                None
            };
            if removed.is_some()
                && let Some(due) = self.watch.due(false)
            {
                guard.orphan(key, due);
            }
            removed
        };
        if removed.is_some() {
            self.seat_ended(removed.as_ref());
        }
        retire_writes(pending, removed.as_ref(), None)?;
        Ok(removed)
    }

    /// Settle a pending revocation entry for `session_id`: removes the pending
    /// revocation and any matching active lease, optionally records the verified
    /// outcome in `settled_revocations` for Owner delivery, and retires all
    /// tracked write identities from `pending`. Either one ends the seat: this
    /// host holds no lease for a seat that an exited host left in the store.
    pub(crate) fn settle_pending_revocation(
        &self,
        pending: &crate::PendingWrites,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
        record_settled: bool,
    ) -> Result<Option<ActiveLease>> {
        let (removed, revocation, ended) = {
            let mut guard = self.state.lock().map_err(|_| poisoned())?;
            let key = (project_id.clone(), agent_id.clone());
            let removed = if guard
                .active
                .get(&key)
                .is_some_and(|l| l.session_id == *session_id)
            {
                guard.active.remove(&key)
            } else {
                None
            };
            let revocation = guard.pending_revocations.remove(session_id);
            let by_owner = revocation.as_ref().is_some_and(|r| r.owner_initiated);
            let ended = removed.is_some() || revocation.is_some();
            if ended && let Some(due) = self.watch.due(by_owner) {
                guard.orphan(key.clone(), due);
            }
            if record_settled {
                let lease_gen = removed
                    .as_ref()
                    .map(|l| l.lease_generation)
                    .or_else(|| revocation.as_ref().and_then(|r| r.lease_generation));
                guard
                    .settled_revocations
                    .insert(key, (session_id.clone(), lease_gen));
            }
            (removed, revocation, ended)
        };
        if ended {
            self.seat_ended(removed.as_ref());
        }
        retire_writes(pending, removed.as_ref(), revocation.as_ref())?;
        Ok(removed)
    }

    /// Release the bridge parked on a removed lease, if this host held one, and
    /// sweep what the ended seat leaves.
    fn seat_ended(&self, removed: Option<&ActiveLease>) {
        if let Some(removed) = removed {
            removed.retired.send_replace(true);
        }
        self.request_sweep();
    }

    /// Read-only fenced lookup matching exact `(session_id, lease_generation)`.
    pub(crate) fn matching_lease(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
        lease_generation: u64,
    ) -> Result<Option<ActiveLease>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard
            .active
            .get(&(project_id.clone(), agent_id.clone()))
            .filter(|lease| {
                lease.session_id == *session_id && lease.lease_generation == lease_generation
            })
            .cloned())
    }

    /// Read-only fenced lookup matching exact `(session_id, lease_generation)` that is healthy and unexpired.
    pub(crate) fn matching_active_lease(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
        lease_generation: u64,
        now_us: i64,
    ) -> Result<Option<ActiveLease>> {
        Ok(self
            .matching_lease(project_id, agent_id, session_id, lease_generation)?
            .filter(|lease| lease.cleanup_reason.is_none() && lease.expires_at_us > now_us))
    }

    /// Mark an active lease as requiring durable reconciliation (e.g. after a
    /// failed rollback or disconnect cleanup) so it is excluded from healthy
    /// active views and retried on the next reconciliation pass.
    pub(crate) fn mark_reconcile_required(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
        lease_generation: u64,
        reason: &'static str,
    ) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(lease) = guard
                .active
                .get_mut(&(project_id.clone(), agent_id.clone()))
            && lease.session_id == *session_id
            && lease.lease_generation == lease_generation
        {
            lease.cleanup_reason = Some(reason);
        }
        self.request_sweep();
    }

    /// Cheap lock check used by `prepare_route` to defer agent reads
    /// only when an expired or indeterminate external lease requires reconciliation.
    pub(crate) fn has_reconcilable_leases(&self, now_us: i64) -> bool {
        self.state.lock().is_ok_and(|guard| {
            guard
                .active
                .values()
                .any(|lease| lease.cleanup_reason.is_some() || lease.expires_at_us <= now_us)
        })
    }

    /// Apply a turn report to exactly this healthy, unexpired lease under the
    /// registry lock, so a lease retired after admission is never acknowledged.
    /// Returns the replaced phase, or `None` when that lease is no longer active.
    /// A turn that began or ended goes to `live` in the order it was applied.
    pub(crate) fn report_activity(
        &self,
        lease: &ActiveLease,
        state: ActivityState,
        now_us: i64,
        live: &crate::events::live::LiveFeed,
    ) -> Result<Option<super::activity::Phase>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        let previous = guard
            .active
            .get(&(lease.project_id.clone(), lease.agent_id.clone()))
            .filter(|active| {
                active.session_id == lease.session_id
                    && active.lease_generation == lease.lease_generation
                    && active.cleanup_reason.is_none()
                    && active.expires_at_us > now_us
            })
            .map(|active| super::activity::report(&active.activity, state));
        if previous.is_some_and(|phase| phase.reported() != state) {
            live.publish(crate::events::live::LiveChange::SeatActivity {
                project: lease.project_id.clone(),
                agent: lease.agent_id.clone(),
                session: lease.session_id.clone(),
                state: state.as_str(),
            });
        }
        Ok(previous)
    }

    /// Returns the healthy unexpired active lease for `(project_id, agent_id)`, if any.
    pub(crate) fn active_lease(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        now_us: i64,
    ) -> Result<Option<ActiveLease>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard
            .active
            .get(&(project_id.clone(), agent_id.clone()))
            .filter(|lease| lease.cleanup_reason.is_none() && lease.expires_at_us > now_us)
            .cloned())
    }

    /// Returns all currently expired or reconcile-required leases still tracked in the registry.
    pub(crate) fn expired_leases(
        &self,
        project: Option<&ProjectId>,
        now_us: i64,
    ) -> Result<Vec<ActiveLease>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard
            .active
            .values()
            .filter(|lease| {
                (lease.cleanup_reason.is_some() || lease.expires_at_us <= now_us)
                    && project.is_none_or(|p| &lease.project_id == p)
            })
            .cloned()
            .collect())
    }

    /// Every seat, or those in `project` and the coordination home `chief_home`.
    pub(crate) fn list(
        &self,
        (project, chief_home): (Option<&ProjectId>, Option<&ProjectId>),
        now_us: i64,
    ) -> Result<ExternalListOutput> {
        let listed = |id: &ProjectId| project.is_none_or(|p| id == p) || chief_home == Some(id);
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        prune_expired(&mut guard);
        let pending_claims = guard
            .pending
            .values()
            .filter(|entry| listed(&entry.project_id))
            .map(|entry| PendingClaimView {
                claim_id: entry.claim_id.clone(),
                project_id: entry.project_id.clone(),
                agent_id: entry.agent_id.clone(),
                agent_name: entry.agent_name.clone(),
                scope: entry.scope.clone(),
                peer_pid: entry.peer_pid,
                peer_executable: entry.peer_executable.clone(),
                peer_image_sha256: se_types::hex_lower(&entry.peer_image_sha256),
                host_generation: entry.host_generation,
                expires_at_us: entry.expires_at_us,
            })
            .collect();
        let active_leases = guard
            .active
            .values()
            .filter(|lease| {
                lease.cleanup_reason.is_none()
                    && lease.expires_at_us > now_us
                    && listed(&lease.project_id)
            })
            .map(|lease| ActiveExternalLeaseView {
                project_id: lease.project_id.clone(),
                agent_id: lease.agent_id.clone(),
                agent_name: lease.agent_name.clone(),
                session_id: lease.session_id.clone(),
                lease_generation: lease.lease_generation,
                peer_pid: lease.peer_pid,
                peer_executable: lease.peer_executable.clone(),
                peer_image_sha256: se_types::hex_lower(&lease.peer_image_sha256),
                host_generation: lease.host_generation,
                expires_at_us: lease.expires_at_us,
            })
            .collect();
        Ok(ExternalListOutput {
            pending_claims,
            active_leases,
        })
    }
}

fn prune_expired(state: &mut RegistryState) {
    let now = Instant::now();
    state.pending.retain(|_, entry| now < entry.expires_at);
    state
        .receivers
        .retain(|_, receiver| now < receiver.expires_at || receiver.approved);
}

fn poisoned() -> SeError {
    se_core::scope::unreadable("external seat registry", "internal lock was poisoned")
}
