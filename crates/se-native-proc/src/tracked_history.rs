//! The tracked-group history a Unix host retains in its protected record so
//! a cold recovery after host loss never forgets what it witnessed.
//!
//! A process group is not a kernel scope: a member that leaves the group is
//! only ever known from a witnessed observation, carried as escape debt. The
//! history keeps those members and that debt across host loss. Members that
//! leave the group while no host observes it stay invisible either way, so
//! recovery is a lower bound, never proof that nothing escaped.
use crate::support::*;
use crate::*;

/// What a tracked scope knows about members leaving its process group.
/// Darwin refuses a record without history outright, so only Linux carries
/// the unrecorded state.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EscapeDebt {
    /// Every observation since launch was retained and none saw an escape.
    Clear,
    /// A same-birth member was read outside the original group.
    Witnessed,
    /// The record predates process-group history tracking: it carries no
    /// witness either way, so descendants cannot be proved from it.
    Unrecorded,
}

#[cfg(target_os = "linux")]
impl EscapeDebt {
    /// A witnessed escape is the stronger fact and replaces any other state.
    pub(crate) fn witness_escape(&mut self) {
        *self = Self::Witnessed;
    }

    /// Why this debt alone keeps the remaining scope partial, if it does.
    pub(crate) fn unproved_reason(self) -> Option<&'static str> {
        match self {
            Self::Clear => None,
            Self::Witnessed => Some(
                "a tracked member was witnessed outside the original process group; unobserved descendants may remain",
            ),
            Self::Unrecorded => Some(
                "the saved custody record predates process-group history tracking, so descendants cannot be proved from it; unobserved descendants may remain",
            ),
        }
    }

    /// The history to store in the record. A legacy record stays without
    /// history until an escape is witnessed: writing `escaped: false` would
    /// fabricate a proof, and writing `escaped: true` would turn the missing
    /// history into a claimed escape on the next recovery.
    pub(crate) fn retained(
        self,
        tracked: &[ProcessIdentity],
        root: Option<ProcessIdentity>,
    ) -> Option<TrackedObligations> {
        match self {
            Self::Clear => Some(retained(tracked, root, false)),
            Self::Witnessed => Some(retained(tracked, root, true)),
            Self::Unrecorded => None,
        }
    }
}

/// The members and escape debt to store in the record. The root stays
/// listed after it exits: it anchors the history, and recovery re-reads its
/// liveness.
pub(crate) fn retained(
    tracked: &[ProcessIdentity],
    root: Option<ProcessIdentity>,
    escaped: bool,
) -> TrackedObligations {
    let mut members = tracked.to_vec();
    if let Some(root) = root
        && !members.contains(&root)
    {
        members.insert(0, root);
    }
    TrackedObligations { members, escaped }
}

/// The members and escape flag a cold recovery may rely on from retained
/// history; an oversized history is refused rather than truncated.
pub(crate) fn restore_retained(
    history: &TrackedObligations,
    root: &ProcessIdentity,
    max_members: usize,
) -> ProcResult<(Vec<ProcessIdentity>, bool)> {
    // The retained set may hold the protected root beside a full member set.
    let bound = max_members.saturating_add(1);
    if history.members.len() > bound {
        return Err(capacity("retained tracked identities", bound as u64));
    }
    let members = retained(&history.members, Some(root.clone()), history.escaped).members;
    Ok((members, history.escaped))
}

/// The members and escape debt a cold recovery may rely on. Absent history
/// (a record written before the platform persisted it) is `Unrecorded`, not
/// clear: the scope then reports a partial extent naming the legacy record
/// instead of claiming `escaped: false`.
#[cfg(target_os = "linux")]
pub(crate) fn restore(
    history: Option<&TrackedObligations>,
    root: &ProcessIdentity,
    max_members: usize,
) -> ProcResult<(Vec<ProcessIdentity>, EscapeDebt)> {
    let Some(history) = history else {
        return Ok((vec![root.clone()], EscapeDebt::Unrecorded));
    };
    let (members, escaped) = restore_retained(history, root, max_members)?;
    let debt = if escaped {
        EscapeDebt::Witnessed
    } else {
        EscapeDebt::Clear
    };
    Ok((members, debt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_identity() -> ProcResult<ProcessIdentity> {
        let machine = MachineId::new("tracked-history-test")
            .map_err(|_| input("test machine", "invalid machine id"))?;
        match read_process(machine, ProcessId(std::process::id()))? {
            ProcessRead::Present(process) => Ok(process.identity),
            _ => Err(input("test identity", "own process unreadable")),
        }
    }

    /// A record without retained history carries no witness that no member
    /// escaped the group: recovery reports it as unrecorded (never clear and
    /// never a witnessed escape), keeps it legacy until an escape is
    /// witnessed, and names the legacy record as the cause.
    #[cfg(target_os = "linux")]
    #[test]
    fn missing_history_stays_an_unrecorded_legacy_debt() -> ProcResult<()> {
        let root = own_identity()?;
        let (members, mut debt) = restore(None, &root, 8)?;
        assert_eq!(
            (members, debt),
            (vec![root.clone()], EscapeDebt::Unrecorded)
        );
        assert_eq!(debt.retained(&[], Some(root.clone())), None);
        let reason = debt.unproved_reason().unwrap_or_default();
        assert!(
            reason.contains("predates process-group history tracking"),
            "{reason}"
        );
        assert_ne!(Some(reason), EscapeDebt::Witnessed.unproved_reason());
        debt.witness_escape();
        assert_eq!(
            debt.retained(&[], Some(root.clone())),
            Some(retained(&[], Some(root.clone()), true))
        );
        assert_eq!(EscapeDebt::Clear.unproved_reason(), None);
        let stored = retained(&[], Some(root.clone()), true);
        assert_eq!(restore(Some(&stored), &root, 8)?.1, EscapeDebt::Witnessed);
        let clean = retained(&[], Some(root.clone()), false);
        assert_eq!(restore(Some(&clean), &root, 8)?.1, EscapeDebt::Clear);
        Ok(())
    }

    /// Retained history survives host loss exactly: a witnessed escape stays
    /// witnessed, a clean history stays clean, the root stays listed, and an
    /// oversized history is refused rather than truncated.
    #[test]
    fn retained_history_round_trips_exactly() -> ProcResult<()> {
        let root = own_identity()?;
        let stored = retained(&[], Some(root.clone()), true);
        assert_eq!(stored.members, vec![root.clone()]);
        assert_eq!(
            restore_retained(&stored, &root, 8)?,
            (vec![root.clone()], true)
        );
        let clean = TrackedObligations {
            members: Vec::new(),
            escaped: false,
        };
        assert_eq!(
            restore_retained(&clean, &root, 8)?,
            (vec![root.clone()], false)
        );
        let oversized = TrackedObligations {
            members: vec![root.clone(); 3],
            escaped: false,
        };
        assert!(restore_retained(&oversized, &root, 1).is_err());
        Ok(())
    }
}
