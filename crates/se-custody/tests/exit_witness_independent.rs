//! Independent judge of exit witnesses: only a complete empty enumeration and
//! a real replacement (another birth at the same PID) may close custody. A
//! partial enumeration or an image-only change stays an unproved stop.
use se_custody::checkpoint::{
    Checkpoint, CheckpointError, CheckpointKind, CheckpointPrincipal, CheckpointSource,
    RootPublication, validate,
};
use se_custody::*;
use se_types::AgentId;
use std::path::PathBuf;

type Judged<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// A native absolute image on every host: a Unix-style path is relative on
/// Windows and would be refused before the evidence under judgment is read.
#[cfg(windows)]
const IMAGE: &str = r"C:\opt\provider\bin\agent";
#[cfg(not(windows))]
const IMAGE: &str = "/opt/provider/bin/agent";

/// Require a refusal for exactly `reason`, so an unrelated fixture defect
/// (such as a non-absolute image) cannot pass a negative judgment.
fn refused_for(refused: Result<(), CheckpointError>, reason: &str, what: &str) {
    match refused {
        Err(error) => assert_eq!(error.reason, reason, "{what} refused for another cause"),
        Ok(()) => panic!("{what} was admitted"),
    }
}

fn identity(pid: u32, start_ticks: u64) -> Judged<ProcessIdentity> {
    Ok(ProcessIdentity {
        machine: MachineId::new("exit-witness-judge")?,
        boot: BootIdentity::Linux { boot_id: [3; 16] },
        pid: ProcessId(pid),
        start: StartIdentity::Linux { start_ticks },
        image: PathBuf::from(IMAGE),
    })
}

fn complete_empty() -> RemainingScope {
    RemainingScope {
        population: Population::Empty,
        known_live: Vec::new(),
        extent: EnumerationExtent::Complete,
        observed_at_unix_ns: 5,
    }
}

/// A Linux tracked-group record whose root was replaced at the same PID and
/// whose group was enumerated completely empty: a valid closure.
fn exited(evidence: ExitEvidence, remaining: RemainingScope) -> Judged<Checkpoint> {
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, [9; 10])?;
    let root = identity(124, 27)?;
    let scope = ScopeIdentity::LinuxTracked {
        process_group: root.pid,
        root: root.clone(),
    };
    let guarantee = ContainmentGuarantee::Uncontained {
        reason: UncontainedReason::NoUserManager,
    };
    let record = ProcessRecord {
        macos_boot_session: None,
        format_version: 1,
        lifecycle: lifecycle.clone(),
        host: HostInstanceId([7; 16]),
        owner: identity(123, 20)?,
        generation: GenerationId::new(2)?,
        root: root.clone(),
        scope: scope.clone(),
        tracked_obligations: None,
        guarantee,
        entry: EntryMethod::LinuxProcessGroup,
        state: LifecycleState::StopRequested,
        ownership_release: None,
        exit_status: None,
        observed_at_unix_ns: 2,
        argv_sha256: [4; 32],
    };
    let witness = StopWitness {
        lifecycle: lifecycle.clone(),
        root: RootWitness::Identified {
            expected: root,
            evidence: Box::new(evidence),
            status: ExitStatus::Unavailable {
                reason: ExitStatusUnavailable::NotOurChild,
            },
        },
        scope: scope.clone(),
        scope_exit: ScopeObservation {
            scope,
            remaining,
            exit_basis: Some(ScopeExitBasis::ObservedEmpty),
        },
        observed_at_unix_ns: 6,
        guarantee,
    };
    Ok(Checkpoint {
        format_version: 1,
        lifecycle,
        principal: CheckpointPrincipal::Agent(AgentId::from_parts(1_700_000_000_000, [4; 10])?),
        session: None,
        root_identity: RootPublication::Identified,
        checkpoint: CheckpointKind::Exit {
            source: Box::new(CheckpointSource::Process(record)),
            witness,
        },
    })
}

fn replaced_by(observed: ProcessIdentity) -> ExitEvidence {
    ExitEvidence::Replaced { observed }
}

#[test]
fn a_new_birth_at_the_same_pid_with_a_complete_empty_group_closes_custody() -> Judged {
    validate(&exited(replaced_by(identity(124, 28)?), complete_empty())?)?;
    validate(&exited(ExitEvidence::Absent, complete_empty())?)?;
    Ok(())
}

#[test]
fn an_empty_partial_enumeration_never_proves_an_exit() -> Judged {
    let partial = RemainingScope {
        extent: EnumerationExtent::Partial {
            reason: "a tracked member was witnessed outside the original group".into(),
            omitted: None,
        },
        ..complete_empty()
    };
    refused_for(
        validate(&exited(ExitEvidence::Absent, partial)?),
        "exit witness rests on a partial scope enumeration",
        "an empty partial enumeration",
    );
    Ok(())
}

#[test]
fn a_partial_enumeration_must_name_a_cause_and_omit_members() -> Judged {
    for (reason, omitted) in [("", None), ("  ", None), ("named", Some(0))] {
        let mut checkpoint = exited(ExitEvidence::Absent, complete_empty())?;
        let CheckpointKind::Exit { source, .. } = &mut checkpoint.checkpoint else {
            return Err("exit fixture".into());
        };
        let CheckpointSource::Process(record) = source.as_mut() else {
            return Err("process source".into());
        };
        record.state = LifecycleState::StopUnproved;
        record.ownership_release = Some(UnwitnessedRelease {
            lifecycle: record.lifecycle.clone(),
            generation: record.generation,
            revision: std::num::NonZeroU64::MIN,
            scope: record.scope.clone(),
            remaining: RemainingScope {
                population: Population::Unknown,
                known_live: Vec::new(),
                extent: EnumerationExtent::Partial {
                    reason: reason.into(),
                    omitted,
                },
                observed_at_unix_ns: 2,
            },
            released_at_unix_ns: 3,
        });
        refused_for(
            validate(&checkpoint),
            "partial enumeration must name its cause and cannot omit zero members",
            &format!("partial {reason:?}/{omitted:?}"),
        );
    }
    Ok(())
}

#[test]
fn replacement_evidence_requires_another_birth_on_the_same_boot() -> Judged {
    let mut renamed = identity(124, 27)?;
    renamed.image = PathBuf::from(format!("{IMAGE}-updated"));
    let mut rebooted = identity(124, 28)?;
    rebooted.boot = BootIdentity::Linux { boot_id: [5; 16] };
    let mut elsewhere = identity(124, 28)?;
    elsewhere.machine = MachineId::new("another-machine")?;
    for (what, observed) in [
        ("an image-only change", renamed),
        ("another boot", rebooted),
        ("another machine", elsewhere),
        ("another pid", identity(125, 28)?),
    ] {
        refused_for(
            validate(&exited(replaced_by(observed), complete_empty())?),
            "invalid replaced-process evidence",
            what,
        );
    }
    Ok(())
}
