#![cfg(any(target_os = "linux", windows))]
use se_store::*;
use se_types::{LifecycleId, SessionId};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/host_fixture.rs"]
mod native_host;
use native_host::*;
#[path = "support/capture_fixture.rs"]
#[allow(
    dead_code,
    reason = "Process tests share only typed session preparation."
)]
mod capture_fixture;

fn identity(
    f: &Fixture,
    published: bool,
) -> Result<ProcessIdentityRecord, Box<dyn std::error::Error>> {
    let n = serial();
    Ok(ProcessIdentityRecord {
        record: LifecycleId::from_parts(1_700_000_000_000 + n, [n as u8; 10])?,
        principal: Actor::Agent(f.a.clone()),
        session: None,
        root_identity: if published {
            RootIdentityState::Identified
        } else {
            RootIdentityState::NoChildCreated
        },
        instance: if published {
            RecordedIdentity::Present(epoch()?.owner)
        } else {
            RecordedIdentity::Absent {
                reason: "reservation has no child".into(),
            }
        },
        // Opaque store-boundary fixture, never a native custody/stop authority claim.
        custody: NativeCustody {
            format_version: 1,
            record: b"store process boundary fixture; native decoding is separate".to_vec(),
        },
        containment: ContainmentFact::NotLaunched,
    })
}
fn registration(i: &ProcessIdentityRecord, initial: ProcessState) -> EventBody<InputText> {
    EventBody::ProcessRegistered {
        identity: Box::new(i.clone()),
        initial,
    }
}
fn transition(
    i: &ProcessIdentityRecord,
    rev: u64,
    from: ProcessState,
    to: ProcessState,
    observation: se_types::EventId,
) -> Result<EventBody<InputText>, Box<dyn std::error::Error>> {
    Ok(EventBody::ProcessTransition {
        process: i.record.clone(),
        identity: Box::new(i.clone()),
        expected: revision(rev)?,
        from,
        to,
        observation,
        recovery_reason: None,
        outcome: "outside observation retained".into(),
        containment: i.containment.clone(),
    })
}
fn head(f: &Fixture, id: LifecycleId) -> Result<ProjectionRecord, Box<dyn std::error::Error>> {
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    present(snapshot.process(id)?)
}

/// Protects: 20 process producer — host registration feeds the same complete typed identity into point, original and protected inventory reads.
#[test]
fn typed_process_registration_and_stop_transitions_roundtrip() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease.clone())?;
    let client = owner.client();
    let mut i = identity(&f, false)?;
    let first = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-85-{}", serial()))?),
        vec![registration(&i, ProcessState::Reserved)],
    )?)?)??;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let inventory = reader.owner_guard(&lease.files, budget(20, 32768, None)?)?;
    assert_eq!(inventory.processes.len(), 1);
    assert_eq!(inventory.processes[0].identity.record, i.record);
    assert_eq!(
        inventory.processes[0].identity.custody.record,
        i.custody.record
    );
    i.root_identity = RootIdentityState::Unpublished;
    for (rev, from, to) in [
        (1, ProcessState::Reserved, ProcessState::Starting),
        (2, ProcessState::Starting, ProcessState::StopRequested),
        (3, ProcessState::StopRequested, ProcessState::StopUnproved),
        (4, ProcessState::StopUnproved, ProcessState::StopRequested),
        (5, ProcessState::StopRequested, ProcessState::Exited),
    ] {
        let mut event = transition(&i, rev, from, to, first.primary_event.clone())?;
        let reason = (to == ProcessState::StopUnproved)
            .then_some(se_types::RecoveryPendingReason::OwnershipUnproved);
        if let EventBody::ProcessTransition {
            recovery_reason, ..
        } = &mut event
        {
            *recovery_reason = reason;
        }
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("fixture-store_process-106-{}", serial()))?),
            vec![event],
        )?)?)??;
        let current = head(&f, i.record.clone())?;
        assert_eq!(current.revision.value.get(), rev + 1);
        let EventBody::ProcessTransition {
            identity,
            to: actual,
            recovery_reason,
            ..
        } = current.current.body
        else {
            return Err("process head lost transition kind".into());
        };
        assert_eq!(actual, to);
        assert_eq!(recovery_reason, reason);
        assert_eq!(identity.record, i.record);
        assert_eq!(identity.custody.record, i.custody.record);
        assert!(matches!(
            current.original.ok_or("process lost original")?.body,
            EventBody::ProcessRegistered {
                initial: ProcessState::Reserved,
                ..
            }
        ));
    }
    assert!(
        reader
            .owner_guard(&lease.files, budget(20, 32768, None)?)?
            .processes
            .is_empty()
    );
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}

/// Protects: successor custody reconciliation reaches FULL durability before
/// an adapter can restore provider control or admit the recovered session.
#[test]
fn successor_reconciliation_is_full_before_provider_control_resumes() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease.clone())?;
    let client = writer.client();
    let mut i = identity(&f, false)?;
    let first = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("recovery-durability-reserve")?),
        vec![registration(&i, ProcessState::Reserved)],
    )?)?)??;
    i.root_identity = RootIdentityState::Unpublished;
    for (rev, from, to) in [
        (1, ProcessState::Reserved, ProcessState::Starting),
        (2, ProcessState::Starting, ProcessState::Lost),
        (3, ProcessState::Lost, ProcessState::StopUnproved),
    ] {
        let receipt = wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("recovery-durability-{rev}"))?),
            vec![transition(&i, rev, from, to, first.primary_event.clone())?],
        )?)?)??;
        if from == ProcessState::Lost {
            assert_eq!(receipt.durability, CommitDurability::Full);
            assert_eq!(
                head(&f, i.record.clone())?.current.durability,
                CommitDurability::Full
            );
        }
    }
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

/// Protects: stale revision, wrong source state, terminal revival and native/principal drift never advance the process head.
#[test]
fn process_transition_cas_identity_and_atomic_rollback() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease.clone())?;
    let client = owner.client();
    let sid = capture_fixture::session()?;
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-150-{}", serial()))?),
        vec![capture_fixture::prepared(&f, &sid, &f.a)],
    )?)?)??;
    let i = identity(&f, true)?;
    let first = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-156-{}", serial()))?),
        vec![registration(&i, ProcessState::Running)],
    )?)?)??;
    for (rev, from, to) in [
        (99, ProcessState::Running, ProcessState::StopRequested),
        (1, ProcessState::Starting, ProcessState::StopRequested),
        (1, ProcessState::Running, ProcessState::Starting),
    ] {
        assert!(
            wait(client.submit(f.batch(
                f.owner_project(),
                Some(request(&format!(
                    "judge-nested-store_process-167-{}",
                    serial()
                ))?),
                vec![transition(&i, rev, from, to, first.primary_event.clone())?]
            )?)?)?
            .is_err()
        );
        assert_eq!(head(&f, i.record.clone())?.revision.value.get(), 1);
    }
    identity_drift_is_refused(&f, &client, &i, sid, &first)?;
    failed_batch_rolls_back_and_exit_is_terminal(&f, &client, &i, &first)?;
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}

fn identity_drift_is_refused(
    f: &Fixture,
    client: &SqliteClient,
    i: &ProcessIdentityRecord,
    sid: SessionId,
    first: &CommitReceipt,
) -> Check {
    let mut changed = i.clone();
    changed.principal = Actor::Agent(f.b.clone());
    let mut birth = i.clone();
    let RecordedIdentity::Present(instance) = &i.instance else {
        return Err("native instance absent".into());
    };
    let mut fields = instance.fields().clone();
    fields.argv_sha256 = se_types::Sha256::from_bytes([91; 32]);
    birth.instance =
        RecordedIdentity::Present(se_types::ProcessInstance::from_observation(fields)?);
    let mut session_drift = i.clone();
    session_drift.session = Some(sid);
    for drift in [changed, birth, session_drift] {
        assert_eq!(
            wait(client.submit(f.batch(
                f.owner_project(),
                Some(request(&format!(
                    "judge-nested-store_process-190-{}",
                    serial()
                ))?),
                vec![transition(
                    &drift,
                    1,
                    ProcessState::Running,
                    ProcessState::StopRequested,
                    first.primary_event.clone()
                )?]
            )?)?)?
            .err()
            .ok_or("process identity drift accepted")?
            .code,
            StoreErrorCode::SourceChanged
        );
    }
    Ok(())
}

fn failed_batch_rolls_back_and_exit_is_terminal(
    f: &Fixture,
    client: &SqliteClient,
    i: &ProcessIdentityRecord,
    first: &CommitReceipt,
) -> Check {
    let invalid = transition(
        i,
        99,
        ProcessState::StopRequested,
        ProcessState::StopUnproved,
        first.primary_event.clone(),
    )?;
    assert!(
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!(
                "judge-nested-store_process-215-{}",
                serial()
            ))?),
            vec![
                transition(
                    i,
                    1,
                    ProcessState::Running,
                    ProcessState::StopRequested,
                    first.primary_event.clone()
                )?,
                invalid
            ]
        )?)?)?
        .is_err()
    );
    assert_eq!(head(f, i.record.clone())?.revision.value.get(), 1);
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-232-{}", serial()))?),
        vec![transition(
            i,
            1,
            ProcessState::Running,
            ProcessState::Exited,
            first.primary_event.clone(),
        )?],
    )?)?)??;
    assert!(
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!(
                "judge-nested-store_process-244-{}",
                serial()
            ))?),
            vec![transition(
                i,
                2,
                ProcessState::Exited,
                ProcessState::Running,
                first.primary_event.clone()
            )?]
        )?)?)?
        .is_err()
    );
    Ok(())
}

/// Protects: 20 § process identity — a published native root survives loss and cannot be discarded as an unreadable observation.
#[test]
fn loss_never_discards_an_already_published_native_birth_identity() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease.clone())?;
    let client = owner.client();
    let i = identity(&f, true)?;
    let first = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-269-{}", serial()))?),
        vec![registration(&i, ProcessState::Running)],
    )?)?)??;
    let mut lost = i.clone();
    lost.root_identity = RootIdentityState::Unknown;
    lost.instance = RecordedIdentity::Unreadable {
        cause: "outside probe is temporarily unreadable".into(),
    };
    let result = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-279-{}", serial()))?),
        vec![transition(
            &lost,
            1,
            ProcessState::Running,
            ProcessState::Lost,
            first.primary_event.clone(),
        )?],
    )?)?)?;
    let retained_revision = head(&f, i.record.clone())?.revision.value.get();
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    let error = result
        .err()
        .ok_or("loss discarded a previously published native birth identity")?;
    assert!(matches!(
        error.code,
        StoreErrorCode::SourceChanged | StoreErrorCode::InvalidTransition
    ));
    assert_eq!(retained_revision, 1);
    Ok(())
}

/// Protects: 20 process producer — direct-client writes and mismatched principal/session registration refuse before any durable process appears.
#[test]
fn direct_registration_and_foreign_session_refuse() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let mut i = identity(&f, false)?;
    assert!(
        d.append(
            f.batch(
                f.owner_project(),
                Some(request(&format!(
                    "judge-nested-store_process-311-{}",
                    serial()
                ))?),
                vec![registration(&i, ProcessState::Reserved)]
            )?,
            &*lease
        )
        .is_err()
    );
    d.close()?;
    drop(lease);
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease.clone())?;
    let client = owner.client();
    let session = capture_fixture::session()?;
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-327-{}", serial()))?),
        vec![capture_fixture::prepared(&f, &session, &f.b)],
    )?)?)??;
    i = identity(&f, false)?;
    i.session = Some(session);
    assert_eq!(
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!(
                "judge-nested-store_process-335-{}",
                serial()
            ))?),
            vec![registration(&i, ProcessState::Reserved)]
        )?)?)?
        .err()
        .ok_or("foreign session accepted")?
        .code,
        StoreErrorCode::ScopeMismatch
    );
    assert!(
        present(SqliteFactory::open_reader(&f.options)?)?
            .owner_guard(&lease.files, budget(20, 32768, None)?)?
            .processes
            .is_empty()
    );
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}

/// Protects: 20 process identity — preserving the saved native identity permits Lost and exact-identity recovery instead of forbidding loss altogether.
#[test]
fn saved_native_identity_survives_loss_and_recovery() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease.clone())?;
    let client = owner.client();
    let i = identity(&f, true)?;
    let first = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-363-{}", serial()))?),
        vec![registration(&i, ProcessState::Running)],
    )?)?)??;
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-368-{}", serial()))?),
        vec![transition(
            &i,
            1,
            ProcessState::Running,
            ProcessState::Lost,
            first.primary_event.clone(),
        )?],
    )?)?)??;
    {
        let reader = present(SqliteFactory::open_reader(&f.options)?)?;
        let inventory = reader.owner_guard(&lease.files, budget(20, 32768, None)?)?;
        assert_eq!(inventory.processes.len(), 1);
        let saved = &inventory.processes[0];
        assert_eq!(saved.state, ProcessState::Lost);
        assert_eq!(saved.revision.value.get(), 2);
        let (RecordedIdentity::Present(saved), RecordedIdentity::Present(original)) =
            (&saved.identity.instance, &i.instance)
        else {
            return Err("loss discarded the saved native identity".into());
        };
        assert_eq!(saved, original);
    }
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-store_process-393-{}", serial()))?),
        vec![transition(
            &i,
            2,
            ProcessState::Lost,
            ProcessState::Running,
            first.primary_event.clone(),
        )?],
    )?)?)??;
    let current = head(&f, i.record.clone())?;
    assert_eq!(current.revision.value.get(), 3);
    let EventBody::ProcessTransition {
        identity,
        from: ProcessState::Lost,
        to: ProcessState::Running,
        ..
    } = current.current.body
    else {
        return Err("recovery did not preserve its source/target state".into());
    };
    let (RecordedIdentity::Present(saved), RecordedIdentity::Present(original)) =
        (&identity.instance, &i.instance)
    else {
        return Err("recovery discarded the saved native identity".into());
    };
    assert_eq!(saved, original);
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}

/// A console's second C2 may change only argv, once, on the same pre-exec root.
#[test]
fn console_argv_handoff_preserves_native_custody_and_cannot_repeat() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease)?;
    let client = owner.client();
    let (i, last) = publish_console_root(&f, &client)?;
    console_handoff_refuses_drift_and_cannot_repeat(&f, &client, &i, last)?;
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}

fn publish_console_root(
    f: &Fixture,
    client: &SqliteClient,
) -> Result<(ProcessIdentityRecord, se_types::EventId), Box<dyn std::error::Error>> {
    let mut i = identity(f, false)?;
    let mut last = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("judge-console-0-{}", serial()))?),
        vec![registration(&i, ProcessState::Reserved)],
    )?)?)??
    .primary_event;
    i.root_identity = RootIdentityState::Unpublished;
    let mut scope = transition(&i, 1, ProcessState::Reserved, ProcessState::Starting, last)?;
    if let EventBody::ProcessTransition { outcome, .. } = &mut scope {
        *outcome = "scope-prepared".into();
    }
    last = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("judge-console-1-{}", serial()))?),
        vec![scope],
    )?)?)??
    .primary_event;
    i.root_identity = RootIdentityState::Identified;
    i.instance = RecordedIdentity::Present(epoch()?.owner);
    let mut root = transition(&i, 2, ProcessState::Starting, ProcessState::Starting, last)?;
    if let EventBody::ProcessTransition { outcome, .. } = &mut root {
        *outcome = "root-prepared".into();
    }
    last = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("judge-console-2-{}", serial()))?),
        vec![root],
    )?)?)??
    .primary_event;
    Ok((i, last))
}

fn console_handoff_refuses_drift_and_cannot_repeat(
    f: &Fixture,
    client: &SqliteClient,
    i: &ProcessIdentityRecord,
    mut last: se_types::EventId,
) -> Check {
    let RecordedIdentity::Present(original) = &i.instance else {
        return Err("missing root".into());
    };
    let mut fields = original.fields().clone();
    fields.argv_sha256 = se_types::Sha256::from_bytes([42; 32]);
    let mut console = i.clone();
    console.instance =
        RecordedIdentity::Present(se_types::ProcessInstance::from_observation(fields.clone())?);
    let mut changed_pid = console.clone();
    fields.pid = std::num::NonZeroU32::new(fields.pid.get() + 1).ok_or("pid overflow")?;
    changed_pid.instance =
        RecordedIdentity::Present(se_types::ProcessInstance::from_observation(fields)?);
    let mut changed_custody = console.clone();
    changed_custody.custody.record.push(0);
    for (drift, phase) in [
        (changed_pid, "console-prepared"),
        (changed_custody, "console-prepared"),
        (console.clone(), "other-phase"),
    ] {
        let mut event = transition(
            &drift,
            3,
            ProcessState::Starting,
            ProcessState::Starting,
            last.clone(),
        )?;
        if let EventBody::ProcessTransition { outcome, .. } = &mut event {
            *outcome = phase.into();
        }
        assert!(
            wait(client.submit(f.batch(
                f.owner_project(),
                Some(request(&format!("judge-console-3-{}", serial()))?),
                vec![event]
            )?)?)?
            .is_err()
        );
        assert_eq!(head(f, i.record.clone())?.revision.value.get(), 3);
    }
    let mut event = transition(
        &console,
        3,
        ProcessState::Starting,
        ProcessState::Starting,
        last,
    )?;
    if let EventBody::ProcessTransition { outcome, .. } = &mut event {
        *outcome = "console-prepared".into();
    }
    last = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("judge-console-4-{}", serial()))?),
        vec![event],
    )?)?)??
    .primary_event;
    let mut repeat = transition(
        i,
        4,
        ProcessState::Starting,
        ProcessState::Starting,
        last.clone(),
    )?;
    if let EventBody::ProcessTransition { outcome, .. } = &mut repeat {
        *outcome = "console-prepared".into();
    }
    assert!(
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("judge-console-5-{}", serial()))?),
            vec![repeat]
        )?)?)?
        .is_err()
    );
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("judge-console-6-{}", serial()))?),
        vec![transition(
            &console,
            4,
            ProcessState::Starting,
            ProcessState::Running,
            last,
        )?],
    )?)?)??;
    assert_eq!(head(f, i.record.clone())?.revision.value.get(), 5);
    Ok(())
}

/// Exec publication remains Starting until readiness, and cannot replace birth or argv.
#[test]
fn exec_checkpoint_precedes_readiness_without_reopening_identity() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease)?;
    let client = owner.client();
    let (mut i, last) = publish_exec_root(&f, &client)?;
    exec_checkpoint_refuses_drift(&f, &client, &mut i, &last)?;
    exec_observation_commits_once(&f, &client, i, last)?;
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}

fn publish_exec_root(
    f: &Fixture,
    client: &SqliteClient,
) -> Result<(ProcessIdentityRecord, se_types::EventId), Box<dyn std::error::Error>> {
    let mut i = identity(f, false)?;
    let mut last = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("exec-{}", serial()))?),
        vec![registration(&i, ProcessState::Reserved)],
    )?)?)??
    .primary_event;
    for (rev, phase) in [(1, "scope-prepared"), (2, "root-prepared")] {
        i.root_identity = if rev == 1 {
            RootIdentityState::Unpublished
        } else {
            RootIdentityState::Identified
        };
        if rev == 2 {
            i.instance = RecordedIdentity::Present(epoch()?.owner);
        }
        let mut event = transition(
            &i,
            rev,
            if rev == 1 {
                ProcessState::Reserved
            } else {
                ProcessState::Starting
            },
            ProcessState::Starting,
            last,
        )?;
        if let EventBody::ProcessTransition { outcome, .. } = &mut event {
            *outcome = phase.into();
        }
        last = wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("exec-{}", serial()))?),
            vec![event],
        )?)?)??
        .primary_event;
    }
    Ok((i, last))
}

fn exec_checkpoint_refuses_drift(
    f: &Fixture,
    client: &SqliteClient,
    i: &mut ProcessIdentityRecord,
    last: &se_types::EventId,
) -> Check {
    let RecordedIdentity::Present(instance) = &i.instance else {
        return Err("root absent".into());
    };
    let mut fields = instance.fields().clone();
    fields.executable = se_types::NativePath::from_local(std::env::current_exe()?)?;
    i.instance =
        RecordedIdentity::Present(se_types::ProcessInstance::from_observation(fields.clone())?);
    i.custody.record = b"witnessed vendor process checkpoint".to_vec();
    for mutation in ["phase", "pid", "argv"] {
        let mut changed = i.clone();
        let mut drift = fields.clone();
        if mutation == "pid" {
            drift.pid = std::num::NonZeroU32::new(drift.pid.get() + 1).ok_or("pid overflow")?;
        }
        if mutation == "argv" {
            drift.argv_sha256 = se_types::Sha256::from_bytes([99; 32]);
        }
        changed.instance =
            RecordedIdentity::Present(se_types::ProcessInstance::from_observation(drift)?);
        let mut event = transition(
            &changed,
            3,
            ProcessState::Starting,
            ProcessState::Starting,
            last.clone(),
        )?;
        if let EventBody::ProcessTransition { outcome, .. } = &mut event {
            *outcome = if mutation == "phase" {
                "other"
            } else {
                "exec-observed"
            }
            .into();
        }
        assert!(
            wait(client.submit(f.batch(
                f.owner_project(),
                Some(request(&format!("exec-{}", serial()))?),
                vec![event]
            )?)?)?
            .is_err()
        );
        assert_eq!(head(f, i.record.clone())?.revision.value.get(), 3);
    }
    Ok(())
}

fn exec_observation_commits_once(
    f: &Fixture,
    client: &SqliteClient,
    i: ProcessIdentityRecord,
    mut last: se_types::EventId,
) -> Check {
    let mut event = transition(&i, 3, ProcessState::Starting, ProcessState::Starting, last)?;
    if let EventBody::ProcessTransition { outcome, .. } = &mut event {
        *outcome = "exec-observed".into();
    }
    last = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("exec-{}", serial()))?),
        vec![event],
    )?)?)??
    .primary_event;
    let mut repeat = transition(
        &i,
        4,
        ProcessState::Starting,
        ProcessState::Starting,
        last.clone(),
    )?;
    if let EventBody::ProcessTransition { outcome, .. } = &mut repeat {
        *outcome = "exec-observed".into();
    }
    assert!(
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("exec-{}", serial()))?),
            vec![repeat]
        )?)?)?
        .is_err()
    );
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("exec-{}", serial()))?),
        vec![transition(
            &i,
            4,
            ProcessState::Starting,
            ProcessState::Running,
            last,
        )?],
    )?)?)??;
    assert_eq!(head(f, i.record)?.revision.value.get(), 5);
    Ok(())
}

/// Protects: an owner release of an uncontained StopUnproved process names the
/// generation of the host committing it. Custody generations are random host
/// epoch nonces with no order, so the store binds the release by exact
/// equality to the current runtime owner's epoch: any other generation is
/// refused, and the current one commits.
#[test]
fn ownership_release_is_bound_to_the_current_owner_epoch() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease.clone())?;
    let client = owner.client();
    let mut i = identity(&f, false)?;
    i.containment = ContainmentFact::Uncontained {
        cause: ContainmentCause::NoDelegation,
        observed_at_us: 1,
        probe: None,
    };
    let first = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("fixture-release-epoch-{}", serial()))?),
        vec![registration(&i, ProcessState::Reserved)],
    )?)?)??;
    let observation = first.primary_event.clone();
    i.root_identity = RootIdentityState::Unpublished;
    for (rev, from, to) in [
        (1, ProcessState::Reserved, ProcessState::Starting),
        (2, ProcessState::Starting, ProcessState::StopRequested),
        (3, ProcessState::StopRequested, ProcessState::StopUnproved),
    ] {
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("fixture-release-epoch-{}", serial()))?),
            vec![transition(&i, rev, from, to, observation.clone())?],
        )?)?)??;
    }
    // The store reads only the marker fields of the custody codec.
    let released = |generation: u64| -> Result<ProcessIdentityRecord, Box<dyn std::error::Error>> {
        let lifecycle = serde_json::to_value(&i.record)?;
        let mut identity = i.clone();
        identity.custody.record = serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "lifecycle": lifecycle,
            "checkpoint": {"kind": "process", "value": {"ownership_release": {
                "lifecycle": lifecycle, "generation": generation, "revision": 5
            }}},
        }))?;
        Ok(identity)
    };
    let release = |generation: u64| -> Result<StoreResult<_>, Box<dyn std::error::Error>> {
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("fixture-release-epoch-{}", serial()))?),
            vec![transition(
                &released(generation)?,
                4,
                ProcessState::StopUnproved,
                ProcessState::StopUnproved,
                observation.clone(),
            )?],
        )?)?)
    };
    let current = epoch()?.generation.get();
    for other in [current + 1, 7_977_467_786_905_180_903] {
        let refused = release(other)?
            .err()
            .ok_or("a release naming another host generation committed")?;
        assert!(
            format!("{refused:?}").contains("host generation"),
            "{refused:?}"
        );
    }
    release(current)??;
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn recovery_reason_requires_an_unresolved_transition() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let owner = host.start_writer(options(256)?, lease.clone())?;
    let client = owner.client();
    let i = identity(&f, true)?;
    let first = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("recovery-state-register")?),
        vec![registration(&i, ProcessState::Running)],
    )?)?)??;
    let lost = wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("recovery-state-lost")?),
        vec![transition(
            &i,
            1,
            ProcessState::Running,
            ProcessState::Lost,
            first.primary_event.clone(),
        )?],
    )?)?)??;
    for to in [ProcessState::Running, ProcessState::Exited] {
        let mut event = transition(&i, 2, ProcessState::Lost, to, lost.primary_event.clone())?;
        let EventBody::ProcessTransition {
            recovery_reason, ..
        } = &mut event
        else {
            return Err("expected a process transition".into());
        };
        *recovery_reason = Some(se_types::RecoveryPendingReason::ProviderGone);
        let rejected = wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("recovery-state-refuse-{}", to.as_str()))?),
            vec![event],
        )?)?)?;
        assert!(matches!(rejected, Err(error) if error.code == StoreErrorCode::InvalidTransition));
        assert_eq!(head(&f, i.record.clone())?.revision.value.get(), 2);
    }
    drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
    Ok(())
}
