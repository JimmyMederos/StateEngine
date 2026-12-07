//! A Linux tracked-group record saved before process-group history tracking
//! (`tracked_obligations: None`) stays honestly unproved after host loss: it
//! never claims `escaped: false`, names the legacy record as the cause rather
//! than an escape or lost group continuity, and is released cleanly through
//! the owner's uncontained release.
use super::stop_census_review::{launched_record, wait_for};
use super::*;

const LEGACY_CAUSE: &str = "predates process-group history tracking";

fn root_spec(
    home: &Home,
    lifecycle: LifecycleId,
    generation: GenerationId,
    until: Instant,
) -> Check<LaunchSpec> {
    Ok(LaunchSpec {
        executable_custody: None,
        lifecycle,
        generation,
        executable: std::env::current_exe()?,
        arguments: [
            "--exact",
            "legacy_record_review::legacy_record_root",
            "--ignored",
            "--nocapture",
        ]
        .map(Into::into)
        .into(),
        cwd: home.0.to_path_buf(),
        environment: Environment {
            entries: vec![("SE_LEGACY_ROOT".into(), home.0.as_os_str().into())],
        },
        stdio: empty(),
        mode: LaunchMode::Headless,
        window: None,
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::Workspace {
                roots: vec![home.0.to_path_buf()],
                scratch: home.0.to_path_buf(),
            },
            network: NetworkPolicy::Allow,
            hardening: OptionalHardening::Off,
        },
        deadline: until,
        notifications: Arc::new(Notices),
    })
}

fn legacy_reason(extent: &EnumerationExtent) -> Option<&str> {
    match extent {
        EnumerationExtent::Partial { reason, .. } if reason.contains(LEGACY_CAUSE) => {
            Some(reason.as_str())
        }
        EnumerationExtent::Partial { .. }
        | EnumerationExtent::Complete
        | EnumerationExtent::NotRequested => None,
    }
}

/// Launch the root under a first host and return its saved record.
fn launch_root(
    home: &Home,
    first: &NativeProcessRuntime,
    machine: &MachineId,
    nonce: [u8; 16],
    until: Instant,
) -> Check<ProcessRecord> {
    let generation = GenerationId::new(1)?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, nonce[..10].try_into()?)?;
    let prepared = first
        .prepare_launch(
            LaunchReservation {
                format_version: 1,
                lifecycle: lifecycle.clone(),
                host: HostInstanceId(nonce),
                owner: current_process_identity(machine.clone()).map_err(error)?,
                generation,
                scope_nonce: nonce,
                parent: ReservationParent::LinuxTracked,
                created_at_unix_ns: 1,
            },
            root_spec(home, lifecycle, generation, until)?,
        )
        .map_err(error)?;
    first
        .bind_stdio(&prepared.prepared, home.endpoints("legacy")?)
        .map_err(error)?;
    let ticket = match first.begin_launch(prepared.prepared) {
        LaunchStart::Pending { ticket, .. } => ticket,
        LaunchStart::Failed(failure) => return Err(format!("launch: {:?}", failure.error).into()),
    };
    let record = launched_record(first, &ticket, until)?;
    wait_for(&home.0.join("ready"))?;
    Ok(record)
}

/// A replacement host recovers the live root from the legacy record without
/// fabricating history, and names the legacy record as the cause.
fn recover_legacy(
    second: &NativeProcessRuntime,
    legacy: ProcessRecord,
    generation: GenerationId,
) -> Check<OwnedProcess> {
    let root = legacy.root.clone();
    let plan = second
        .plan_recovery(RecoverySource::Record(Box::new(legacy)))
        .map_err(error)?;
    let (process, adopted) = match second.recover(plan, generation).map_err(error)? {
        RecoveryOutcome::Recovered { process, record } => (process, record),
        RecoveryOutcome::Unproved { error: cause, .. } => {
            return Err(format!("legacy live root was not recovered: {cause:?}").into());
        }
        _ => return Err("legacy live root was not adopted".into()),
    };
    assert_eq!(adopted.root, root);
    assert_eq!(
        adopted.tracked_obligations, None,
        "recovery fabricated history for a legacy record"
    );
    let live = second.observe(&process).map_err(error)?;
    assert!(
        legacy_reason(&live.scope.remaining.extent).is_some(),
        "a legacy record must name its cause, not claim completeness or an escape: {live:?}"
    );
    assert_eq!(
        live.record.tracked_obligations, None,
        "a legacy record stays legacy until an escape is witnessed"
    );
    Ok(process)
}

/// An ordinary stop ends the root but cannot prove the scope closed.
fn bounded_stop(
    second: &NativeProcessRuntime,
    process: &OwnedProcess,
    generation: GenerationId,
    until: Instant,
) -> Check<Box<StopWitness>> {
    let prepared = second
        .prepare_stop(process, generation, until)
        .map_err(error)?;
    let attempt = second.request_stop(prepared).map_err(error)?;
    attempt.dispatch.map_err(error)?;
    loop {
        match second.witness_stop(&attempt.ticket).map_err(error)? {
            StopObservation::Bounded(witness) => return Ok(witness),
            StopObservation::Complete(witness) => {
                return Err(format!("legacy record claimed a complete exit: {witness:?}").into());
            }
            StopObservation::Pending { .. } if Instant::now() < until => {
                std::thread::park_timeout(Duration::from_millis(5))
            }
            pending => return Err(format!("root stop was never witnessed: {pending:?}").into()),
        }
    }
}

#[test]
fn legacy_linux_record_names_its_cause_and_releases_cleanly() -> Check {
    let home = Home::new()?;
    let machine = MachineId::new("legacy-record-review")?;
    let nonce: [u8; 16] = random_secret()?.expose()[..16].try_into()?;
    let until = Instant::now() + Duration::from_secs(20);
    // The host that launched the root and saved its record.
    let first = open_runtime(machine.clone(), HostInstanceId(nonce))?;
    let mut record = launch_root(&home, &first, &machine, nonce, until)?;
    assert!(
        record.tracked_obligations.is_some(),
        "a current Linux record retains its group history"
    );
    // The record as a host written before history tracking saved it.
    record.tracked_obligations = None;

    let mut second_nonce = nonce;
    second_nonce[0] ^= 0xff;
    let second = open_runtime(machine, HostInstanceId(second_nonce))?;
    let generation = GenerationId::new(2)?;
    let process = recover_legacy(&second, record, generation)?;
    let witness = bounded_stop(&second, &process, generation, until)?;
    assert!(matches!(
        witness.guarantee,
        ContainmentGuarantee::Uncontained { .. }
    ));
    let reason = legacy_reason(&witness.scope_exit.remaining.extent)
        .ok_or_else(|| format!("bounded stop lost the legacy cause: {witness:?}"))?;
    assert!(!reason.contains("witnessed outside"), "{reason}");
    println!("legacy stop observation: {reason}");

    // The owner's `stop --release` path: an explicit uncontained release.
    let release = UnwitnessedRelease {
        lifecycle: witness.lifecycle.clone(),
        generation,
        revision: std::num::NonZeroU64::MIN,
        scope: witness.scope.clone(),
        remaining: witness.scope_exit.remaining.clone(),
        released_at_unix_ns: witness.observed_at_unix_ns,
    };
    let released = second
        .release_uncontained(&process, &release)
        .map_err(error)?;
    assert_eq!(released.release, release);
    assert!(
        second.observe(&process).is_err(),
        "released custody still answers for the scope"
    );
    drop(first);
    Ok(())
}

#[test]
#[ignore = "owned native root for the legacy-record review; stopped by its recovering host"]
fn legacy_record_root() -> Check {
    let home = PathBuf::from(std::env::var_os("SE_LEGACY_ROOT").ok_or("root absent")?);
    fs::write(home.join("ready"), b"ready")?;
    wait_for(&home.join("finish"))?;
    Ok(())
}
