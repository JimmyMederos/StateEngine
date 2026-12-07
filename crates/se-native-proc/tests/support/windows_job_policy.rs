use super::*;
use crate::windows_policy_fixture::*;
use crate::windows_policy_tests::set_dacl;
use windows_sys::Win32::System::JobObjects::CreateJobObjectW;
#[test]
fn job_requires_exact_user_and_system_allow_aces() -> Check {
    crate::initialize_file_creation_owner()?;
    let user = user()?;
    let good = format!("D:P(A;;0x1f003f;;;{user})(A;;0x1f003f;;;SY)");
    let descriptor = Descriptor::new(&format!("O:{user}{good}"))?;
    // SAFETY: unnamed owned job and retained descriptor; no process is assigned.
    let raw = own(unsafe { CreateJobObjectW(&descriptor.attributes(), ptr::null()) })?;
    // Transfer the unique job handle to the production RAII wrapper.
    use std::os::windows::io::IntoRawHandle;
    // SAFETY: `raw` is the job handle created above; `into_raw_handle` transfers its sole ownership here.
    let job = unsafe { Handle::new(raw.into_raw_handle(), "own policy fixture job") }
        .map_err(|e| format!("{e:?}"))?;
    verify_job(&job).map_err(|e| format!("positive job: {e:?}"))?;
    for (label, acl, reason) in [
        (
            "one ACE",
            format!("D:P(A;;GA;;;{user})"),
            "exact user/SYSTEM job ACL required",
        ),
        (
            "third ACE",
            format!("{good}(A;;GA;;;WD)"),
            "exact user/SYSTEM job ACL required",
        ),
        (
            "duplicate user",
            format!("D:P(A;;GA;;;{user})(A;;GA;;;{user})"),
            "unexpected or duplicate principal",
        ),
        (
            "duplicate SYSTEM",
            "D:P(A;;GA;;;SY)(A;;GA;;;SY)".into(),
            "unexpected or duplicate principal",
        ),
        (
            "foreign principal",
            format!("D:P(A;;GA;;;{user})(A;;GA;;;WD)"),
            "unexpected or duplicate principal",
        ),
        (
            "partial access",
            format!("D:P(A;;0x1;;;{user})(A;;GA;;;SY)"),
            "old job access mask changed",
        ),
        (
            "deny ACE",
            format!("D:P(D;;GA;;;{user})(A;;GA;;;SY)"),
            "unexpected old job ACE",
        ),
        (
            "ACE flags",
            format!("D:P(A;OI;GA;;;{user})(A;;GA;;;SY)"),
            "unexpected old job ACE",
        ),
    ] {
        set_dacl(job.0, SE_KERNEL_OBJECT, &acl)?;
        let error = verify_job(&job)
            .err()
            .ok_or(format!("{label} job accepted"))?;
        assert!(format!("{error:?}").contains(reason), "{label}: {error:?}");
        set_dacl(job.0, SE_KERNEL_OBJECT, &good)?;
        verify_job(&job).map_err(|e| format!("restored {label}: {e:?}"))?;
    }
    set_dacl(
        job.0,
        SE_KERNEL_OBJECT,
        &format!("D:P(A;;GA;;;SY)(A;;GA;;;{user})"),
    )?;
    verify_job(&job).map_err(|e| format!("reversed GENERIC_ALL: {e:?}"))?;
    println!("job policy: 8 malformed ACLs refused; exact user/SYSTEM accepted in both orders");
    Ok(())
}

/// Membership is proved before any mutation: a same-name job that does not
/// hold the pinned original root is refused and keeps its earlier breakaway
/// grant. Fails on a recovery that withdraws the grant before that proof.
#[test]
fn recovery_refuses_a_foreign_job_without_withdrawing_its_grant() -> Check {
    use crate::windows_native::job;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Storage::FileSystem::READ_CONTROL,
        System::SystemServices::{JOB_OBJECT_QUERY, JOB_OBJECT_SET_ATTRIBUTES},
    };
    crate::initialize_file_creation_owner()?;
    let user = user()?;
    let descriptor = Descriptor::new(&format!(
        "O:{user}D:P(A;;0x1f003f;;;{user})(A;;0x1f003f;;;SY)"
    ))?;
    let name = format!(r"Local\SE-foreign-job-judge-{}", std::process::id());
    let job_name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: a new named owned job with the retained descriptor; no process
    // is assigned, so the test process is outside it.
    let fixture = own(unsafe { CreateJobObjectW(&descriptor.attributes(), job_name.as_ptr()) })?;
    let legacy = job::PERSISTENT_LIMITS | job::LEGACY_BREAKAWAY;
    // SAFETY: the fixture job handle was created above with full access.
    unsafe { job::set_limits(fixture.as_raw_handle(), legacy) }
        .map_err(|e| format!("{}: {}", e.operation, e.source))?;
    let pin = crate::platform::windows::identity::lookup(ProcessId(std::process::id()))
        .map_err(|e| format!("{e:?}"))?
        .ok_or("own process absent")?;
    let error = crate::platform::windows::recovery::open_persistent_job(
        &name,
        &pin,
        JOB_OBJECT_QUERY | JOB_OBJECT_SET_ATTRIBUTES | READ_CONTROL,
    )
    .err()
    .ok_or("a job without the original root was adopted")?;
    assert!(
        format!("{error:?}").contains("outside the recorded persistent job"),
        "{error:?}"
    );
    // SAFETY: as above.
    let flags = unsafe { job::query_limits(fixture.as_raw_handle(), "read fixture limits") }
        .map_err(|e| format!("{}: {}", e.operation, e.source))?;
    assert_eq!(flags, legacy, "recovery mutated a job it then refused");
    Ok(())
}
