//! Counter failures affect the optional measurement, never the host's status.
//! Platforms without self-accounting omit the measurement instead of failing it.
use se_core::ops::RuntimeView;

const _: () =
    assert!(se_core::ops::HOST_SELF_ACCOUNTING == cfg!(any(target_os = "linux", windows)));

pub(super) fn observe(runtime: &mut RuntimeView) {
    #[cfg(any(target_os = "linux", windows))]
    let measured = Some(sample());
    #[cfg(not(any(target_os = "linux", windows)))]
    let measured: Option<se_types::Result<_>> = None;
    (runtime.resources, runtime.resources_unavailable) = match measured {
        Some(Ok(sample)) => (Some(sample), None),
        Some(Err(error)) => (None, Some(error.to_string())),
        None => (None, None),
    };
}

#[cfg(any(target_os = "linux", windows))]
fn sample() -> se_types::Result<se_core::ops::ResourceSample> {
    let counters = se_proc::observe_self_resources().map_err(|cause| {
        se_core::scope::unreadable("host self resources", &format!("{cause:?}"))
    })?;
    let method = if cfg!(windows) {
        "windows:GetProcessTimes+GetProcessMemoryInfo"
    } else {
        "linux:getrusage(RUSAGE_SELF)+/proc/self/statm"
    };
    Ok(se_core::ops::ResourceSample {
        self_voluntary_switches: counters.voluntary_switches,
        self_involuntary_switches: counters.involuntary_switches,
        cpu_user_us: counters.cpu_user_us,
        cpu_system_us: counters.cpu_system_us,
        rss_bytes: counters.rss_bytes,
        sampled_at: se_core::ops::receipt::timestamp(crate::runtime::start::now_unix_micros()?)?,
        method: method.into(),
    })
}
