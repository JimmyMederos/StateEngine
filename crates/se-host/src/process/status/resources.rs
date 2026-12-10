//! Counter failures affect the optional measurement, never the host's status.
//! Platforms without self-accounting omit the measurement instead of failing it.
use se_core::ops::RuntimeView;

const _: () = assert!(se_core::ops::HOST_SELF_ACCOUNTING == cfg!(target_os = "linux"));

pub(super) fn observe(runtime: &mut RuntimeView) {
    #[cfg(target_os = "linux")]
    let measured = Some(sample());
    #[cfg(not(target_os = "linux"))]
    let measured: Option<se_types::Result<_>> = None;
    (runtime.resources, runtime.resources_unavailable) = match measured {
        Some(Ok(sample)) => (Some(sample), None),
        Some(Err(error)) => (None, Some(error.to_string())),
        None => (None, None),
    };
}

#[cfg(target_os = "linux")]
fn sample() -> se_types::Result<se_core::ops::ResourceSample> {
    let counters = se_proc::observe_self_resources().map_err(|cause| {
        se_core::scope::unreadable("host self resources", &format!("{cause:?}"))
    })?;
    Ok(se_core::ops::ResourceSample {
        self_voluntary_switches: Some(counters.voluntary_switches),
        self_involuntary_switches: Some(counters.involuntary_switches),
        cpu_user_us: counters.cpu_user_us,
        cpu_system_us: counters.cpu_system_us,
        rss_bytes: counters.rss_bytes,
        sampled_at: se_core::ops::receipt::timestamp(crate::runtime::start::now_unix_micros()?)?,
        method: "linux:getrusage(RUSAGE_SELF)+/proc/self/statm".into(),
    })
}
