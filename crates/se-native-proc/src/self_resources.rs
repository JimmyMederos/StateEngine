//! Host self-accounting counters for the calling process only; children are never sampled.
#[cfg(target_os = "linux")]
use crate::support::input;
use crate::{ProcErrorCode, ProcResult, support::native};
use std::io;
#[cfg(target_os = "linux")]
use std::{fs::File, io::Read};

pub struct SelfResources {
    pub voluntary_switches: Option<u64>,
    pub involuntary_switches: Option<u64>,
    pub cpu_user_us: u64,
    pub cpu_system_us: u64,
    pub rss_bytes: u64,
}

#[cfg(target_os = "linux")]
pub fn observe_self_resources() -> ProcResult<SelfResources> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: SELF selects this process including its threads, with one writable
    // rusage output; success initializes the complete native structure.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(native(
            ProcErrorCode::IdentityUnreadable,
            "getrusage(RUSAGE_SELF)",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: checked successful native initialization above.
    let usage = unsafe { usage.assume_init() };
    let nonnegative = |value: libc::c_long| {
        u64::try_from(value).map_err(|_| input("host self resources", "negative native counter"))
    };
    let micros = |value: libc::timeval| -> ProcResult<u64> {
        let fraction = nonnegative(value.tv_usec)?;
        if fraction >= 1_000_000 {
            return Err(input(
                "host self resources",
                "invalid native microsecond fraction",
            ));
        }
        nonnegative(value.tv_sec)?
            .checked_mul(1_000_000)
            .and_then(|seconds| seconds.checked_add(fraction))
            .ok_or_else(|| input("host self resources", "native CPU counter overflow"))
    };
    let mut statm = Vec::with_capacity(513);
    File::open("/proc/self/statm")
        .and_then(|file| file.take(513).read_to_end(&mut statm))
        .map_err(|error| {
            native(
                ProcErrorCode::IdentityUnreadable,
                "read /proc/self/statm",
                error,
            )
        })?;
    if statm.len() > 512 {
        return Err(input("host self resources", "statm exceeds 512 bytes"));
    }
    let fields = std::str::from_utf8(&statm)
        .map_err(|_| input("host self resources", "statm is not ASCII"))?
        .split_ascii_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| input("host self resources", "invalid statm counter"))?;
    if fields.len() != 7 {
        return Err(input("host self resources", "incomplete statm counters"));
    }
    // SAFETY: immutable native page-size query; no assumed page granularity.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = u64::try_from(page)
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| input("host self resources", "native page size unavailable"))?;
    let rss_bytes = fields[1]
        .checked_mul(page)
        .ok_or_else(|| input("host self resources", "RSS counter overflow"))?;
    Ok(SelfResources {
        voluntary_switches: Some(nonnegative(usage.ru_nvcsw)?),
        involuntary_switches: Some(nonnegative(usage.ru_nivcsw)?),
        cpu_user_us: micros(usage.ru_utime)?,
        cpu_system_us: micros(usage.ru_stime)?,
        rss_bytes,
    })
}

#[cfg(windows)]
pub fn observe_self_resources() -> ProcResult<SelfResources> {
    use std::mem::{MaybeUninit, size_of};
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetCurrentProcess, GetProcessTimes},
        },
    };
    // SAFETY: GetCurrentProcess returns the immutable current-process pseudo handle.
    let process = unsafe { GetCurrentProcess() };
    let mut creation = MaybeUninit::<FILETIME>::uninit();
    let mut exit = MaybeUninit::<FILETIME>::uninit();
    let mut kernel = MaybeUninit::<FILETIME>::uninit();
    let mut user = MaybeUninit::<FILETIME>::uninit();
    // SAFETY: valid current-process pseudo handle and four distinct writable FILETIME outputs.
    if unsafe {
        GetProcessTimes(
            process,
            creation.as_mut_ptr(),
            exit.as_mut_ptr(),
            kernel.as_mut_ptr(),
            user.as_mut_ptr(),
        )
    } == 0
    {
        return Err(native(
            ProcErrorCode::IdentityUnreadable,
            "GetProcessTimes",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: GetProcessTimes succeeded and initialized both kernel and user FILETIMEs.
    let (kernel, user) = unsafe { (kernel.assume_init(), user.assume_init()) };
    let filetime_to_us = |ft: FILETIME| -> u64 {
        let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
        ticks / 10
    };
    let mut counters = MaybeUninit::<PROCESS_MEMORY_COUNTERS>::zeroed();
    let cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: `counters` is zero-initialized and has the exact fixed-size
    // PROCESS_MEMORY_COUNTERS layout; initializing `cb` before the call matches Win32 ABI.
    unsafe {
        (*counters.as_mut_ptr()).cb = cb;
    }
    // SAFETY: valid current-process pseudo handle and exact fixed-size PROCESS_MEMORY_COUNTERS buffer.
    if unsafe { GetProcessMemoryInfo(process, counters.as_mut_ptr(), cb) } == 0 {
        return Err(native(
            ProcErrorCode::IdentityUnreadable,
            "GetProcessMemoryInfo",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: GetProcessMemoryInfo succeeded and populated the fixed-size struct.
    let counters = unsafe { counters.assume_init() };
    Ok(SelfResources {
        voluntary_switches: None,
        involuntary_switches: None,
        cpu_user_us: filetime_to_us(user),
        cpu_system_us: filetime_to_us(kernel),
        rss_bytes: counters.WorkingSetSize as u64,
    })
}
