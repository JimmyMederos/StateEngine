mod console;
mod identity;
mod interrupt;
pub use interrupt::{
    CONSOLE_INTERRUPT_ENTRY, console_interrupt_entry, initialize_host_console_policy,
};
mod notify;
mod recovery;
pub use recovery::{observe_prepared_scope_exit, uncreated_scope};
mod security;
mod spawn;
mod stdio;
use crate::notify::Hub;
use crate::platform::{Progress, empty};
use crate::support::*;
use crate::windows_native::job;
use crate::*;
pub(crate) use identity::verify_live_identity;
use identity::*;
pub use identity::{read_process, read_process_until};
use std::sync::Arc;
pub use stdio::NativeStdio;
use windows_sys::Win32::{Foundation::*, System::JobObjects::*};

pub struct Driver {
    collector: notify::Collector,
    stdio_budget: Arc<stdio::Budget>,
}
pub struct Scope {
    job: Handle,
    child: Option<spawn::Child>,
    launch: Option<crate::validate::ValidatedLaunch>,
    console_host: Option<console::ConsoleHost>,
    window: bool,
    persistent: bool,
    pub scope: ScopeIdentity,
    pub guarantee: ContainmentGuarantee,
    pub entry: EntryMethod,
    max_members: usize,
    console_interrupt: bool,
    interrupt_helper: Option<spawn::Child>,
    _notification: notify::Registration,
}
fn query_limits(
    handle: &Handle,
    code: ProcErrorCode,
    api: &'static str,
) -> ProcResult<JOB_OBJECT_LIMIT> {
    // SAFETY: caller retains the live query-capable job handle.
    unsafe { job::query_limits(handle.0, api) }.map_err(|e| native(code, e.operation, e.source))
}
impl Driver {
    pub fn new(config: &HostConfig) -> ProcResult<Self> {
        Ok(Self {
            collector: notify::Collector::new()?,
            stdio_budget: stdio::Budget::new(config.limits.max_stdio_buffer_bytes),
        })
    }
    pub fn create_stdio(&self, config: &StdioConfig) -> ProcResult<Arc<NativeStdio>> {
        NativeStdio::create(&self.collector, self.stdio_budget.clone(), config)
    }
    pub fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            headless: Capability::Supported,
            window: Capability::Supported,
            kernel_scope: Capability::Supported,
            tracked_tree: Capability::Supported,
            kernel_exit_notification: Capability::Supported,
            safe_forced_stop: Capability::Supported,
        }
    }
    pub fn prepare(
        &self,
        validated: crate::validate::ValidatedLaunch,
        limits: ResourceLimits,
        hub: &Arc<Hub>,
    ) -> ProcResult<Scope> {
        let reservation = validated.reservation();
        let spec = validated.spec();
        if !matches!(reservation.parent, ReservationParent::Windows) {
            return Err(input(
                "reservation.parent",
                "Windows job reservation required",
            ));
        }
        if spec.mode == LaunchMode::Window && spec.window != Some(WindowSpec::WindowsConsole) {
            return Err(input("window", "WindowsConsole required"));
        }
        let name = recovery::job_name(reservation)?;
        let security = security::Security::owner_only()?;
        let attributes = security.attributes();
        // SAFETY: descriptor and name backing live through CreateJobObjectW;
        // noninheritable private job ownership is immediately RAII-held.
        let raw =
            unsafe { CreateJobObjectW(&attributes, wide(std::ffi::OsStr::new(&name)).as_ptr()) };
        // SAFETY: the successful CreateJobObjectW above transferred unique ownership to `raw`.
        let job = unsafe { Handle::new(raw, "CreateJobObjectW") }?;
        // SAFETY: thread-local error of the immediately preceding native creation.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Err(input(
                "job",
                "native job name already exists; do not adopt or modify it",
            ));
        }
        let persistent = spec.mode == LaunchMode::HeadlessPersistent;
        // SAFETY: retained original job handle with JOB_OBJECT_SET_ATTRIBUTES.
        unsafe { job::set_limits(job.0, job::expected_limits(persistent)) }
            .map_err(|e| native(ProcErrorCode::ContainmentUnavailable, e.operation, e.source))?;
        let notification = self.collector.register(hub)?;
        // SAFETY: retained original job and live collector IOCP handles.
        unsafe {
            job::associate_iocp(
                job.0,
                self.collector.handle.0,
                notification.key,
                "associate job IOCP",
            )
        }
        .map_err(|e| native(ProcErrorCode::ContainmentUnavailable, e.operation, e.source))?;
        let host = reservation.host;
        let window = spec.mode == LaunchMode::Window;
        let console_interrupt = spec.mode == LaunchMode::HeadlessConsole;
        let scope = Scope {
            job,
            child: None,
            launch: Some(validated),
            console_host: None,
            window,
            persistent,
            scope: ScopeIdentity::WindowsJob {
                host,
                name,
                persistent,
            },
            guarantee: ContainmentGuarantee::KernelScope {
                // Managed jobs never grant breakaway (`job::LIMITS`).
                explicit_breakaway: false,
            },
            entry: EntryMethod::WindowsJobList,
            max_members: limits.max_diagnostic_members as usize,
            console_interrupt,
            interrupt_helper: None,
            _notification: notification,
        };
        security::verify_job(&scope.job)?;
        scope.verify_limits()?;
        Ok(scope)
    }
    pub fn begin(&self, scope: &mut Scope, _hub: &Arc<Hub>) -> ProcResult<()> {
        let spec = crate::validate::ValidatedLaunch::take_for_begin(&mut scope.launch)?;
        scope.verify_limits()?;
        scope.child = Some(spawn::create(spec, &scope.job, scope.persistent)?);
        Ok(())
    }
}
impl Scope {
    pub fn bind_stdio(&mut self, child: StandardIo) -> ProcResult<()> {
        crate::validate::ValidatedLaunch::bind_in(&mut self.launch, child)
    }
    pub fn is_headless(&self) -> bool {
        self.launch
            .as_ref()
            .is_some_and(|launch| launch.spec().mode.is_headless())
    }
    fn verify_limits(&self) -> ProcResult<()> {
        let flags = query_limits(
            &self.job,
            ProcErrorCode::ContainmentChanged,
            "query pinned job limits",
        )?;
        if flags != job::expected_limits(self.persistent) {
            return Err(input("job policy", "pinned job limits changed"));
        }
        Ok(())
    }
    pub fn parent(&self) -> ReservationParent {
        ReservationParent::Windows
    }
    pub fn child_created(&self) -> bool {
        self.child.is_some()
    }
    pub fn unpublished_exit(&mut self) -> ProcResult<Option<(ProcessId, ExitStatus)>> {
        let Some(child) = &self.child else {
            return Ok(None);
        };
        Ok(exit_status(&child.pin)?.map(|status| (child.pid, status)))
    }
    pub fn poll(&mut self, machine: &MachineId) -> ProcResult<Progress> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| input("launch", "no child"))?;
        if child.identity.is_none() {
            child.identity = Some(identity(machine.clone(), child.pid, &child.pin)?);
        }
        let root = child
            .identity
            .clone()
            .ok_or_else(|| input("launch", "root identity unavailable"))?;
        let observation = observe(&root, &child.pin)?;
        let mut member = 0;
        // SAFETY: original retained process/job and initialized writable membership output.
        if unsafe { IsProcessInJob(child.pin.0, self.job.0, &mut member) } == 0 {
            return Err(last(ProcErrorCode::ContainmentChanged, "IsProcessInJob"));
        }
        if member == 0 && matches!(observation, ProcessObservation::Live(_)) {
            return Err(input(
                "root membership",
                "created root is outside its pinned job",
            ));
        }
        Ok(Progress::Executed(root, Box::new(observation)))
    }
    pub fn authorize(&mut self) -> ProcResult<()> {
        Err(input(
            "authorize_exec",
            "Windows job-list launch needs no additional root barrier",
        ))
    }
    pub fn root_exit_ready(&mut self) -> ProcResult<bool> {
        Ok(true)
    }
    pub fn root(&mut self) -> ProcResult<Option<ProcessObservation>> {
        let Some(child) = self.child.as_ref() else {
            return Ok(None);
        };
        let Some(expected) = child.identity.as_ref() else {
            // Retain an unpublished exact child pin; witness_stop separately
            // joins its signalled exit to independently empty job accounting.
            return Ok(None);
        };
        observe(expected, &child.pin).map(Some)
    }
    pub fn observe(&mut self) -> ProcResult<ScopeObservation> {
        self.verify_limits()?;
        // SAFETY: live query-capable job handle.
        let active = unsafe { job::active_processes(self.job.0, "read pinned job accounting") }
            .map_err(|e| native(ProcErrorCode::ScopeUnreadable, e.operation, e.source))?;
        if active == 0 {
            return empty(self.scope.clone());
        }
        let (known_live, extent) = match self.members() {
            Ok(members) => (members, EnumerationExtent::Complete),
            Err(e) => (
                Vec::new(),
                EnumerationExtent::Partial {
                    reason: format!("job diagnostic enumeration failed: {:?}", e.code),
                    omitted: None,
                },
            ),
        };
        Ok(ScopeObservation {
            scope: self.scope.clone(),
            remaining: RemainingScope {
                population: Population::Populated,
                known_live,
                extent,
                observed_at_unix_ns: now()?,
            },
            exit_basis: None,
        })
    }
    fn members(&self) -> ProcResult<Vec<ProcessIdentity>> {
        let Some(child) = &self.child else {
            return Err(input("job diagnostics", "no published root identity"));
        };
        let machine = child
            .identity
            .as_ref()
            .ok_or_else(|| input("job diagnostics", "no root identity"))?
            .machine
            .clone();
        let mut cap = 16usize.min(self.max_members);
        loop {
            // SAFETY: retained original job handle with query access.
            let listed = unsafe { job::process_id_list(self.job.0, cap) }
                .map_err(|e| native(ProcErrorCode::ScopeUnreadable, e.operation, e.source))?;
            if let Some(pids) = listed {
                let mut members = Vec::new();
                for pid in pids {
                    let pid =
                        ProcessId(u32::try_from(pid).map_err(|_| input("job PID", "overflow"))?);
                    let Some(handle) = lookup(pid)? else {
                        continue;
                    };
                    let mut yes = 0;
                    // SAFETY: retained query-only candidate and original job, writable membership output.
                    if unsafe { IsProcessInJob(handle.0, self.job.0, &mut yes) } == 0 {
                        return Err(last(
                            ProcErrorCode::ScopeUnreadable,
                            "verify diagnostic job member",
                        ));
                    }
                    if yes != 0 {
                        match identity(machine.clone(), pid, &handle) {
                            Ok(member) => members.push(member),
                            Err(original) => {
                                // Diagnostic enumeration races process exit.
                                // Skip only an independently signalled original
                                // kernel object; unreadable live members refuse.
                                if exit_status(&handle)?.is_none() {
                                    return Err(original);
                                }
                            }
                        }
                    }
                }
                return Ok(members);
            }
            if cap >= self.max_members {
                return Err(capacity("job diagnostic members", self.max_members as u64));
            }
            cap = (cap * 2).min(self.max_members);
        }
    }
    pub fn stop(&mut self, deadline: std::time::Instant) -> ProcResult<StopDispatch> {
        self.verify_limits()?;
        check_stop_deadline(deadline)?;
        // SAFETY: held original job, never a PID/name lookup or replacement job.
        if unsafe { TerminateJobObject(self.job.0, 1) } == 0 {
            return Err(last(
                ProcErrorCode::StopDispatchFailed,
                "TerminateJobObject",
            ));
        }
        Ok(StopDispatch::Requested)
    }
    pub fn release(&mut self, witnessed: bool) -> ProcResult<()> {
        if !witnessed {
            return Err(input(
                "release",
                "Windows jobs require an outside exit witness",
            ));
        }
        if self.observe()?.remaining.population != Population::Empty {
            return Err(input("release", "pinned job is still populated"));
        }
        if let Some(child) = &mut self.child {
            child.pin.close()?;
        }
        self.child = None;
        self.console_host = None;
        if let Some(helper) = &mut self.interrupt_helper {
            helper.pin.close()?;
        }
        self.interrupt_helper = None;
        self.job.close()?;
        self.launch = None;
        // The slot's final Drop closes this witnessed-empty job. No raw handle
        // is returned to another layer and no provider endpoint is closed here.
        Ok(())
    }
}
