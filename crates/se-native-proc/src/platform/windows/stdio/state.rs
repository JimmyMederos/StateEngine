use super::*;
use crate::windows_native::iocp_slot::IocpSlot;

pub(crate) struct Budget {
    limit: u64,
    used: AtomicU64,
}
impl Budget {
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicU64::new(0),
        })
    }
    pub(super) fn charge(self: &Arc<Self>, bytes: usize) -> ProcResult<Charge> {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes as u64)
                    .filter(|next| *next <= self.limit)
            })
            .map_err(|_| capacity("host provider stream buffers", self.limit))?;
        Ok(Charge {
            budget: self.clone(),
            bytes,
        })
    }
}
pub(super) struct Charge {
    budget: Arc<Budget>,
    bytes: usize,
}
impl Drop for Charge {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_sub(self.bytes as u64, Ordering::AcqRel);
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InitPhase {
    Uninitialized,
    Initializing,
    Initialized,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Read(StdioReadStream),
    Write,
    Connect(usize),
    Close(StdioCloseScope),
}
#[derive(Clone, Copy)]
pub(super) enum Status {
    Pending,
    Done { bytes: u32, code: u32 },
    Taken,
}
pub(super) struct Operation {
    pub io: IocpSlot,
    pub kind: Kind,
    pub charge: Option<Charge>,
    pub status: Status,
    pub close_error: Option<NativeFailure>,
}
impl Operation {
    pub fn new(kind: Kind, bytes: Vec<u8>, charge: Option<Charge>) -> Self {
        Self {
            io: IocpSlot::new(bytes),
            kind,
            charge,
            status: Status::Pending,
            close_error: None,
        }
    }
    pub fn pending(&self) -> bool {
        matches!(self.status, Status::Pending)
    }
}
#[derive(PartialEq, Eq)]
pub(super) enum Gates {
    Open,
    Write,
    All,
}
pub(super) enum Attachment {
    Ready,
    Rebinding(Arc<binding::Binding>),
    Fenced(Arc<binding::Binding>),
}
pub(super) struct State {
    pub identity: StdioIdentity,
    pub limits: StdioLimits,
    pub binding: Arc<binding::Binding>,
    pub attachment: Attachment,
    pub binding_serial: u64,
    pub init: InitPhase,
    pub handles: [Option<Handle>; 3],
    pub operations: BTreeMap<u64, Operation>,
    pub next: u64,
    pub notices: BTreeSet<u64>,
    pub binding_notice: bool,
    pub close: Option<u64>,
    pub gates: Gates,
    pub released: bool,
    pub abandoned: bool,
    pub failure: Option<ProcError>,
}
impl State {
    pub fn new(config: &StdioConfig) -> Self {
        Self {
            identity: config.identity.clone(),
            limits: config.limits,
            binding: binding::Binding::new(config),
            attachment: Attachment::Ready,
            binding_serial: 1,
            init: InitPhase::Uninitialized,
            handles: [None, None, None],
            operations: BTreeMap::new(),
            next: 1,
            notices: BTreeSet::new(),
            binding_notice: false,
            close: None,
            gates: Gates::Open,
            released: false,
            abandoned: false,
            failure: None,
        }
    }
    pub fn binding_state(&self) -> StdioBinding {
        match &self.attachment {
            Attachment::Rebinding(old) | Attachment::Fenced(old) if old.draining() => {
                StdioBinding::Draining
            }
            Attachment::Fenced(_) => StdioBinding::Unbound,
            Attachment::Ready | Attachment::Rebinding(_) => StdioBinding::Ready,
        }
    }
    pub fn is_closed_for_init(&self) -> bool {
        self.released || self.abandoned || self.gates != Gates::Open || self.close.is_some()
    }
    pub fn ready(&self) -> ProcResult<()> {
        if self.released || self.abandoned {
            return Err(transition("port has been released"));
        }
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        if self.binding_state() != StdioBinding::Ready {
            return Err(transition("prior binding is draining"));
        }
        Ok(())
    }
    pub fn next_id(&mut self) -> ProcResult<u64> {
        let id = self.next;
        self.next = id
            .checked_add(1)
            .ok_or_else(|| capacity("stream operation identifiers", u64::MAX))?;
        Ok(id)
    }
    pub fn retained_bytes(&self) -> usize {
        self.operations.values().map(|op| op.io.capacity()).sum()
    }
    pub fn native_pending(&self) -> bool {
        self.operations
            .values()
            .any(|op| op.pending() && !matches!(op.kind, Kind::Close(_)))
    }
    pub fn check_limits(&self, limits: StdioLimits) -> ProcResult<()> {
        if limits.max_read_bytes == 0 || limits.max_write_bytes == 0 || limits.max_buffer_bytes == 0
        {
            return Err(input("stdio limits", "positive byte limits required"));
        }
        if self.retained_bytes() > limits.max_buffer_bytes as usize
            || self.operations.values().any(|op| match op.kind {
                Kind::Read(_) => op.io.capacity() > limits.max_read_bytes as usize,
                Kind::Write => op.io.capacity() > limits.max_write_bytes as usize,
                _ => false,
            })
        {
            return Err(capacity(
                "retained provider stream buffers",
                limits.max_buffer_bytes as u64,
            ));
        }
        Ok(())
    }
}
pub(super) fn transition(reason: &str) -> ProcError {
    error(
        ProcErrorCode::IllegalTransition,
        ProcErrorDetail::Input {
            field: "provider stdio".into(),
            reason: reason.into(),
        },
    )
}
pub(super) fn failure(api: &str, code: u32) -> NativeFailure {
    NativeFailure {
        api: api.into(),
        code: Some(code as i64),
        reason: std::io::Error::from_raw_os_error(code as i32).to_string(),
    }
}
