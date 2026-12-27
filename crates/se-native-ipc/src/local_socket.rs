//! Windows AF_UNIX peers, and socket transfers that wait on kernel events.
//!
//! A transfer is one overlapped operation that is drained before its call
//! returns. It waits without a timeout or a readiness poll, so an idle
//! connection costs no wakes, and it ends only on completion, failure or
//! cancellation.
use crate::windows_process::{handle, process_is_live, process_start};
use std::{
    io,
    mem::{size_of, zeroed},
    os::windows::io::{
        AsRawHandle, AsRawSocket, AsSocket, BorrowedSocket, FromRawHandle, OwnedHandle,
    },
    ptr,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Networking::WinSock::{
        SOCKET, SOCKET_ERROR, WSA_INFINITE, WSA_IO_PENDING, WSA_OPERATION_ABORTED, WSABUF,
        WSAGetLastError, WSAGetOverlappedResult, WSAIoctl, WSARecv, WSASend,
        WSAWaitForMultipleEvents,
    },
    System::{
        IO::{CancelIoEx, OVERLAPPED},
        Threading::{
            CreateEventW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            ResetEvent, SetEvent, WaitForSingleObject,
        },
    },
};

/// Ends every transfer that waits on it, at once and from then on.
pub struct TransferCancel(OwnedHandle);
impl TransferCancel {
    pub fn new() -> io::Result<Self> {
        event().map(Self)
    }
    pub fn cancel(&self) -> io::Result<()> {
        // SAFETY: retained event handle; signalling has no memory effects.
        if unsafe { SetEvent(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn requested(&self) -> io::Result<bool> {
        // SAFETY: retained event handle and a zero timeout, which never blocks.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// An unnamed, noninheritable, manual-reset event that starts unsignalled.
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: null attributes and name select exactly that event.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful creation transferred one uniquely owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// One direction of an overlapped-capable connected socket. Each direction
/// owns its completion event, so two of these may share a socket.
pub struct SocketTransfer<S, C> {
    socket: S,
    cancel: C,
    completed: OwnedHandle,
    /// The one receive allowed after a cancellation has been used.
    drained: bool,
}
enum Transfer<'a> {
    Receive(&'a mut [u8]),
    Send(&'a [u8]),
}
impl<S: AsSocket, C: AsRef<TransferCancel>> SocketTransfer<S, C> {
    pub fn new(socket: S, cancel: C) -> io::Result<Self> {
        Ok(Self {
            socket,
            cancel,
            completed: event()?,
            drained: false,
        })
    }
    /// The bytes received, zero at end of stream, or `None` once cancelled.
    /// The first receive after a cancellation still takes bytes that already
    /// arrived, up to one buffer; a peer that keeps sending cannot extend it.
    pub fn receive(&mut self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        self.transfer(Transfer::Receive(bytes))
    }
    /// How many leading bytes were sent, or `None` once cancelled.
    pub fn send(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> {
        self.transfer(Transfer::Send(bytes))
    }
    fn transfer(&mut self, transfer: Transfer<'_>) -> io::Result<Option<usize>> {
        let cancel = self.cancel.as_ref();
        if cancel.requested()?
            && (matches!(transfer, Transfer::Send(_)) || std::mem::replace(&mut self.drained, true))
        {
            return Ok(None);
        }
        // SAFETY: retained event of this value; no operation is outstanding on it.
        if unsafe { ResetEvent(self.completed.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let borrowed = self.socket.as_socket();
        let socket = borrowed.as_raw_socket() as SOCKET;
        // SAFETY: zero is the documented initial OVERLAPPED state.
        let mut record: OVERLAPPED = unsafe { zeroed() };
        record.hEvent = self.completed.as_raw_handle();
        // Every native use below shares this one pointer; the record is not
        // named again until the operation has been drained.
        let operation = &raw mut record;
        let (receiving, buf, length) = match transfer {
            Transfer::Receive(bytes) => (true, bytes.as_mut_ptr(), bytes.len()),
            // A send only reads the span; its pointer is mutable solely because
            // both directions share WSABUF.
            Transfer::Send(bytes) => (false, bytes.as_ptr().cast_mut(), bytes.len()),
        };
        let span = WSABUF {
            len: length.min(u32::MAX as usize) as u32,
            buf,
        };
        let mut flags = 0;
        // SAFETY: borrowed socket and one span over the caller's live slice,
        // which is writable for a receive. The slice, span, flags, record and
        // event outlive the operation, because every path out of this function
        // first drains it.
        let started = unsafe {
            if receiving {
                WSARecv(
                    socket,
                    &raw const span,
                    1,
                    ptr::null_mut(),
                    &raw mut flags,
                    operation,
                    None,
                )
            } else {
                WSASend(
                    socket,
                    &raw const span,
                    1,
                    ptr::null_mut(),
                    0,
                    operation,
                    None,
                )
            }
        };
        if started != SOCKET_ERROR {
            // SAFETY: the operation this call started on this socket, which has
            // already completed, so the drain does not wait.
            return unsafe { drain(socket, operation) }.map(Some);
        }
        // SAFETY: reads this thread's last Winsock error.
        let code = unsafe { WSAGetLastError() };
        if code != WSA_IO_PENDING {
            return Err(io::Error::from_raw_os_error(code));
        }
        let events: [HANDLE; 2] = [self.completed.as_raw_handle(), cancel.0.as_raw_handle()];
        // SAFETY: two retained event handles; the wait is not alertable.
        let woken = unsafe { WSAWaitForMultipleEvents(2, events.as_ptr(), 0, WSA_INFINITE, 0) };
        // A completed transfer wins over a cancellation signalled beside it.
        if woken == WAIT_OBJECT_0 {
            // SAFETY: the live operation this call started on this socket.
            return unsafe { drain(socket, operation) }.map(Some);
        }
        let failure = (woken != WAIT_OBJECT_0 + 1).then(|| {
            // SAFETY: reads this thread's last Winsock error, from the wait.
            io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
        });
        // SAFETY: cancels exactly the live operation started above. A refusal
        // means it already completed; either way the drain waits for its end.
        unsafe { CancelIoEx(socket as HANDLE, operation) };
        // SAFETY: the same live operation, whose buffers must outlast it.
        let ended = unsafe { drain(socket, operation) };
        if let Some(failure) = failure {
            return Err(failure);
        }
        match ended {
            Err(error) if error.raw_os_error() == Some(WSA_OPERATION_ABORTED) => Ok(None),
            // It ended by itself before the cancellation reached it.
            ended => ended.map(Some),
        }
    }
}

/// Wait for the end of `operation` and return its byte count.
///
/// # Safety
/// `operation` must be a record this thread started on `socket` and has not
/// drained, with its event and buffers still live.
unsafe fn drain(socket: SOCKET, operation: *mut OVERLAPPED) -> io::Result<usize> {
    let (mut count, mut flags) = (0, 0);
    // SAFETY: this function's contract, and two writable outputs.
    if unsafe { WSAGetOverlappedResult(socket, operation, &mut count, 1, &mut flags) } == 0 {
        // SAFETY: reads this thread's last Winsock error.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(count as usize)
}

/// Query the OS-verified peer process ID on a connected AF_UNIX socket.
fn peer_pid(socket: BorrowedSocket<'_>) -> Option<u32> {
    const SIO_AF_UNIX_GETPEERPID: u32 = 0x5800_0100;
    let (mut pid, mut bytes) = (0u32, 0u32);
    // SAFETY: borrowed live socket and writable u32 output buffers.
    let status = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as SOCKET,
            SIO_AF_UNIX_GETPEERPID,
            ptr::null(),
            0,
            (&raw mut pid).cast(),
            size_of::<u32>() as u32,
            &mut bytes,
            ptr::null_mut(),
            None,
        )
    };
    // Windows may write the PID yet report zero bytes. The zero-initialized
    // PID still refuses an unwritten buffer, and `peer_identity` then proves
    // the PID names a live process with its birth.
    let complete = bytes == 0 || bytes == size_of::<u32>() as u32;
    (status == 0 && complete && pid != 0).then_some(pid)
}

/// Query the OS-verified live `(pid, creation_filetime)` of the peer on a
/// connected AF_UNIX socket. Returns `None` if the PID cannot be read, the
/// process cannot be opened, or it has already exited.
pub fn peer_identity(socket: BorrowedSocket<'_>) -> Option<(u32, u64)> {
    let pid = peer_pid(socket)?;
    // SAFETY: query and synchronize rights only, without inheritance; a
    // successful open transfers sole ownership of the new handle.
    let process = unsafe {
        handle(
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            ),
            "pin local socket peer",
        )
    }
    .ok()?;
    // SAFETY: `process` is a retained synchronize-capable handle.
    if !unsafe { process_is_live(process.as_raw_handle()) }.ok()? {
        return None;
    }
    // SAFETY: `process` is a retained query-capable handle.
    let birth = unsafe { process_start(process.as_raw_handle()) }.ok()?;
    Some((pid, birth))
}
