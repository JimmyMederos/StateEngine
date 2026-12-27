//! One authenticated request/response channel, including clean peer EOF.
use super::channel::receive_optional;
use super::*;

pub struct IpcConnection {
    pub(super) stream: Option<Arc<NativeStream>>,
    pub(super) peer: PeerProof,
    pub(super) hello: ServerHello,
    pub(super) authority: PresentedAuthority,
    pub(super) client_capabilities: Option<Vec<String>>,
    pub(super) awaiting: Option<u64>,
    pub(super) _connection_slot: tokio::sync::OwnedSemaphorePermit,
}
/// Outcome of a cancellable bounded stream frame write.
pub(crate) enum StreamWriteOutcome {
    Sent,
    CancelledBeforeWrite,
    InterruptedPartial,
    Oversize { exact_bytes: usize },
}

impl IpcConnection {
    /// Only while a cancellable read owns the outstanding request. A caller
    /// cannot pipeline another frame before its response; EOF retires the read.
    pub(crate) async fn wait_for_peer_close(&self) -> Result<()> {
        let stream = self
            .stream
            .as_ref()
            .ok_or_else(|| SeError::invalid("IPC channel", "an admitted outstanding read"))?;
        let mut byte = [0];
        loop {
            if let Err(error) = stream.readable().await {
                match error.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::NotConnected => return Ok(()),
                    _ => return Err(wire::io_failure("wait IPC peer close", error)),
                }
            }
            match stream.try_read(&mut byte) {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    return Err(SeError::invalid(
                        "IPC request",
                        "one outstanding operation per connection; await its response",
                    ));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::NotConnected
                    ) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(wire::io_failure("read IPC peer close", error)),
            }
        }
    }

    pub fn connection_authority(&self) -> &PresentedAuthority {
        &self.authority
    }
    pub fn peer(&self) -> &PeerProof {
        &self.peer
    }
    pub fn negotiated(&self) -> &ServerHello {
        &self.hello
    }
    pub fn client_supports(&self, capability: &str) -> bool {
        self.client_capabilities
            .as_deref()
            .is_some_and(|caps| caps.iter().any(|cap| cap == capability))
    }
    fn take_stream(&mut self) -> Result<Arc<NativeStream>> {
        self.stream
            .take()
            .ok_or_else(|| SeError::invalid("IPC channel", "a complete prior exchange"))
    }

    /// EOF before any next-frame byte is an ordinary connection close. Partial
    /// headers and bodies still refuse; no incomplete call can reach dispatch.
    pub async fn read_request_or_closed(
        &mut self,
        deadline: &Deadline,
    ) -> Result<Option<IpcEnvelope>> {
        if self.awaiting.is_some() {
            return Err(SeError::invalid(
                "IPC request",
                "one outstanding operation per connection",
            ));
        }
        let stream = self.take_stream()?;
        let Some(bytes) = receive_optional(&stream, deadline, wire::MAX_FRAME_BYTES).await? else {
            return Ok(None);
        };
        let call = wire::decode_call(bytes.as_bytes())?;
        if call.version != self.hello.version || call.generation != self.hello.generation {
            return Err(SeError::invalid(
                "IPC call",
                "the exact negotiated API and generation",
            ));
        }
        self.awaiting = Some(call.request_id);
        self.stream = Some(stream);
        Ok(Some(call))
    }
    pub(crate) async fn read_after_idle(
        &mut self,
        idle: &Deadline,
    ) -> Result<Option<(IpcEnvelope, Deadline)>> {
        if self.awaiting.is_some() {
            return Err(SeError::invalid("IPC request", "one outstanding operation"));
        }
        let stream = self.take_stream()?;
        let Some((bytes, deadline)) =
            super::channel::receive_after_idle(&stream, idle, wire::MAX_FRAME_BYTES).await?
        else {
            return Ok(None);
        };
        let call = wire::decode_call(bytes.as_bytes())?;
        if call.version != self.hello.version || call.generation != self.hello.generation {
            return Err(SeError::invalid(
                "IPC call",
                "the negotiated API and generation",
            ));
        }
        // Forgetting rewrites the store and replaces its backups; its caller sizes
        // a bound for that up to the lifecycle ceiling, which admission, execution
        // and the reply share here, so a finished erasure is never left unreported.
        let deadline = if crate::client::lease::is_erasure(&call.request) {
            crate::lifecycle_bound::deadline(crate::client::lease::LIFECYCLE_TIMEOUT)?
        } else {
            deadline
        };
        self.awaiting = Some(call.request_id);
        self.stream = Some(stream);
        Ok(Some((call, deadline)))
    }
    pub async fn reply(&mut self, response: &IpcResponse, deadline: &Deadline) -> Result<()> {
        self.validate_reply(response)?;
        let frame = self.encode_reply(response)?;
        self.send_frame(&frame, deadline, true, std::future::pending())
            .await?;
        Ok(())
    }

    fn validate_reply(&self, response: &IpcResponse) -> Result<()> {
        if self.awaiting != Some(response.request_id)
            || response.version != self.hello.version
            || response.generation != self.hello.generation
        {
            return Err(SeError::invalid(
                "IPC reply",
                "the exact outstanding request ID, API and generation",
            ));
        }
        Ok(())
    }

    fn encode_reply(&self, response: &IpcResponse) -> Result<wire::WireBytes> {
        wire::encode_response_checked(response, self.hello.maximum_reply_bytes.get() as usize)?
            .map_err(|_| {
                SeError::invalid(
                    "IPC reply",
                    "complete JSON within the negotiated byte budget",
                )
            })
    }

    /// Format a refusal (including any known commit) before taking the socket.
    pub(crate) async fn reply_or_error(
        &mut self,
        mut response: IpcResponse,
        deadline: &Deadline,
        terminal: bool,
        refusal: impl FnOnce(SeError) -> Result<se_types::ErrorEnvelope>,
    ) -> Result<()> {
        self.validate_reply(&response)?;
        let limit = self.hello.maximum_reply_bytes.get() as usize;
        let frame = match wire::encode_response(&response, limit) {
            Ok(frame) => frame,
            Err(error) => {
                response.result = crate::IpcResult::Error(refusal(error)?);
                self.encode_reply(&response)?
            }
        };
        drop(response);
        self.send_frame(&frame, deadline, terminal, std::future::pending())
            .await?;
        Ok(())
    }

    /// Encode once against `min(negotiated, max_bytes)` and write a single stream frame,
    /// interrupting cleanly on `cancel`. If partial bytes were already written, the
    /// underlying socket is dropped immediately so no terminal frame is appended to them.
    pub(crate) async fn reply_part_cancellable(
        &mut self,
        response: &IpcResponse,
        deadline: &Deadline,
        max_bytes: usize,
        terminal: bool,
        cancel: impl std::future::Future<Output = ()> + Unpin,
    ) -> Result<StreamWriteOutcome> {
        self.validate_reply(response)?;
        let limit = (self.hello.maximum_reply_bytes.get() as usize).min(max_bytes);
        let frame = match wire::encode_response_checked(response, limit)? {
            Ok(frame) => frame,
            Err(exact_bytes) => return Ok(StreamWriteOutcome::Oversize { exact_bytes }),
        };
        self.send_frame(&frame, deadline, terminal, cancel).await
    }
    async fn send_frame(
        &mut self,
        frame: &wire::WireBytes,
        deadline: &Deadline,
        terminal: bool,
        cancel: impl std::future::Future<Output = ()> + Unpin,
    ) -> Result<StreamWriteOutcome> {
        let stream = self.take_stream()?;
        let write = deadline.stage(WRITE_TIMEOUT)?;
        match super::channel::send_cancellable(&stream, frame, &write, cancel).await? {
            super::channel::SendOutcome::Sent => {
                if terminal {
                    self.awaiting = None;
                }
                self.stream = Some(stream);
                Ok(StreamWriteOutcome::Sent)
            }
            super::channel::SendOutcome::CancelledBeforeWrite => {
                self.stream = Some(stream);
                Ok(StreamWriteOutcome::CancelledBeforeWrite)
            }
            super::channel::SendOutcome::InterruptedPartial => {
                self.awaiting = None;
                Ok(StreamWriteOutcome::InterruptedPartial)
            }
        }
    }
}
