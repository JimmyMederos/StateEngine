//! A read-only owner mail stream uses one request and one authenticated socket.
use super::*;
impl BlockingConnection {
    /// Consume frames until the sink closes or cancellation. Heartbeats carry
    /// only a resume cursor and do not trigger another request or store read.
    pub fn follow_mail(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
        progress: &mut ExchangeProgress,
        mut consume: impl FnMut(crate::OperationOutput) -> Result<()>,
    ) -> Result<()> {
        let crate::IpcRequest::Operation(operation) = &call.request else {
            return Err(SeError::invalid("mail follow", "message.list"));
        };
        if operation.name != "message.list"
            || call
                .cli_selections
                .as_ref()
                .and_then(|s| s.get("mail_follow"))
                .and_then(serde_json::Value::as_bool)
                != Some(true)
            || !matches!(self.credential, ClientCredential::Machine(_))
            || call.version != self.hello.version
            || call.generation != self.hello.generation
            || options
                .expected_generation
                .is_some_and(|generation| generation != self.hello.generation)
        {
            return Err(SeError::invalid(
                "mail follow",
                "an owner-authenticated message-list stream",
            ));
        }
        let mut next = self.open_follow("mail follow", &call, options, Some(progress))?;
        loop {
            let result = next()?;
            *progress = ExchangeProgress::ReplyReceived;
            match result {
                crate::IpcResult::Output(output) => consume(*output)?,
                #[cfg(feature = "remote")]
                crate::IpcResult::Bootstrap(_) => {
                    return Err(SeError::invalid("IPC stream", "plain operation output"));
                }
                crate::IpcResult::Error(error) => return Err(error.body().clone().into()),
            }
        }
    }

    /// Consume pushed `events.subscribe` frames until `consume` returns `Ok(false)`,
    /// a terminal control frame (`lagged`) arrives, the host closes, or cancellation.
    pub fn subscribe_events(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
        mut consume: impl FnMut(crate::events::SubscribeFrame) -> Result<bool>,
    ) -> Result<()> {
        let crate::IpcRequest::Subscribe(_) = &call.request else {
            return Err(SeError::invalid("events.subscribe", "a Subscribe request"));
        };
        if call.version != self.hello.version
            || call.generation != self.hello.generation
            || options
                .expected_generation
                .is_some_and(|generation| generation != self.hello.generation)
        {
            return Err(SeError::invalid(
                "events.subscribe",
                "a stream matching this authenticated connection's API and generation",
            ));
        }
        let mut next = self.open_follow("events.subscribe", &call, options, None)?;
        loop {
            match next()? {
                crate::IpcResult::Output(output) => {
                    if output.schema != crate::events::EVENT_STREAM_SCHEMA {
                        return Err(se_core::scope::unreadable(
                            "event stream schema",
                            &format!(
                                "expected {}, got {}",
                                crate::events::EVENT_STREAM_SCHEMA,
                                output.schema
                            ),
                        ));
                    }
                    let parsed: crate::events::SubscribeFrame =
                        serde_json::from_value(output.value).map_err(|e| {
                            se_core::scope::unreadable("event stream frame", &e.to_string())
                        })?;
                    let is_lagged = matches!(
                        parsed,
                        crate::events::SubscribeFrame::Control(
                            crate::events::ControlFrame::Lagged { .. }
                        )
                    );
                    let keep_going = consume(parsed)?;
                    if !keep_going || is_lagged {
                        return Ok(());
                    }
                }
                #[cfg(feature = "remote")]
                crate::IpcResult::Bootstrap(_) => {
                    return Err(SeError::invalid("IPC stream", "plain operation output"));
                }
                crate::IpcResult::Error(error) => return Err(error.body().clone().into()),
            }
        }
    }

    /// Send `call` on this channel, then read one bounded reply per call.
    fn open_follow<'a>(
        &mut self,
        subject: &str,
        call: &'a crate::IpcEnvelope,
        options: &'a ClientOptions,
        progress: Option<&mut ExchangeProgress>,
    ) -> Result<impl FnMut() -> Result<crate::IpcResult> + use<'a>> {
        use crate::client::wire;
        let deadline = Deadline::from_options(options)?;
        let frame = wire::encode_call(call)?;
        let mut stream = self
            .stream
            .take()
            .ok_or_else(|| SeError::invalid(subject, "an open authenticated channel"))?;
        let writing = deadline.stage(WRITE_TIMEOUT)?;
        stream.set_bound(writing.native_bound());
        if let Some(progress) = progress {
            *progress = ExchangeProgress::SendAttempted;
        }
        wire::write_frame_bounded(&mut stream, &frame, &writing)?;
        let limit = self.hello.maximum_reply_bytes.get() as usize;
        Ok(move || {
            let deadline = Deadline::from_options(options)?;
            stream.set_bound(deadline.native_bound());
            let bytes = wire::read_payload_bounded(&mut stream, limit, &deadline)?;
            let (version, generation) = (call.version, call.generation);
            wire::decode_response(
                bytes.as_bytes(),
                version,
                generation,
                call.request_id,
                limit,
            )
            .map(|response| response.result)
        })
    }
}
