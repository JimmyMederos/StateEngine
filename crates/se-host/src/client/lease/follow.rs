//! A read-only owner mail stream uses one request and one authenticated socket.
use super::*;
use crate::client::{auth, endpoint as codec, rebind, wire};
use se_types::ErrorCommitted;
impl BlockingConnection {
    /// Consume frames until the sink closes or cancellation. Heartbeats carry
    /// only a resume cursor and do not trigger another request or store read.
    pub fn follow_mail(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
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
        let mut next = self.open_follow("mail follow", &call, options)?;
        loop {
            match next()? {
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
        let mut next = self.open_follow("events.subscribe", &call, options)?;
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

/// One `se.runtime.stop/v1` request before the channel binds it to this peer.
pub struct StopRequest {
    pub key: se_types::IdempotencyKey,
    pub deadline_at: se_types::UnixMicros,
    /// Refuse, naming each one, while anything is live in the host.
    pub if_idle: bool,
}

impl crate::client::BlockingIpcClient {
    /// Recover credentials only from a verified native host connection.
    pub fn rebind(
        endpoint: &crate::EndpointRecord,
        options: &ClientOptions,
        project_id: se_types::ProjectId,
        agent_id: se_types::AgentId,
        control_endpoint: String,
    ) -> Result<rebind::RebindReply> {
        let pre_send = |error: SeError| error.with_committed(ErrorCommitted::No);
        if options
            .expected_generation
            .is_some_and(|g| g != endpoint.generation)
        {
            return Err(SeError::invalid(
                "rebind generation",
                "the exact discovered runtime generation",
            ));
        }
        let deadline = Deadline::from_options(options).map_err(pre_send)?;
        let proof = deadline
            .stage(CLIENT_PEER_PROOF_TIMEOUT)
            .map_err(pre_send)?;
        let mut stream = native_connect(endpoint, &proof, false).map_err(pre_send)?;
        let bytes = wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &proof)
            .map_err(pre_send)?;
        auth::decode_challenge(bytes.as_bytes(), endpoint).map_err(pre_send)?;
        let hello = deadline.stage(HELLO_TIMEOUT).map_err(pre_send)?;
        let request = rebind::RebindRequest {
            project_id,
            agent_id,
            expected_epoch: endpoint.epoch.clone(),
            generation: endpoint.generation,
            control_endpoint,
        };
        let frame = rebind::encode_request(&request).map_err(pre_send)?;
        wire::write_frame_bounded(&mut stream, &frame, &hello)?;
        let bytes = wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &deadline)?;
        let reply = rebind::decode_reply(bytes.as_bytes())?;
        if reply.project != request.project_id || reply.agent != request.agent_id {
            return Err(SeError::invalid(
                "rebind reply",
                "the selected project and agent",
            ));
        }
        Ok(reply)
    }

    /// This fixed control is usable across operation API versions. It never
    /// retries, invents a new key, kills by PID, or equates endpoint loss to stop.
    pub fn stop(
        endpoint: &crate::EndpointRecord,
        machine_key: &se_types::Secret,
        key: se_types::IdempotencyKey,
        deadline_at: se_types::UnixMicros,
        options: &ClientOptions,
    ) -> Result<codec::RuntimeStopReply> {
        let request = StopRequest {
            key,
            deadline_at,
            if_idle: false,
        };
        Self::request_stop(endpoint, machine_key, request, options)
    }

    /// Ask the host to stop, or with `if_idle` to refuse while anything is live.
    pub fn request_stop(
        endpoint: &crate::EndpointRecord,
        machine_key: &se_types::Secret,
        StopRequest {
            key,
            deadline_at,
            if_idle,
        }: StopRequest,
        options: &ClientOptions,
    ) -> Result<codec::RuntimeStopReply> {
        let pre_send = |error: SeError| error.with_committed(ErrorCommitted::No);
        if options
            .expected_generation
            .is_some_and(|g| g != endpoint.generation)
        {
            return Err(SeError::invalid(
                "stop generation",
                "the exact expected discovered generation",
            ));
        }
        // Stop waits for drain, including the clean-close backup of a large store.
        let deadline = Deadline::from_lifecycle_options(options).map_err(pre_send)?;
        // Stop uses the same local-proof preparation as owner operation calls,
        // including when the client executable has changed since host startup.
        se_proc::native_ipc::observe_ipc_self_bounded(&deadline.native_bound())
            .map_err(native_error)
            .map_err(pre_send)?;
        let proof = deadline
            .stage(CLIENT_PEER_PROOF_TIMEOUT)
            .map_err(pre_send)?;
        let mut stream = native_connect(endpoint, &proof, true).map_err(pre_send)?;
        let bytes = wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &proof)
            .map_err(pre_send)?;
        let challenge = auth::decode_challenge(bytes.as_bytes(), endpoint).map_err(pre_send)?;
        let hello = deadline.stage(HELLO_TIMEOUT).map_err(pre_send)?;
        let peer = se_proc::native_ipc::observe_ipc_self_bounded(&hello.native_bound())
            .map_err(native_error)
            .map_err(pre_send)?;
        let nonce = auth::fresh_nonce().map_err(pre_send)?;
        let mac = auth::create_owner_mac(
            machine_key,
            auth::ProofDomain::RuntimeStop,
            &challenge,
            &nonce,
            &peer.binding(),
        )
        .map_err(pre_send)?;
        let request = codec::RuntimeStopRequest {
            expected_epoch: endpoint.epoch.clone(),
            generation: endpoint.generation,
            key,
            deadline_at,
            nonce,
            mac,
            if_idle,
        };
        let writing = deadline.stage(WRITE_TIMEOUT).map_err(pre_send)?;
        let frame = codec::encode_stop(&request).map_err(pre_send)?;
        stream.set_bound(writing.native_bound());
        wire::write_frame_bounded(&mut stream, &frame, &writing)?;
        stream.set_bound(deadline.native_bound());
        let bytes =
            wire::read_payload_bounded(&mut stream, wire::DEFAULT_REPLY_BYTES as usize, &deadline)?;
        // A complete authenticated stop reply carries achieved facts even if
        // decoding finishes after the clock or a concurrent cancellation.
        codec::decode_stop_reply(
            bytes.as_bytes(),
            &request,
            wire::DEFAULT_REPLY_BYTES as usize,
        )
    }
}
