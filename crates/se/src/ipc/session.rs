//! Session-scoped IPC client reusing one authenticated host channel.
use super::*;

/// A session-only client with one outstanding request and a pinned host epoch.
/// Every call sends its capability again; the host rechecks revocation and scope.
/// Incomplete exchanges consume the native channel and never trigger a retry.
pub struct SessionForwarder {
    connection: se_host::client::BlockingConnection,
    request_id: u64,
    source_hash: Option<[u8; 32]>,
}
impl SessionForwarder {
    fn open(
        endpoint: &EndpointRecord,
        credential: ClientCredential,
        options: &ClientOptions,
        cold: bool,
    ) -> Result<Self> {
        // The forwarder carries replies for one MCP stdio frame, so it takes
        // the whole frame budget its consumer reports as `response_limit`.
        let frame = u32::try_from(se_host::client::wire::MAX_FRAME_BYTES)
            .map_err(|_| invalid("a 32-bit reply budget"))?;
        let limit = NonZeroU32::new(frame).ok_or_else(|| invalid("nonzero reply budget"))?;
        let connection = if cold {
            BlockingIpcClient::connect_cold_authenticated(endpoint, credential, limit, options)?
        } else {
            BlockingIpcClient::connect_authenticated_preferring_capabilities(
                endpoint,
                credential,
                limit,
                options,
                vec![
                    se_host::CAPABILITY_IPC_CAPABILITIES.into(),
                    se_host::CAPABILITY_ATLAS_ASK.into(),
                ],
            )?
        };
        Ok(Self {
            connection,
            request_id: 0,
            source_hash: None,
        })
    }
    pub fn connect_guest(
        endpoint: &EndpointRecord,
        cwd: se_types::NativePath,
        options: &ClientOptions,
        cold: bool,
    ) -> Result<Self> {
        let cred = ClientCredential::GuestBootstrap(cwd);
        let client = Self::open(endpoint, cred, options, cold)?;
        if client.connection.negotiated().lease.is_none() {
            return Err(invalid("a host-issued guest ticket"));
        }
        Ok(client)
    }
    pub fn guest_ticket(&self) -> Option<&se_host::ConnectionTicket> {
        self.connection
            .negotiated()
            .lease
            .as_ref()
            .filter(|ticket| ticket.agent.is_none())
    }
    pub fn is_leased(&self) -> bool {
        self.connection.negotiated().lease.is_some()
    }
    pub fn is_consumed(&self) -> bool {
        self.connection.is_consumed()
    }
    pub fn connect_renewed(
        endpoint: &EndpointRecord,
        secret: &se_types::Secret,
        options: &ClientOptions,
        cold: bool,
    ) -> Result<Self> {
        let cred = ClientCredential::SessionBootstrap(clone_secret(secret)?);
        let mut client = Self::open(endpoint, cred, options, cold)?;
        let ticket = client
            .connection
            .negotiated()
            .lease
            .as_ref()
            .filter(|t| t.agent.is_some() && t.session.is_some())
            .ok_or_else(|| invalid("a host-issued session ticket"))?;
        let requested =
            std::env::var("SE_SESSION").map_err(|_| invalid("the launched session handle"))?;
        if ticket
            .session
            .as_ref()
            .is_none_or(|s| s.as_str() != requested)
        {
            return Err(invalid("the same launched session handle"));
        }
        client.source_hash = Some(Sha256::digest(secret.expose()).into());
        Ok(client)
    }
    pub fn connect(
        endpoint: &EndpointRecord,
        secret: &se_types::Secret,
        options: &ClientOptions,
    ) -> Result<Self> {
        Self::open(
            endpoint,
            ClientCredential::Session(clone_secret(secret)?),
            options,
            false,
        )
    }
    pub fn connect_cold(
        endpoint: &EndpointRecord,
        secret: &se_types::Secret,
        options: &ClientOptions,
    ) -> Result<Self> {
        Self::open(
            endpoint,
            ClientCredential::Session(clone_secret(secret)?),
            options,
            true,
        )
    }
    pub fn forward(
        &mut self,
        secret: &se_types::Secret,
        op: AnyOp,
        options: &ClientOptions,
        policy: PreReplyPolicy,
    ) -> Result<AnyOutput> {
        self.request_id = self
            .request_id
            .checked_add(1)
            .ok_or_else(|| policy.map_pre_reply(invalid("an unexhausted request sequence")))?;
        let budget = ExchangeBudget::for_operation(&op);
        let expected = op.meta().family.schema();
        let keyed = op
            .idempotency_key()
            .map(|key| (op.meta().name.to_owned(), key.clone()));
        let mut call = operation(
            op,
            &CliSelections::default(),
            self.connection.negotiated().generation,
        )
        .map_err(|error| policy.map_pre_reply(error))?;
        call.request_id = self.request_id;
        call.cli_selections = None;
        call.authority = Some(
            if let Some(ticket) = self.connection.negotiated().lease.as_ref() {
                if let Some(hash) = self.source_hash {
                    if <[u8; 32]>::from(Sha256::digest(secret.expose())) != hash {
                        return Err(policy
                            .map_pre_reply(invalid("the original renewed session credential")));
                    }
                } else if secret.expose() != ticket.secret.expose() {
                    return Err(policy.map_pre_reply(invalid("the original guest ticket")));
                }
                se_host::PresentedAuthority::Lease(
                    clone_secret(&ticket.secret).map_err(|error| policy.map_pre_reply(error))?,
                )
            } else {
                se_host::PresentedAuthority::Session(
                    clone_secret(secret).map_err(|error| policy.map_pre_reply(error))?,
                )
            },
        );
        if options
            .expected_generation
            .is_some_and(|expected| expected != call.generation)
        {
            return Err(policy.map_pre_reply(invalid("the expected session transport generation")));
        }
        ensure_host_supports_stop_if_idle(&self.connection, &call)
            .map_err(|error| policy.map_pre_reply(error))?;
        let generation = call.generation;
        let output = exchange_connected(
            &mut self.connection,
            call,
            ConnectedExchange {
                generation,
                options,
                budget,
                started: Instant::now(),
                keyed: keyed.as_ref(),
                policy,
            },
        )?;
        decode(output, &expected).map_err(|error| uncertain(keyed.as_ref(), error))
    }
}
