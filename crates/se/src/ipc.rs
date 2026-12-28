//! One synchronous call through the authenticated native client. Connection loss
//! is returned to the caller with its existing operation key; this layer retries nothing.
use se_core::ops::{AnyOp, AnyOutput, CliSelections, client::CallBudget};
pub use se_host::client::operation::{decode, operation, uncertain};
#[path = "ipc/watch.rs"]
pub(crate) mod watch;
use se_host::{
    EndpointRecord, IpcEnvelope, IpcRequest, OperationOutput,
    client::{
        BlockingIpcClient, ClientOptions,
        lease::{self, ClientCredential, Deadline, ExchangeProgress},
        presence::OwnerPresence,
        wire::DEFAULT_REPLY_BYTES,
    },
};
use se_types::{Detail, Result, SeError, details};
use sha2::{Digest, Sha256};
use std::{num::NonZeroU32, path::Path, time::Instant};

/// Reuse the host's published executable digest before an exchange. Naming the
/// endpoint's owner lets a caller that runs the host's own image skip hashing
/// it where file revisions are unavailable; the native proof still decides.
pub(crate) fn restore_host_image(
    home: &Path,
    endpoint: &EndpointRecord,
    bound: &Deadline,
) -> se_proc::native_ipc::IpcNativeResult<se_proc::native_ipc::ImageCacheRead> {
    se_proc::native_ipc::restore_image_hint_at(
        home,
        endpoint.image_sha256,
        Some(&endpoint.epoch.owner),
        &bound.native_bound(),
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum PreReplyPolicy {
    /// No local mutation has happened yet; pre-send/connect refusals keep `committed: no`.
    Fresh,
    /// This invocation auto-started the host before connecting; pre-reply/connect
    /// failures must not claim `committed: no`, while authoritative host replies keep
    /// their own commit classification.
    AfterAutostart,
}

impl PreReplyPolicy {
    pub(crate) fn from_autostart(started_host: bool) -> Self {
        if started_host {
            Self::AfterAutostart
        } else {
            Self::Fresh
        }
    }

    pub(crate) fn map_pre_reply(self, error: SeError) -> SeError {
        match self {
            Self::Fresh => error,
            Self::AfterAutostart => after_prior_mutation(error),
        }
    }

    pub(crate) fn map_not_sent(self, error: SeError) -> SeError {
        match self {
            Self::Fresh => error.with_committed(se_types::ErrorCommitted::No),
            Self::AfterAutostart => after_prior_mutation(error),
        }
    }
}

fn after_prior_mutation(error: SeError) -> SeError {
    if error.committed() == se_types::ErrorCommitted::No {
        error.with_committed(se_types::ErrorCommitted::Unknown)
    } else {
        error
    }
}

struct ExchangePlan<'a> {
    expected: &'a str,
    budget: ExchangeBudget,
    policy: PreReplyPolicy,
}

struct ConnectedExchange<'a> {
    generation: se_types::Generation,
    options: &'a ClientOptions,
    budget: ExchangeBudget,
    started: Instant,
    keyed: Option<&'a (String, se_types::IdempotencyKey)>,
    policy: PreReplyPolicy,
}

pub fn forward(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    op: AnyOp,
    selections: &CliSelections,
    observation: Option<&se_proc::OwnerObservation>,
    options: &ClientOptions,
) -> Result<AnyOutput> {
    let presence = observation.map(OwnerPresence::from_observation);
    forward_owned_with_policy(
        endpoint,
        credential,
        op,
        selections,
        presence,
        options,
        PreReplyPolicy::Fresh,
    )
}

pub(crate) fn forward_after_autostart(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    op: AnyOp,
    selections: &CliSelections,
    observation: Option<&se_proc::OwnerObservation>,
    options: &ClientOptions,
) -> Result<AnyOutput> {
    let presence = observation.map(OwnerPresence::from_observation);
    forward_owned_with_policy(
        endpoint,
        credential,
        op,
        selections,
        presence,
        options,
        PreReplyPolicy::AfterAutostart,
    )
}

/// The same request from values a thread can own.
///
/// The native observation is read once by the parent and reduced to its
/// `OwnerPresence` before it crosses a thread boundary, so a worker never
/// borrows the caller's process inventory. Everything else here is already
/// owned. Only the owner-authenticated route can carry presence; session and
/// launch credentials never gain human presence from metadata.
pub fn forward_owned(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    op: AnyOp,
    selections: &CliSelections,
    presence: Option<OwnerPresence>,
    options: &ClientOptions,
) -> Result<AnyOutput> {
    forward_owned_with_policy(
        endpoint,
        credential,
        op,
        selections,
        presence,
        options,
        PreReplyPolicy::Fresh,
    )
}

fn forward_owned_with_policy(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    op: AnyOp,
    selections: &CliSelections,
    presence: Option<OwnerPresence>,
    options: &ClientOptions,
    policy: PreReplyPolicy,
) -> Result<AnyOutput> {
    let budget = ExchangeBudget::for_operation(&op);
    let expected = op.meta().family.schema();
    let mut call = operation(op, selections, endpoint.generation)
        .map_err(|error| policy.map_pre_reply(error))?;
    if matches!(&credential, ClientCredential::Machine(_)) {
        call.presence = presence;
    }
    exchange(
        endpoint,
        credential,
        call,
        options,
        ExchangePlan {
            expected: &expected,
            budget,
            policy,
        },
    )
}

/// As an MCP bridge's own seat; an Atlas question also says its `folder`.
pub fn forward_seat(
    endpoint: &EndpointRecord,
    capability: &se_types::Secret,
    op: AnyOp,
    folder: Option<&se_types::NativePath>,
    options: &ClientOptions,
) -> Result<AnyOutput> {
    let seat = ClientCredential::ExternalSession(clone_secret(capability)?);
    let selections = CliSelections {
        folder: folder.filter(|_| op.atlas_options().is_some()).cloned(),
        ..Default::default()
    };
    forward_owned(endpoint, seat, op, &selections, None, options)
}

fn one_shot_envelope(
    generation: se_types::Generation,
    presence: Option<OwnerPresence>,
    request: IpcRequest,
) -> IpcEnvelope {
    IpcEnvelope {
        version: se_types::API_VERSION,
        request_id: 1,
        generation,
        authority: None,
        presence,
        cli_selections: None,
        request,
    }
}

/// Hooks use their closed native request branch with no CLI scope metadata and
/// no direct-write fallback. The caller retains its source's natural identity.
pub fn forward_hook(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    hook: se_host::ClaudeHookInput,
    options: &ClientOptions,
) -> Result<AnyOutput> {
    let expected = se_core::ops::HookClaude::META.family.schema();
    exchange(
        endpoint,
        credential,
        one_shot_envelope(endpoint.generation, None, IpcRequest::Hook(hook)),
        options,
        ExchangePlan {
            expected: &expected,
            budget: ExchangeBudget::Call,
            policy: PreReplyPolicy::Fresh,
        },
    )
}
fn exchange(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    call: IpcEnvelope,
    options: &ClientOptions,
    plan: ExchangePlan<'_>,
) -> Result<AnyOutput> {
    let keyed = request_key(&call.request);
    let output = exchange_output_bounded(
        endpoint,
        credential,
        call,
        options,
        plan.budget,
        plan.policy,
    )?;
    decode(output, plan.expected).map_err(|error| uncertain(keyed.as_ref(), error))
}

fn request_key(request: &IpcRequest) -> Option<(String, se_types::IdempotencyKey)> {
    match request {
        IpcRequest::Operation(op) => op.key.as_ref().map(|k| (op.name.clone(), k.clone())),
        #[cfg(feature = "remote")]
        IpcRequest::RemoteOwner(input) => input
            .key()
            .map(|k| ("remote authority control".into(), k.clone())),
        IpcRequest::Hook(_)
        | IpcRequest::Adopt(_)
        | IpcRequest::External(_)
        | IpcRequest::Subscribe(_) => None,
    }
}

fn clone_secret(secret: &se_types::Secret) -> Result<se_types::Secret> {
    se_types::Secret::new(secret.expose().to_vec())
}

pub(crate) fn mcp_timeout(op: &AnyOp) -> std::time::Duration {
    match op.call_budget() {
        CallBudget::MailWait(seconds) => std::time::Duration::from_secs(seconds.saturating_add(10)),
        CallBudget::Launch => lease::CLIENT_LAUNCH_TIMEOUT,
        CallBudget::Ordinary | CallBudget::Watch | CallBudget::Erasure => lease::CALL_TIMEOUT,
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExchangeBudget {
    Call,
    Launch,
    LongPoll,
    Watch,
    Erasure,
}

impl ExchangeBudget {
    fn for_operation(op: &AnyOp) -> Self {
        match op.call_budget() {
            CallBudget::Watch => Self::Watch,
            CallBudget::MailWait(_) => Self::LongPoll,
            CallBudget::Launch => Self::Launch,
            CallBudget::Erasure => Self::Erasure,
            CallBudget::Ordinary => Self::Call,
        }
    }

    fn timeout(self, requested: std::time::Duration) -> std::time::Duration {
        use se_host::client::lease::{
            CALL_TIMEOUT, LIFECYCLE_TIMEOUT, LONG_POLL_TIMEOUT, WRITE_TIMEOUT,
        };
        match self {
            Self::Call => requested.min(CALL_TIMEOUT),
            Self::Launch => requested.min(lease::CLIENT_LAUNCH_TIMEOUT),
            Self::LongPoll => requested.min(LONG_POLL_TIMEOUT),
            // The host reserves reply time in its call deadline. Allow the
            // client extra time for authentication and transport.
            Self::Watch => requested.min(CALL_TIMEOUT) + WRITE_TIMEOUT,
            Self::Erasure => requested.min(LIFECYCLE_TIMEOUT),
        }
    }

    fn exchange(
        self,
        connection: &mut se_host::client::BlockingConnection,
        call: IpcEnvelope,
        options: &ClientOptions,
        progress: &mut ExchangeProgress,
    ) -> Result<OperationOutput> {
        match self {
            Self::LongPoll | Self::Watch => {
                connection.exchange_long_poll_with_progress(call, options, progress)
            }
            Self::Call | Self::Launch => connection.exchange_with_progress(call, options, progress),
            Self::Erasure => connection.exchange_erasure_with_progress(call, options, progress),
        }
    }
}

pub(crate) fn exchange_output(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    call: IpcEnvelope,
    options: &ClientOptions,
) -> Result<OperationOutput> {
    // A forget call carries the erasure bound its caller sized for the store.
    let budget = if se_host::client::lease::is_erasure(&call.request) {
        ExchangeBudget::Erasure
    } else {
        ExchangeBudget::Call
    };
    exchange_output_bounded(
        endpoint,
        credential,
        call,
        options,
        budget,
        PreReplyPolicy::Fresh,
    )
}
pub(crate) fn exchange_long_poll_output(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    call: IpcEnvelope,
    options: &ClientOptions,
) -> Result<OperationOutput> {
    let budget = ExchangeBudget::LongPoll;
    exchange_output_bounded(
        endpoint,
        credential,
        call,
        options,
        budget,
        PreReplyPolicy::Fresh,
    )
}
fn exchange_output_bounded(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    mut call: IpcEnvelope,
    options: &ClientOptions,
    budget: ExchangeBudget,
    policy: PreReplyPolicy,
) -> Result<OperationOutput> {
    let keyed = request_key(&call.request);
    let started = Instant::now();
    let limit = NonZeroU32::new(DEFAULT_REPLY_BYTES)
        .ok_or_else(|| policy.map_pre_reply(invalid("nonzero reply budget")))?;
    let mut connection = BlockingIpcClient::connect_authenticated_preferring_capabilities(
        endpoint,
        credential,
        limit,
        options,
        vec![
            se_host::CAPABILITY_IPC_CAPABILITIES.into(),
            se_host::CAPABILITY_ATLAS_ASK.into(),
        ],
    )
    .map_err(|error| policy.map_pre_reply(error))?;
    let host_supports_atlas_ask = connection
        .negotiated()
        .capabilities
        .as_deref()
        .is_some_and(|caps| caps.iter().any(|c| c == se_host::CAPABILITY_ATLAS_ASK));
    if !host_supports_atlas_ask
        && let Some(selections) = call
            .cli_selections
            .as_mut()
            .and_then(serde_json::Value::as_object_mut)
    {
        selections.remove("folder");
    }
    exchange_connected(
        &mut connection,
        call,
        ConnectedExchange {
            generation: endpoint.generation,
            options,
            budget,
            started,
            keyed: keyed.as_ref(),
            policy,
        },
    )
}
fn exchange_connected(
    connection: &mut se_host::client::BlockingConnection,
    call: IpcEnvelope,
    cx: ConnectedExchange<'_>,
) -> Result<OperationOutput> {
    // Authentication and exchange consume one caller budget after any separate
    // runtime bootstrap. A new connection never renews that request budget.
    let remaining = cx
        .budget
        .timeout(cx.options.timeout)
        .checked_sub(cx.started.elapsed())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| {
            cx.policy
                .map_not_sent(SeError::new(Detail::DeadlineExceeded(
                    details::DeadlineExceeded {
                        op: call_operation(&call).into(),
                        deadline_ms: cx.options.timeout.as_millis().min(u128::from(u64::MAX))
                            as u64,
                    },
                )))
        })?;
    let exchange_options = ClientOptions {
        expected_generation: Some(cx.generation),
        timeout: remaining,
        cancelled: cx.options.cancelled.clone(),
    };
    let mut progress = ExchangeProgress::NotSent;
    let reply = cx
        .budget
        .exchange(connection, call, &exchange_options, &mut progress);
    let output = reply.map_err(|error| match progress {
        ExchangeProgress::SendAttempted => uncertain(cx.keyed, error),
        ExchangeProgress::NotSent => cx.policy.map_not_sent(error),
        // Authoritative error replies keep their original classes and commit
        // classification, including confirmed-but-unreadable commits.
        ExchangeProgress::ReplyReceived => error,
    })?;
    Ok(output)
}

#[cfg(feature = "remote")]
pub(crate) fn forward_owner(
    endpoint: &EndpointRecord,
    credential: ClientCredential,
    input: se_host::remote::OwnerInput,
    observation: &se_proc::OwnerObservation,
    options: &ClientOptions,
    policy: PreReplyPolicy,
) -> Result<se_host::remote::OwnerOutput> {
    input
        .validate()
        .map_err(|error| policy.map_pre_reply(error))?;
    if !matches!(&credential, ClientCredential::Machine(_)) {
        return Err(policy.map_pre_reply(invalid(
            "native human machine admission for remote authority control",
        )));
    }
    let key = input
        .key()
        .map(|key| ("remote authority control".into(), key.clone()));
    let call = one_shot_envelope(
        endpoint.generation,
        Some(OwnerPresence::from_observation(observation)),
        IpcRequest::RemoteOwner(Box::new(input)),
    );
    let started = Instant::now();
    let limit = NonZeroU32::new(DEFAULT_REPLY_BYTES)
        .ok_or_else(|| policy.map_pre_reply(invalid("nonzero reply budget")))?;
    let mut connection = BlockingIpcClient::connect_authenticated_preferring_capabilities(
        endpoint,
        credential,
        limit,
        options,
        vec![
            se_host::CAPABILITY_IPC_CAPABILITIES.into(),
            se_host::CAPABILITY_REMOTE_PREPARED_IMAGE.into(),
        ],
    )
    .map_err(|error| policy.map_pre_reply(error))?;
    let remaining = ExchangeBudget::Call
        .timeout(options.timeout)
        .checked_sub(started.elapsed())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| {
            policy.map_not_sent(SeError::new(Detail::DeadlineExceeded(
                details::DeadlineExceeded {
                    op: call_operation(&call).into(),
                    deadline_ms: options.timeout.as_millis().min(u128::from(u64::MAX)) as u64,
                },
            )))
        })?;
    let exchange_options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: remaining,
        cancelled: options.cancelled.clone(),
    };
    let mut progress = ExchangeProgress::NotSent;
    let output = connection
        .exchange_remote_owner_with_progress(call, &exchange_options, &mut progress)
        .map_err(|error| match progress {
            ExchangeProgress::SendAttempted => uncertain(key.as_ref(), error),
            ExchangeProgress::NotSent => policy.map_not_sent(error),
            ExchangeProgress::ReplyReceived => error,
        })?;
    if let se_host::remote::OwnerOutput::Plain(plain) = &output
        && plain.schema != "stateengine.remote-control/v1"
    {
        return Err(uncertain(
            key.as_ref(),
            invalid("the closed remote Owner control response"),
        ));
    }
    Ok(output)
}

fn call_operation(call: &IpcEnvelope) -> &str {
    match &call.request {
        IpcRequest::Operation(op) => &op.name,
        IpcRequest::Hook(_) => "hook.claude",
        IpcRequest::Adopt(_) => "native.adopt",
        #[cfg(feature = "remote")]
        IpcRequest::RemoteOwner(_) => "remote authority control",
        IpcRequest::External(_) => "external seat",
        IpcRequest::Subscribe(_) => "events.subscribe",
    }
}
fn invalid(expected: &str) -> SeError {
    SeError::invalid("CLI IPC", expected)
}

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
    ) -> Result<AnyOutput> {
        self.request_id = self
            .request_id
            .checked_add(1)
            .ok_or_else(|| invalid("an unexhausted request sequence"))?;
        let budget = ExchangeBudget::for_operation(&op);
        let expected = op.meta().family.schema();
        let keyed = op
            .idempotency_key()
            .map(|key| (op.meta().name.to_owned(), key.clone()));
        let mut call = operation(
            op,
            &CliSelections::default(),
            self.connection.negotiated().generation,
        )?;
        call.request_id = self.request_id;
        call.cli_selections = None;
        call.authority = Some(
            if let Some(ticket) = self.connection.negotiated().lease.as_ref() {
                if let Some(hash) = self.source_hash {
                    if <[u8; 32]>::from(Sha256::digest(secret.expose())) != hash {
                        return Err(invalid("the original renewed session credential"));
                    }
                } else if secret.expose() != ticket.secret.expose() {
                    return Err(invalid("the original guest ticket"));
                }
                se_host::PresentedAuthority::Lease(clone_secret(&ticket.secret)?)
            } else {
                se_host::PresentedAuthority::Session(clone_secret(secret)?)
            },
        );
        if options
            .expected_generation
            .is_some_and(|expected| expected != call.generation)
        {
            return Err(invalid("the expected session transport generation"));
        }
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
                policy: PreReplyPolicy::Fresh,
            },
        )?;
        decode(output, &expected).map_err(|error| uncertain(keyed.as_ref(), error))
    }
}

#[cfg(test)]
#[test]
fn launch_transport_covers_authentication_and_preserves_the_recovery_key()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use se_types::{ErrorCommitted, RenderCx};
    use serde_json::json;
    let input = json!({"task": "check startup", "idempotency_key": "original-launch"});
    for op in [
        AnyOp::DelegateStart(serde_json::from_value(input.clone())?),
        AnyOp::AgentLaunch(serde_json::from_value(input)?),
    ] {
        let budget = ExchangeBudget::for_operation(&op);
        let after_hello = budget.timeout(mcp_timeout(&op)) - lease::COLD_HELLO_BUDGET;
        assert!(after_hello > lease::LAUNCH_TIMEOUT + lease::WRITE_TIMEOUT);
        assert_eq!(budget.timeout(lease::HELLO_TIMEOUT), lease::HELLO_TIMEOUT);
        let call = operation(op, &CliSelections::default(), se_types::Generation::new(1)?)?;
        let keyed = request_key(&call.request);
        let error = uncertain(keyed.as_ref(), SeError::invalid("read header", "a reply"));
        let Detail::CommitOutcomeUnknown(detail) = error.body.detail() else {
            return Err("lost launch outcome".into());
        };
        assert_eq!(error.committed(), ErrorCommitted::Unknown);
        assert_eq!(detail.key.as_deref(), Some("original-launch"));
        let remedy = error.body.remedy(&RenderCx::default())?;
        assert!(remedy.text.contains("idempotency_key"));
        assert!(remedy.text.contains("may already be starting"));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn full_wait_watch_operations_have_transport_headroom()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use se_core::ops::{ClientWatchCall, RemoteWatchCall, Validate};
    use serde_json::json;

    let local: ClientWatchCall = serde_json::from_value(json!({
        "request": {}, "wait_ms": 30_000
    }))?;
    let remote: RemoteWatchCall = serde_json::from_value(json!({
        "host": "peer", "request": {}, "wait_ms": 30_000
    }))?;
    local.validate()?;
    remote.validate()?;
    for op in [AnyOp::ClientWatch(local), AnyOp::RemoteWatch(remote)] {
        let budget = ExchangeBudget::for_operation(&op);
        assert!(
            budget.timeout(std::time::Duration::from_secs(30))
                > se_host::client::lease::CALL_TIMEOUT
        );
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn autostart_policy_upgrades_pre_reply_no_without_overriding_yes() {
    use se_types::ErrorCommitted;

    let connect_no = || invalid("connect failed").with_committed(ErrorCommitted::No);
    assert_eq!(
        PreReplyPolicy::Fresh
            .map_pre_reply(connect_no())
            .committed(),
        ErrorCommitted::No
    );
    assert_eq!(
        PreReplyPolicy::AfterAutostart
            .map_pre_reply(connect_no())
            .committed(),
        ErrorCommitted::Unknown
    );
    let not_sent = || invalid("not sent");
    assert_eq!(
        PreReplyPolicy::Fresh.map_not_sent(not_sent()).committed(),
        ErrorCommitted::No
    );
    assert_eq!(
        PreReplyPolicy::AfterAutostart
            .map_not_sent(not_sent())
            .committed(),
        ErrorCommitted::Unknown
    );
    let committed_yes = || invalid("already committed").with_committed(ErrorCommitted::Yes);
    assert_eq!(
        PreReplyPolicy::AfterAutostart
            .map_pre_reply(committed_yes())
            .committed(),
        ErrorCommitted::Yes
    );
    assert_eq!(
        PreReplyPolicy::AfterAutostart
            .map_not_sent(committed_yes())
            .committed(),
        ErrorCommitted::Yes
    );
}
