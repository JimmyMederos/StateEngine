//! One owner watch's native channel. Each page still uses the regular CLI and
//! host admission paths; only the transport handshake is reused.
use super::*;
use se_core::ops::ClientWatchCall;
use se_host::client::BlockingConnection;
use std::{fmt, sync::Mutex};

#[derive(Default)]
pub(crate) struct WatchConnection(Mutex<Option<Active>>);

struct Active {
    endpoint: EndpointRecord,
    credential: [u8; 32],
    channel: BlockingConnection,
    request_id: u64,
}

impl fmt::Debug for WatchConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchConnection").finish_non_exhaustive()
    }
}

pub(crate) struct WatchCall<'a> {
    pub(crate) endpoint: &'a EndpointRecord,
    pub(crate) credential: ClientCredential,
    pub(crate) input: ClientWatchCall,
    pub(crate) selections: &'a CliSelections,
    pub(crate) observation: Option<&'a se_proc::OwnerObservation>,
    pub(crate) options: &'a ClientOptions,
    pub(crate) policy: PreReplyPolicy,
}

impl WatchConnection {
    pub(crate) fn forward(&self, request: WatchCall<'_>) -> Result<AnyOutput> {
        let WatchCall {
            endpoint,
            credential,
            input,
            selections,
            observation,
            options,
            policy,
        } = request;
        let ClientCredential::Machine(secret) = &credential else {
            return Err(policy.map_pre_reply(invalid("native owner credential for local watch")));
        };
        let fingerprint = Sha256::digest(secret.expose()).into();
        let started = Instant::now();
        let op = AnyOp::ClientWatch(input);
        let expected = op.meta().family.schema();
        let mut call = operation(op, selections, endpoint.generation)
            .map_err(|error| policy.map_pre_reply(error))?;
        call.presence = observation.map(OwnerPresence::from_observation);
        let mut slot = self
            .0
            .lock()
            .map_err(|_| policy.map_pre_reply(invalid("active local watch channel")))?;
        let mut active = match slot
            .take()
            .filter(|active| active.endpoint == *endpoint && active.credential == fingerprint)
        {
            Some(active) => active,
            None => Active {
                endpoint: endpoint.clone(),
                credential: fingerprint,
                channel: BlockingIpcClient::connect_authenticated(
                    endpoint,
                    credential,
                    NonZeroU32::new(DEFAULT_REPLY_BYTES)
                        .ok_or_else(|| policy.map_pre_reply(invalid("nonzero reply budget")))?,
                    options,
                )
                .map_err(|error| policy.map_pre_reply(error))?,
                request_id: 0,
            },
        };
        active.request_id = active
            .request_id
            .checked_add(1)
            .ok_or_else(|| policy.map_pre_reply(invalid("an unexhausted request sequence")))?;
        call.request_id = active.request_id;
        let output = exchange_connected(
            &mut active.channel,
            call,
            ConnectedExchange {
                generation: endpoint.generation,
                options,
                budget: ExchangeBudget::Watch,
                started,
                keyed: None,
                policy,
            },
        )?;
        let decoded = decode(output, &expected)?;
        *slot = Some(active);
        Ok(decoded)
    }
}
