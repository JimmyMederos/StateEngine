//! First contact with a freshly copied host. Each side then reads the other's
//! whole executable, which a large debug build may not finish within the short
//! deadline of the request that follows.
use std::{
    num::NonZeroU32,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

/// Greet the host once as its Owner, the way a cold client does. A host that
/// refuses is still asked what the test wants to know: that answer decides.
pub fn greet(
    endpoint: &se_host::EndpointRecord,
    key: &se_types::Secret,
) -> Result<(), Box<dyn std::error::Error>> {
    use se_host::client::{BlockingIpcClient, ClientOptions, lease::ClientCredential, wire};
    let greeted = BlockingIpcClient::connect_cold_authenticated(
        endpoint,
        ClientCredential::Machine(se_types::Secret::new(key.expose().to_vec())?),
        NonZeroU32::new(wire::DEFAULT_REPLY_BYTES).ok_or("reply limit")?,
        &ClientOptions {
            expected_generation: Some(endpoint.generation),
            timeout: Duration::from_secs(20),
            cancelled: Arc::new(AtomicBool::new(false)),
        },
    );
    if let Err(error) = greeted {
        eprintln!("the fixture host did not take a first greeting: {error}");
    }
    Ok(())
}
