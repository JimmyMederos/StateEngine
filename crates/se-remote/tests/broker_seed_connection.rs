//! Verify `RemoteBroker::seed_connection` reuses verified clients and reconnects after disconnect.
#![cfg(feature = "remote")]

use se_core::admission::HumanTerminal;
use se_remote::{
    CredentialSource, LinkSecret, MachineSession, RemoteCallContext, RemoteClient, RemoteConnector,
    RemoteDeviceId, RemoteFuture, RemoteGrantId, RemoteHostId, RemoteList, RemoteListResult,
    RemoteRoute, RemoteScope, RemoteSend, RemoteSendResult, RemoteSubject, RemoteVerb, RemoteWatch,
    RemoteWatchStream,
    broker::{BrokerBinding, Budget, RemoteBroker, SourceHost},
};
use se_store::{Actor, Admission, Scope};
use se_types::{Result, SeError};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

#[derive(Clone)]
struct TestBudget;
impl Budget for TestBudget {
    fn remaining(&self) -> Result<std::time::Duration> {
        Ok(std::time::Duration::from_secs(10))
    }
    fn write_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(10)
    }
}

struct DummySigner;
impl CredentialSource for DummySigner {
    fn credential_sha256(&self) -> [u8; 32] {
        [7; 32]
    }
    fn credential(&self) -> Result<LinkSecret> {
        Ok(LinkSecret::new([7; 32]))
    }
}

struct StubClient {
    id: usize,
    closes: Arc<AtomicUsize>,
}
impl RemoteClient for StubClient {
    fn close(&self) -> RemoteFuture<'_, ()> {
        let closes = Arc::clone(&self.closes);
        Box::pin(async move {
            closes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
    fn list(&self, _: RemoteCallContext, _: RemoteList) -> RemoteFuture<'_, RemoteListResult> {
        let id = self.id;
        Box::pin(async move { Err(SeError::invalid("stub-client-id", &format!("stub-{id}"))) })
    }
    fn watch(
        &self,
        _: RemoteCallContext,
        _: RemoteWatch,
    ) -> RemoteFuture<'_, Box<dyn RemoteWatchStream>> {
        Box::pin(async { Err(SeError::invalid("stub", "watch")) })
    }
    fn send(&self, _: RemoteCallContext, _: RemoteSend) -> RemoteFuture<'_, RemoteSendResult> {
        Box::pin(async { Err(SeError::invalid("stub", "send")) })
    }
}

struct CountingConnector {
    connects: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
}
impl RemoteConnector for CountingConnector {
    fn connect(
        &self,
        _: RemoteRoute,
        _: MachineSession,
        _: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'_, Arc<dyn RemoteClient>> {
        let connects = Arc::clone(&self.connects);
        let closes = Arc::clone(&self.closes);
        Box::pin(async move {
            let n = connects.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Arc::new(StubClient {
                id: 100 + n,
                closes,
            }) as Arc<dyn RemoteClient>)
        })
    }
}

struct FixedResolver {
    device: MachineSession,
    route: RemoteRoute,
}
impl SourceHost<TestBudget> for FixedResolver {
    fn resolve(
        &self,
        alias: String,
        _: RemoteCallContext,
        _: Admission,
        _: HumanTerminal,
        _: TestBudget,
    ) -> RemoteFuture<'_, BrokerBinding> {
        let device = self.device.clone();
        let route = self.route.clone();
        Box::pin(async move {
            Ok(BrokerBinding {
                alias,
                route,
                device,
                signer: Arc::new(DummySigner),
            })
        })
    }
}

fn fixture_device(
    source: RemoteHostId,
    host: RemoteHostId,
    dev_byte: u8,
) -> Result<MachineSession> {
    Ok(MachineSession {
        host,
        grant: RemoteGrantId::from_parts(1_700_000_000_000, [11; 10])?,
        device: RemoteDeviceId::from_parts(1_700_000_000_000, [dev_byte; 10])?,
        subject: RemoteSubject::Machine { host: source },
        scope: RemoteScope {
            targets: vec![],
            verbs: vec![RemoteVerb::List],
        },
        authority_revision: 1,
        expires_at: se_types::UnixMicros::new(2_000_000_000_000_000)?,
    })
}

fn dummy_admission() -> Admission {
    Admission {
        scope: Scope::Registry,
        actor: Actor::Human(se_types::HumanId::default()),
        session: None,
        generation: 1,
        capabilities: Default::default(),
        project_name: None,
        principal_name: None,
    }
}

#[tokio::test]
async fn seed_connection_reuses_verified_client_and_reconnects_after_disconnect() -> Check {
    let source = RemoteHostId(se_types::Sha256::from_bytes([1; 32]));
    let host = RemoteHostId(se_types::Sha256::from_bytes([2; 32]));
    let device = fixture_device(source, host, 21)?;
    let route = RemoteRoute {
        forward: None,
        address: "127.0.0.1:4444".parse()?,
        host,
    };
    let connects = Arc::new(AtomicUsize::new(0));
    let connector_closes = Arc::new(AtomicUsize::new(0));
    let broker = RemoteBroker::with_resolver(
        source,
        Arc::new(CountingConnector {
            connects: Arc::clone(&connects),
            closes: Arc::clone(&connector_closes),
        }),
        Arc::new(FixedResolver {
            device: device.clone(),
            route,
        }),
    );

    let seeded_closes = Arc::new(AtomicUsize::new(0));
    let seeded: Arc<dyn RemoteClient> = Arc::new(StubClient {
        id: 1,
        closes: Arc::clone(&seeded_closes),
    });
    broker.seed_connection(&device, seeded).await?;

    // Immediate post-add resolve + connection reuses the seeded client: zero connector.connect() calls.
    let admission = dummy_admission();
    let binding = broker
        .resolve(
            "box",
            RemoteCallContext::human_device(),
            &admission,
            &HumanTerminal::OutsideAgentTree,
            &TestBudget,
        )
        .await?;
    let client = broker
        .connection(&binding, &RemoteCallContext::human_device())
        .await?;
    assert_eq!(connects.load(Ordering::SeqCst), 0);
    let err = client
        .list(
            RemoteCallContext::human_device(),
            RemoteList {
                targets: vec![],
                cursor: None,
                limit: 1,
                budget: 1024,
            },
        )
        .await
        .err()
        .ok_or("stub client list must return stub id marker")?;
    assert!(err.to_string().contains("stub-1"), "{err}");

    // Seeding a duplicate client when one is already live closes the extra client safely.
    let extra_closes = Arc::new(AtomicUsize::new(0));
    let extra: Arc<dyn RemoteClient> = Arc::new(StubClient {
        id: 2,
        closes: Arc::clone(&extra_closes),
    });
    broker.seed_connection(&device, extra).await?;
    assert_eq!(extra_closes.load(Ordering::SeqCst), 1);
    assert_eq!(seeded_closes.load(Ordering::SeqCst), 0);

    // Seeding a mismatched device closes the mismatched client without clobbering.
    let wrong_device = fixture_device(source, host, 99)?;
    let wrong_closes = Arc::new(AtomicUsize::new(0));
    let wrong: Arc<dyn RemoteClient> = Arc::new(StubClient {
        id: 3,
        closes: Arc::clone(&wrong_closes),
    });
    broker.seed_connection(&wrong_device, wrong).await?;
    assert_eq!(wrong_closes.load(Ordering::SeqCst), 1);
    assert_eq!(seeded_closes.load(Ordering::SeqCst), 0);

    // Disconnect closes the seeded client; the next call reconnects via connector.
    broker.disconnect(host).await?;
    assert_eq!(seeded_closes.load(Ordering::SeqCst), 1);
    let binding2 = broker
        .resolve(
            "box",
            RemoteCallContext::human_device(),
            &admission,
            &HumanTerminal::OutsideAgentTree,
            &TestBudget,
        )
        .await?;
    let reconnected = broker
        .connection(&binding2, &RemoteCallContext::human_device())
        .await?;
    assert_eq!(connects.load(Ordering::SeqCst), 1);
    let err2 = reconnected
        .list(
            RemoteCallContext::human_device(),
            RemoteList {
                targets: vec![],
                cursor: None,
                limit: 1,
                budget: 1024,
            },
        )
        .await
        .err()
        .ok_or("reconnected stub must return marker")?;
    assert!(err2.to_string().contains("stub-101"), "{err2}");

    // Closing the broker closes cached clients, and late seeding closes immediately.
    broker.close().await?;
    assert_eq!(connector_closes.load(Ordering::SeqCst), 1);
    let late_closes = Arc::new(AtomicUsize::new(0));
    let late: Arc<dyn RemoteClient> = Arc::new(StubClient {
        id: 4,
        closes: Arc::clone(&late_closes),
    });
    broker.seed_connection(&device, late).await?;
    assert_eq!(late_closes.load(Ordering::SeqCst), 1);
    Ok(())
}
