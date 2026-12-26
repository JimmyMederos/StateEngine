//! A destination host's remote listener over a real loopback socket: projects,
//! grants and the device credentials that open them.
use super::support::*;
use futures_util::StreamExt as _;
use se_host::remote::{
    auth::{Security, VerifiedLocalOwner},
    keys::{CursorCipher, ProtectedCredential},
    listener::{ClientEndpoint, ClientListener},
    publish::LivePublisher,
    service::Service,
    session::SecurityStore,
    *,
};
use se_host::*;
use se_remote::{
    channel::{PeerIo, Socket},
    transport_io::{BudgetIo, Controls, FramedIo},
    wire::{Phase, ServerFrame},
};
use se_store::remote::*;
use se_store::*;
use se_types::{NativePath, ProjectId};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};

/// The Owner's other machine, without the SSH hop between them.
#[derive(Clone)]
pub struct LoopbackPeer {
    pub security: Arc<Security>,
    /// False leaves out what the host named in its Upgrade reply, as a host that
    /// predates those capabilities does.
    pub names_capabilities: bool,
}

impl PeerIo for LoopbackPeer {
    fn open<'a>(
        &'a self,
        route: RemoteRoute,
        device: &'a MachineSession,
        signer: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'a, Socket> {
        Box::pin(async move {
            let controls = Arc::new(Controls::default());
            let tcp = tokio::net::TcpStream::connect(route.address)
                .await
                .map_err(|e| se_types::SeError::invalid("loopback tcp", &e.to_string()))?;
            let io = FramedIo::new(BudgetIo::new(tcp, controls.clone()));
            let uri = format!("ws://localhost{CLIENT_DATA_PATH}");
            let (mut socket, reply) = tokio_tungstenite::client_async(uri, io)
                .await
                .map_err(|e| se_types::SeError::invalid("loopback ws", &e.to_string()))?;
            if self.names_capabilities {
                socket = se_remote::channel::upgraded(socket, &reply);
            }
            let channel = match socket.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
                    match se_remote::wire::decode::<ServerFrame>(t.as_bytes(), Phase::PreAuth)? {
                        ServerFrame::Open { channel } => channel,
                        other => {
                            return Err(se_types::SeError::invalid(
                                "open frame",
                                &format!("{other:?}"),
                            ));
                        }
                    }
                }
                other => {
                    return Err(se_types::SeError::invalid("open ws", &format!("{other:?}")));
                }
            };
            let credential = signer.credential()?;
            self.security
                .authorize_channel(se_host::remote::ssh::Authorization {
                    channel,
                    hello: RemoteHello {
                        protocol: se_types::ApiVersion {
                            major: CLIENT_PROTOCOL_MAJOR,
                            minor: CLIENT_PROTOCOL_MINOR,
                        },
                        host: device.host,
                        grant: device.grant.clone(),
                        device: device.device.clone(),
                        authority_revision: device.authority_revision,
                    },
                    credential,
                })
                .await?;
            match socket.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
                    match se_remote::wire::decode::<ServerFrame>(t.as_bytes(), Phase::PreAuth)? {
                        ServerFrame::Ready(_) => (),
                        other => {
                            return Err(se_types::SeError::invalid(
                                "ready frame",
                                &format!("{other:?}"),
                            ));
                        }
                    }
                }
                other => {
                    return Err(se_types::SeError::invalid(
                        "ready ws",
                        &format!("{other:?}"),
                    ));
                }
            }
            controls.authenticated();
            Ok(socket)
        })
    }
}
pub struct FixedSecret {
    secret: [u8; 32],
    pub digest: [u8; 32],
}
impl FixedSecret {
    pub fn new(byte: u8) -> Self {
        let secret = [byte; 32];
        let digest = Sha256::digest(secret).into();
        Self { secret, digest }
    }
}
impl CredentialSource for FixedSecret {
    fn credential_sha256(&self) -> [u8; 32] {
        self.digest
    }
    fn credential(&self) -> se_types::Result<LinkSecret> {
        Ok(LinkSecret::new(self.secret))
    }
}

pub fn rev(n: u64) -> Result<Revision, Box<dyn std::error::Error>> {
    Ok(Revision {
        value: std::num::NonZeroU64::new(n).ok_or("zero revision")?,
    })
}

pub fn register_project(
    f: &Fixture,
    d: &mut SqliteDirect,
    l: &Lease,
    project: &ProjectId,
    name: &str,
    repo: &Path,
) -> Check {
    let canonical = std::fs::canonicalize(repo)?;
    let native = NativePath::from_local(canonical.clone())?;
    let root = Root {
        canonical_key: canonical.to_string_lossy().as_bytes().to_vec(),
        path: native,
    };
    let head = f.admission(
        Scope::Project(project.clone()),
        Actor::Human(f.owner.clone()),
    );
    d.append(
        f.batch(
            head,
            Some(fixture::request(&format!("reg-{name}"))?),
            vec![EventBody::ProjectRegistered {
                project: project.clone(),
                name: name.into(),
                owner: f.owner.clone(),
                roots: vec![root],
                history_from: None,
                expected: Expected::Absent,
            }],
        )?,
        l,
    )?;
    Ok(())
}

pub fn make_grant(
    f: &Fixture,
    seed: u8,
    host: RemoteHostId,
    source_host: RemoteHostId,
    secret_digest: [u8; 32],
    scope: RemoteScope,
    at: i64,
) -> Result<GrantRecord, Box<dyn std::error::Error>> {
    Ok(GrantRecord {
        grant: RemoteGrantId::from_parts(1_700_000_000_000 + u64::from(seed), [seed; 10])?,
        principal: RemotePrincipalId::from_parts(
            1_700_000_000_000 + u64::from(seed),
            [seed + 1; 10],
        )?,
        device: RemoteDeviceId::from_parts(1_700_000_000_000 + u64::from(seed), [seed + 2; 10])?,
        credential_sha256: CredentialDigest(secret_digest),
        host,
        store: f.store.clone(),
        subject: RemoteSubject::Machine { host: source_host },
        scope,
        issued_at_us: at,
        last_use_at_us: at,
        expires_at_us: at + GRANT_INACTIVITY_US,
        authority_revision: rev(1)?,
        lease_revision: rev(1)?,
        state: GrantState::Active,
    })
}

pub fn insert_grant(
    f: &Fixture,
    d: &mut SqliteDirect,
    l: &Lease,
    grant: &GrantRecord,
    tag: &str,
) -> Check {
    d.append(
        f.batch(
            f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            Some(fixture::request(tag)?),
            vec![EventBody::RemoteSecurity {
                transition: SecurityTransition::Connect {
                    grant: Box::new(grant.clone()),
                },
            }],
        )?,
        l,
    )?;
    Ok(())
}

pub fn machine_session(grant: &GrantRecord) -> Result<MachineSession, Box<dyn std::error::Error>> {
    Ok(MachineSession {
        host: grant.host,
        grant: grant.grant.clone(),
        device: grant.device.clone(),
        subject: grant.subject.clone(),
        scope: grant.scope.clone(),
        authority_revision: grant.authority_revision.value.get(),
        expires_at: se_types::UnixMicros::new(u64::try_from(grant.expires_at_us)?)?,
    })
}

pub struct ListenerHandle {
    pub addr: std::net::SocketAddr,
    pub security: Arc<Security>,
    pub stop_tx: tokio::sync::watch::Sender<bool>,
    pub task: tokio::task::JoinHandle<se_host::remote::listener::ListenerExit>,
}

pub fn start_remote_listener(
    dest_fx: &Fixture,
    dest_rt: &HostedRuntime,
    owner: &VerifiedLocalOwner,
    files: Arc<dyn StateFiles>,
    dest_key: Arc<ProtectedCredential>,
    dest_host: RemoteHostId,
) -> Result<ListenerHandle, Box<dyn std::error::Error>> {
    let dest_router = dest_rt.router()?;
    let dest_exec = dest_rt.execution_context();
    let sec_store = Arc::new(SecurityStore::new(
        present(SqliteFactory::open_reader(&dest_fx.options)?)?,
        dest_exec.writer.clone(),
        dest_exec.generation.get(),
        dest_fx.owner.clone(),
    )?);
    let blocking = Arc::new(RemoteBlockingRunner(dest_exec.blocking.clone()));
    let security = Arc::new(Security::new(
        sec_store.clone(),
        &*dest_key,
        dest_exec.generation,
        blocking.clone(),
    )?);
    let cipher = Arc::new(CursorCipher::initialize(
        owner,
        files,
        dest_fx.options.state_directory.clone(),
    )?);
    let service = Arc::new(Service::new(
        dest_router,
        sec_store,
        LivePublisher::new(security.instance())?,
        cipher.clone(),
        dest_host,
    ));
    let listener = ClientListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let addr = listener.address();
    let endpoint = Arc::new(ClientEndpoint {
        security: security.clone(),
        key: dest_key,
        cipher,
        service,
        blocking,
    });
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(listener.serve(endpoint, stop_rx));
    Ok(ListenerHandle {
        addr,
        security,
        stop_tx,
        task,
    })
}
