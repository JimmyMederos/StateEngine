//! A paired host older than a kind of question: it cannot decode the request
//! and hangs up, which must reach the asker as "update that machine".
use super::{
    LoopbackPeer, Seeded,
    calls_and_coverage::{coverage, trace},
    default_opts, machine_session, support,
};
use futures_util::{SinkExt as _, StreamExt as _};
use se_host::remote::*;
use se_remote::{
    channel::{PeerIo, Socket},
    client::ClientConnector,
    transport_io::{BudgetIo, Controls, FramedIo},
};
use se_types::{Code, SeError};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use support::{Check, require};
use tokio_tungstenite::tungstenite::Message;

/// Hangs up on the first request of its first `hangs_up` connections, then
/// passes the later ones to the real host.
struct OlderPeer {
    host: LoopbackPeer,
    hangs_up: usize,
    opened: Arc<AtomicUsize>,
}

impl PeerIo for OlderPeer {
    fn open<'a>(
        &'a self,
        route: RemoteRoute,
        device: &'a MachineSession,
        signer: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'a, Socket> {
        if self.opened.fetch_add(1, Ordering::SeqCst) >= self.hangs_up {
            return self.host.open(route, device, signer);
        }
        Box::pin(async {
            let failed = |e: &dyn std::fmt::Display| SeError::invalid("older", &e.to_string());
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| failed(&e))?;
            let address = listener.local_addr().map_err(|e| failed(&e))?;
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.ok()?;
                let mut socket = tokio_tungstenite::accept_async(stream).await.ok()?;
                socket.next().await
            });
            let tcp = tokio::net::TcpStream::connect(address)
                .await
                .map_err(|e| failed(&e))?;
            let controls = Arc::new(Controls::default());
            let io = FramedIo::new(BudgetIo::new(tcp, controls.clone()));
            let (socket, _) =
                tokio_tungstenite::client_async(format!("ws://localhost{CLIENT_DATA_PATH}"), io)
                    .await
                    .map_err(|e| failed(&e))?;
            controls.authenticated();
            Ok(socket)
        })
    }
}

pub(super) async fn verify_older_host_is_named(
    host: &LoopbackPeer,
    route: &RemoteRoute,
    seeded: &Seeded,
) -> Check {
    a_host_hangs_up_on_a_kind_it_cannot_read(host, route, seeded).await?;
    let project = &seeded.prj_a;
    let map = RemoteAtlas {
        project: project.clone(),
        query: RemoteAtlasQuery::Map {
            options: default_opts(),
        },
    };
    let callers = trace(project, None, Some("greet_remote_atlas"), 16_384)?;
    for (request, hangs_up, wanted, connections) in [
        (callers.clone(), 9, Some(Code::RuntimeIncompatible), 2),
        (coverage(project), 9, Some(Code::RuntimeIncompatible), 2),
        // A host that was only restarting is asked again and answers.
        (callers, 1, None, 2),
        // Every paired host reads this one, so its hanging up means no more.
        (map, 9, Some(Code::ListenerUnavailable), 1),
    ] {
        let kind = request.query.kind();
        let opened = Arc::new(AtomicUsize::new(0));
        let connector = ClientConnector::new(Arc::new(OlderPeer {
            host: host.clone(),
            hangs_up,
            opened: opened.clone(),
        }));
        let client = connector
            .connect(
                route.clone(),
                machine_session(&seeded.grant_wild)?,
                seeded.wild_secret.clone(),
            )
            .await?;
        let error = client
            .atlas(RemoteCallContext::human_device(), request)
            .await
            .err();
        require(
            error.as_ref().map(SeError::code) == wanted
                && opened.load(Ordering::SeqCst) == connections,
            format!("{kind} on a host that hangs up {hangs_up} times: {error:?}"),
        )?;
        if let Some(error) = error.filter(|error| error.code() == Code::RuntimeIncompatible) {
            let told = serde_json::to_string(&error.body)?;
            require(
                told.contains(&format!("asked for {kind}"))
                    && told.contains("Update StateEngine on that machine"),
                told,
            )?;
        }
        let _ = client.close().await;
    }
    Ok(())
}

/// What the message above rests on, shown on the real host.
async fn a_host_hangs_up_on_a_kind_it_cannot_read(
    host: &LoopbackPeer,
    route: &RemoteRoute,
    seeded: &Seeded,
) -> Check {
    let session = machine_session(&seeded.grant_wild)?;
    let mut socket = host
        .open(route.clone(), &session, seeded.wild_secret.clone())
        .await?;
    let request = serde_json::json!({"type": "request", "data": {"id": 1, "invocation": {
        "source": null,
        "request": {"operation": "atlas", "input": {
            "project": seeded.prj_a,
            "query": {"kind": "from_a_newer_version"},
        }},
    }}});
    socket.send(Message::text(request.to_string())).await?;
    let answer = tokio::time::timeout(std::time::Duration::from_secs(10), socket.next()).await?;
    require(
        matches!(answer, None | Some(Ok(Message::Close(_)) | Err(_))),
        format!("expected the host to hang up, got {answer:?}"),
    )
}
