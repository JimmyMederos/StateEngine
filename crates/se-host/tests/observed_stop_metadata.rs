//! An owner stop of an adopted provider session over the real host listener.
#![cfg(all(feature = "listener", target_os = "linux"))]
#[path = "support/wave2_host_fixture.rs"]
mod host;
use host::*;
use se_host::{
    client::{
        BlockingIpcClient, ClientOptions, lease::ClientCredential, presence::OwnerPresence,
        wire::DEFAULT_REPLY_BYTES,
    },
    *,
};
use se_store::DirectStore;
use se_types::{IdempotencyKey, Secret};
use std::{
    num::NonZeroU32,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

fn client_options(generation: se_types::Generation) -> ClientOptions {
    ClientOptions {
        expected_generation: Some(generation),
        timeout: Duration::from_secs(30),
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

fn owner_presence() -> Result<OwnerPresence, Box<dyn std::error::Error>> {
    let peer = se_proc::native_ipc::observe_ipc_self()?;
    let owner = match peer.principal() {
        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
    };
    Ok(serde_json::from_value(serde_json::json!({
        "os_owner": owner,
        "stdin_console": true,
        "stdout_console": true,
        "session_present": false,
        "provider_marker_present": false,
        "outside_agent_tree": true,
    }))?)
}

/// The owner's `agent.stop` exactly as the CLI sends it: an authenticated
/// machine connection with owner presence and the fixture project selected.
fn owner_stop(
    f: &Fixture,
    endpoint: &EndpointRecord,
    agent: &se_types::AgentId,
    key: &str,
) -> Result<OperationOutput, Box<dyn std::error::Error>> {
    let options = client_options(endpoint.generation);
    let mut conn = BlockingIpcClient::connect_authenticated(
        endpoint,
        ClientCredential::Machine(Secret::new(vec![23; 32])?),
        NonZeroU32::new(DEFAULT_REPLY_BYTES).ok_or("reply limit")?,
        &options,
    )?;
    let selections = serde_json::to_value(se_core::ops::CliSelections {
        project: Some(f.project.clone()),
        ..Default::default()
    })?;
    Ok(conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: Some(owner_presence()?),
            cli_selections: Some(selections),
            request: IpcRequest::Operation(RawOperation {
                name: "agent.stop".into(),
                arguments: serde_json::json!({
                    "target_agent_id": agent.as_str(),
                    "idempotency_key": key,
                }),
                key: Some(IdempotencyKey::new(key)?),
            }),
        },
        &options,
    )?)
}

/// Protects: an explicit owner stop of an adopted (observed) provider session
/// retires its protected transcript metadata together with the engine binding,
/// rather than leaving one `transcripts/<session>.json` behind per stop.
#[test]
fn an_owner_stop_of_an_adopted_session_deletes_its_transcript_metadata() -> Check {
    let f = Fixture::new()?;
    seed(&f)?;
    // An adopted seat keeps the provider profile its adoption saved.
    let (mut direct, lease) = direct(&f)?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("observed-stop-profile")?),
            vec![se_store::EventBody::ProfileSaved {
                agent: f.a.clone(),
                profile: se_store::Profile {
                    provider_settings: Default::default(),
                    provider: se_store::Provider::Claude,
                    harness: None,
                    model: None,
                    permission: se_store::PermissionProfile::WorkspaceWrite,
                    named_profile: "default".into(),
                    effort: None,
                    external: false,
                },
                expected: se_store::Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    direct.close()?;
    drop(lease);
    let (binding, source, pin, metadata) = observed_adoption(&f, &f.a, 0)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let (endpoint, stop, task) = rt.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(&f)?,
            rt.handle().clone(),
            &bound()?,
        )
        .await?;
        host.configure(se_config::config_policy::ConfigFile::default())?;
        // The adoption binds its capture before the host serves, exactly as an
        // owner adoption leaves it: a live observed binding with pin metadata.
        let capture = host.capture_handle();
        capture.bind(binding, source, pin, &bound()?).await?;
        drop(capture);
        let (_coordinator, reconciliation) =
            LaunchCoordinator::install(&mut host, coordinator_options()?, &bound()?).await?;
        require(
            reconciliation.unproved.is_empty(),
            format!(
                "fresh fixture has reconciliation debt: {:?}",
                reconciliation.unproved
            ),
        )?;
        let stop = host.local_stop();
        let listener = host.listen(rt.handle().clone(), &bound()?).await?;
        let endpoint = listener.endpoint().clone();
        let task = tokio::spawn(host.serve(listener));
        Ok::<_, Box<dyn std::error::Error>>((endpoint, stop, task))
    })?;
    let result: Check = (|| {
        require(
            metadata.try_exists()?,
            "the adoption left no transcript metadata for the stop to retire",
        )?;
        let stopped = owner_stop(&f, &endpoint, &f.a, "observed-owner-stop")?;
        require(
            stopped.value.get("complete") == Some(&serde_json::Value::Bool(true))
                && stopped.value.get("method")
                    == Some(&serde_json::json!("engine-binding-retirement")),
            format!(
                "the owner stop did not retire the binding: {}",
                stopped.value
            ),
        )?;
        require(
            !metadata.try_exists()?,
            "an owner stop of an adopted session left its transcript metadata behind",
        )
    })();
    stop.request();
    let exit = rt.block_on(task)?;
    let mut report = rt.block_on(exit.finish(&bound()?));
    rt.block_on(report.runtime.drain_storage(&bound()?))?;
    drop(report);
    result
}
