//! Protects: remote broker reuse cannot bypass current native binding/key protection or revoked source credentials.
#![cfg(all(
    feature = "remote",
    any(target_os = "linux", target_os = "macos", windows)
))]
use se_host::remote::broker::RemoteBroker;
use se_host::remote::*;
use se_host::*;
use se_store::*;
use se_types::Read;
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
#[path = "support/wave2_host_fixture.rs"]
mod support;
use support::session;
use support::*;
#[path = "support/paired_source.rs"]
mod paired_source;
use paired_source::{seed_source_credential, source_binding};
struct Target {
    connects: AtomicUsize,
    list_calls: Arc<AtomicUsize>,
}
impl RemoteConnector for Target {
    fn connect(
        &self,
        _: RemoteRoute,
        grant: MachineSession,
        signer: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'_, Arc<dyn RemoteClient>> {
        Box::pin(async move {
            self.connects.fetch_add(1, Ordering::Relaxed);
            let _credential = signer.credential()?;
            Ok(Arc::new(Reader {
                device: grant,
                calls: self.list_calls.clone(),
            }) as Arc<dyn RemoteClient>)
        })
    }
}
struct Reader {
    device: MachineSession,
    calls: Arc<AtomicUsize>,
}
impl RemoteClient for Reader {
    fn close(&self) -> RemoteFuture<'_, ()> {
        // This typed target fixture owns no socket, stream or background task.
        // The real source host's HTTP transport and writer close independently
        // below; no outbound transport closure is being simulated here.
        Box::pin(async { Ok(()) })
    }
    fn list(
        &self,
        call: RemoteCallContext,
        request: RemoteList,
    ) -> RemoteFuture<'_, RemoteListResult> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let invoked = call.invocation(&self.device, RemoteRequest::List(request))?;
            let source = invoked.source.ok_or_else(|| {
                se_types::SeError::invalid("fixture source", "actual admitted source")
            })?;
            if !self.device.subject.admits_source(Some(&source)) {
                return Err(se_types::SeError::invalid(
                    "fixture source",
                    "matching source machine",
                ));
            }
            serde_json::from_value(json!({"schema":RemoteListResult::SCHEMA,"agents":{"items":[],"window":{"from":null,"to":null,"limit":20,"complete":true,"omitted":{"count":0,"reason":null}},"next":null}})).map_err(|_|se_types::SeError::invalid("fixture page","typed page"))
        })
    }
    fn watch(
        &self,
        _: RemoteCallContext,
        _: RemoteWatch,
    ) -> RemoteFuture<'_, Box<dyn RemoteWatchStream>> {
        Box::pin(async {
            Err(se_types::SeError::invalid(
                "fixture watch",
                "list-only consumer",
            ))
        })
    }
    fn send(&self, _: RemoteCallContext, _: RemoteSend) -> RemoteFuture<'_, RemoteSendResult> {
        Box::pin(async {
            Err(se_types::SeError::invalid(
                "fixture send",
                "list-only consumer",
            ))
        })
    }
}
fn require_refusal(reply: &serde_json::Value, reason: impl Into<String>) -> Check {
    require(
        reply.get("error").is_some() || reply.pointer("/result/isError") == Some(&json!(true)),
        reason,
    )
}

/// Protects: actual MCP admission and protected aliases remain effective after a source broker caches a connection.
#[test]
fn actual_mcp_source_broker_refuses_loosened_key_and_revoked_credential() -> Check {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let initialized = initialize_host_process()?;
    let f = Fixture::new()?;
    seed(&f)?;
    let session = session::session()?;
    let credential = session::record()?;
    let at = now()?;
    seed_source_credential(&f, &session, credential, at)?;
    let (records, path, source_host) = source_binding(&f, at)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    rt.block_on(async {
  let mut runtime=HostedRuntime::prepare(initialized,start(&f)?,rt.handle().clone(),&bound()?).await?;
  configure_private_listener(&mut runtime)?;
  let connector=Arc::new(Target {connects:AtomicUsize::new(0),list_calls:Arc::new(AtomicUsize::new(0))});
  let broker=Arc::new(RemoteBroker::from_protected(source_host,connector.clone(),records,BlockingPool::new(rt.handle().clone())));
  runtime.install_remote_broker(broker)?;
  let listener=runtime.listen(rt.handle().clone(),&bound()?).await?;
  let port=runtime.http_port().ok_or("private port absent")?;let stop=runtime.local_stop();let execution=runtime.execution_context();
  let runtime_generation=runtime.generation().get();
  let consumer=async {
   let result:Check=async {
    let params=json!({"name":"stateengine_remote_list","arguments":{"host":"box","request":{"targets":[],"cursor":null,"limit":20,"budget":32768}}});
    for _ in 0..2 {let reply=rpc(port,"source-independent","tools/call",params.clone()).await?;require(reply.pointer("/result/structuredContent/schema").and_then(serde_json::Value::as_str)==Some(RemoteListResult::SCHEMA),format!("native remote list failed: {reply}"))?;}
    require(connector.connects.load(Ordering::Relaxed)==1,"source broker did not reuse its matching connection")?;
    #[cfg(unix)]
    {
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o644))?;
        let loose=rpc(port,"source-independent","tools/call",params.clone()).await?;
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o600))?;
        require_refusal(&loose,format!("loose key accepted: {loose}"))?;
    }
    #[cfg(not(unix))]
    let _ = &path;
    let mut revoked=f.batch(f.owner_project(),Some(fixture::request("revoke-source")?),vec![EventBody::CredentialRevoked {credential,expected:revision(2)?,reason:InputText::Inline("independent public consumer revoke".into())}])?;
    revoked.admission.generation=runtime_generation;
    execution.writer.submit(revoked)?.await?;
    let revoked=rpc(port,"source-independent","tools/call",params).await?;
    require_refusal(&revoked,format!("revoked source accepted: {revoked}"))?;
    require(connector.connects.load(Ordering::Relaxed)==1,"refused calls reconnected with a fallback key")?;
    require(connector.list_calls.load(Ordering::Relaxed)==2,"a refused source call reached the retained target client")?;
    Ok(())
   }.await;
   stop.request();result
  };
  let (exit,result)=join(runtime.serve(listener),consumer).await;
  let report=exit.finish(&bound()?).await;
  require(report.transport_closed&&report.endpoint_retired,"source transport did not close")?;
  require(matches!(report.storage,Read::Present {ref value} if value.writer_joined),"source writer did not close")?;
  result
 })
}

/// Protects: a verified client seeded during `remote add` works before `save()`,
/// reuses its binding while connected, and refuses reconnect once disconnected.
#[test]
fn staged_signer_enforces_saved_binding_custody_after_publication() -> Check {
    use se_host::remote::{
        auth::VerifiedLocalOwner,
        bindings::{ProtectedBindings, SavedBinding},
        keys::ProtectedCredential,
    };

    let f = Fixture::new()?;
    seed(&f)?;
    let at = now()?;
    let owner = VerifiedLocalOwner::from_native(
        &f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        &se_core::admission::HumanTerminal::OutsideAgentTree,
    )?;
    let files = Arc::new(se_host::state_files::Files::open(
        &f.options.state_directory,
    )?);
    let records = ProtectedBindings::new(files.clone(), f.options.state_directory.clone());
    let grant = RemoteGrantId::from_parts(1_700_000_000_000, [41; 10])?;
    let key_path = records.key_path(&grant);
    let key = ProtectedCredential::initialize(&owner, files, key_path)?;
    let binding = SavedBinding {
        connected: true,
        forward: Some(ssh::ForwardConfig {
            destination: "example.org".into(),
            local: "127.0.0.1:4445".parse()?,
            remote_port: 4445,
            command: "se remote __authorize".into(),
            host: paired_source::FAR,
        }),
        alias: "staged".into(),
        route: "127.0.0.1:4445".parse()?,
        paired: MachineSession {
            host: paired_source::FAR,
            grant,
            device: RemoteDeviceId::from_parts(1_700_000_000_000, [42; 10])?,
            subject: RemoteSubject::Machine {
                host: paired_source::NEAR,
            },
            scope: RemoteScope {
                targets: vec![],
                verbs: vec![RemoteVerb::List],
            },
            authority_revision: 1,
            expires_at: se_types::UnixMicros::new((at + 300_000_000) as u64)?,
        },
        credential_sha256: CredentialDigest(key.credential_sha256()),
    };

    let (signer, published) = records.staged_signer(binding.clone(), key);
    // Pre-save: authorizes directly from the verified key before the alias file exists.
    let pre = signer.credential()?;
    require(
        pre.expose().len() == 32,
        "pre-save staged signer must yield the verified key",
    )?;

    // Persist connected binding and flip published: reconnect custody check passes.
    let saved = records.save(&owner, binding.clone(), None)?;
    published.store(true, Ordering::Release);
    let post = signer.credential()?;
    require(
        post.expose() == pre.expose(),
        "post-save staged signer must still yield the same credential while connected",
    )?;

    // Disconnect the saved binding on disk: staged signer must refuse reconnect.
    let mut disconnected = saved.binding;
    disconnected.connected = false;
    records.save(&owner, disconnected, Some(saved.sha256))?;
    require(
        signer.credential().is_err(),
        "staged signer must refuse reconnect after the saved binding is disconnected",
    )?;
    Ok(())
}

/// Protects: rolling-upgrade compatibility for `OwnerInput::Add { prepared_image }`
/// across the shared IPC send encoder and capability advertisement in `HOST_CAPABILITIES`.
#[test]
fn prepared_image_capability_and_legacy_wire_compatibility() -> Check {
    assert!(
        se_host::HOST_CAPABILITIES.contains(&se_host::CAPABILITY_REMOTE_PREPARED_IMAGE),
        "HOST_CAPABILITIES must advertise remote.prepared_image"
    );
    assert!(se_host::HOST_CAPABILITIES.len() <= se_host::MAX_CAPABILITIES);

    let make_call = || -> std::result::Result<se_host::IpcEnvelope, Box<dyn std::error::Error>> {
        Ok(se_host::IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: se_types::Generation::new(1)?,
            authority: None,
            presence: None,
            cli_selections: None,
            request: se_host::IpcRequest::RemoteOwner(Box::new(OwnerInput::Add {
                destination: "example.org".into(),
                alias: "box".into(),
                distribution: se_types::NativePath::from_local(std::path::PathBuf::from(
                    "/usr/local/bin/se",
                ))?,
                remote_home: None,
                prepared_image: Some(ssh::PreparedImage {
                    digest: se_types::Sha256::from_bytes([7; 32]),
                    platform: ssh::RemotePlatform::LinuxX86_64,
                    stamp: Some(ssh::FileStamp {
                        size: 4096,
                        modified_secs: 1_700_000_000,
                        modified_nanos: 0,
                        unix_inode: Some((1, 2)),
                    }),
                }),
            })),
        })
    };

    // Legacy host without `remote.prepared_image` (and older host with `capabilities: None`):
    // shared encoder must strip `prepared_image` before serializing the wire frame.
    let legacy_caps = vec![se_host::CAPABILITY_IPC_CAPABILITIES.to_owned()];
    for caps in [None, Some(legacy_caps.as_slice())] {
        let mut call = make_call()?;
        let wire = se_host::client::wire::encode_call_for_peer(caps, &mut call)?;
        let json: serde_json::Value = serde_json::from_slice(&wire.as_bytes()[4..])?;
        let add_input = &json["request"]["input"]["input"];
        require(
            add_input.get("alias").and_then(serde_json::Value::as_str) == Some("box"),
            "encoded RemoteOwner::Add frame must carry its add input fields",
        )?;
        require(
            add_input.get("prepared_image").is_none(),
            "legacy host wire frame must omit prepared_image when capability is absent",
        )?;
    }

    // Modern host advertising `remote.prepared_image`: shared encoder preserves `prepared_image`.
    let modern_caps = vec![
        se_host::CAPABILITY_IPC_CAPABILITIES.to_owned(),
        se_host::CAPABILITY_REMOTE_PREPARED_IMAGE.to_owned(),
    ];
    let mut modern_call = make_call()?;
    let modern_wire = se_host::client::wire::encode_call_for_peer(
        Some(modern_caps.as_slice()),
        &mut modern_call,
    )?;
    let modern_json: serde_json::Value = serde_json::from_slice(&modern_wire.as_bytes()[4..])?;
    require(
        modern_json["request"]["input"]["input"]
            .get("prepared_image")
            .is_some(),
        "modern host wire frame must preserve prepared_image when capability is advertised",
    )?;
    Ok(())
}

/// Protects: remote listener policy and startup binding readers keep oversize
/// and malformed JSON refusals distinct rather than collapsing causes.
#[test]
fn policy_and_startup_reads_preserve_distinct_oversize_and_malformed_causes() -> Check {
    let f = Fixture::new()?;
    let files = se_host::state_files::Files::open(&f.options.state_directory)?;
    let policy_path = f.options.state_directory.join("remote-listener.json");
    let startup_path = f.options.state_directory.join("remote-security.json");

    files.replace_owned(&policy_path, None, &vec![b' '; 4097])?;
    let err = se_host::remote::startup_notice(&files, &f.options.state_directory)
        .err()
        .ok_or("oversized policy must refuse")?;
    require(
        err.to_string().contains("4096"),
        "oversized policy refusal must name the 4096-byte ceiling",
    )?;

    std::fs::remove_file(&policy_path)?;
    files.replace_owned(&policy_path, None, b"{not-json")?;
    let err = se_host::remote::startup_notice(&files, &f.options.state_directory)
        .err()
        .ok_or("malformed policy must refuse")?;
    require(
        err.to_string().contains("preserve malformed policy"),
        "malformed policy refusal must name malformed schema recovery",
    )?;

    std::fs::remove_file(&policy_path)?;
    let valid_policy = serde_json::to_vec(&json!({
        "schema": 1,
        "owner": f.owner,
        "host": paired_source::NEAR,
        "address": "127.0.0.1:4445",
    }))?;
    files.replace_owned(&policy_path, None, &valid_policy)?;

    files.replace_owned(&startup_path, None, &vec![b' '; 4097])?;
    let err = se_host::remote::startup_notice(&files, &f.options.state_directory)
        .err()
        .ok_or("oversized startup binding must refuse")?;
    require(
        err.to_string().contains("exceeds its size limit"),
        "oversized startup binding must keep its size-limit cause",
    )?;

    std::fs::remove_file(&startup_path)?;
    files.replace_owned(&startup_path, None, b"{not-json")?;
    let err = se_host::remote::startup_notice(&files, &f.options.state_directory)
        .err()
        .ok_or("malformed startup binding must refuse")?;
    require(
        err.to_string().contains("is malformed"),
        "malformed startup binding must keep its malformed cause",
    )?;
    Ok(())
}
