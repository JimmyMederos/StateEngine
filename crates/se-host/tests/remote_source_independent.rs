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
