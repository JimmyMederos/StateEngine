//! Protected desired listener policy; public identity only, no grant or secret.
use super::*;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: u16,
    owner: se_types::HumanId,
    host: RemoteHostId,
    address: Option<SocketAddr>,
}
fn read(files: &dyn se_store::StateFiles, root: &Path) -> Result<Option<(Policy, [u8; 32])>> {
    let Some((policy, hash)) = read_json_file::<Policy>(
        files,
        &root.join("remote-listener.json"),
        4096,
        "remote listener policy",
        "Restore its protected native custody before starting this host.",
        |kind| {
            let expected = match kind {
                JsonReadFailure::Unreadable => "readable protected policy",
                JsonReadFailure::Oversize => "at most 4096 bytes",
                JsonReadFailure::Malformed => {
                    "the saved schema; preserve malformed policy for recovery"
                }
            };
            SeError::invalid("remote listener policy", expected)
        },
    )?
    else {
        return Ok(None);
    };
    if policy.schema != 1
        || policy
            .address
            .is_some_and(|a| !a.ip().is_loopback() || a.port() == 0)
    {
        return Err(SeError::invalid(
            "remote listener policy",
            "schema1 and an explicit nonzero loopback address",
        ));
    }
    Ok(Some((policy, hash)))
}
pub(super) fn enabled(files: &dyn se_store::StateFiles, root: &Path) -> Result<bool> {
    Ok(read(files, root)?.is_some_and(|(policy, _)| policy.address.is_some()))
}
impl Control {
    pub(super) async fn disabled_without_resources(
        router: &crate::HostedRouter,
        owner: &auth::VerifiedLocalOwner,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<bool> {
        if owner.generation != router.execution.generation.get()
            || owner.deadline <= std::time::Instant::now()
        {
            return Err(SeError::invalid(
                "remote disable",
                "current native human admission",
            ));
        }
        let root = router.execution.state_directory.clone();
        let owner = owner.owner.clone();
        router
            .execution
            .blocking
            .run_owned(deadline, move || {
                let files = open_host_files(&root)?;
                match read(&files, &root)? {
                    None => Ok(true),
                    Some((policy, _)) if policy.owner == owner => Ok(policy.address.is_none()),
                    _ => Err(SeError::invalid(
                        "remote disable",
                        "the policy's original registered native Owner",
                    )),
                }
            })
            .await
    }
    pub(super) async fn persist(
        &self,
        router: &crate::HostedRouter,
        owner: auth::VerifiedLocalOwner,
        address: Option<SocketAddr>,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<()> {
        self.security.owner(&owner)?;
        let files = self.files.clone();
        let root = router.execution.state_directory.clone();
        let host = self.security.host();
        router.execution.blocking.run_owned(deadline,move || {
            if owner.deadline<=std::time::Instant::now() {return Err(SeError::invalid("remote listener policy","current native human admission"));}
            let prior=read(&*files,&root)?;
            if prior.as_ref().is_some_and(|(policy,_)|policy.owner!=owner.owner || policy.host!=host) {return Err(SeError::invalid("remote listener policy","the original registered Owner and pinned host identity; restore them before changing exposure"));}
            let policy=Policy {schema:1,owner:owner.owner,host,address};
            let bytes=serde_json::to_vec(&policy).map_err(|_|SeError::invalid("remote listener policy","bounded public configuration"))?;
            files.replace_owned(&root.join("remote-listener.json"),prior.map(|(_,hash)|hash),&bytes).map_err(|error|store_error(&error))?;
            let actual=read(&*files,&root)?.ok_or_else(||SeError::invalid("remote listener policy","the published protected policy"))?.0;
            if actual.owner!=policy.owner || actual.host!=host || actual.address!=address {return Err(SeError::invalid("remote listener policy","the exact published listener state"));}
            Ok(())
        }).await
    }
    pub(super) async fn disable(
        &self,
        router: &crate::HostedRouter,
        owner: auth::VerifiedLocalOwner,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<serde_json::Value> {
        let _configure = self.configure.lock().await;
        self.security.owner(&owner)?;
        self.persist(router, owner, None, deadline).await?;
        self.stop_listener().await?;
        Ok(disabled())
    }
}
pub(super) fn disabled() -> serde_json::Value {
    serde_json::json!({"state":"disabled","connections_closed":true})
}
impl crate::HostedRuntime {
    /// Finish protected invalidation before publishing local runtime readiness.
    /// A disabled/absent policy performs no key read, ring allocation or task start.
    pub async fn prepare_remote_listener(
        &self,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<Option<SocketAddr>> {
        let context = self.execution.clone();
        let owner = self.owner.clone();
        let prepared = self
            .execution
            .blocking
            .run_owned(deadline, move || {
                let root = &context.state_directory;
                let files = open_host_files(root)?;
                let Some((policy, _)) = read(&files, root)? else {
                    return Ok(None);
                };
                if policy.owner != owner {
                    return Err(SeError::invalid(
                        "remote listener policy",
                        "the actual registered native host Owner",
                    ));
                }
                let Some(address) = policy.address else {
                    return Ok(None);
                };
                let (loaded, host_id) = match context.mail_waits.remote_control() {
                    Some(control) => (None, control.security.host()),
                    None => {
                        let control = Control::load(&context, owner, None)?;
                        let host_id = control.security.host();
                        (Some(control), host_id)
                    }
                };
                if host_id != policy.host {
                    return Err(SeError::invalid(
                        "remote listener policy",
                        "the saved persistent host pin; keys cannot be silently replaced",
                    ));
                }
                Ok(Some((loaded, address)))
            })
            .await?;
        let Some((control, address)) = prepared else {
            return Ok(None);
        };
        if let Some(mut control) = control {
            control.finish_startup(&self.execution, deadline).await?;
            self.execution
                .mail_waits
                .install_remote_control(Arc::new(control))?;
        }
        Ok(Some(address))
    }
    /// Start only after local native custody activation and pre-listen protection.
    pub async fn restore_remote_listener(
        &self,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<()> {
        let Some(address) = self.prepare_remote_listener(deadline).await? else {
            return Ok(());
        };
        let router = self.router()?;
        let installed = self.execution.mail_waits.remote_control().ok_or_else(|| {
            SeError::invalid("remote listener policy", "the installed native control")
        })?;
        installed.start(&router, address, deadline).await?;
        Ok(())
    }
}
