//! Pairing exposes source-address permissions through the protected SSH login.
use super::*;
use crate::remote::owner_input::SourcePermissionChange;

impl Control {
    pub(super) async fn saved_forward(
        &self,
        router: &crate::HostedRouter,
        alias: String,
        subject: &'static str,
        step: &'static str,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<(ssh::ForwardConfig, RemoteGrantId)> {
        let records = self.records.clone();
        router
            .execution
            .blocking
            .run_owned(deadline, move || {
                let r = se_core::scope::require_present(records.read(&alias)?, subject, step)?;
                let c = r
                    .binding
                    .forward
                    .ok_or_else(|| SeError::invalid(subject, "a saved native SSH connection"))?;
                Ok((c, r.binding.paired.grant))
            })
            .await
    }
    pub(super) async fn pairing_permissions(
        &self,
        router: &crate::HostedRouter,
        owner: auth::VerifiedLocalOwner,
        alias: String,
        after: Option<RemoteAgentAddress>,
        change: Option<SourcePermissionChange>,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<serde_json::Value> {
        self.security.owner(&owner)?;
        let (config, _) = self
            .saved_forward(
                router,
                alias,
                "pairing permissions",
                "Connect this destination through remote add first.",
                deadline,
            )
            .await?;
        ssh::permissions(
            &config,
            ssh::PermissionsRequest {
                permissions: config.host,
                after,
                change,
            },
        )
        .await
    }

    pub(super) async fn source_permissions(
        &self,
        router: &crate::HostedRouter,
        owner: auth::VerifiedLocalOwner,
        request: ssh::PermissionsRequest,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<serde_json::Value> {
        self.security.owner(&owner)?;
        if request.permissions != self.security.host() {
            return Err(SeError::invalid(
                "pairing permissions",
                "the original saved destination machine identity",
            ));
        }
        let changed = if let Some(change) = request.change {
            let _configure = self.configure.lock().await;
            let expected = revision(change.expected_revision, "source permission revision")?;
            let result = self
                .security
                .set_source_permission(
                    owner.clone(),
                    session::SetSourcePermission {
                        address: change.address,
                        allowed: change.allowed,
                        expected,
                        key: change.key,
                    },
                )
                .await?;
            Some(
                serde_json::json!({"permission":result.value,"event_id":result.receipt.primary_event,"sockets_pending":result.sockets_pending}),
            )
        } else {
            None
        };
        let security = self.security.clone();
        let (contacts, more) = router
            .execution
            .blocking
            .run_owned(deadline, move || {
                // Each address can contain two 512-byte IDs and appears again
                // in its permission record; keep the entire SSH response below 32 KiB.
                security.list_sources(owner, request.after.as_ref(), 8)
            })
            .await?;
        let next = more
            .then(|| contacts.last().map(|c| c.address.clone()))
            .flatten();
        Ok(serde_json::json!({"sources":contacts,"more":more,"next":next,"changed":changed}))
    }
}
