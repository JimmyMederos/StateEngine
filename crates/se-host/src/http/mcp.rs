//! The loopback HTTP backend for the shared MCP consumer in `crate::mcp`: the
//! bearer from the provider's protected per-launch config, rechecked by this
//! host on every call and executed through the shared router.
use crate::{HostedRouter, McpBackend, client::lease::Deadline};
use se_core::{ops::client::CallBudget, project_row::ProjectRow};
use se_types::{Result, Secret};
use std::{sync::Arc, time::Duration};

pub(crate) struct HttpBackend<'a> {
    pub router: &'a HostedRouter,
    pub deadline: &'a Deadline,
    /// The Authorization header was present but not a readable bearer.
    pub malformed: bool,
    pub session_proof: Option<Arc<Secret>>,
    pub malformed_proof: bool,
}
impl HttpBackend<'_> {
    /// This host's Atlas, unless the bearer belongs to the coordination home,
    /// which never has a repository index.
    async fn scoped_atlas(&self, capability: Arc<Secret>) -> Result<bool> {
        if !self.router.execution.atlas.is_available() {
            return Ok(false);
        }
        let context = self.router.context.clone();
        let bound = self
            .router
            .execution
            .blocking
            .run_owned(self.deadline, move || {
                context.mcp_bound_project(&capability)
            })
            .await?;
        Ok(!matches!(
            bound,
            Some((_, ProjectRow::CoordinationHome { .. }))
        ))
    }
    async fn active_principal(
        &mut self,
        capability: Arc<Secret>,
    ) -> Result<crate::mcp::McpPrincipal> {
        if self.session_proof.is_none() && !self.malformed_proof {
            return self.router.mcp_principal(capability, self.deadline).await;
        }
        // The verified first-use handshake lets launch finish preparing. A
        // provider's first tool request can arrive before activation commits;
        // hold that request within its original budget, without executing it.
        let mut commits = self.router.execution.mail_waits.commits.subscribe();
        loop {
            commits.borrow_and_update();
            self.router.check_open()?;
            self.check_session(Arc::clone(&capability)).await?;
            let result = self
                .router
                .mcp_principal(Arc::clone(&capability), self.deadline)
                .await;
            if !matches!(&result, Err(e) if matches!(e.body.detail(), se_types::Detail::SessionNotActive(_)))
            {
                return result;
            }
            // Close each read before waiting. The next pass verifies both proofs again.
            if let Ok(changed) =
                tokio::time::timeout(self.deadline.remaining()?, commits.changed()).await
            {
                changed.map_err(|e| {
                    se_core::scope::unreadable("activation commits", &e.to_string())
                })?;
            }
            self.deadline.remaining()?;
        }
    }
}
impl McpBackend for HttpBackend<'_> {
    async fn witness_initialization(&mut self, supplied: Option<Arc<Secret>>) -> Result<()> {
        if self.session_proof.is_none() && !self.malformed_proof {
            return Ok(());
        }
        let capability = self.capability(None, supplied)?.ok_or_else(|| {
            se_types::SeError::invalid(
                "session first-use proof",
                "both the HTTP bearer and session proof from the same launch",
            )
        })?;
        // The existing pair verifier records both actual request witnesses only
        // after checking their scope, purposes, generation and activation state.
        // It admits no tool operation and does not activate either credential.
        self.check_session(capability).await
    }
    /// HTTP's capability is only its bearer; a malformed header never falls
    /// back to anonymous for a tool method or an explicit initialization pair.
    fn capability(
        &mut self,
        _metadata: Option<&serde_json::Value>,
        supplied: Option<Arc<Secret>>,
    ) -> Result<Option<Arc<Secret>>> {
        if self.malformed {
            return Err(se_types::SeError::invalid(
                "Authorization",
                "a well-formed `Bearer <session capability>` header",
            ));
        }
        Ok(supplied)
    }
    async fn check_session(&mut self, capability: Arc<Secret>) -> Result<()> {
        if self.malformed_proof {
            return Err(se_types::SeError::invalid(
                "session first-use proof",
                "one well-formed separately issued session capability",
            ));
        }
        if let Some(pin) = &self.session_proof {
            return self
                .router
                .codex_discovery(capability, Arc::clone(pin), self.deadline)
                .await;
        }
        self.router.check_session(capability, self.deadline).await
    }
    async fn call(
        &mut self,
        capability: Arc<Secret>,
        operation: se_core::ops::AnyOp,
    ) -> Result<serde_json::Value> {
        if self.session_proof.is_some() || self.malformed_proof {
            self.active_principal(Arc::clone(&capability)).await?;
        }
        use crate::client::lease;
        let deadline = match operation.call_budget() {
            CallBudget::MailWait(seconds) => crate::runtime::serve::long_poll_options(
                Duration::from_secs(seconds.saturating_add(10)),
            )?,
            CallBudget::Launch => Deadline::new(lease::LAUNCH_TIMEOUT, self.deadline.cancelled())?,
            CallBudget::Ordinary | CallBudget::Watch | CallBudget::Erasure => self.deadline.clone(),
        };
        self.router
            .mcp_call(capability, operation, &deadline)
            .await
            .map(|output| output.value)
    }
    async fn atlas_available(&mut self, capability: Arc<Secret>) -> Result<bool> {
        self.check_session(Arc::clone(&capability)).await?;
        self.scoped_atlas(capability).await
    }
    async fn initialize_atlas(&mut self, capability: Option<Arc<Secret>>) -> bool {
        match capability {
            // Guidance only: an unreadable scope omits Atlas rather than
            // advertising tools the seat may not have.
            Some(capability) => self.scoped_atlas(capability).await.unwrap_or(false),
            None => self.router.execution.atlas.is_available(),
        }
    }
    async fn initialize_agent_role(
        &mut self,
        capability: Option<Arc<Secret>>,
    ) -> Result<Option<String>> {
        let Some(capability) = capability else {
            return Ok(None);
        };
        let context = self.router.context.clone();
        let read = move || context.mcp_agent_role(&capability);
        self.router
            .execution
            .blocking
            .run_owned(self.deadline, read)
            .await
    }
    async fn initialize_project_instructions(
        &mut self,
        capability: Option<Arc<Secret>>,
    ) -> Result<Option<String>> {
        let Some(capability) = capability else {
            return Ok(None);
        };
        let context = self.router.context.clone();
        let read = move || context.mcp_project_instructions(&capability);
        self.router
            .execution
            .blocking
            .run_owned(self.deadline, read)
            .await
    }
    async fn bound_principal(
        &mut self,
        capability: Arc<Secret>,
    ) -> Result<crate::mcp::McpPrincipal> {
        self.active_principal(capability).await
    }
    fn response_limit(&self) -> usize {
        self.router.response_limit().get() as usize
    }
}
