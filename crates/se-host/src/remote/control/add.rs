//! Owner setup verifies one reusable connection before publishing its name.
use super::*;
use se_types::Read;
use sha2::Digest;
pub(super) struct AddRequest {
    pub destination: String,
    pub alias: String,
    pub distribution: se_types::NativePath,
    pub remote_home: Option<String>,
    pub prepared_image: Option<ssh::PreparedImage>,
}
impl Control {
    pub(super) async fn add(
        &self,
        router: &crate::HostedRouter,
        owner: auth::VerifiedLocalOwner,
        request: AddRequest,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<serde_json::Value> {
        let AddRequest {
            destination,
            alias,
            distribution,
            remote_home,
            prepared_image,
        } = request;
        self.security.owner(&owner)?;
        let _configure = self.configure.lock().await;
        let prior = self
            .check_add(router, &destination, &alias, deadline)
            .await?;
        // Explicit setup may renew an expired session through authorized SSH.
        // Ordinary agent calls never create or restore machine authority.
        let (session, command) = ssh::connect(
            &destination,
            self.security.host(),
            distribution.to_local()?,
            remote_home.as_deref(),
            prepared_image.as_ref(),
        )
        .await?;
        if let Some(prior) = &prior
            && prior.binding.paired.host != session.device.host
        {
            return Err(SeError::invalid(
                "saved machine",
                "the original destination identity; the incumbent binding was preserved",
            ));
        }
        let local = match &prior {
            Some(prior) => prior.binding.route,
            None => std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map_err(|_| SeError::invalid("SSH forward", "an available local loopback port"))?,
        };
        let host = session.device.host;
        let binding = bindings::SavedBinding {
            connected: true,
            alias: alias.clone(),
            route: local,
            paired: session.device,
            credential_sha256: CredentialDigest(
                sha2::Sha256::digest(session.secret.expose()).into(),
            ),
            forward: Some(ssh::ForwardConfig {
                destination,
                local,
                remote_port: session.port,
                command,
                host,
            }),
        };
        let (records, save, secret) = (self.records.clone(), binding.clone(), session.secret);
        let key = router
            .execution
            .blocking
            .run_owned(deadline, move || records.keep_credential(&save, &secret))
            .await?;
        let unchanged = prior
            .as_ref()
            .is_some_and(|prior| prior.binding.same_authority(&binding));
        let expected = self
            .fence_prior(router, &owner, prior.as_ref(), unchanged, deadline)
            .await?;
        let forwards = router.execution.mail_waits.forwards();
        let config = binding
            .forward
            .clone()
            .ok_or_else(|| SeError::invalid("SSH forward", "verified configuration"))?;
        forwards.activate(config.clone()).await?;
        if let Err(error) = self
            .verify_and_save(router, owner, &binding, key, expected, deadline)
            .await
        {
            if !unchanged && let Err(close) = forwards.disconnect(config).await {
                return Err(error.with_cause(close));
            }
            return Err(error);
        }
        Ok(
            serde_json::json!({"state":"connected","name":alias,"host":binding.paired.host,"reused":prior.is_some()}),
        )
    }
    /// Fence cached callers before replacing a changed source transport.
    /// Returns the saved record hash the new binding must replace.
    async fn fence_prior(
        &self,
        router: &crate::HostedRouter,
        owner: &auth::VerifiedLocalOwner,
        prior: Option<&bindings::BindingRecord>,
        unchanged: bool,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<Option<[u8; 32]>> {
        let Some(prior) = prior else {
            return Ok(None);
        };
        if unchanged {
            return Ok(Some(prior.sha256));
        }
        let mut disconnected = prior.binding.clone();
        disconnected.connected = false;
        let (records, owner, hash) = (self.records.clone(), owner.clone(), prior.sha256);
        let fenced = router
            .execution
            .blocking
            .run_owned(deadline, move || {
                records.save(&owner, disconnected, Some(hash))
            })
            .await?
            .sha256;
        self.close_source(router, &prior.binding).await?;
        Ok(Some(fenced))
    }
    /// Prove one reusable connection through the forward before saving its name,
    /// then seed the host's broker with the verified live client.
    async fn verify_and_save(
        &self,
        router: &crate::HostedRouter,
        owner: auth::VerifiedLocalOwner,
        binding: &bindings::SavedBinding,
        key: keys::ProtectedCredential,
        expected: Option<[u8; 32]>,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<()> {
        let connector = client::ClientConnector::with_forwards(
            router.execution.blocking.clone(),
            router.execution.mail_waits.forwards(),
        );
        let (signer, published) = self.records.staged_signer(binding.clone(), key);
        let route = RemoteRoute {
            address: binding.route,
            host: binding.paired.host,
            forward: binding.forward.clone(),
        };
        let connected = connector
            .connect(route, binding.paired.clone(), signer)
            .await?;
        let (records, save) = (self.records.clone(), binding.clone());
        if let Err(error) = router
            .execution
            .blocking
            .run_owned(deadline, move || records.save(&owner, save, expected))
            .await
        {
            return Err(match connected.close().await {
                Ok(()) => error,
                Err(close) => error.with_cause(close),
            });
        }
        published.store(true, Ordering::Release);
        // The binding is durably saved as `connected: true`; warm-seeding the
        // broker must never contradict a committed save if an unrelated broker
        // is already installed or closing a redundant client fails.
        let seed = match crate::runtime::remote::setup::install_protected(
            &router.execution,
            self.security.host(),
            self.records.clone(),
            Arc::new(connector),
        ) {
            Ok(broker) => broker.seed_connection(&binding.paired, connected).await,
            Err(install_error) => {
                diagnostic!(
                    "Remote broker install skipped after saving '{}': {}",
                    se_types::terminal::line(&binding.alias),
                    install_error.body
                );
                connected.close().await
            }
        };
        if let Err(cleanup_error) = seed {
            diagnostic!(
                "Post-save remote client seed/close failed for '{}': {}",
                se_types::terminal::line(&binding.alias),
                cleanup_error.body
            );
        }
        Ok(())
    }
    async fn close_source(
        &self,
        router: &crate::HostedRouter,
        binding: &bindings::SavedBinding,
    ) -> Result<()> {
        let waits = &router.execution.mail_waits;
        if let Some(broker) = waits.remote() {
            broker.disconnect(binding.paired.host).await?;
        }
        if let Some(config) = binding.forward.clone() {
            waits.forwards().disconnect(config).await?;
        }
        Ok(())
    }
}

impl Control {
    pub(super) async fn disconnect(
        &self,
        router: &crate::HostedRouter,
        owner: auth::VerifiedLocalOwner,
        alias: String,
        forget: bool,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<serde_json::Value> {
        self.security.owner(&owner)?;
        let _configure = self.configure.lock().await;
        let (records, name) = (self.records.clone(), alias.clone());
        let (binding, hash) = router
            .execution
            .blocking
            .run_owned(deadline, move || {
                let mut r = se_core::scope::require_present(
                    records.read(&name)?,
                    "saved machine",
                    "Use an existing machine name.",
                )?;
                r.binding.connected = false;
                let saved = records.save(&owner, r.binding, Some(r.sha256))?;
                Ok((saved.binding, saved.sha256))
            })
            .await?;
        self.close_source(router, &binding).await?;
        if forget {
            let records = self.records.clone();
            router
                .execution
                .blocking
                .run_owned(deadline, move || records.forget(&binding, hash))
                .await?;
        }
        Ok(
            serde_json::json!({"state":if forget {"forgotten"} else {"disconnected"},"name":alias,"remote_host_stopped":false}),
        )
    }
    pub(super) async fn check_add(
        &self,
        router: &crate::HostedRouter,
        destination: &str,
        alias: &str,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<Option<bindings::BindingRecord>> {
        let (records, name) = (self.records.clone(), alias.to_owned());
        let prior = router
            .execution
            .blocking
            .run_owned(deadline, move || match records.read(&name)? {
                Read::Absent { .. } => Ok(None),
                read => se_core::scope::require_present(
                    read,
                    "saved machine",
                    "Restore readable protected custody; unreadable setup is never replaced.",
                )
                .map(Some),
            })
            .await?;
        if prior.as_ref().is_some_and(|p| {
            p.binding
                .forward
                .as_ref()
                .is_none_or(|f| f.destination != destination)
        }) {
            return Err(SeError::invalid(
                "saved machine",
                "its original SSH destination; explicitly forget the old connection before choosing another",
            ));
        }
        Ok(prior)
    }
}
