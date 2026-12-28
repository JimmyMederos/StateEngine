//! Protected rendezvous publication under the retained exclusive lease. The
//! endpoint is a routing hint; its absence never grants direct-store authority.
use super::*;
use crate::{EndpointRecord, IpcEndpoint, IpcListener};
mod publication;
use publication::EndpointPublication;
pub use publication::RetainedEndpoint;
use se_types::{Result, SeError};
use std::sync::Arc;

/// Shared by listener preparation and a CLI that cannot authenticate a
/// protected endpoint. This diagnostic neither connects nor retires any address;
/// manual recovery remains conditional on stopping the host and holding its lease.
pub fn endpoint_recovery_error(directory: &std::path::Path, reason: &str) -> SeError {
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: directory.join("endpoint.json").display().to_string(),
            reason: reason.into(),
            next_step: format!(
                "Stop any runtime using this data home ({}). Acquire and hold an exclusive lock on {} while you move only {} aside; then release the lock and retry se up for this same home. Preserve the store, credentials and machine identity; do not remove or connect to the mismatched address.",
                directory.display(),
                directory.join("runtime.lock").display(),
                directory.join("endpoint.json").display()
            ),
            stop_conflict: None,
        },
    ))
}

pub struct HostedListener {
    pub(crate) listener: IpcListener,
    pub(crate) publication: EndpointPublication,
}
impl HostedListener {
    pub async fn accept(
        &mut self,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<crate::AcceptedIpcStream> {
        self.listener.accept(cancelled).await
    }

    /// Close the listener without retiring endpoint.json by its lost name.
    /// A Unix socket inside that home has also lost its name. External runtime
    /// sockets still require their ordinary identity-checked removal.
    pub(super) async fn close_displaced(
        self,
        blocking: &BlockingPool,
        home: &std::path::Path,
    ) -> Result<()> {
        #[cfg(unix)]
        if let IpcEndpoint::UnixSocket(path) = &self.endpoint().address
            && path.to_local()?.starts_with(home)
        {
            drop(self);
            return Ok(());
        }
        #[cfg(windows)]
        let _home = home;
        self.listener
            .close_joined(blocking, &super::shutdown::cleanup_deadline()?)
            .await
    }

    pub(crate) async fn finish_transport(
        self,
        blocking: &BlockingPool,
    ) -> (Result<()>, Result<()>) {
        let Self {
            listener,
            publication,
        } = self;
        #[cfg(windows)]
        let started = std::time::Instant::now();
        let closed = match super::shutdown::cleanup_deadline() {
            Ok(bound) => listener.close_joined(blocking, &bound).await,
            Err(error) => Err(error),
        };
        #[cfg(windows)]
        super::shutdown::trace("transport-close-return", started, closed.is_ok());
        // Admission is fenced and tasks joined. Even failed native close must
        // attempt compare-and-remove; its error retains any pending reservation.
        let retired = match super::shutdown::cleanup_deadline() {
            Ok(bound) => {
                RetainedEndpoint { publication }
                    .retire(blocking, &bound)
                    .await
            }
            Err(error) => Err(error),
        };
        #[cfg(windows)]
        super::shutdown::trace("endpoint-retirement-return", started, retired.is_ok());
        (closed, retired)
    }
    pub fn endpoint(&self) -> &EndpointRecord {
        &self.publication.record
    }
    pub fn endpoint_recovery(&self) -> Option<&se_core::ops::EndpointRecovery> {
        self.publication.recovery.as_ref()
    }
    /// The supervisor first joins its connections. Native listener closure
    /// returns a retained endpoint for the separate owned-file retirement port.
    pub async fn close_transport(
        self,
        blocking: &BlockingPool,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<RetainedEndpoint> {
        self.listener
            .close_joined(blocking, deadline)
            .await
            .map_err(|error| {
                se_core::scope::unreadable("IPC transport pending release", &error.to_string())
                    .with_cause(error)
            })?;
        blocking
            .run_owned(deadline, move || {
                self.publication.verify()?;
                Ok(RetainedEndpoint {
                    publication: self.publication,
                })
            })
            .await
    }
}
impl HostedRuntime {
    pub async fn listen(
        &mut self,
        runtime: tokio::runtime::Handle,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<HostedListener> {
        let listener = self.publish_listener(runtime, deadline).await?;
        self.activate_listener();
        Ok(listener)
    }
    /// Detached process entry publishes while admission remains fenced. The
    /// native inherited channel must commit this exact owner before a router
    /// exists. The finite native wait is joined on the supplied blocking pool.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub async fn listen_bootstrap(
        &mut self,
        runtime: tokio::runtime::Handle,
        mut bootstrap: se_proc::RuntimeBootstrap,
        instance: se_proc::HostInstanceId,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<HostedListener> {
        let prepared = async {
            let identity = bootstrap.identity();
            if identity.machine != self.epoch.owner.fields().machine
                || identity.pid.0 != self.epoch.owner.fields().pid.get()
                || identity.image != self.epoch.owner.fields().executable.to_local()?
            {
                return Err(SeError::invalid(
                    "host bootstrap",
                    "the exact native owner of this lease",
                ));
            }
            let listener = self.publish_listener(runtime, deadline).await?;
            self.lifecycle.advance(super::drain::Lifecycle::Activating);
            Ok(listener)
        }
        .await;
        let listener = match prepared {
            Ok(value) => value,
            Err(error) => {
                bootstrap
                    .report_startup_failure("host listener preparation", &error.to_string())
                    .map_err(|failure| {
                        se_core::scope::unreadable(
                            "native startup diagnostic",
                            &format!("{failure:?}"),
                        )
                    })?;
                return Err(error);
            }
        };
        #[cfg(windows)]
        let mut listener = listener;
        // Keep the uncommitted guard outside a closure until admission succeeds;
        // dropping a rejected closure would exit before publication cleanup.
        let admission = self.execution.blocking.admit_owned(deadline).await;
        let (mut bootstrap, committed) = match admission {
            Ok(permit) => {
                let commit = self.execution.blocking.run_admitted_owned(permit, move || {
                    let committed = bootstrap.await_commit_retained(instance).map_err(|error| {
                        se_core::scope::unreadable("native runtime commit", &format!("{error:?}"))
                    });
                    Ok((bootstrap, committed))
                });
                #[cfg(not(windows))]
                let outcome = commit.await?;
                #[cfg(windows)]
                let outcome = {
                    tokio::pin!(commit);
                    tokio::select! {
                        biased;
                        result = &mut commit => result?,
                        spare = listener.listener.retain_startup_clients(deadline) => {
                            // Join the original native wait before touching its
                            // retained guard or closing any published listener.
                            let (bootstrap, committed) = commit.await?;
                            let committed = match spare {
                                Ok(()) => committed,
                                Err(error) => Err(match committed {
                                    Ok(_) => error,
                                    Err(commit_error) => error.with_cause(commit_error),
                                }),
                            };
                            (bootstrap, committed)
                        }
                    }
                };
                outcome
            }
            Err(error) => (bootstrap, Err(error)),
        };
        if let Err(error) = committed {
            let (closed, retired) = listener.finish_transport(&self.execution.blocking).await;
            let pending: Vec<_> = closed.err().into_iter().chain(retired.err()).collect();
            let message = format!(
                "{error}; listener cleanup pending: {}",
                pending
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            );
            let diagnostic = bootstrap.report_startup_failure("host commit cleanup", &message);
            let error = se_core::scope::unreadable("failed host bootstrap cleanup", &message)
                .with_cause(BootstrapCleanup {
                    error,
                    _pending: pending,
                });
            // The uncommitted guard remains here through both cleanup attempts;
            // its ordinary fail-closed Drop may now end the child safely.
            return Err(match diagnostic {
                Ok(()) => error,
                Err(failure) => se_core::scope::unreadable(
                    "native startup diagnostic",
                    &format!("{failure:?}; {error}"),
                )
                .with_cause(error),
            });
        }
        drop(bootstrap);
        self.activate_listener();
        Ok(listener)
    }
    fn activate_listener(&mut self) {
        self.lifecycle.advance(super::drain::Lifecycle::Ready);
        self.fenced
            .store(false, std::sync::atomic::Ordering::Release);
        self.capture_fenced
            .store(false, std::sync::atomic::Ordering::Release);
    }
    async fn publish_listener(
        &mut self,
        runtime: tokio::runtime::Handle,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<HostedListener> {
        if self.phase() != crate::HostPhase::Prepared {
            return Err(SeError::invalid(
                "host listener",
                "one prepared runtime before publication",
            ));
        }
        // Bind the loopback MCP port before anything is published (if the
        // startup path has not already), so a busy configured port fails
        // startup itself instead of a host that reported ready and then exited.
        self.bind_loopback()?;
        // Readiness only after reconciliation: recorded custody that no
        // coordinator took for reconciliation still refuses publication.
        if !self.retained_custody.is_empty() {
            return Err(se_core::scope::unreadable(
                "cold host activation",
                "recorded unresolved native custody requires the coordinator's reconciliation before readiness",
            ));
        }
        let bind = ListenerBind {
            directory: self.state_directory.clone(),
            lease: Arc::clone(&self.lease),
            epoch: self.epoch.clone(),
            generation: self.generation(),
            kind: self.kind,
            listener_port: self.http_port.get().copied(),
            image_sha256: self.image_sha256,
            slots: self.execution.blocking.foreground_admission(),
            limits: self.limits.clone(),
            deadline: deadline.clone(),
            #[cfg(unix)]
            socket_paths: self.socket_paths.clone(),
        };
        let listener = self
            .execution
            .blocking
            .run_owned(deadline, move || bind.run(runtime))
            .await?;
        Ok(listener)
    }
}
/// The blocking bind and protected publication, captured under the retained lease.
struct ListenerBind {
    directory: std::path::PathBuf,
    lease: Arc<HostLease>,
    epoch: se_types::HostEpoch,
    generation: se_types::Generation,
    kind: crate::HostKind,
    listener_port: Option<u16>,
    image_sha256: se_types::Sha256,
    slots: Arc<tokio::sync::Semaphore>,
    limits: crate::HostLimits,
    deadline: crate::client::lease::Deadline,
    #[cfg(unix)]
    socket_paths: se_proc::native_ipc::UnixSocketPaths,
}
impl ListenerBind {
    fn run(self, runtime: tokio::runtime::Handle) -> Result<HostedListener> {
        #[cfg(unix)]
        let address = IpcEndpoint::UnixSocket(se_types::NativePath::from_local(
            self.socket_paths
                .prepare(&self.directory, &self.deadline.native_bound())
                .map_err(crate::client::lease::native_error)?,
        )?);
        #[cfg(windows)]
        let address = address()?;
        let record = EndpointRecord {
            schema: 1,
            address,
            epoch: self.epoch,
            generation: self.generation,
            kind: self.kind,
            listener_port: self.listener_port,
            api: se_types::API_VERSION,
            package_version: env!("CARGO_PKG_VERSION").into(),
            image_sha256: self.image_sha256,
        };
        let recovery = EndpointPublication::retire_stale(
            &self.lease,
            &self.directory,
            &record.address,
            &self.deadline,
        )?;
        se_proc::native_ipc::publish_image_cache(
            &self.directory,
            self.image_sha256,
            &self.deadline.native_bound(),
        )
        .map_err(crate::client::lease::native_error)?;
        let listener =
            IpcListener::bind_with_limits(record.clone(), runtime, self.slots, &self.limits)
                .map_err(|error| {
                    super::recovery::after_retention(&self.directory, recovery.as_ref(), error)
                })?;
        let retained = recovery.clone();
        let publication = match EndpointPublication::publish(
            self.lease,
            self.directory.clone(),
            record,
            recovery,
        ) {
            Ok(publication) => publication,
            Err(error) => {
                let error = match listener.close() {
                    Ok(crate::IpcClose::Closed) => error,
                    Ok(crate::IpcClose::PendingRelease { error: close }) | Err(close) => {
                        se_core::scope::unreadable(
                            "listener publication cleanup",
                            &format!("publication failed: {error}; listener close failed: {close}"),
                        )
                        .with_cause(error.with_cause(close))
                    }
                };
                return Err(super::recovery::after_retention(
                    &self.directory,
                    retained.as_ref(),
                    error,
                ));
            }
        };
        Ok(HostedListener {
            listener,
            publication,
        })
    }
}
/// Default address for an embedding without explicit Unix platform roots.
/// A CLI with resolved Unix inputs uses UnixSocketPaths::expected_path instead;
/// both comparisons precede any connection to a busy home's endpoint record.
#[cfg(unix)]
pub fn runtime_endpoint_address(directory: &std::path::Path) -> Result<IpcEndpoint> {
    Ok(IpcEndpoint::UnixSocket(se_types::NativePath::from_local(
        se_proc::native_ipc::UnixSocketPaths::default()
            .expected_path(directory)
            .map_err(crate::client::lease::native_error)?,
    )?))
}
#[cfg(windows)]
fn address() -> Result<IpcEndpoint> {
    // Allocate only under this home's retained exclusive lease, immediately
    // before first-instance reservation and protected endpoint publication.
    let random = se_proc::random_secret().map_err(|error| {
        se_core::scope::unreadable("runtime pipe name entropy", &error.to_string())
            .with_cause(error)
    })?;
    Ok(IpcEndpoint::WindowsPipe(format!(
        r"\\.\pipe\stateengine-{}",
        se_types::hex_lower(random.expose())
    )))
}

#[derive(Debug)]
struct BootstrapCleanup {
    error: SeError,
    _pending: Vec<SeError>,
}
impl std::fmt::Display for BootstrapCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}
impl std::error::Error for BootstrapCleanup {}

impl HostedRuntime {
    /// Bind the loopback MCP listener on the configured `runtime.listen_port`.
    /// Call after configure and before installing the coordinator, which needs
    /// the port; listener publication binds it if the caller has not.
    pub fn bind_loopback(&mut self) -> Result<u16> {
        if let Some(port) = self.http_port.get() {
            return Ok(*port);
        }
        if self.phase() != crate::HostPhase::Prepared {
            return Err(SeError::invalid(
                "loopback HTTP listener",
                "a prepared runtime before listener publication",
            ));
        }
        let configured = self
            .configuration
            .as_ref()
            .and_then(|file| file.runtime.listen_port);
        let http = crate::HttpListener::bind(configured)?;
        let port = http.port();
        self.http_port.set(port).map_err(|_| {
            SeError::invalid("loopback HTTP listener", "one bind per hosted runtime")
        })?;
        self.http = Some(http);
        Ok(port)
    }
    /// The native custody recorded before this generation, once: the
    /// coordinator reconciles it before the listener publishes readiness.
    pub fn take_retained_custody(&mut self) -> Vec<se_store::OwnerGuardProcess> {
        std::mem::take(&mut self.retained_custody)
    }
}
