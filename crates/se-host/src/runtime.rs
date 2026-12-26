#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
pub struct LaunchCoordinator {
    pub(crate) _private: (),
}
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub use crate::process::LaunchCoordinator;

#[cfg(all(feature = "listener", target_os = "linux", target_env = "gnu"))]
mod memory;
#[cfg(feature = "listener")]
pub use pool::*;
#[cfg(feature = "listener")]
pub(crate) use se_harness::pool;
#[cfg(feature = "listener")]
mod call;
#[cfg(feature = "listener")]
mod mcp_scope;
#[cfg(feature = "listener")]
pub use call::*;
#[cfg(feature = "listener")]
pub(crate) mod start;
#[cfg(feature = "listener")]
pub use start::*;

#[cfg(feature = "listener")]
mod endpoint;
#[cfg(all(feature = "listener", unix))]
pub use endpoint::runtime_endpoint_address;
#[cfg(feature = "listener")]
pub use endpoint::{HostedListener, RetainedEndpoint, endpoint_recovery_error};
#[cfg(feature = "listener")]
mod recovery;
#[cfg(feature = "listener")]
pub use recovery::{
    DEFAULT_ROUTE_WAIT, EndpointRoute, retain_at as retain_endpoint_at, route_endpoint,
    route_endpoint_within,
};
#[cfg(feature = "listener")]
mod activation;
#[cfg(feature = "listener")]
pub(crate) mod admission;
#[cfg(feature = "listener")]
pub(crate) use admission::AdmissionContext;
#[cfg(feature = "listener")]
mod admission_reads;

#[cfg(feature = "listener")]
mod drain;
#[cfg(feature = "listener")]
pub use drain::StorageDrainReport;
#[cfg(feature = "listener")]
mod adoption;
#[cfg(feature = "listener")]
mod route;
#[cfg(feature = "listener")]
pub use route::{
    AcceptedPeer, AdmittedExchange, AuthorizedStop, HostedConnection, HostedRouter, RoutedCall,
};

#[cfg(feature = "listener")]
pub(crate) mod executor;
#[cfg(feature = "listener")]
mod external_rows;
#[cfg(feature = "listener")]
mod long_read;
#[cfg(feature = "listener")]
mod planning;
#[cfg(feature = "listener")]
pub(crate) mod status;
#[cfg(feature = "listener")]
pub use planning::PreparedCall;
#[cfg(feature = "listener")]
pub(crate) mod client_activity;
#[cfg(feature = "listener")]
mod forget;
#[cfg(all(feature = "listener", feature = "import"))]
mod history_import;
#[cfg(feature = "listener")]
pub(crate) mod mail;
#[cfg(feature = "listener")]
mod mail_follow;
#[cfg(feature = "listener")]
mod project_init;
#[cfg(feature = "listener")]
pub(crate) mod remote;
#[cfg(feature = "listener")]
pub use mail::MailRecipient;
#[cfg(feature = "listener")]
pub(crate) mod store;
#[cfg(feature = "listener")]
pub(crate) mod submit;
#[cfg(feature = "listener")]
mod timings;
#[cfg(feature = "listener")]
pub use executor::execute;

#[cfg(feature = "grapt")]
mod embedded;
#[cfg(feature = "grapt")]
pub use embedded::{EmbeddedFactory, embedded_factory};
#[cfg(feature = "listener")]
pub(crate) mod serve;
#[cfg(feature = "listener")]
pub use serve::{HostServeExit, LocalStop};

#[cfg(feature = "listener")]
mod capture;
#[cfg(feature = "listener")]
pub use capture::{CaptureHandle, CaptureRestoreReport, CaptureUnavailable, TranscriptBindings};

#[cfg(feature = "listener")]
mod failure;
#[cfg(feature = "listener")]
mod live;
#[cfg(feature = "listener")]
mod live_work;
#[cfg(feature = "listener")]
pub use live_work::LiveWork;
#[cfg(feature = "listener")]
pub(crate) mod tasks;
#[cfg(feature = "listener")]
pub(crate) use failure::{PendingWrites, WriteIdentity};
#[cfg(feature = "listener")]
mod shutdown;
#[cfg(feature = "listener")]
pub use shutdown::HostShutdown;

#[cfg(all(test, feature = "listener"))]
mod failure_tests;

#[cfg(all(test, feature = "listener"))]
mod pool_tests;

#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
mod atlas_owner;
#[cfg(all(test, feature = "listener"))]
#[path = "../tests/support/wave2_host_fixture.rs"]
pub(crate) mod test_support;

#[cfg(feature = "listener")]
mod local_client;
