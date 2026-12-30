//! SQLite authority and bounded direct/host writer paths.
#[cfg(all(test, any(target_os = "linux", windows)))]
extern crate self as se_store;
mod api;
mod apply;
mod assignment_batch;
pub mod atlas_resume;
mod authority;
mod backup;
mod backup_allowance;
mod backup_context;
mod captain;
pub mod channel;
mod checkpoint_task;
mod chief;
mod codec;
mod completion;
mod contract;
mod creator;
mod credential;
mod delegation;
mod erasure;
mod event;
pub mod import;
mod inventory;
pub mod mail;
mod migration;
mod migration_plan;
mod model;
mod open;
mod owner_guard;
mod read;
mod read_phase;
mod read_phase_pool;
mod read_slots;
pub mod remote;
mod restore;
mod return_mail;
mod security_receipt;
mod sql;
mod staging;
mod transaction;
mod transcript;
mod writer;
pub use api::*;
pub use apply::DIRECT_MESSAGE_LIMIT;
pub use backup_allowance::{backup_allowance, migration_allowance};
pub use chief::ChiefSnapshot;
pub use contract::assignment;
/// Store error constructors, so test support shares the store's wording.
#[doc(hidden)]
pub use contract::error as contract_error;
pub use contract::published_turn;
pub use contract::values::*;
pub use delegation::{
    DEFAULT_IDLE_TTL_SECONDS, DelegationLineage, MAX_DELEGATION_DEPTH, MAX_IDLE_TTL_SECONDS,
};
pub use event::*;
pub use model::*;
pub use open::{
    IdleHome, MigrationPolicy, SchemaFit, SqliteDirect, SqliteFactory, SqliteHost, SqliteReader,
    StoreSchema, UntouchedStore,
};
pub use read::moved::AGENT_TRANSFER_SCHEMA;
pub use read::{Changes, ChangesQuery, SqliteSnapshot, StoredChange};
pub use read_phase::{ExternalSeatPage, ReadPhase};
pub use read_phase_pool::{ReadConnectionIdentity, ReadPhasePool, ReadReuse};
use sql::{connection, error, identity, sql_value};
pub use transcript::*;
pub use writer::{SqliteClient, SqliteWriter};
