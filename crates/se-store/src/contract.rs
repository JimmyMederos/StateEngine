//! Store value contracts; database custody and execution live in the rest of the crate.
pub mod assignment;
mod attended_setup;
pub mod chief;
pub mod error;
mod event;
mod identity;
pub mod imports;
pub mod mail;
mod model;
pub mod published_turn;
mod query;
pub mod remote;
mod session_ref;
mod timings;
pub use chief::ChiefRef;
pub use error::{StoreDetail, StoreError, StoreErrorCode, StoreIoStage, StoreResult};
pub use event::*;
pub use model::*;
pub use query::*;
pub use timings::*;

/// Value types re-exported by the store without exposing implementation modules.
pub mod values {
    pub use crate::contract::{
        StoreDetail, StoreError, StoreErrorCode, StoreIoStage, StoreResult, attended_setup::*,
        chief::*, event::*, model::*, query::*, session_ref::*, timings::*,
    };
}
