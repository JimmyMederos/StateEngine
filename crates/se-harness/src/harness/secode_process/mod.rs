//! External SE Code service control. Native lifecycle effects remain with the
//! launch coordinator; these readers never start a service or replay input.
//! Image and bundle qualification live in the `se-secode-image` crate (`secode_image`).
mod contract;
mod control;
#[path = "../../rebind/control_proof.rs"]
mod control_proof;
#[path = "../../rebind/control.rs"]
mod control_rebind;
mod managed;
mod stream;
pub use crate::harness::secode_image::Images;
pub mod probe;
pub mod sandbox;
pub use contract::{
    Acceptance, AcceptedInput, NoticeBinding, NoticeStatus, ServiceIdentity, notice_text,
};
pub use contract::{CanonicalMessage, CaptureRow};
pub use contract::{CapabilityRepair, RepairPlan, registration_fields};
pub use control::Control;
pub use control::service_registration;
pub use managed::{Binding, ImagePair, Managed, SecodeHarness};
pub use managed::{LiveBinding, QualifiedControl};
pub use managed::{input as initial_input, session as vendor_session};

pub fn service_key(project: &se_types::ProjectId, agent: &se_types::AgentId) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in [project.as_str(), agent.as_str()] {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part.as_bytes());
    }
    se_types::hex_lower(&hash.finalize())
}
pub fn private_profile(
    home: &std::path::Path,
    project: &se_types::ProjectId,
    agent: &se_types::AgentId,
) -> std::path::PathBuf {
    home.join("secode-profiles")
        .join(service_key(project, agent))
        .join("profile")
}

/// The provider's supported login variables survive both runtime detachment
/// and its second child filter. Claude cloud credentials and launcher identity
/// are never inherited.
pub fn provider_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let mut entries = crate::harness::claude::shared_base_environment();
    for name in [
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
    ] {
        if let Some(value) = std::env::var_os(name) {
            entries.push((name.into(), value));
        }
    }
    entries
}

fn unreadable(subject: &str, reason: impl std::fmt::Display) -> se_types::SeError {
    se_core::scope::unreadable(subject, &reason.to_string())
}

pub use crate::harness::secode_image::incompatible;
