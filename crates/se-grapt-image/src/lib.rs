//! Qualify the provider's native images and release bundle before launch, and
//! carry the compatible-bundle refusal those decisions share. Process control
//! and provider planning read these pins; neither re-derives a digest.
pub mod bundle;
mod images;
mod install;
pub use images::Images;
#[cfg(test)]
mod image_fixture;
#[cfg(test)]
#[path = "../../test-support/directory.rs"]
mod test_directory;

fn unreadable(subject: &str, reason: impl std::fmt::Display) -> se_types::SeError {
    se_core::scope::unreadable(subject, &reason.to_string())
}

pub fn incompatible(reason: impl Into<String>) -> se_types::SeError {
    se_types::SeError::new(se_types::Detail::ProviderIncompatible(
        se_types::details::ProviderIncompatible {
            subject: "Grapt external-host contract".into(),
            reason: reason.into(),
            next_step: "Install a compatible native Grapt bundle and set providers.grapt.command to its grapt (or legacy secode) executable; retain the original service and input identities while a previous operation is uncertain.".into(),
        },
    ))
}

/// Read a provider-owned file through a native pin, refusing past `limit`.
pub(crate) fn read_bounded(
    subject: &str,
    path: &std::path::Path,
    limit: usize,
) -> se_types::Result<Option<Vec<u8>>> {
    let Some(mut pin) = se_proc::NativeSourcePin::open(path).map_err(|e| unreadable(subject, e))?
    else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    let mut offset = 0;
    loop {
        let chunk = pin
            .read_at(offset, 256 * 1024)
            .map_err(|e| unreadable(subject, e))?;
        if chunk.bytes.len() > limit.saturating_sub(bytes.len()) {
            return Err(incompatible(format!(
                "{} exceeds its {limit}-byte bound",
                path.display()
            )));
        }
        bytes.extend_from_slice(&chunk.bytes);
        offset = chunk.next_offset;
        if chunk.end_of_file {
            break;
        }
    }
    pin.validate_path(path)
        .map_err(|e| unreadable(subject, e))?;
    Ok(Some(bytes))
}

pub(crate) fn is_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
