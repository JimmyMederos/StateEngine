//! Native distribution discovery and fixed image staging commands.
mod distribution;
pub(super) use distribution::{
    FileStamp, Image, PreparedImage, RemotePlatform, describe, reuse_or_describe,
};
pub(super) mod prepare;
pub(super) mod staging;
pub(super) mod transactions;

#[doc(hidden)]
pub mod test_support {
    pub use super::distribution::{
        PreparedImage, RemotePlatform, discover_platform_with, hash_local_image, reuse_or_describe,
    };
    pub use super::transactions::{
        CACHE_PREPARED, CLEANUP_FAILED, VERIFY_FAILED, WINDOWS_COMMAND_MAX_CHARS, accept_windows,
        cached, cached_windows, has_marker, publish, publish_windows, starts_with_marker,
    };
}
