//! Native distribution discovery and fixed image staging commands.
mod distribution;
pub use distribution::{FileStamp, PreparedImage, RemotePlatform};
pub(crate) use distribution::{Image, describe, reuse_or_describe};
pub(crate) mod prepare;
pub(crate) mod staging;
pub(crate) mod transactions;

#[doc(hidden)]
pub mod test_support {
    pub use super::distribution::{
        Image, PreparedImage, RemotePlatform, discover_platform_with, hash_local_image,
        reuse_or_describe,
    };
    pub use super::transactions::{
        CACHE_PREPARED, CLEANUP_FAILED, VERIFY_FAILED, WINDOWS_COMMAND_MAX_CHARS, accept_windows,
        cached, cached_windows, has_marker, publish, publish_windows, starts_with_marker,
    };
}
