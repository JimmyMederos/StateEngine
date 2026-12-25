//! Portable settings and named-profile validation without host effects.

mod config_keys;
pub mod config_policy;
pub mod home_path;
mod legacy_harness;
pub mod parse_diagnostic;
pub mod permission_preset;
pub use home_path::{
    WINDOWS_AF_UNIX_PATH_MAX, WINDOWS_HOME_PATH_MAX, check_windows_home_path_length,
    windows_longest_socket_path_len,
};
