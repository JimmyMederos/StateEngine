//! Operating-system primitives for native path consumers.
pub mod dir_ops;
pub mod trusted_path;
#[cfg(windows)]
pub mod windows;
