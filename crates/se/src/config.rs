//! The one user configuration file. Domain keys and policy belong to se-core;
//! this adapter supplies only file loading, origins and parse diagnostics.
use se_types::{Detail, Result, SeError, details};
use serde::de::DeserializeOwned;
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

/// Platform rendezvous inputs are captured before launching the host with its
/// minimal environment. Libraries receive these explicitly, never via env.
#[cfg(unix)]
pub(crate) fn unix_socket_paths() -> Result<se_proc::native_ipc::UnixSocketPaths> {
    fn path(name: &str) -> Result<Option<PathBuf>> {
        std::env::var_os(name)
            .map(|value| {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err(SeError::invalid(name, "an absolute platform directory"));
                }
                Ok(path)
            })
            .transpose()
    }
    Ok(se_proc::native_ipc::UnixSocketPaths {
        runtime_directory: if cfg!(target_os = "linux") {
            path("XDG_RUNTIME_DIR")?
        } else {
            None
        },
        temporary_directory: if cfg!(target_os = "macos") {
            path("TMPDIR")?
        } else {
            None
        },
    })
}

#[derive(Debug)]
pub enum Origin {
    BuiltIn,
    File(PathBuf),
}
impl Origin {
    /// Human/JSON label for where the bound configuration came from.
    pub fn label(&self) -> String {
        match self {
            Origin::BuiltIn => "built-in defaults".to_owned(),
            Origin::File(path) => format!("config.toml {}", path.display()),
        }
    }
}

#[derive(Debug)]
pub struct Loaded<T> {
    pub value: T,
    pub origin: Origin,
}

/// The core-owned config type must deny unknown fields at every table and
/// validate policy after decoding. An absent default file means defaults; an
/// explicit SE_CONFIG that cannot be opened retains its actual failure.
pub fn load<T: DeserializeOwned + Default>(path: &Path, explicit: bool) -> Result<Loaded<T>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound && !explicit => {
            // A dangling symlink is unreadable configuration, not absence.
            match std::fs::symlink_metadata(path) {
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Ok(Loaded {
                        value: T::default(),
                        origin: Origin::BuiltIn,
                    });
                }
                Ok(_) => {}
                Err(error) => return Err(unreadable(path, error)),
            }
            return Err(unreadable(path, error));
        }
        Err(error) => return Err(unreadable(path, error)),
    };
    let value = toml::from_str(&text).map_err(|error| parse_error(path, &text, error))?;
    Ok(Loaded {
        value,
        origin: Origin::File(path.to_path_buf()),
    })
}

fn parse_error(path: &Path, text: &str, error: toml::de::Error) -> SeError {
    let offset = error.span().map(|span| span.start);
    let path_display = path.display().to_string();
    se_config::parse_diagnostic::format_config_parse_error(
        &path_display,
        text,
        offset,
        error.message(),
    )
    .with_cause(error)
}

fn unreadable(path: &Path, error: std::io::Error) -> SeError {
    SeError::new(Detail::SourceUnreadable(details::SourceUnreadable {
        subject: format!("configuration file {}", path.display()),
        reason: error.to_string(),
        next_step: "Restore read access or select an existing user file with SE_CONFIG".into(),
    }))
    .with_committed(se_types::ErrorCommitted::No)
    .with_cause(error)
}
