//! Cross-platform state-home path-length checks for Windows `AF_UNIX` socket budgets.
use se_types::{Detail, Result, SeError, details};
use std::path::Path;

/// Maximum byte length of a Windows `AF_UNIX` socket path (`sun_path` is 108
/// bytes including its NUL terminator).
pub const WINDOWS_AF_UNIX_PATH_MAX: usize = 107;

/// Longest derived socket suffix StateEngine creates inside a Windows state
/// home: `\cs\<16-hex>\s` (shared Codex control socket) and `\cx\<16-hex>\s`
/// (per-launch Codex forwarder fallback socket), both 22 bytes including the
/// leading separator.
pub const WINDOWS_SOCKET_SUFFIX_BYTES: usize = 1 + 2 + 1 + 16 + 1 + 1;

/// Maximum byte length of a Windows state-home path (excluding trailing
/// separators) that leaves room for all derived `AF_UNIX` socket paths.
pub const WINDOWS_HOME_PATH_MAX: usize = WINDOWS_AF_UNIX_PATH_MAX - WINDOWS_SOCKET_SUFFIX_BYTES;

/// Byte length of the longest derived `AF_UNIX` socket path StateEngine will
/// create inside `home` on Windows, matching Windows `Path::join` separator
/// semantics on every host OS.
pub fn windows_longest_socket_path_len(home: &Path) -> usize {
    let bytes = home.as_os_str().as_encoded_bytes();
    let trimmed = bytes
        .iter()
        .rposition(|&b| b != b'\\' && b != b'/')
        .map_or(bytes.len(), |last| last + 1);
    trimmed + WINDOWS_SOCKET_SUFFIX_BYTES
}

/// Verify that a new Windows state home leaves room for every derived
/// `AF_UNIX` socket path created beneath it. Refuses early at initialization
/// rather than letting Codex launches fail later with a `sun_path` overflow.
pub fn check_windows_home_path_length(home: &Path) -> Result<()> {
    let derived_len = windows_longest_socket_path_len(home);
    if derived_len > WINDOWS_AF_UNIX_PATH_MAX {
        let current_len = derived_len.saturating_sub(WINDOWS_SOCKET_SUFFIX_BYTES);
        return Err(SeError::new(Detail::ConfigurationInvalid(
            details::ConfigurationInvalid {
                subject: "state home path".into(),
                reason: format!(
                    "Windows state home `{}` is {current_len} bytes (derived local socket path would be {derived_len} bytes, exceeding the {WINDOWS_AF_UNIX_PATH_MAX}-byte Windows AF_UNIX limit; maximum supported state home length is {WINDOWS_HOME_PATH_MAX} bytes)",
                    home.display(),
                ),
                next_step: format!(
                    "Choose a shorter `--home` / `SE_HOME` path (at most {WINDOWS_HOME_PATH_MAX} bytes, for example `C:\\se`)."
                ),
            },
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_types::{Code, ErrorCommitted, RenderCx};

    fn win_path_of_len(len: usize) -> std::path::PathBuf {
        let prefix = r"C:\";
        assert!(len >= prefix.len());
        let fill = "a".repeat(len - prefix.len());
        std::path::PathBuf::from(format!("{prefix}{fill}"))
    }

    #[test]
    fn accepts_short_and_exact_boundary_windows_home_paths() {
        assert_eq!(WINDOWS_HOME_PATH_MAX, 85);
        assert!(check_windows_home_path_length(Path::new(r"C:\se")).is_ok());
        assert!(check_windows_home_path_length(Path::new(r"C:\Users\alice\.stateengine")).is_ok());

        let exact = win_path_of_len(WINDOWS_HOME_PATH_MAX);
        assert_eq!(
            windows_longest_socket_path_len(&exact),
            WINDOWS_AF_UNIX_PATH_MAX
        );
        assert!(check_windows_home_path_length(&exact).is_ok());

        // A trailing separator does not double-count against Path::join.
        let with_trailing = std::path::PathBuf::from(format!("{}\\", exact.display()));
        assert_eq!(
            windows_longest_socket_path_len(&with_trailing),
            WINDOWS_AF_UNIX_PATH_MAX
        );
        assert!(check_windows_home_path_length(&with_trailing).is_ok());
    }

    #[test]
    fn refuses_one_byte_over_limit_and_long_windows_paths()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let over_by_one = win_path_of_len(WINDOWS_HOME_PATH_MAX + 1);
        assert_eq!(
            windows_longest_socket_path_len(&over_by_one),
            WINDOWS_AF_UNIX_PATH_MAX + 1
        );
        let err = check_windows_home_path_length(&over_by_one)
            .err()
            .ok_or("expected boundary+1 path to be refused")?;
        assert_eq!(err.code(), Code::ConfigurationInvalid);
        assert_eq!(err.committed(), ErrorCommitted::No);
        let msg = err.body.message();
        assert!(msg.contains("86 bytes"), "{msg}");
        assert!(msg.contains("85 bytes"), "{msg}");
        assert!(msg.contains("107-byte"), "{msg}");
        let remedy = err.body.remedy(&RenderCx::default())?;
        assert!(
            remedy
                .text
                .contains("Choose a shorter `--home` / `SE_HOME` path"),
            "{}",
            remedy.text
        );

        let long_path = win_path_of_len(140);
        let long_err = check_windows_home_path_length(&long_path)
            .err()
            .ok_or("expected 140-char Windows path to be refused")?;
        assert_eq!(long_err.code(), Code::ConfigurationInvalid);
        assert!(long_err.body.message().contains("140 bytes"));
        Ok(())
    }
}
