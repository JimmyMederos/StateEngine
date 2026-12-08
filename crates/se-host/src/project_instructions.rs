//! The Owner's private per-project instructions, named by
//! `[projects.<project>].instructions_file` in config.toml and delivered with
//! every repository seat's operating prompt. Reads block: async callers run
//! them on the blocking pool.
use se_config::config_policy::ConfigFile;
use se_core::project_row::ProjectRow;
use se_types::{Detail, Result, SeError, details};
use std::{io::Read, path::Path};

/// The largest instructions file a seat receives, in bytes.
pub const MAX_PROJECT_INSTRUCTIONS_BYTES: usize = 64 * 1024;

/// The instructions configured for a repository project, looked up by ID
/// before name; `None` when none are configured or the file is blank.
pub fn configured(
    configuration: &ConfigFile,
    project_id: &str,
    name: Option<&str>,
) -> Result<Option<String>> {
    match configuration.project_instructions_file(project_id, name) {
        Some(file) => read(Path::new(file)),
        None => Ok(None),
    }
}

/// The instructions for an MCP seat's bound project, read only when any
/// project has instructions configured; none outside a repository project,
/// so never for the coordination home.
pub fn for_project(
    configuration: &ConfigFile,
    bound: impl FnOnce() -> Result<Option<(se_types::ProjectId, ProjectRow)>>,
) -> Result<Option<String>> {
    if configuration.projects.is_empty() {
        return Ok(None);
    }
    match bound()? {
        Some((id, ProjectRow::Repository { name, .. })) => {
            configured(configuration, id.as_str(), Some(&name))
        }
        Some((_, ProjectRow::CoordinationHome { .. } | ProjectRow::Removed { .. })) | None => {
            Ok(None)
        }
    }
}

/// A managed launch's instructions, read on the blocking pool before spawn.
/// The coordination home is never a repository project, so a Chief of Staff
/// launch has none.
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub(crate) async fn for_launch(
    pool: &crate::BlockingPool,
    deadline: &crate::client::lease::Deadline,
    configuration: &ConfigFile,
    plan: &se_core::ops::agent_launch::LaunchPlan,
) -> Result<Option<String>> {
    use se_core::ops::agent_launch::LaunchWorkspace;
    let file = match plan.workspace {
        LaunchWorkspace::Repository => configuration
            .project_instructions_file(plan.project.id.as_str(), Some(&plan.project.name)),
        LaunchWorkspace::CoordinationHome => None,
    };
    match file.map(std::path::PathBuf::from) {
        Some(file) => pool.run_owned(deadline, move || read(&file)).await,
        None => Ok(None),
    }
}

/// Read one bounded UTF-8 regular file without waiting on a FIFO or device.
/// A configured file that cannot be used is refused, never silently skipped;
/// a blank one is `None`.
pub fn read(path: &Path) -> Result<Option<String>> {
    let refuse = |reason: String| {
        SeError::new(Detail::ConfigurationInvalid(
            details::ConfigurationInvalid {
                subject: format!("project instructions file {}", path.display()),
                reason,
                next_step: "Point [projects.<project>].instructions_file in config.toml at a readable UTF-8 regular file of at most 64 KiB, or remove the entry.".into(),
            },
        ))
    };
    let bytes = se_proc::file_access::with_readable_regular_file(path, |file| {
        let mut bytes = Vec::new();
        file.take(MAX_PROJECT_INSTRUCTIONS_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    })
    .map_err(|error| {
        refuse(match error.kind() {
            std::io::ErrorKind::NotFound => "does not exist".into(),
            _ => format!("is not a readable regular file: {error}"),
        })
    })?;
    if bytes.len() > MAX_PROJECT_INSTRUCTIONS_BYTES {
        return Err(refuse(format!(
            "is larger than {MAX_PROJECT_INSTRUCTIONS_BYTES} bytes"
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| refuse("is not valid UTF-8".into()))?;
    Ok((!text.trim().is_empty()).then_some(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    fn refusal(path: &Path) -> String {
        match read(path) {
            Ok(text) => panic!("{} was accepted as {text:?}", path.display()),
            Err(error) => {
                assert!(matches!(
                    error.body.detail(),
                    Detail::ConfigurationInvalid(_)
                ));
                format!("{:?}", error.body.detail())
            }
        }
    }

    #[test]
    fn a_bounded_utf8_file_is_read_and_a_blank_one_is_none() -> Check {
        let home = crate::test_directory::private_directory()?;
        let file = home.join("instructions.md");
        std::fs::write(&file, "Run the full gate before review.\n")?;
        assert_eq!(
            read(&file)?.as_deref(),
            Some("Run the full gate before review.\n")
        );
        let limit = "x".repeat(MAX_PROJECT_INSTRUCTIONS_BYTES);
        std::fs::write(&file, &limit)?;
        assert_eq!(read(&file)?, Some(limit));
        std::fs::write(&file, " \n\t\n")?;
        assert_eq!(read(&file)?, None);
        std::fs::write(&file, "")?;
        assert_eq!(read(&file)?, None);
        Ok(())
    }

    #[test]
    fn unusable_files_are_refused_with_their_cause() -> Check {
        let home = crate::test_directory::private_directory()?;
        let missing = home.join("missing.md");
        assert!(refusal(&missing).contains("does not exist"));
        assert!(refusal(&home).contains("regular file"));
        let large = home.join("large.md");
        std::fs::write(&large, "x".repeat(MAX_PROJECT_INSTRUCTIONS_BYTES + 1))?;
        assert!(refusal(&large).contains("larger than"));
        let binary = home.join("binary.md");
        std::fs::write(&binary, [b'o', b'k', 0xff, 0xfe])?;
        assert!(refusal(&binary).contains("UTF-8"));
        Ok(())
    }

    /// A FIFO with no writer would block an ordinary open forever.
    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_waiting_for_a_writer() -> Check {
        let home = crate::test_directory::private_directory()?;
        let fifo = home.join("instructions.fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(made.success());
        assert!(refusal(&fifo).contains("regular file"));
        Ok(())
    }

    #[test]
    fn lookup_reads_the_project_file_and_skips_unconfigured_projects() -> Check {
        let home = crate::test_directory::private_directory()?;
        let file = home.join("by-name.md");
        std::fs::write(&file, "Name-keyed rules.")?;
        let mut configuration = ConfigFile::default();
        configuration.projects.insert(
            "my-project".into(),
            se_config::config_policy::ProjectConfig {
                instructions_file: Some(file.display().to_string()),
            },
        );
        configuration.validate()?;
        let found = configured(&configuration, "prj_fixture", Some("my-project"))?;
        assert_eq!(found.as_deref(), Some("Name-keyed rules."));
        assert_eq!(configured(&configuration, "prj_fixture", None)?, None);
        std::fs::remove_file(&file)?;
        assert!(configured(&configuration, "prj_fixture", Some("my-project")).is_err());
        Ok(())
    }
}
