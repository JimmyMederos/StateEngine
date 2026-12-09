//! The Owner's private project instructions file: what a seat may receive,
//! and every way a seat that can write its workspace might redirect it.
#[path = "../../test-support/directory.rs"]
mod directory;
use se_config::config_policy::{ConfigFile, ProjectConfig};
use se_host::project_instructions::{
    MAX_PROJECT_INSTRUCTIONS_BYTES, Source, configured_file, read,
};
use se_types::{Detail, ProjectId, Result as SeResult, SeError};
use std::path::{Path, PathBuf};

type Check = Result<(), Box<dyn std::error::Error>>;

fn refusal(path: &Path) -> String {
    refusal_in(path, &[])
}

fn refusal_in(path: &Path, workspace: &[PathBuf]) -> String {
    match read(path, workspace) {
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

/// A configuration whose single entry, keyed `key`, names `file`.
fn keyed(key: &str, file: &Path) -> SeResult<ConfigFile> {
    let mut configuration = ConfigFile::default();
    configuration.projects.insert(
        key.into(),
        ProjectConfig {
            instructions_file: Some(file.display().to_string()),
        },
    );
    configuration.validate()?;
    Ok(configuration)
}

fn project(seed: u8) -> SeResult<ProjectId> {
    ProjectId::from_parts(1_700_000_100_000, [seed; 10])
}

#[test]
fn a_bounded_utf8_file_is_read_and_a_blank_one_is_none() -> Check {
    let home = directory::private_directory()?;
    let file = home.join("instructions.md");
    std::fs::write(&file, "Run the full gate before review.\n")?;
    assert_eq!(
        read(&file, &[])?.as_deref(),
        Some("Run the full gate before review.\n")
    );
    let limit = "x".repeat(MAX_PROJECT_INSTRUCTIONS_BYTES);
    std::fs::write(&file, &limit)?;
    assert_eq!(read(&file, &[])?, Some(limit));
    std::fs::write(&file, " \n\t\n")?;
    assert_eq!(read(&file, &[])?, None);
    std::fs::write(&file, "")?;
    assert_eq!(read(&file, &[])?, None);
    Ok(())
}

#[test]
fn unusable_files_are_refused_with_their_cause() -> Check {
    let home = directory::private_directory()?;
    assert!(refusal(&home.join("missing.md")).contains("does not exist"));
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
    let home = directory::private_directory()?;
    let fifo = home.join("instructions.fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status()?;
    assert!(made.success());
    assert!(refusal(&fifo).contains("regular file"));
    Ok(())
}

/// A name-keyed entry reaches a project only when that project is the sole
/// registered project with the name: a namesake, or a different project
/// holding the name alone, is refused rather than guessed. An ID-keyed entry
/// never lists names at all.
#[test]
fn a_name_entry_applies_only_to_its_sole_bound_namesake() -> Check {
    let home = directory::private_directory()?;
    let file = home.join("rules.md");
    std::fs::write(&file, "Rules.")?;
    let (bound, other) = (project(7)?, project(8)?);
    let by_name = keyed("my-project", &file)?;
    let lookup =
        |named: Vec<ProjectId>| configured_file(&by_name, &bound, "my-project", |_| Ok(named));
    assert_eq!(
        lookup(vec![bound.clone()])?,
        Some(file.to_str().ok_or("path")?)
    );
    for named in [
        vec![bound.clone(), other.clone()],
        vec![other.clone()],
        vec![],
    ] {
        let error = match lookup(named) {
            Ok(file) => return Err(format!("ambiguous name accepted as {file:?}").into()),
            Err(error) => format!("{:?}", error.body.detail()),
        };
        assert!(error.contains(&format!("[projects.{bound}]")), "{error}");
    }
    let by_id = keyed(bound.as_str(), &file)?;
    let unlisted =
        |_: &str| -> SeResult<Vec<ProjectId>> { Err(SeError::invalid("names", "unused")) };
    assert!(configured_file(&by_id, &bound, "my-project", unlisted)?.is_some());
    Ok(())
}

/// Every registered root bounds the workspace, not only the launch folder:
/// a file inside a project's second root is refused.
#[test]
fn a_file_inside_any_project_root_is_refused() -> Check {
    let home = directory::private_directory()?;
    let roots = ["first", "second"].map(|name| home.join(name));
    let mut registered = Vec::new();
    for root in &roots {
        std::fs::create_dir(root)?;
        let path = se_types::NativePath::from_local(root.clone())?;
        registered.push(se_store::Root {
            path,
            canonical_key: Vec::new(),
        });
    }
    let inside = roots[1].join("notes.md");
    std::fs::write(&inside, "Agent-writable.")?;
    let source = Source::new(inside.to_str().ok_or("path")?, &registered)?;
    let error = format!("{:?}", source.read().err().ok_or("accepted")?.body.detail());
    assert!(error.contains("project workspace"), "{error}");
    let outside = home.join("owner.md");
    std::fs::write(&outside, "Owner rules.")?;
    let source = Source::new(outside.to_str().ok_or("path")?, &registered)?;
    assert_eq!(source.read()?.as_deref(), Some("Owner rules."));
    Ok(())
}

/// A seat that can write its workspace cannot redirect the Owner's file: a
/// symbolic link at the file or along its path, a second hard link, and a
/// file inside the workspace (however its root is spelled) are all refused.
#[cfg(unix)]
#[test]
fn links_and_workspace_files_are_refused() -> Check {
    let home = directory::private_directory()?;
    let home = std::fs::canonicalize(&home)?;
    let secret = home.join("secret-key");
    std::fs::write(&secret, "not for agents")?;
    let link = home.join("instructions.md");
    std::os::unix::fs::symlink(&secret, &link)?;
    assert!(refusal(&link).contains("without symbolic links"));
    let hard = home.join("hard-linked.md");
    std::fs::hard_link(&secret, &hard)?;
    assert!(refusal(&hard).contains("single-link"));
    assert!(refusal(&secret).contains("single-link"));
    let real = home.join("real");
    std::fs::create_dir(&real)?;
    let owned = real.join("instructions.md");
    std::fs::write(&owned, "Owner rules.")?;
    assert_eq!(read(&owned, &[])?.as_deref(), Some("Owner rules."));
    let alias = home.join("alias");
    std::os::unix::fs::symlink(&real, &alias)?;
    assert!(refusal(&alias.join("instructions.md")).contains("without symbolic links"));
    let workspace = home.join("repository");
    std::fs::create_dir(&workspace)?;
    let inside = workspace.join("notes.md");
    std::fs::write(&inside, "Agent-writable.")?;
    assert!(refusal_in(&inside, std::slice::from_ref(&workspace)).contains("project workspace"));
    // A root spelled through a link is still matched by its identity.
    let linked_workspace = home.join("linked-repository");
    std::os::unix::fs::symlink(&workspace, &linked_workspace)?;
    assert!(refusal_in(&inside, &[linked_workspace]).contains("project workspace"));
    assert_eq!(read(&owned, &[workspace])?.as_deref(), Some("Owner rules."));
    Ok(())
}
