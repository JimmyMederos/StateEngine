#![cfg(feature = "listener")]
use se_adoption::{Kind, Registration, install, publish_for, settings};
use se_core::ops::FileOutcome;
use se_types::NativePath;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Home(PathBuf);
impl Home {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        se_proc::initialize_file_creation_owner()?;
        let temp = se_proc::canonicalize_path(std::env::temp_dir())?;
        let path = temp.join(format!(
            "se-adopt-rcpt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut creation = se_proc::NativeDirectoryCreation::begin();
        if let Err(error) = creation.create(&path) {
            let _ = creation.rollback();
            return Err(error.into());
        }
        Ok(Self(path))
    }
    fn registration(
        &self,
        settings_path: &Path,
    ) -> Result<Registration, Box<dyn std::error::Error>> {
        let native = |p: &Path| NativePath::from_local(p.to_path_buf());
        Ok(Registration {
            schema: 1,
            settings: native(settings_path)?,
            provider: native(&std::env::current_exe()?)?,
            config_home: native(&self.0)?,
            hooks: Vec::new(),
            layout: settings::Layout {
                created_file: false,
                created_hooks: false,
                created_events: Vec::new(),
                trust: Vec::new(),
                created_state: false,
            },
            installed: false,
            projects: Vec::new(),
            discovery: None,
            discovery_refusal: None,
            installation: None,
            upgrade: Vec::new(),
        })
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn uninstall_distinguishes_missing_settings_file_from_read_without_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    // Case 1: settings file does not exist on disk.
    let home1 = Home::new()?;
    let missing_settings = home1.0.join("missing-settings.json");
    publish_for(
        &home1.0,
        Kind::Claude,
        &home1.registration(&missing_settings)?,
    )?;
    let effects = install::uninstall(&home1.0).map_err(|(_, e)| e)?;
    let hooks_effect = effects
        .iter()
        .find(|e| e.entry.contains("user-started session hooks"))
        .ok_or("missing hooks effect")?;
    assert!(matches!(hooks_effect.action, FileOutcome::AlreadyAbsent));
    assert!(
        hooks_effect
            .witness
            .method
            .contains("file was already absent"),
        "expected missing-file witness, got: {}",
        hooks_effect.witness.method
    );

    // Case 2: settings file exists with unrelated content and no journaled hooks.
    let home2 = Home::new()?;
    let existing_settings = home2.0.join("settings.json");
    fs::write(&existing_settings, "{\"theme\":\"dark\"}\n")?;
    publish_for(
        &home2.0,
        Kind::Claude,
        &home2.registration(&existing_settings)?,
    )?;
    let effects = install::uninstall(&home2.0).map_err(|(_, e)| e)?;
    let hooks_effect = effects
        .iter()
        .find(|e| e.entry.contains("user-started session hooks"))
        .ok_or("missing hooks effect")?;
    assert!(matches!(hooks_effect.action, FileOutcome::AlreadyAbsent));
    assert!(
        hooks_effect
            .witness
            .method
            .contains("read provider settings; no journaled entry remained"),
        "expected read-settings witness, got: {}",
        hooks_effect.witness.method
    );
    let reg_effect = effects
        .iter()
        .find(|e| e.entry.contains("adoption registration"))
        .ok_or("missing registration effect")?;
    assert!(matches!(reg_effect.action, FileOutcome::Removed));
    Ok(())
}
