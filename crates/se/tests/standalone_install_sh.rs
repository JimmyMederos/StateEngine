#![cfg(any(all(target_os = "linux", target_arch = "x86_64"), target_os = "macos"))]

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Check<Self> {
        let path = std::env::temp_dir()
            .canonicalize()?
            .join(format!("se-installer-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("could not remove installation test fixture: {error}");
        }
    }
}

fn digest(path: &Path) -> Check<Value> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(json!({
        "sha256": se_types::hex_lower(&hasher.finalize()),
        "bytes": file.metadata()?.len()
    }))
}

fn bundle_at(bundle: &Path) -> Check {
    fs::create_dir(bundle)?;
    let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/release");
    fs::copy(env!("CARGO_BIN_EXE_se"), bundle.join("se"))?;
    for script in ["install.sh", "uninstall.sh", "NOTICE.txt"] {
        fs::copy(scripts.join(script), bundle.join(script))?;
    }
    fs::write(bundle.join("build.json"), "{}\n")?;
    fs::write(bundle.join("notices.tar"), [0_u8; 1024])?;
    let mut checksums = String::new();
    let mut files = Map::new();
    for name in [
        "se",
        "install.sh",
        "uninstall.sh",
        "NOTICE.txt",
        "build.json",
        "notices.tar",
    ] {
        let proof = digest(&bundle.join(name))?;
        checksums.push_str(&format!(
            "{}  {name}\n",
            proof["sha256"].as_str().ok_or("digest missing")?
        ));
        files.insert(name.to_owned(), proof);
    }
    let target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        _ => return Err("unsupported fixture target".into()),
    };
    let manifest = bundle.join("manifest.json");
    fs::write(
        &manifest,
        serde_json::to_vec_pretty(&json!({
            "schema": "se.release/v1", "variant": "standalone", "trust": "unsigned",
            "version": "fixture", "target": target, "source_commit": "0".repeat(40),
            "files": files,
        }))?,
    )?;
    let proof = digest(&manifest)?;
    checksums.push_str(&format!(
        "{}  manifest.json\n",
        proof["sha256"].as_str().ok_or("manifest digest missing")?
    ));
    fs::write(bundle.join("SHA256SUMS"), checksums)?;
    Ok(())
}

#[test]
fn installer_preserves_profiles_in_a_spaced_home_with_padded_wc_counts() -> Check {
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    let bundle = root.join("release bundle");
    bundle_at(&bundle)?;
    let home = root.join("user home");
    let data = home.join("engine data");
    let zdot = home.join("zsh profiles");
    fs::DirBuilder::new().mode(0o700).create(&home)?;
    fs::DirBuilder::new().mode(0o700).create(&zdot)?;
    let profiles = [
        (home.join(".profile"), "# existing profile\n"),
        (zdot.join(".zshrc"), "# existing zsh rc\n"),
    ];
    for (path, text) in &profiles {
        fs::write(path, text)?;
    }
    let shims = root.join("shims");
    fs::create_dir(&shims)?;
    let wc = shims.join("wc");
    fs::write(&wc, "#!/bin/sh\nprintf '     '\nexec /usr/bin/wc \"$@\"\n")?;
    fs::set_permissions(&wc, fs::Permissions::from_mode(0o700))?;

    let output = Command::new("/bin/sh")
        .arg(bundle.join("install.sh"))
        .env_clear()
        .env(
            "PATH",
            std::env::join_paths([shims.as_path(), Path::new("/usr/bin"), Path::new("/bin")])?,
        )
        .env("HOME", &home)
        .env("SE_HOME", &data)
        .env("SHELL", "/bin/zsh")
        .env("ZDOTDIR", &zdot)
        .output()?;
    assert!(
        output.status.success(),
        "stdout {:?}, stderr {:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let record: Value = serde_json::from_slice(&fs::read(data.join("standalone-install.json"))?)?;
    let edits = record["path_edits"]
        .as_array()
        .ok_or("PATH edits missing")?;
    for (path, original) in profiles {
        let edit = edits
            .iter()
            .find(|edit| {
                edit["target"]
                    .as_str()
                    .is_some_and(|name| Path::new(name) == path)
            })
            .ok_or("profile missing from installation record")?;
        assert_eq!(edit["before_bytes"], original.len());
        let content = fs::read_to_string(path)?;
        assert!(content.starts_with(original), "{content:?}");
        assert_eq!(content.matches("# >>> StateEngine PATH >>>").count(), 1);
    }
    assert!(
        Command::new(home.join(".local/bin/se"))
            .arg("--version")
            .output()?
            .status
            .success()
    );
    Ok(())
}
