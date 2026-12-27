//! Real-binary checks that `se --read-only status` and `se up --no-migrate`
//! leave a shared state home exactly as they found it, whichever release wrote
//! it: every entry, its bytes and its modification time.
#[path = "../../se-store/tests/support/historical_schema.rs"]
mod historical_schema;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use rusqlite::{Connection, OpenFlags, config::DbConfig};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

type Fault = Box<dyn std::error::Error>;
type Check = Result<(), Fault>;

/// Everything a read-only command must preserve about one entry. A directory's
/// own modification time also reveals a file created and removed again.
#[derive(Debug, Eq, PartialEq)]
struct Entry {
    modified: SystemTime,
    changed: Option<(i64, i64)>,
    bytes: u64,
    sha256: Option<[u8; 32]>,
}

fn snapshot(root: &Path) -> Result<BTreeMap<PathBuf, Entry>, Fault> {
    let mut entries = BTreeMap::new();
    let mut waiting = vec![root.to_owned()];
    while let Some(path) = waiting.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            for child in fs::read_dir(&path)? {
                waiting.push(child?.path());
            }
        }
        let sha256 = metadata
            .is_file()
            .then(|| fs::read(&path).map(|bytes| Sha256::digest(bytes).into()))
            .transpose()?;
        entries.insert(
            path,
            Entry {
                modified: metadata.modified()?,
                changed: changed(&metadata),
                bytes: metadata.len(),
                sha256,
            },
        );
    }
    Ok(entries)
}

#[cfg(unix)]
fn changed(metadata: &fs::Metadata) -> Option<(i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    Some((metadata.ctime(), metadata.ctime_nsec()))
}
#[cfg(not(unix))]
fn changed(_: &fs::Metadata) -> Option<(i64, i64)> {
    None
}

struct Outcome {
    code: Option<i32>,
    body: Value,
}

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    repo: PathBuf,
}

impl Fixture {
    /// A private root whose state home does not exist yet.
    fn empty(label: &str) -> Result<Self, Fault> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("se-ro-{label}-{}-{nonce}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&root)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&root)?;
        let repo = root.join("alpha");
        fs::create_dir(&repo)?;
        Ok(Self {
            home: root.join("home"),
            repo,
            root,
        })
    }

    /// A stopped home with one project, written by this build.
    fn stopped(label: &str) -> Result<Self, Fault> {
        let fx = Self::empty(label)?;
        fx.ok(&["init", "--no-provider-mcp", "--name", "alpha", "--json"])?;
        fx.ok(&["up", "--json"])?;
        fx.ok(&["down", "--json"])?;
        assert!(!fx.home.join("state.db-wal").exists());
        Ok(fx)
    }

    fn database(&self) -> PathBuf {
        self.home.join("state.db")
    }

    /// Turn the store into what an earlier or later release would leave behind.
    fn rewrite(&self, change: impl FnOnce(&Connection) -> rusqlite::Result<()>) -> Check {
        let db = Connection::open(self.database())?;
        change(&db)?;
        db.close().map_err(|(_, error)| error)?;
        assert!(!self.home.join("state.db-wal").exists());
        Ok(())
    }

    fn to_previous_schema(&self) -> Result<(u32, u32), Fault> {
        let current = self.recorded_schema()?;
        assert_eq!(current, 23, "undo the newest migration here instead");
        self.rewrite(|db| db.execute_batch("DROP TABLE remote_helpers; PRAGMA user_version=22;"))?;
        Ok((current - 1, current))
    }

    fn to_schema_four(&self) -> Check {
        self.rewrite(|db| {
            historical_schema::remove_later_objects(db, &historical_schema::through(4)?, &[])?;
            db.execute_batch(
                "ALTER TABLE messages DROP COLUMN recorded_at_us;
                 ALTER TABLE principals DROP COLUMN retired_seq;
                 ALTER TABLE principals DROP COLUMN ephemeral_one_shot;
                 ALTER TABLE principals DROP COLUMN ephemeral_ttl_seconds;
                 PRAGMA user_version=4;",
            )
        })
    }

    /// `immutable=1` keeps this read itself from leaving sidecar files.
    fn recorded_schema(&self) -> Result<u32, Fault> {
        let db = Connection::open_with_flags(
            format!("file:{}?immutable=1", self.database().display()),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )?;
        Ok(db.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
        command
            .current_dir(&self.repo)
            .env_remove("SE_SESSION")
            .env_remove("SE_HOME")
            .env_remove("SE_CONFIG")
            .env_remove("SE_PROJECT")
            .arg("--home")
            .arg(&self.home)
            .args(args);
        provider_home::isolate(&mut command, &self.root);
        command
    }

    fn run(&self, args: &[&str]) -> Result<Outcome, Fault> {
        let out = self.command(args).output()?;
        let text = if out.stdout.is_empty() {
            &out.stderr
        } else {
            &out.stdout
        };
        let body = serde_json::from_slice(text)
            .map_err(|error| format!("se {args:?}: {error}: {}", String::from_utf8_lossy(text)))?;
        Ok(Outcome {
            code: out.status.code(),
            body,
        })
    }

    fn ok(&self, args: &[&str]) -> Result<Value, Fault> {
        let outcome = self.run(args)?;
        assert_eq!(outcome.code, Some(0), "se {args:?}: {}", outcome.body);
        Ok(outcome.body)
    }

    fn refused(&self, args: &[&str]) -> Result<Value, Fault> {
        let outcome = self.run(args)?;
        assert_ne!(outcome.code, Some(0), "se {args:?}: {}", outcome.body);
        Ok(outcome.body)
    }

    /// Run `check` and prove the whole home came through it unchanged.
    fn untouched<T>(&self, check: impl FnOnce() -> Result<T, Fault>) -> Result<T, Fault> {
        let before = snapshot(&self.home)?;
        let result = check()?;
        assert_eq!(snapshot(&self.home)?, before, "the home was modified");
        Ok(result)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.home.join("endpoint.json").exists() {
            let _ = self.command(&["down"]).output();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn pending<'a>(status: &'a Value, what: &str) -> Option<&'a str> {
    status["pending"]
        .as_array()?
        .iter()
        .find(|fact| fact["what"] == what)?["detail"]
        .as_str()
}

fn assert_schema(status: &Value, recorded: u32, supported: u32, compatibility: &str) {
    assert_eq!(status["schema_version"], recorded, "{status}");
    assert_eq!(status["supported_schema_version"], supported, "{status}");
    assert_eq!(status["schema_compatibility"], compatibility, "{status}");
}

#[test]
fn read_only_status_leaves_a_stopped_home_untouched() -> Check {
    let fx = Fixture::stopped("stopped")?;
    let current = fx.recorded_schema()?;
    // Accepted on either side of the subcommand, for one project and for all.
    for args in [
        &["--read-only", "--json", "status", "--all"][..],
        &["status", "--all", "--read-only", "--json"],
        &["--read-only", "--json", "status"],
    ] {
        let status = fx.untouched(|| fx.ok(args))?;
        assert_schema(&status, current, current, "current");
        assert_eq!(status["runtime"]["state"], "stopped", "{status}");
        assert!(status.to_string().contains("alpha"), "{status}");
    }
    let human = fx.untouched(|| Ok(fx.command(&["--read-only", "status", "--all"]).output()?))?;
    let text = String::from_utf8(human.stdout)?;
    assert!(human.status.success(), "{text}");
    assert!(text.contains(&format!("Store schema: {current}")), "{text}");
    // An ordinary status keeps its existing shape.
    let ordinary = fx.ok(&["status", "--all", "--json"])?;
    for field in [
        "schema_version",
        "supported_schema_version",
        "schema_compatibility",
    ] {
        assert!(ordinary.get(field).is_none(), "{ordinary}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_only_status_reads_a_home_it_may_not_write() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::stopped("mode-0500")?;
    let current = fx.recorded_schema()?;
    fs::set_permissions(&fx.home, fs::Permissions::from_mode(0o500))?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status", "--all"]));
    fs::set_permissions(&fx.home, fs::Permissions::from_mode(0o700))?;
    let status = status?;
    assert_schema(&status, current, current, "current");
    assert!(status.to_string().contains("alpha"), "{status}");
    Ok(())
}

#[test]
fn read_only_status_reports_an_older_schema_without_migrating() -> Check {
    let fx = Fixture::stopped("older-status")?;
    let (older, current) = fx.to_previous_schema()?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status", "--all"]))?;
    assert_schema(&status, older, current, "migration-required");
    assert!(status.to_string().contains("alpha"), "{status}");

    fx.to_schema_four()?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status", "--all"]))?;
    assert_schema(&status, 4, current, "migration-required");
    assert!(status.to_string().contains("alpha"), "{status}");
    Ok(())
}

#[test]
fn read_only_status_reports_a_newer_schema_it_cannot_read() -> Check {
    let fx = Fixture::stopped("newer-status")?;
    let current = fx.recorded_schema()?;
    fx.rewrite(|db| db.pragma_update(None, "user_version", current + 1))?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status", "--all"]))?;
    assert_schema(&status, current + 1, current, "newer");
    assert_eq!(status["setup"]["state"], "configured", "{status}");
    assert_eq!(status["runtime"]["state"], "stopped", "{status}");
    // Unread projects are said to be unread, never shown as an empty list.
    assert!(status["projects"].is_null(), "{status}");
    let unread = pending(&status, "projects").ok_or("unread projects were not named")?;
    assert!(unread.contains("were not read"), "{unread}");

    // One project's facts were asked for and could not be read.
    let one = fx.untouched(|| fx.run(&["--read-only", "--json", "status"]))?;
    assert_eq!(one.code, Some(3), "{}", one.body);
    assert_schema(&one.body, current + 1, current, "newer");
    assert_eq!(one.body["project"]["state"], "unreadable", "{}", one.body);
    Ok(())
}

#[test]
fn a_missing_home_stays_missing() -> Check {
    let fx = Fixture::empty("missing")?;
    let status = fx.ok(&["--read-only", "--json", "status", "--all"])?;
    assert_eq!(status["schema_compatibility"], "absent", "{status}");
    assert!(status.get("schema_version").is_none(), "{status}");
    assert!(status["supported_schema_version"].is_u64(), "{status}");
    assert!(!fx.home.exists(), "a read-only status created the home");

    // There is nothing to migrate, so the ordinary answer stands.
    let ordinary = fx.refused(&["up", "--json"])?;
    let created = fx.home.exists();
    let checked = fx.refused(&["up", "--no-migrate", "--json"])?;
    assert_eq!(checked["code"], ordinary["code"], "{checked}");
    assert_eq!(fx.home.exists(), created);
    Ok(())
}

#[test]
fn read_only_status_survives_configuration_it_cannot_use() -> Check {
    let fx = Fixture::stopped("config")?;
    let current = fx.recorded_schema()?;
    let config = fx.home.join("config.toml");
    let mut text = fs::read_to_string(&config)?;
    text.push_str("\n[from_a_later_release]\nsetting = true\n");
    fs::write(&config, text)?;
    fx.refused(&["status", "--all", "--json"])?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status", "--all"]))?;
    assert_schema(&status, current, current, "current");
    assert!(status.to_string().contains("alpha"), "{status}");
    let fault = pending(&status, "configuration").ok_or("the configuration fault is hidden")?;
    assert!(fault.contains("built-in defaults"), "{fault}");
    Ok(())
}

#[test]
fn read_only_status_reads_a_crashed_writers_log_in_place() -> Check {
    let fx = Fixture::stopped("crashed")?;
    // A pinned reader that skips its closing checkpoint leaves the log and its
    // index behind, as a killed process does.
    let holder = Connection::open_with_flags(fx.database(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    holder.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    holder.execute_batch("BEGIN; SELECT count(*) FROM store_info;")?;
    fx.ok(&["agent", "add", "late-worker", "--json"])?;
    holder.execute_batch("COMMIT;")?;
    holder.close().map_err(|(_, error)| error)?;
    let index = fx.home.join("state.db-shm");
    assert!(fs::metadata(fx.home.join("state.db-wal"))?.len() > 0);
    assert!(index.exists());

    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status"]))?;
    assert!(status.to_string().contains("late-worker"), "{status}");

    // Without the index SQLite would have to write one, so this says so.
    fs::remove_file(&index)?;
    let refused = fx.untouched(|| fx.refused(&["--read-only", "--json", "status", "--all"]))?;
    assert_eq!(refused["committed"], "no", "{refused}");
    assert!(
        refused.to_string().contains("state.db-shm is missing"),
        "{refused}"
    );
    Ok(())
}

#[test]
fn read_only_status_reads_beside_a_running_host() -> Check {
    let fx = Fixture::stopped("live")?;
    let current = fx.recorded_schema()?;
    fx.ok(&["up", "--json"])?;
    let names =
        |home: &Path| -> Result<Vec<PathBuf>, Fault> { Ok(snapshot(home)?.into_keys().collect()) };
    let before = names(&fx.home)?;
    for args in [
        &["--read-only", "--json", "status", "--all"][..],
        &["--read-only", "--json", "status"],
    ] {
        let status = fx.ok(args)?;
        assert_schema(&status, current, current, "current");
        assert_eq!(status["runtime"]["state"], "running", "{status}");
        assert!(status.to_string().contains("alpha"), "{status}");
    }
    assert_eq!(names(&fx.home)?, before);
    // The host still owns its store and answers.
    fx.ok(&["agent", "add", "after-inspection", "--json"])?;
    let running = fx.ok(&["up", "--no-migrate", "--json"])?;
    assert_eq!(running["started"], false, "{running}");
    fx.ok(&["down", "--json"])?;
    Ok(())
}

#[test]
fn read_only_refuses_every_other_command_before_touching_a_home() -> Check {
    let fx = Fixture::stopped("refusals")?;
    let commands: [&[&str]; 9] = [
        &["init"],
        &["up"],
        &["up", "--no-migrate"],
        &["down"],
        &["agent", "add", "worker"],
        &["msg", "send", "worker", "hello"],
        &["agent", "list"],
        &["doctor"],
        &["config", "list"],
    ];
    for command in commands {
        let mut args = vec!["--read-only", "--json"];
        args.extend(command);
        let refused = fx.untouched(|| fx.refused(&args))?;
        assert_eq!(refused["code"], "usage-unknown-flag", "{refused}");
        assert_eq!(refused["committed"], "no", "{refused}");
        assert!(refused.to_string().contains("se status"), "{refused}");
    }
    let mcp = fx.untouched(|| Ok(fx.command(&["--read-only", "mcp"]).output()?))?;
    assert!(!mcp.status.success());

    let missing = Fixture::empty("refusals-missing")?;
    missing.refused(&["--read-only", "--json", "init"])?;
    assert!(!missing.home.exists());
    Ok(())
}

#[test]
fn no_migrate_refuses_an_older_store_before_changing_anything() -> Check {
    let fx = Fixture::stopped("older-up")?;
    let (older, current) = fx.to_previous_schema()?;
    // A routine backup already exists; start from a home that has none.
    let backups = fx.home.join("backups");
    fs::remove_dir_all(&backups)?;
    for args in [
        &["up", "--no-migrate", "--json"][..],
        &["up", "--foreground", "--no-migrate", "--json"],
    ] {
        let refused = fx.untouched(|| fx.refused(args))?;
        assert_eq!(refused["code"], "needs-migration", "{refused}");
        assert_eq!(refused["committed"], "no", "{refused}");
        assert_eq!(refused["detail"]["schema_version"], older, "{refused}");
        assert_eq!(
            refused["detail"]["expected_schema_version"], current,
            "{refused}"
        );
        assert_eq!(
            refused["detail"]["backup_directory"]
                .as_str()
                .map(Path::new),
            Some(backups.as_path()),
            "{refused}"
        );
        assert_eq!(
            refused["detail"]["existing_backup"]["state"], "absent",
            "{refused}"
        );
    }
    assert_eq!(fx.recorded_schema()?, older);

    // Without the flag the same store is backed up and upgraded as before.
    fx.ok(&["up", "--json"])?;
    fx.ok(&["down", "--json"])?;
    assert_eq!(fx.recorded_schema()?, current);
    let started = fx.ok(&["up", "--no-migrate", "--json"])?;
    assert_eq!(started["started"], true, "{started}");
    fx.ok(&["down", "--json"])?;

    // The backup that upgrade saved is named by the next refusal.
    fx.to_previous_schema()?;
    let refused = fx.untouched(|| fx.refused(&["up", "--no-migrate", "--json"]))?;
    let saved = refused["detail"]["existing_backup"]["value"]
        .as_str()
        .ok_or_else(|| format!("no backup path in {refused}"))?;
    assert_eq!(Path::new(saved).parent(), Some(backups.as_path()));
    assert!(Path::new(saved).is_file(), "{saved}");
    Ok(())
}

#[test]
fn no_migrate_refuses_a_newer_store_with_both_versions() -> Check {
    let fx = Fixture::stopped("newer-up")?;
    let current = fx.recorded_schema()?;
    fx.rewrite(|db| db.pragma_update(None, "user_version", current + 1))?;
    for args in [
        &["up", "--no-migrate", "--json"][..],
        &["up", "--foreground", "--no-migrate", "--json"],
    ] {
        let refused = fx.untouched(|| fx.refused(args))?;
        assert_eq!(refused["code"], "store-too-new", "{refused}");
        assert_eq!(refused["committed"], "no", "{refused}");
        assert_eq!(refused["detail"]["store_version"], current + 1, "{refused}");
        assert_eq!(refused["detail"]["supported"], current, "{refused}");
    }
    Ok(())
}
