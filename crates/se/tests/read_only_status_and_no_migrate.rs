//! Real-binary checks that `se --read-only status` and `se up --no-migrate`
//! leave a shared state home exactly as they found it, whichever release wrote
//! it: every entry, its bytes and its modification time.
#[path = "../../se-store/tests/support/historical_schema.rs"]
mod historical_schema;
#[path = "support/home_snapshot.rs"]
mod home_snapshot;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use home_snapshot::snapshot;
use rusqlite::{Connection, OpenFlags, config::DbConfig};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Fault = Box<dyn std::error::Error>;
type Check = Result<(), Fault>;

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
        Self::named(label, "home")
    }

    fn named(label: &str, home: &str) -> Result<Self, Fault> {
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
        fs::create_dir(root.join("tmp"))?;
        Ok(Self {
            home: root.join(home),
            repo,
            root,
        })
    }

    /// A stopped home with one project, written by this build.
    fn stopped(label: &str) -> Result<Self, Fault> {
        Self::empty(label)?.set_up()
    }

    fn set_up(self) -> Result<Self, Fault> {
        let fx = self;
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
        assert_eq!(current, 24, "undo the newest migration here instead");
        self.rewrite(|db| db.execute_batch("PRAGMA user_version=23;"))?;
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

    /// Add an agent and leave it only in the log, as a killed process does: a
    /// pinned reader that skips its closing checkpoint keeps the log and index.
    fn crash_after_adding(&self, agent: &str) -> Check {
        let holder =
            Connection::open_with_flags(self.database(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        holder.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        holder.execute_batch("BEGIN; SELECT count(*) FROM store_info;")?;
        self.ok(&["agent", "add", agent, "--json"])?;
        holder.execute_batch("COMMIT;")?;
        holder.close().map_err(|(_, error)| error)?;
        assert!(fs::metadata(self.home.join("state.db-wal"))?.len() > 0);
        Ok(())
    }

    fn recorded_schema(&self) -> Result<u32, Fault> {
        // Bytes 60 to 63 of a SQLite file are its user_version.
        let header = fs::read(self.database())?;
        let field = header.get(60..64).ok_or("state.db has no header")?;
        Ok(u32::from_be_bytes(field.try_into()?))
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
        if args.contains(&"--read-only") {
            self.copies_in(&mut command, &self.root.join("tmp"));
        }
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

    /// Choose the temporary folder a private copy of the store goes to.
    fn copies_in(&self, command: &mut Command, folder: &Path) {
        for name in ["TMPDIR", "TEMP", "TMP"] {
            command.env(name, folder);
        }
    }

    /// Run `check` and prove the whole home came through it unchanged and no
    /// private copy of the store was left behind.
    fn untouched<T>(&self, check: impl FnOnce() -> Result<T, Fault>) -> Result<T, Fault> {
        let before = snapshot(&self.home)?;
        let result = check()?;
        assert_eq!(snapshot(&self.home)?, before, "the home was modified");
        self.no_copy_left()?;
        Ok(result)
    }

    fn no_copy_left(&self) -> Check {
        let left: Vec<_> = fs::read_dir(self.root.join("tmp"))?.collect::<Result<_, _>>()?;
        assert!(left.is_empty(), "a private copy was left behind: {left:?}");
        Ok(())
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

    // Nor may it hide that a newer release wrote the store.
    fx.rewrite(|db| db.pragma_update(None, "user_version", current + 1))?;
    let refused = fx.untouched(|| fx.refused(&["up", "--no-migrate", "--json"]))?;
    assert_eq!(refused["code"], "store-too-new", "{refused}");

    // A home without a store names the fault to a person as well.
    fs::remove_dir_all(&fx.home)?;
    let empty = Fixture::empty("config-only")?;
    fs::create_dir(&empty.home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&empty.home, fs::Permissions::from_mode(0o700))?;
    }
    fs::write(empty.home.join("config.toml"), "[from_a_later_release]\n")?;
    let human = empty.untouched(|| Ok(empty.command(&["--read-only", "status"]).output()?))?;
    let text = String::from_utf8(human.stdout)?;
    assert!(text.contains("no project here yet"), "{text}");
    assert!(text.contains("Pending configuration"), "{text}");
    Ok(())
}

#[test]
fn read_only_status_reads_a_crashed_writers_log_in_place() -> Check {
    let fx = Fixture::stopped("crashed")?;
    fx.crash_after_adding("late-worker")?;
    let index = fx.home.join("state.db-shm");
    assert!(index.exists());

    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status"]))?;
    assert!(status.to_string().contains("late-worker"), "{status}");

    // Without the index SQLite has to rebuild one; it does so in the copy.
    fs::remove_file(&index)?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status"]))?;
    assert!(status.to_string().contains("late-worker"), "{status}");
    Ok(())
}

#[test]
fn read_only_status_reads_beside_a_running_host() -> Check {
    let fx = Fixture::stopped("live")?;
    let current = fx.recorded_schema()?;
    fx.ok(&["up", "--json"])?;
    fx.ok(&["agent", "add", "live-worker", "--json"])?;
    for args in [
        &["--read-only", "--json", "status", "--all"][..],
        &["--read-only", "--json", "status"],
    ] {
        // The host may write on its own between two snapshots, so one quiet
        // attempt is enough; a write by status itself would spoil every one.
        let mut quiet = false;
        for _ in 0..20 {
            let before = snapshot(&fx.home);
            let status = fx.ok(args)?;
            assert_schema(&status, current, current, "current");
            assert_eq!(status["runtime"]["state"], "running", "{status}");
            assert!(status.to_string().contains("alpha"), "{status}");
            fx.no_copy_left()?;
            if let (Ok(before), Ok(after)) = (before, snapshot(&fx.home))
                && before == after
            {
                quiet = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(quiet, "se {args:?} changed the home every time");
    }
    let one = fx.ok(&["--read-only", "--json", "status"])?;
    assert!(one.to_string().contains("live-worker"), "{one}");
    // The host still owns its store and answers.
    fx.ok(&["agent", "add", "after-inspection", "--json"])?;
    let running = fx.ok(&["up", "--no-migrate", "--json"])?;
    assert_eq!(running["started"], false, "{running}");
    fx.ok(&["down", "--json"])?;
    Ok(())
}

/// Open, change and close the store over and over, as hosts that start and stop
/// do. Each close removes the log and its index; this process then waits, so
/// either file appearing before the next open was made by someone else.
fn open_and_close_until(stop: &AtomicBool, home: &Path) -> Result<u32, String> {
    let text = |error: &dyn std::fmt::Display| error.to_string();
    let lock = fs::File::open(home.join("runtime.lock")).map_err(|error| text(&error))?;
    let mut closes = 0;
    while !stop.load(Ordering::Relaxed) {
        // Readers must never take this home for an idle one.
        lock.lock_shared().map_err(|error| text(&error))?;
        let db = Connection::open(home.join("state.db")).map_err(|error| text(&error))?;
        db.busy_timeout(Duration::from_secs(5))
            .and_then(|()| {
                db.execute_batch(
                    "CREATE TABLE IF NOT EXISTS scratch(value); INSERT INTO scratch VALUES(zeroblob(9000));",
                )
            })
            .map_err(|error| text(&error))?;
        db.close().map_err(|(_, error)| text(&error))?;
        closes += 1;
        let quiet = Instant::now() + Duration::from_millis(40);
        while Instant::now() < quiet {
            for name in ["state.db-wal", "state.db-shm"] {
                if home.join(name).exists() {
                    return Err(format!("{name} appeared after close {closes}"));
                }
            }
        }
        lock.unlock().map_err(|error| text(&error))?;
    }
    Ok(closes)
}

#[test]
fn read_only_status_never_recreates_a_log_a_stopping_host_removed() -> Check {
    let fx = Fixture::stopped("closing")?;
    let stop = AtomicBool::new(false);
    let (closes, read) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| open_and_close_until(&stop, &fx.home));
        // A refusal here is returned, never a panic: the writer must be stopped.
        let read = (0..40).try_for_each(|_| -> Check {
            let status = fx.run(&["--read-only", "--json", "status", "--all"])?;
            if status.code != Some(0) || !status.body.to_string().contains("alpha") {
                return Err(status.body.to_string().into());
            }
            Ok(())
        });
        stop.store(true, Ordering::Relaxed);
        (writer.join(), read)
    });
    read?;
    let closes = closes.map_err(|_| "the writer panicked")??;
    assert!(closes > 20, "only {closes} closes ran beside the reads");
    fx.no_copy_left()
}

#[test]
fn a_missing_runtime_lock_is_not_waited_for() -> Check {
    let fx = Fixture::stopped("no-lock")?;
    fs::remove_file(fx.home.join("runtime.lock"))?;
    let started = Instant::now();
    let refused = fx.untouched(|| fx.refused(&["--read-only", "--json", "status", "--all"]))?;
    assert!(started.elapsed() < Duration::from_secs(4), "status waited");
    // The ordinary status refuses such a home for the same reason.
    assert_eq!(refused, fx.refused(&["--json", "status", "--all"])?);
    assert!(refused.to_string().contains("runtime lock"), "{refused}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_private_copy_never_goes_inside_the_home() -> Check {
    let fx = Fixture::stopped("temp-inside")?;
    fx.crash_after_adding("late-worker")?;
    let inside = fx.home.join("tmp");
    fs::create_dir_all(&inside)?;
    let output = fx.untouched(|| {
        let mut command = fx.command(&["--read-only", "--json", "status", "--all"]);
        fx.copies_in(&mut command, &inside);
        Ok(command.output()?)
    })?;
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("alpha"), "{text}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_home_path_with_uri_characters_reads_the_same_store() -> Check {
    let fx = Fixture::named("uri", "ho?me #1 100%25&immutable=0")?.set_up()?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status", "--all"]))?;
    assert!(status.to_string().contains("alpha"), "{status}");
    let (older, _) = fx.to_previous_schema()?;
    let refused = fx.untouched(|| fx.refused(&["up", "--no-migrate", "--json"]))?;
    assert_eq!(refused["detail"]["schema_version"], older, "{refused}");
    Ok(())
}

#[test]
fn a_store_without_a_schema_version_is_reported_as_unsupported() -> Check {
    let fx = Fixture::stopped("version-zero")?;
    let current = fx.recorded_schema()?;
    fx.rewrite(|db| db.pragma_update(None, "user_version", 0))?;
    let status = fx.untouched(|| fx.ok(&["--read-only", "--json", "status", "--all"]))?;
    assert_schema(&status, 0, current, "unsupported");
    assert!(pending(&status, "projects").is_some(), "{status}");
    let refused = fx.untouched(|| fx.refused(&["up", "--no-migrate", "--json"]))?;
    assert_eq!(refused["code"], "runtime-incompatible", "{refused}");
    assert_eq!(refused["committed"], "no", "{refused}");
    Ok(())
}

#[test]
fn read_only_status_as_the_chief_of_staff_leaves_the_home_untouched() -> Check {
    let fx = Fixture::stopped("chief")?;
    fx.ok(&["chief", "init", "--name", "boss", "--json"])?;
    fx.ok(&["up", "--json"])?;
    fx.ok(&["down", "--json"])?;
    // An ordinary status refuses the coordination home, and so does this one,
    // after asking the registered project here for its own "boss".
    let ordinary = fx.refused(&["--json", "status", "--as", "boss"])?;
    let chief = ["--read-only", "--json", "status", "--as", "boss"];
    let refused = fx.untouched(|| fx.refused(&chief))?;
    assert_eq!(refused, ordinary);
    let named =
        fx.untouched(|| fx.refused(&[&["--read-only", "-p", "alpha"][..], &chief[1..]].concat()))?;
    assert!(named.to_string().contains("coordination home"), "{named}");

    // The project's own agent of that name keeps its seat.
    fx.ok(&["agent", "add", "boss", "--external", "--json"])?;
    let status = fx.untouched(|| fx.ok(&chief))?;
    assert_eq!(status["project"]["value"]["name"], "alpha", "{status}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fx.home, fs::Permissions::from_mode(0o500))?;
        let status = fx.untouched(|| fx.ok(&chief));
        fs::set_permissions(&fx.home, fs::Permissions::from_mode(0o700))?;
        assert_eq!(status?["project"]["value"]["name"], "alpha");
    }
    Ok(())
}

#[cfg(feature = "remote")]
#[test]
fn read_only_refuses_remote_owner_commands_before_a_host_starts() -> Check {
    let fx = Fixture::stopped("remote")?;
    let grant = se_types::RemoteGrantId::from_parts(1_700_000_000_000, [9; 10])?.to_string();
    let commands: [&[&str]; 9] = [
        &["remote", "disable"],
        &["remote", "add", "--name", "peer", "example.invalid"],
        &["remote", "disconnect", "--name", "peer"],
        &["remote", "forget", "--name", "peer"],
        &["remote", "revoke", "--grant", &grant, "--revision", "1"],
        &["remote", "approvals", "--host", "peer"],
        &["remote", "approve", "--host", "peer", "one"],
        &["remote", "deny", "--host", "peer", "one"],
        &["remote", "permissions", "--name", "peer"],
    ];
    for command in commands {
        let mut args = vec!["--read-only", "--json"];
        args.extend(command);
        let refused = fx.untouched(|| fx.refused(&args))?;
        // A form this list got wrong would be refused for another reason.
        assert_eq!(refused["code"], "usage-unknown-flag", "{args:?}: {refused}");
        assert_eq!(refused["detail"]["flag"], "--read-only", "{refused}");
        assert_eq!(
            refused["detail"]["command"],
            format!("se remote {}", command[1]),
            "{refused}"
        );
    }
    let help = fx.untouched(|| {
        Ok(fx
            .command(&["--read-only", "remote", "disable", "--help"])
            .output()?)
    })?;
    assert!(help.status.success());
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
        // The hint names the command as it is typed.
        let words = command.iter().take_while(|word| !word.starts_with("--"));
        let typed = words.take(if matches!(command[0], "agent" | "msg" | "config") {
            2
        } else {
            1
        });
        let hint = format!("se {} --help", typed.copied().collect::<Vec<_>>().join(" "));
        let remedy = refused["remedy"]["text"].as_str().unwrap_or_default();
        assert!(remedy.contains(&hint), "{hint}: {refused}");
    }
    let mcp = fx.untouched(|| Ok(fx.command(&["--read-only", "mcp"]).output()?))?;
    assert!(!mcp.status.success());

    let missing = Fixture::empty("refusals-missing")?;
    missing.refused(&["--read-only", "--json", "init"])?;
    assert!(!missing.home.exists());
    Ok(())
}

/// Protects: status reads its project and then the Chief of Staff in separate
/// snapshots, and every way of opening the store reports the same saved facts,
/// including those written since the last status.
#[test]
fn every_status_reports_the_same_chief_and_agents() -> Check {
    let fx = Fixture::stopped("chief")?;
    let saved = |status: &Value| {
        let agents = status["agents"]["items"].as_array().map(|rows| {
            let facts = |row: &Value| (row["name"].clone(), row["unread"].clone());
            rows.iter().map(facts).collect::<Vec<_>>()
        });
        let chief = &status["chief"];
        let facts = [
            "agent_id",
            "home_id",
            "name",
            "state",
            "owner_unread",
            "errors",
        ];
        (agents, facts.map(|fact| chief[fact].clone()))
    };
    let read_only = || fx.untouched(|| fx.ok(&["--read-only", "--json", "status"]));
    assert!(read_only()?["chief"].is_null());

    let chief = fx.ok(&["chief", "init", "--json"])?["home"]["chief"]["id"].clone();
    for (round, agent) in ["second", "third"].into_iter().enumerate() {
        fx.ok(&["agent", "add", agent, "--json"])?;
        for _ in 0..=round {
            fx.ok(&["msg", "send", agent, "hello", "--no-wake", "--json"])?;
        }
        let stopped = fx.ok(&["status", "--json"])?;
        let (agents, facts) = saved(&stopped);
        assert_eq!(facts[0], chief, "{stopped}");
        let unread = agents.as_ref().and_then(|rows| {
            let row = rows.iter().find(|(name, _)| name == agent)?;
            row.1.as_u64()
        });
        assert_eq!(unread, Some(round as u64 + 1), "{stopped}");
        assert_eq!(saved(&read_only()?), saved(&stopped));

        fx.ok(&["up", "--json"])?;
        assert_eq!(saved(&fx.ok(&["status", "--json"])?), saved(&stopped));
        // A live store is read from a private copy instead.
        let copied = fx.ok(&["--read-only", "--json", "status"])?;
        assert_eq!(saved(&copied), saved(&stopped));
        fx.no_copy_left()?;
        fx.ok(&["down", "--json"])?;
    }
    Ok(())
}

/// This test's own host, paused until the value is dropped.
#[cfg(target_os = "linux")]
struct PausedHost {
    pid: String,
    /// When the process started, so a signal never reaches a later one that was
    /// given the same number.
    born: String,
}
#[cfg(target_os = "linux")]
impl PausedHost {
    /// The state and start time of process `pid`.
    fn observe(pid: &str) -> Result<(String, String), Fault> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let (_, fields) = stat.rsplit_once(')').ok_or("no process name")?;
        let mut fields = fields.split_whitespace().map(str::to_owned);
        let state = fields.next().ok_or("no process state")?;
        Ok((state, fields.nth(18).ok_or("no start time")?))
    }

    fn new(status: &Value) -> Result<Self, Fault> {
        let pid = status["runtime"]["process"]["pid"].to_string();
        let running = fs::read_link(format!("/proc/{pid}/exe"))?;
        assert_eq!(running, fs::canonicalize(env!("CARGO_BIN_EXE_se"))?);
        let (_, born) = Self::observe(&pid)?;
        let host = Self { pid, born };
        host.signal("-STOP")?;
        let give_up = Instant::now() + Duration::from_secs(10);
        while Self::observe(&host.pid)?.0 != "T" {
            assert!(Instant::now() < give_up, "the host did not pause");
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(host)
    }

    fn signal(&self, signal: &str) -> Check {
        if Self::observe(&self.pid)?.1 != self.born {
            return Err(format!("process {} is no longer the host", self.pid).into());
        }
        let sent = Command::new("kill").args([signal, &self.pid]).status()?;
        if !sent.success() {
            return Err(format!("kill {signal} {}: {sent}", self.pid).into());
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
impl Drop for PausedHost {
    fn drop(&mut self) {
        if let Err(error) = self.signal("-CONT") {
            eprintln!("the paused host was not continued: {error}");
        }
    }
}

/// Wait until `status` has asked its paused host and, for a whole second of
/// waiting for the answer, held no file of the store in `home`. It asks while
/// its first snapshot is open, so having asked means it had opened the store.
#[cfg(target_os = "linux")]
fn wait_without_the_store(status: &mut std::process::Child, home: &Path) -> Check {
    let handles = format!("/proc/{}/fd", status.id());
    // The database, its log and its log index all begin like this.
    let store_files = home.join("state.db");
    let store_files = store_files.to_string_lossy();
    let give_up = Instant::now() + Duration::from_secs(20);
    let mut quiet_since = None;
    loop {
        if let Some(ended) = status.try_wait()? {
            return Err(format!("status did not wait for its host: {ended}").into());
        }
        let (mut asked, mut store) = (false, None);
        for handle in fs::read_dir(&handles)? {
            match fs::read_link(handle?.path()) {
                Ok(file) => {
                    let name = file.to_string_lossy();
                    asked |= name.starts_with("socket:");
                    if name.starts_with(&*store_files) {
                        store = Some(file.clone());
                    }
                }
                // Closed since the folder was listed.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        if asked && store.is_none() {
            let since = *quiet_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_secs(1) {
                return Ok(());
            }
        } else {
            quiet_since = None;
        }
        if Instant::now() >= give_up {
            return Err(format!("asked the host: {asked}; store still open: {store:?}").into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Protects: a status waiting for its host holds no handle on the store, so a
/// host that stops or a restore that replaces the file meanwhile is not held up.
#[cfg(target_os = "linux")]
#[test]
fn a_status_waiting_for_its_host_has_closed_the_store() -> Check {
    let fx = Fixture::stopped("wait")?;
    fx.ok(&["chief", "init", "--json"])?;
    fx.ok(&["up", "--json"])?;
    let live = fx.ok(&["status", "--json"])?;
    let host = PausedHost::new(&live)?;
    // Every inherited handle is a pipe or a file, so its one socket is the request.
    let mut status = fx
        .command(&["status", "--json"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let waited = wait_without_the_store(&mut status, &fx.home);
    // Continue the host first: status then ends by itself, whatever was seen.
    drop(host);
    let answered = status.wait_with_output()?;
    waited?;
    assert!(answered.status.success(), "{answered:?}");
    let answered: Value = serde_json::from_slice(&answered.stdout)?;
    assert_eq!(answered["runtime"]["state"], "running", "{answered}");
    assert_eq!(answered["chief"], live["chief"], "{answered}");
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
fn the_named_backup_exists_and_belongs_to_this_store() -> Check {
    let fx = Fixture::stopped("backups")?;
    fx.ok(&["agent", "add", "second-generation", "--json"])?;
    fx.ok(&["up", "--json"])?;
    fx.ok(&["down", "--json"])?;
    fx.to_previous_schema()?;
    let named = || -> Result<Value, Fault> {
        let refused = fx.untouched(|| fx.refused(&["up", "--no-migrate", "--json"]))?;
        Ok(refused["detail"]["existing_backup"].clone())
    };
    let path = |backup: &Value| backup["value"].as_str().map(PathBuf::from);
    let newest = path(&named()?).ok_or("no backup was named")?;
    fs::remove_file(&newest)?;
    let older = named()?;
    let fallback = path(&older).ok_or_else(|| format!("the older backup is hidden: {older}"))?;
    assert_ne!(fallback, newest);
    assert!(fallback.is_file());
    fs::remove_file(&fallback)?;
    assert_eq!(named()?["state"], "absent");

    // A folder copied from another home holds nothing of this store.
    let other = Fixture::stopped("backups-other")?;
    let backups = fx.home.join("backups");
    fs::remove_dir_all(&backups)?;
    fs::rename(other.home.join("backups"), &backups)?;
    let foreign = named()?;
    assert_eq!(foreign["state"], "unreadable", "{foreign}");
    assert!(foreign.to_string().contains("another store"), "{foreign}");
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

#[test]
fn a_damaged_store_shows_its_recovery_steps_exactly_once() -> Check {
    let fx = Fixture::stopped("damaged")?;
    let mut bytes = fs::read(fx.database())?;
    bytes
        .get_mut(..16)
        .ok_or("state.db has no header")?
        .fill(b'x');
    fs::write(fx.database(), bytes)?;
    for args in [
        &["--read-only", "--json", "status", "--all"][..],
        &["up", "--no-migrate", "--json"],
    ] {
        let refused = fx.untouched(|| fx.refused(args))?;
        assert_eq!(refused["code"], "store-corrupt", "{refused}");
        assert_eq!(refused["committed"], "no", "{refused}");
        let steps = refused["remedy"]["text"].as_str().ok_or("no remedy")?;
        let shown = steps.matches("BEGIN SE RESTORE COMMAND").count();
        assert_eq!(shown, 1, "{steps}");
    }
    Ok(())
}
