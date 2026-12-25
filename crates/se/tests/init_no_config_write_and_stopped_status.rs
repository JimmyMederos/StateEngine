//! Real-binary integration checks for:
//! - `se init --no-config-write` (direct CLI and live IPC `project.init`),
//! - `errors.committed` on CLI and IPC `se.error/v1` replies,
//! - side-effect-free `se status` / `se status --all` on a cleanly stopped home
//!   without creating `-wal`/`-shm` or empty directories, and
//! - honest WAL readback when an uncheckpointed `state.db-wal` is present.
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use rusqlite::{Connection, OpenFlags, config::DbConfig};
use se_host::{
    CAPABILITY_ERRORS_COMMITTED, CAPABILITY_INIT_NO_CONFIG_WRITE, CAPABILITY_IPC_CAPABILITIES,
    IpcEnvelope, IpcRequest, RawOperation,
    client::{
        BlockingIpcClient, ClientOptions, endpoint::decode_endpoint, lease::ClientCredential,
    },
};
use se_types::{Code, ErrorCommitted, IdempotencyKey, Secret};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "se-init-status-{label}-{}-{nonce}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&root)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&root)?;
        Ok(Self {
            home: root.join("home"),
            root,
        })
    }

    fn make_repo(&self, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let repo = self.root.join(name);
        fs::create_dir_all(&repo)?;
        Ok(repo)
    }

    fn run(
        &self,
        cwd: &Path,
        args: &[&str],
    ) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
        self.run_with_env(cwd, args, &[])
    }

    fn run_with_env(
        &self,
        cwd: &Path,
        args: &[&str],
        envs: &[(&str, &Path)],
    ) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
        cmd.current_dir(cwd)
            .env_remove("SE_SESSION")
            .env_remove("SE_HOME")
            .env_remove("SE_CONFIG")
            .env_remove("SE_PROJECT")
            .arg("--home")
            .arg(&self.home)
            .args(args);
        provider_home::isolate(&mut cmd, &self.root);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd.output()?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    fn json(&self, cwd: &Path, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let mut full = args.to_vec();
        full.push("--json");
        let (ok, stdout, stderr) = self.run(cwd, &full)?;
        if !ok {
            return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
        }
        Ok(serde_json::from_str(&stdout)?)
    }

    fn refused(&self, cwd: &Path, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        self.refused_with_env(cwd, args, &[])
    }

    fn refused_with_env(
        &self,
        cwd: &Path,
        args: &[&str],
        envs: &[(&str, &Path)],
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let mut full = args.to_vec();
        full.push("--json");
        let (ok, stdout, stderr) = self.run_with_env(cwd, &full, envs)?;
        if ok {
            return Err(format!("se {args:?} unexpectedly succeeded:\nstdout={stdout}").into());
        }
        let body = if stdout.trim().is_empty() {
            stderr
        } else {
            stdout
        };
        Ok(serde_json::from_str(&body)?)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.home.join("endpoint.json").exists() {
            let _ = self.run(&self.root, &["down"]);
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn dir_entries(dir: &Path) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut entries = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        entries.insert(entry.file_name().to_string_lossy().into_owned());
    }
    Ok(entries)
}

fn sha256_file(path: &Path) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    Ok(Sha256::digest(&bytes).into())
}

fn connect_owner(
    home: &Path,
) -> Result<se_host::client::BlockingConnection, Box<dyn std::error::Error>> {
    let endpoint = decode_endpoint(&fs::read(home.join("endpoint.json"))?)?;
    let key_bytes = fs::read(home.join("credential"))?;
    let credential = ClientCredential::Machine(Secret::new(key_bytes)?);
    let options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(10),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let cap = NonZeroU32::new(262_144).ok_or("nonzero cap")?;
    let conn = BlockingIpcClient::connect_authenticated_with_capabilities(
        &endpoint,
        credential,
        cap,
        &options,
        vec![CAPABILITY_IPC_CAPABILITIES.into()],
    )?;
    Ok(conn)
}

#[test]
fn init_no_config_write_preserves_config_toml_direct_and_live() -> Check {
    // 1. Fresh home with --no-config-write must not create config.toml at all.
    let fresh = Fixture::new("fresh-no-cfg")?;
    let fresh_repo = fresh.make_repo("repo-fresh")?;
    let fresh_out = fresh.json(
        &fresh_repo,
        &[
            "init",
            "--no-config-write",
            "--no-provider-mcp",
            "--name",
            "fresh-proj",
        ],
    )?;
    assert_eq!(fresh_out["project"]["name"], "fresh-proj");
    assert!(
        !fresh.home.join("config.toml").exists(),
        "fresh init with --no-config-write must not create config.toml"
    );
    // `se up` must succeed cleanly on a fresh home initialized with --no-config-write.
    fresh.json(&fresh_repo, &["up"])?;
    fresh.json(&fresh_repo, &["down"])?;

    // 2. Existing home with a minimal config.toml that omits built-in profiles.
    let fx = Fixture::new("existing-no-cfg")?;
    let repo1 = fx.make_repo("repo-one")?;
    let repo2 = fx.make_repo("repo-two")?;
    let repo3 = fx.make_repo("repo-three")?;
    let repo4 = fx.make_repo("repo-four")?;

    fx.json(&repo1, &["init", "--no-provider-mcp", "--name", "proj-one"])?;
    let config_path = fx.home.join("config.toml");
    let orig_text = fs::read_to_string(&config_path)?;
    let parsed: toml::Value = toml::from_str(&orig_text)?;
    let listen_port = parsed
        .get("runtime")
        .and_then(|r| r.get("listen_port"))
        .and_then(toml::Value::as_integer)
        .ok_or("listen_port absent after initial init")?;
    let minimal_config = format!(
        "# Owner-managed config omitting built-in profiles.\nversion = 1\n\n[runtime]\nlisten_port = {listen_port}\n"
    );
    fs::write(&config_path, &minimal_config)?;
    let expected_bytes = fs::read(&config_path)?;

    // Refusal: --no-config-write + --preset must refuse with committed = "no".
    let conflict = fx.refused(
        &repo2,
        &[
            "init",
            "--no-config-write",
            "--preset",
            "full",
            "--no-provider-mcp",
        ],
    )?;
    assert_eq!(conflict["code"], "usage-conflicting-flags", "{conflict}");
    assert_eq!(conflict["committed"], "no", "{conflict}");
    assert_eq!(fs::read(&config_path)?, expected_bytes);

    // Refusal: --no-config-write + unconfigured catalog harness must refuse.
    let catalog_refusal = fx.refused(
        &repo2,
        &[
            "init",
            "--no-config-write",
            "--harness",
            "opencode",
            "--no-provider-mcp",
        ],
    )?;
    assert_eq!(
        catalog_refusal["code"], "usage-invalid-value",
        "{catalog_refusal}"
    );
    assert_eq!(catalog_refusal["committed"], "no", "{catalog_refusal}");
    let catalog_msg = catalog_refusal["message"]
        .as_str()
        .ok_or("missing message on catalog refusal")?;
    assert!(
        catalog_msg.contains(
            "a harness already configured in config.toml; 'opencode' is not configured there"
        ),
        "unexpected refusal message: {catalog_msg}"
    );
    assert!(
        !catalog_msg.contains("usable with unconfigured"),
        "inverted refusal wording: {catalog_msg}"
    );
    assert_eq!(fs::read(&config_path)?, expected_bytes);

    // Direct CLI init --no-config-write registers repo2 without touching config.toml.
    let direct_out = fx.json(
        &repo2,
        &[
            "init",
            "--no-config-write",
            "--no-provider-mcp",
            "--name",
            "proj-two",
        ],
    )?;
    assert_eq!(direct_out["project"]["name"], "proj-two");
    assert_eq!(
        fs::read(&config_path)?,
        expected_bytes,
        "direct se init --no-config-write modified config.toml"
    );

    // Live host IPC path: start host, verify capabilities, send project.init with no_config_write.
    fx.json(&repo1, &["up"])?;
    verify_live_ipc_no_config_write(&fx.home, &repo3, &repo4, &config_path, &expected_bytes)?;
    fx.json(&repo1, &["down"])?;
    Ok(())
}

fn send_live_init(
    conn: &mut se_host::client::BlockingConnection,
    request_id: u64,
    key: &str,
    arguments: Value,
) -> se_types::Result<se_host::OperationOutput> {
    let version = conn.negotiated().version;
    let generation = conn.negotiated().generation;
    let call_opts = ClientOptions {
        expected_generation: Some(generation),
        timeout: Duration::from_secs(10),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let presence = se_host::client::presence::OwnerPresence::from_observation(
        &se_proc::observe_owner_self(&[])
            .map_err(|e| se_types::SeError::invalid("owner observation", &e.to_string()))?,
    );
    let idempotency_key = IdempotencyKey::new(key)?;
    conn.exchange(
        IpcEnvelope {
            version,
            request_id,
            generation,
            authority: None,
            presence: Some(presence),
            cli_selections: None,
            request: IpcRequest::Operation(RawOperation {
                name: "project.init".into(),
                arguments,
                key: Some(idempotency_key),
            }),
        },
        &call_opts,
    )
}

fn verify_live_ipc_no_config_write(
    home: &Path,
    repo3: &Path,
    repo4: &Path,
    config_path: &Path,
    expected_bytes: &[u8],
) -> Check {
    let mut conn = connect_owner(home)?;
    let caps = conn
        .negotiated()
        .capabilities
        .as_deref()
        .ok_or("ServerHello omitted capabilities")?;
    assert!(
        caps.iter().any(|c| c == CAPABILITY_ERRORS_COMMITTED),
        "missing errors.committed in {caps:?}"
    );
    assert!(
        caps.iter().any(|c| c == CAPABILITY_INIT_NO_CONFIG_WRITE),
        "missing init.no_config_write in {caps:?}"
    );

    let out3 = send_live_init(
        &mut conn,
        1,
        "live-no-cfg-3",
        json!({
            "repo": repo3.to_string_lossy(),
            "name": "proj-three",
            "no_provider_mcp": true,
            "no_config_write": true,
            "idempotency_key": "live-no-cfg-3",
        }),
    )?;
    assert_eq!(
        out3.value["project"]["name"], "proj-three",
        "{}",
        out3.value
    );
    assert_eq!(
        fs::read(config_path)?,
        expected_bytes,
        "live IPC project.init with no_config_write modified config.toml"
    );

    let err4 = send_live_init(
        &mut conn,
        2,
        "live-no-cfg-4",
        json!({
            "repo": repo4.to_string_lossy(),
            "name": "proj-four",
            "preset": "full",
            "no_provider_mcp": true,
            "no_config_write": true,
            "idempotency_key": "live-no-cfg-4",
        }),
    )
    .err()
    .ok_or("expected Error for live project.init with no_config_write + preset")?;
    assert_eq!(err4.code(), Code::UsageConflictingFlags);
    assert_eq!(err4.committed(), ErrorCommitted::No);
    assert_eq!(fs::read(config_path)?, expected_bytes);

    let err5 = send_live_init(
        &mut conn,
        3,
        "live-no-cfg-5",
        json!({
            "repo": repo4.to_string_lossy(),
            "name": "proj-five",
            "harness": "opencode",
            "no_provider_mcp": true,
            "no_config_write": true,
            "idempotency_key": "live-no-cfg-5",
        }),
    )
    .err()
    .ok_or("expected Error for live project.init with no_config_write + opencode")?;
    assert_eq!(err5.code(), Code::UsageInvalidValue);
    assert_eq!(err5.committed(), ErrorCommitted::No);
    let live_msg = err5.body.message();
    assert!(
        live_msg.contains(
            "a harness already configured in config.toml; 'opencode' is not configured there"
        ),
        "unexpected live refusal message: {live_msg}"
    );
    assert!(!live_msg.contains("usable with unconfigured"), "{live_msg}");
    assert_eq!(fs::read(config_path)?, expected_bytes);
    Ok(())
}

#[test]
fn stopped_status_leaves_clean_home_untouched_and_reads_uncheckpointed_wal() -> Check {
    let fx = Fixture::new("stopped-status")?;
    let repo1 = fx.make_repo("alpha")?;
    let repo2 = fx.make_repo("beta")?;
    let repo3 = fx.make_repo("gamma")?;

    fx.json(&repo1, &["init", "--no-provider-mcp", "--name", "alpha"])?;
    fx.json(
        &repo2,
        &[
            "init",
            "--no-provider-mcp",
            "--no-config-write",
            "--name",
            "beta",
        ],
    )?;
    fx.json(&repo1, &["up"])?;
    fx.json(&repo1, &["down"])?;

    let db_path = fx.home.join("state.db");
    let wal_path = fx.home.join("state.db-wal");
    let shm_path = fx.home.join("state.db-shm");
    assert!(!wal_path.exists(), "clean se down left state.db-wal behind");
    assert!(!shm_path.exists(), "clean se down left state.db-shm behind");

    let entries_before = dir_entries(&fx.home)?;
    let db_hash_before = sha256_file(&db_path)?;

    let status_all = fx.json(&repo1, &["status", "--all"])?;
    assert_eq!(status_all["runtime"]["state"], "stopped", "{status_all}");
    let summary_text = serde_json::to_string(&status_all)?;
    assert!(summary_text.contains("alpha"), "{summary_text}");
    assert!(summary_text.contains("beta"), "{summary_text}");

    let status_one = fx.json(&repo1, &["status"])?;
    assert_eq!(status_one["runtime"]["state"], "stopped", "{status_one}");
    assert_eq!(
        status_one["project"]["value"]["name"], "alpha",
        "{status_one}"
    );

    assert!(
        !wal_path.exists(),
        "read-only se status on stopped home created state.db-wal"
    );
    assert!(
        !shm_path.exists(),
        "read-only se status on stopped home created state.db-shm"
    );
    assert_eq!(
        dir_entries(&fx.home)?,
        entries_before,
        "read-only se status created or removed entries in stopped home"
    );
    assert_eq!(
        sha256_file(&db_path)?,
        db_hash_before,
        "read-only se status altered state.db bytes"
    );

    // Crash-WAL safety test: pin a read transaction with NO_CKPT_ON_CLOSE so
    // registering `gamma` leaves uncheckpointed frames in `state.db-wal`.
    let holder = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    holder.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    holder.execute_batch("BEGIN; SELECT count(*) FROM store_info;")?;

    fx.json(
        &repo3,
        &[
            "init",
            "--no-provider-mcp",
            "--no-config-write",
            "--name",
            "gamma",
        ],
    )?;
    holder.execute_batch("COMMIT;")?;
    holder.close().map_err(|(_, e)| e)?;

    assert!(
        wal_path.exists() && fs::metadata(&wal_path)?.len() > 0,
        "expected non-empty uncheckpointed state.db-wal for crash-WAL test"
    );

    // Status must NOT use immutable=1 when state.db-wal exists, so it reads `gamma`.
    let after_wal = fx.json(&repo1, &["status", "--all"])?;
    let after_wal_text = serde_json::to_string(&after_wal)?;
    assert!(
        after_wal_text.contains("gamma"),
        "se status --all missed uncheckpointed WAL project `gamma`: {after_wal_text}"
    );
    Ok(())
}

#[test]
fn stopped_status_and_concurrent_direct_writer_never_corrupt_or_contend() -> Check {
    let fx = Fixture::new("concurrent-status-writer")?;
    let repo = fx.make_repo("alpha")?;

    fx.json(&repo, &["init", "--no-provider-mcp", "--name", "alpha"])?;
    fx.json(&repo, &["up"])?;
    fx.json(&repo, &["down"])?;

    let wal_path = fx.home.join("state.db-wal");
    let shm_path = fx.home.join("state.db-shm");
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());

    // 1. Holding a shared lock on runtime.lock (just like a concurrent direct writer)
    // must force `se status` onto the safe non-immutable fallback while still reporting
    // `runtime.state == "stopped"`, and must allow concurrent direct writes + reads.
    let shared_lock = fs::File::open(fx.home.join("runtime.lock"))?;
    shared_lock.try_lock_shared()?;
    let during_shared = fx.json(&repo, &["status", "--all"])?;
    assert_eq!(
        during_shared["runtime"]["state"], "stopped",
        "{during_shared}"
    );
    fx.json(&repo, &["agent", "add", "shared-worker"])?;
    let after_shared_write = fx.json(&repo, &["status"])?;
    assert_eq!(
        after_shared_write["runtime"]["state"], "stopped",
        "{after_shared_write}"
    );
    assert!(
        serde_json::to_string(&after_shared_write)?.contains("shared-worker"),
        "{after_shared_write}"
    );
    drop(shared_lock);

    // 2. Real concurrent direct writes (`se agent add`) alongside `se status` /
    // `se status --all` on a stopped home: neither crashes, corrupts SQLite, nor
    // spuriously fails against the brief exclusive status lock.
    let home_for_writer = fx.home.clone();
    let root_for_writer = fx.root.clone();
    let repo_for_writer = repo.clone();
    let writer = std::thread::spawn(move || -> Result<(), String> {
        for i in 0..6 {
            let name = format!("worker-{i}");
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
            cmd.current_dir(&repo_for_writer)
                .env_remove("SE_SESSION")
                .env_remove("SE_HOME")
                .env_remove("SE_CONFIG")
                .env_remove("SE_PROJECT")
                .arg("--home")
                .arg(&home_for_writer)
                .args(["agent", "add", &name, "--json"]);
            provider_home::isolate(&mut cmd, &root_for_writer);
            let out = cmd.output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!(
                    "concurrent se agent add {name} failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr),
                ));
            }
        }
        Ok(())
    });

    for i in 0..10 {
        let args: &[&str] = if i % 2 == 0 {
            &["status", "--all"]
        } else {
            &["status"]
        };
        let status = fx.json(&repo, args)?;
        assert_eq!(status["runtime"]["state"], "stopped", "{status}");
    }

    writer
        .join()
        .map_err(|_| "writer thread panicked")?
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    let final_status = serde_json::to_string(&fx.json(&repo, &["status"])?)?;
    for i in 0..6 {
        let name = format!("worker-{i}");
        assert!(
            final_status.contains(&name),
            "missing concurrently written agent {name}: {final_status}"
        );
    }
    Ok(())
}

#[test]
fn init_post_commit_failures_report_committed_yes() -> Check {
    // 1. Direct `se init` where provider MCP setup fails AFTER project registration commits
    // must report `committed: "yes"` (never `"no"`) even on `usage-invalid-value`.
    let fx = Fixture::new("init-post-commit")?;
    let repo_direct = fx.make_repo("mcp-fail-direct")?;
    let repo_live = fx.make_repo("mcp-fail-live")?;
    let broken_codex = fx.root.join("broken-codex");
    fs::create_dir_all(&broken_codex)?;
    fs::write(
        broken_codex.join("config.toml"),
        "not = [valid toml
",
    )?;

    let direct_err = fx.refused_with_env(
        &repo_direct,
        &["init", "--provider", "codex", "--name", "mcp-fail-direct"],
        &[("CODEX_HOME", &broken_codex)],
    )?;
    assert_eq!(direct_err["code"], "usage-invalid-value", "{direct_err}");
    assert_eq!(direct_err["committed"], "yes", "{direct_err}");
    let direct_remedy = direct_err["remedy"]["text"]
        .as_str()
        .ok_or("missing remedy text")?;
    assert!(
        direct_remedy.contains("Project registration was saved"),
        "{direct_remedy}"
    );
    let after_direct = serde_json::to_string(&fx.json(&repo_direct, &["status", "--all"])?)?;
    assert!(after_direct.contains("mcp-fail-direct"), "{after_direct}");

    // Re-running `se init` on the already-registered project performs no store commit;
    // failing MCP setup on that no-op re-init must NOT claim `committed: "yes"`.
    let rerun_err = fx.refused_with_env(
        &repo_direct,
        &["init", "--provider", "codex", "--name", "mcp-fail-direct"],
        &[("CODEX_HOME", &broken_codex)],
    )?;
    assert_eq!(rerun_err["code"], "usage-invalid-value", "{rerun_err}");
    assert_eq!(rerun_err["committed"], "no", "{rerun_err}");

    // 2. Live host `se init` where provider MCP setup fails AFTER registration commits
    // must likewise report `committed: "yes"`.
    fx.json(&repo_direct, &["up"])?;
    let live_err = fx.refused_with_env(
        &repo_live,
        &["init", "--provider", "codex", "--name", "mcp-fail-live"],
        &[("CODEX_HOME", &broken_codex)],
    )?;
    assert_eq!(live_err["code"], "usage-invalid-value", "{live_err}");
    assert_eq!(live_err["committed"], "yes", "{live_err}");
    let after_live = serde_json::to_string(&fx.json(&repo_direct, &["status", "--all"])?)?;
    assert!(after_live.contains("mcp-fail-live"), "{after_live}");
    fx.json(&repo_direct, &["down"])?;

    // 3. Direct `se init` where a registration step AFTER `register_project` fails
    // (config write to a read-only SE_CONFIG directory) must report `committed: "yes"`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fx_ro = Fixture::new("init-ro-cfg")?;
        let repo_ro = fx_ro.make_repo("ro-cfg-direct")?;
        let ro_dir = fx_ro.root.join("ro-cfg-dir");
        fs::create_dir_all(&ro_dir)?;
        let ro_cfg = ro_dir.join("config.toml");
        fs::write(&ro_cfg, "version = 1\n")?;
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500))?;

        // Only run the permission-denied check when the OS enforces 0o500
        // (containers running as root / CAP_DAC_OVERRIDE bypass mode bits).
        let probe = ro_dir.join(".write-probe");
        let enforced = match fs::File::create(&probe) {
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => true,
            Ok(_) => {
                let _ = fs::remove_file(&probe);
                false
            }
            Err(_) => false,
        };
        if enforced {
            let ro_err = fx_ro.refused_with_env(
                &repo_ro,
                &["init", "--no-provider-mcp", "--name", "ro-cfg-direct"],
                &[("SE_CONFIG", &ro_cfg)],
            );
            // Restore writable permissions before assertions/drop so cleanup succeeds.
            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
            let ro_err = ro_err?;
            assert_eq!(ro_err["committed"], "yes", "{ro_err}");
            let after_ro = serde_json::to_string(&fx_ro.json(&repo_ro, &["status", "--all"])?)?;
            assert!(after_ro.contains("ro-cfg-direct"), "{after_ro}");
        } else {
            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

#[test]
fn se_up_waits_for_transient_exclusive_status_lock_on_stopped_home() -> Check {
    let fx = Fixture::new("up-vs-status-lock")?;
    let repo = fx.make_repo("repo")?;
    fx.json(&repo, &["init", "--no-provider-mcp"])?;

    let lock_path = fx.home.join("runtime.lock");
    let lock = fs::File::open(&lock_path)?;
    lock.try_lock()?;
    let holder = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(180));
        drop(lock);
    });

    let up = fx.json(&repo, &["up"])?;
    holder
        .join()
        .map_err(|_| "exclusive lock holder panicked")?;
    assert_eq!(up["state"], "running", "{up}");
    fx.json(&repo, &["down"])?;
    Ok(())
}
