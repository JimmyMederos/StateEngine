//! Protects: CLI status retains authenticated resource samples from the exact
//! standalone or embedded host, and unavailable observations never become zeros.
#![cfg(all(feature = "grapt", target_os = "linux"))]
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "support/shutdown_linked_fixture.rs"]
mod linked_fixture;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
use linked_fixture::*;
use se_host::{
    IpcEnvelope, IpcRequest, RawOperation,
    client::{
        BlockingIpcClient, ClientOptions, endpoint::decode_endpoint, lease::ClientCredential,
    },
};
use secode_stateengine_api as api;
use serde_json::{Value, json};
use std::{
    fs,
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
#[path = "../../test-support/directory.rs"]
mod cleanup_directory;

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn image(name: &str) -> Check<PathBuf> {
    let value =
        PathBuf::from(std::env::var_os(name).ok_or(format!("{name} must pin a real native CLI"))?);
    if !value.is_absolute() || !value.is_file() {
        return Err(format!("{name} unavailable").into());
    }
    Ok(value)
}
fn root(label: &str) -> Check<cleanup_directory::PrivateDirectory> {
    let secret = se_proc::random_secret().map_err(|e| format!("entropy: {e:?}"))?;
    let parent = std::env::var_os("SE_RUNTIME_JUDGE_OUT")
        .map(PathBuf::from)
        .ok_or("SE_RUNTIME_JUDGE_OUT must name a private artifact directory")?;
    let name = format!("{label}-{}", se_types::hex_lower(&secret.expose()[..8]));
    // Native Unix sockets are bounded; raw state needs a short protected root,
    // while the caller's deep artifact directory retains its exact location.
    let value = std::env::temp_dir().join(format!("se-rs-{name}"));
    fs::create_dir(&value)?;
    let root_owner = cleanup_directory::PrivateDirectory::for_case(value.clone());
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&value, fs::Permissions::from_mode(0o700))?;
    fs::write(
        parent.join(format!("{name}.fixture.json")),
        serde_json::to_vec(&json!({"root":value}))?,
    )?;
    Ok(root_owner)
}
fn cleanup(root: &cleanup_directory::PrivateDirectory) -> Check {
    let artifacts =
        PathBuf::from(std::env::var_os("SE_RUNTIME_JUDGE_OUT").ok_or("artifact directory absent")?);
    let name = root
        .file_name()
        .ok_or("fixture name absent")?
        .to_string_lossy();
    fs::copy(
        root.join("status.json"),
        artifacts.join(format!("{name}.status.json")),
    )?;
    for extra in ["absent.json", "stopped.json"] {
        let path = root.join(extra);
        if path.try_exists()? {
            fs::copy(path, artifacts.join(format!("{name}.{extra}")))?;
        }
    }
    root.finish(Ok(()))
}
fn command(image: &Path, home: &Path, args: &[&str]) -> Command {
    let mut value = Command::new(image);
    value
        .arg("--home")
        .arg(home)
        .args(args)
        .arg("--json")
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    provider_home::for_state(&mut value, home);
    value
}
fn cli(image: &Path, home: &Path, args: &[&str]) -> Check<Value> {
    let output = command(image, home, args).output()?;
    if !output.status.success() {
        return Err(format!(
            "public CLI failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}
fn initialize(image: &Path, root: &Path) -> Check<PathBuf> {
    let repo = root.join("repo");
    fs::create_dir(&repo)?;
    fs::write(repo.join("user.txt"), "Keep user work.\n")?;
    let home = root.join("state");
    cli(
        image,
        &home,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("non-UTF8 fixture")?,
            "--name",
            "status-judge",
            "--agent",
            "judge",
            "--provider",
            "claude",
        ],
    )?;
    Ok(home)
}
fn hosted(home: &Path) -> Check<Value> {
    let endpoint = decode_endpoint(&fs::read(home.join("endpoint.json"))?)?;
    let options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(30),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let mut connection = BlockingIpcClient::connect_authenticated(
        &endpoint,
        ClientCredential::Machine(se_types::Secret::new(fs::read(home.join("credential"))?)?),
        NonZeroU32::new(1_048_576).ok_or("zero reply budget")?,
        &options,
    )?;
    let response = connection.exchange(
        IpcEnvelope {
            version: connection.negotiated().version,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request: IpcRequest::Operation(RawOperation {
                name: "project.status".into(),
                arguments: json!({}),
                key: None,
            }),
        },
        &options,
    )?;
    if response.schema != "se.status/v1" {
        return Err("wrong hosted status family".into());
    }
    Ok(response.value)
}

/// Protects: B5/B6 — the external idle runner samples the actual public host
/// reader independently of the CLI resource merge.
#[test]
#[ignore = "public IPC adapter invoked by runtime_idle.mjs with an owned home"]
fn hosted_status_reader() -> Check {
    let home = PathBuf::from(std::env::var_os("SE_RUNTIME_JUDGE_HOME").ok_or("owned home absent")?);
    let reply = PathBuf::from(
        std::env::var_os("SE_RUNTIME_JUDGE_REPLY").ok_or("private reply path absent")?,
    );
    let value = hosted(&home)?;
    use std::io::Write;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(reply)?;
    output.write_all(&serde_json::to_vec(&value)?)?;
    Ok(())
}
fn inspect(direct: &Value, served: &Value, name: &str, pid: u32) -> Vec<String> {
    let mut failures = vec![];
    for (surface, value) in [("CLI", direct), ("hosted", served)] {
        let runtime = &value["runtime"];
        if runtime["host"] != name || runtime["state"] != "running" {
            failures.push(format!("{surface} did not identify a running {name} host"));
        }
        if runtime["process"]["pid"] != pid {
            failures.push(format!("{surface} did not name exact native host {pid}"));
        }
        if runtime["generation"].as_u64().is_none() {
            failures.push(format!("{surface} host generation absent"));
        }
        inspect_resources(surface, runtime, &mut failures);
    }
    for field in ["process", "generation"] {
        if direct["runtime"][field] != served["runtime"][field] {
            failures.push(format!("CLI and hosted {field} observations differ"));
        }
    }
    failures
}

fn inspect_resources(surface: &str, runtime: &Value, failures: &mut Vec<String>) {
    let Some(resources) = runtime.get("resources").and_then(Value::as_object) else {
        failures.push(format!("{surface} authenticated host resources absent"));
        return;
    };
    if runtime.get("resources_unavailable").is_some() {
        failures.push(format!(
            "{surface} has both a sample and an unavailable reason"
        ));
    }
    for field in [
        "self_voluntary_switches",
        "self_involuntary_switches",
        "cpu_user_us",
        "cpu_system_us",
        "rss_bytes",
    ] {
        if resources.get(field).and_then(Value::as_u64).is_none() {
            failures.push(format!("{surface} kernel counter missing/invalid: {field}"));
        }
    }
    if resources.get("method") != Some(&json!("linux:getrusage(RUSAGE_SELF)+/proc/self/statm")) {
        failures.push(format!(
            "{surface} has the wrong Linux self-accounting source"
        ));
    }
    if !resources
        .get("sampled_at")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        failures.push(format!("{surface} sample timestamp absent"));
    }
    if resources.get("rss_bytes").and_then(Value::as_u64) == Some(0) {
        failures.push(format!("{surface} live host RSS falsely zero"));
    }
}

fn inspect_stopped(value: &Value) {
    let runtime = &value["runtime"];
    assert_eq!(runtime["state"], "stopped", "{value}");
    assert!(runtime["host"].is_null(), "stopped host name: {value}");
    assert!(
        runtime["process"].is_null(),
        "stopped host process: {value}"
    );
    assert!(
        runtime.get("resources").is_none(),
        "stopped host counters: {value}"
    );
}

fn outside_closed(root: &Path, home: &Path) -> Check {
    if home.join("endpoint.json").try_exists()? {
        return Err("host endpoint remains after shutdown".into());
    }
    let file = fs::File::open(home.join("runtime.lock"))?;
    file.try_lock()?;
    if fs::read_to_string(root.join("repo/user.txt"))? != "Keep user work.\n" {
        return Err("user work changed".into());
    }
    Ok(())
}

#[test]
/// Protects: standalone CLI and IPC report samples from the same native host.
fn standalone_direct_and_hosted_status_obey_section_50() -> Check {
    let binary = image("SE_RUNTIME_JUDGE_SE")?;
    let setup = std::env::var_os("SE_RUNTIME_JUDGE_SETUP_SE")
        .map(PathBuf::from)
        .unwrap_or(binary.clone());
    let root = root("daemon")?;
    let home = initialize(&setup, &root)?;
    let absent = cli(&binary, &home, &["status"])?;
    inspect_stopped(&absent);
    fs::write(
        root.join("absent.json"),
        serde_json::to_vec_pretty(&absent)?,
    )?;
    let _host_guard = host_guard::HostGuard::arm(command(&binary, &home, &["down"]), &home, true)?;
    cli(&binary, &home, &["up"])?;
    let observation = (|| -> Check<_> {
        let direct = cli(&binary, &home, &["status"])?;
        let served = hosted(&home)?;
        let endpoint = decode_endpoint(&fs::read(home.join("endpoint.json"))?)?;
        let pid = endpoint.epoch.owner.fields().pid.get();
        fs::write(
            root.join("status.json"),
            serde_json::to_vec_pretty(&json!({"direct":direct,"hosted":served,"native_pid":pid}))?,
        )?;
        Ok(inspect(&direct, &served, "daemon", pid))
    })();
    let stopped = cli(&binary, &home, &["down"]);
    stopped?;
    let stopped_status = cli(&binary, &home, &["status"])?;
    inspect_stopped(&stopped_status);
    fs::write(
        root.join("stopped.json"),
        serde_json::to_vec_pretty(&stopped_status)?,
    )?;
    outside_closed(&root, &home)?;
    let failures = observation?;
    assert!(
        failures.is_empty(),
        "{}; raw {}",
        failures.join("; "),
        root.display()
    );
    cleanup(&root)
}

#[test]
/// Protects: embedded CLI and IPC report samples from the same native host.
fn embedded_direct_and_hosted_status_obey_section_50() -> Check {
    let binary = image("SE_RUNTIME_JUDGE_SE")?;
    let setup = std::env::var_os("SE_RUNTIME_JUDGE_SETUP_SE")
        .map(PathBuf::from)
        .unwrap_or(binary.clone());
    let root = root("grapt")?;
    let home = initialize(&setup, &root)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()?;
    runtime.block_on(async {
        let factory = se_host::embedded_factory(runtime.handle().clone());
        let config = api::HostConfig {
            state_home: home.clone(),
            helper_executable: binary.clone(),
            linux_delegation: api::LinuxDelegation::CurrentScope,
            api: api::API_VERSION,
            kind: api::HostKind::EmbeddedSecode,
            features: vec![api::Feature::LocalListener],
            limits: api::Limits {
                page_items: NonZeroU32::MIN.saturating_add(99),
                payload_bytes: NonZeroU32::MIN.saturating_add(262143),
                notice_ids: NonZeroU32::MIN.saturating_add(99),
            },
        };
        let opened = factory
            .open(
                config,
                api::OpenOptions {
                    expected_generation: None,
                    timeout: Duration::from_secs(30),
                    cancellation: Arc::new(NoopCancellation),
                },
            )
            .await
            .map_err(|e| format!("public embedded open: {e:?}"))?;
        let api::Read::Present { value: opened } = opened else {
            return Err("initialized host absent".into());
        };
        let options = call_options(opened.negotiated.generation, Duration::from_secs(30));
        let epoch = build_epoch(opened.negotiated.generation.0, &home)?;
        opened
            .host
            .activate(
                api::HostIntegration::Secode {
                    epoch,
                    services: Arc::new(SilentServices),
                },
                options.clone(),
            )
            .await
            .map_err(|e| format!("public embedded activate: {e:?}"))?;
        let observe_home = home.clone();
        let observe_binary = binary.clone();
        let observation = tokio::task::spawn_blocking(move || -> Result<(Value, Value), String> {
            Ok((
                cli(&observe_binary, &observe_home, &["status"]).map_err(|e| e.to_string())?,
                hosted(&observe_home).map_err(|e| e.to_string())?,
            ))
        })
        .await?;
        let drained = opened
            .host
            .drain(options.clone())
            .await
            .map_err(|e| format!("embedded drain: {e:?}"))?;
        opened
            .host
            .close(drained, options)
            .await
            .map_err(|e| format!("embedded close: {e:?}"))?;
        let (direct, served) = observation?;
        fs::write(
            root.join("status.json"),
            serde_json::to_vec_pretty(
                &json!({"direct":direct,"hosted":served,"native_pid":std::process::id()}),
            )?,
        )?;
        outside_closed(&root, &home)?;
        let stopped_status = cli(&binary, &home, &["status"])?;
        inspect_stopped(&stopped_status);
        fs::write(
            root.join("stopped.json"),
            serde_json::to_vec_pretty(&stopped_status)?,
        )?;
        let failures = inspect(&direct, &served, "grapt", std::process::id());
        assert!(
            failures.is_empty(),
            "{}; raw {}",
            failures.join("; "),
            root.display()
        );
        cleanup(&root)?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

/// Protects: a transport failure cannot turn an unavailable authenticated sample into zero counters.
#[test]
fn unreachable_host_resources_remain_unavailable() -> Check {
    let binary = image("SE_RUNTIME_JUDGE_SE")?;
    let root = root("unavailable")?;
    let home = initialize(&binary, &root)?;
    let _host_guard = host_guard::HostGuard::arm(command(&binary, &home, &["down"]), &home, true)?;
    cli(&binary, &home, &["up"])?;
    let path = home.join("endpoint.json");
    let original = fs::read(&path)?;
    let mut endpoint = decode_endpoint(&original)?;
    let pid = endpoint.epoch.owner.fields().pid.get();
    let observation = (|| -> Check<Value> {
        endpoint.address = se_host::IpcEndpoint::UnixSocket(se_types::NativePath::from_local(
            root.join("missing.sock"),
        )?);
        fs::write(
            &path,
            se_host::client::endpoint::encode_endpoint(&endpoint)?.as_bytes(),
        )?;
        cli(&binary, &home, &["status"])
    })();
    // Restore this fixture's exact endpoint before asking its owner to shut down.
    fs::write(&path, &original)?;
    let stopped = cli(&binary, &home, &["down"]);
    stopped?;
    outside_closed(&root, &home)?;
    let value = observation?;
    fs::write(root.join("status.json"), serde_json::to_vec_pretty(&value)?)?;
    assert_eq!(value["runtime"]["state"], "running", "{value}");
    assert_eq!(value["runtime"]["process"]["pid"], pid, "{value}");
    assert!(
        value["runtime"].get("resources").is_none(),
        "fabricated counters: {value}"
    );
    assert!(
        value["runtime"]["resources_unavailable"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "missing unavailable reason: {value}"
    );
    cleanup(&root)
}
