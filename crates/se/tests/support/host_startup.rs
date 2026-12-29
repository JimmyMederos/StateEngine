use crate::*;
/// Protects: private host startup — absent and mismatched persisted machine identity refuses before creating a native child, identity record or endpoint.
pub fn private_startup_refuses_missing_and_mismatched_machine() -> Check {
    let f = std::mem::ManuallyDrop::new(Fixture::new()?);
    let (direct, lease) = f.direct()?;
    drop(direct);
    drop(lease);
    let configuration = f.options.state_directory.join("config.toml");
    let proposed = MachineId::new(uuid::Uuid::new_v4().to_string())?;
    let absent: Box<host::StartupFailure> = host::start(
        &f.options.state_directory,
        &configuration,
        proposed.clone(),
        &bound()?,
    )
    .err()
    .ok_or("startup generated a missing machine identity")?;
    assert!(absent.child.is_none());
    assert!(
        !f.options
            .state_directory
            .join("machine.json")
            .try_exists()?
    );
    let actual = route::identity::ensure_machine_identity(&f.options.state_directory)?;
    let before = std::fs::read(f.options.state_directory.join("machine.json"))?;
    assert_ne!(actual, proposed);
    let mismatch = host::start(
        &f.options.state_directory,
        &configuration,
        proposed,
        &bound()?,
    )
    .err()
    .ok_or("startup accepted a mismatched machine identity")?;
    assert!(mismatch.child.is_none());
    assert_eq!(
        std::fs::read(f.options.state_directory.join("machine.json"))?,
        before
    );
    assert!(
        !f.options
            .state_directory
            .join("endpoint.json")
            .try_exists()?
    );
    println!("PASS private_startup_refuses_missing_and_mismatched_machine");
    drop(std::mem::ManuallyDrop::into_inner(f));
    Ok(())
}

/// Protects: detached E3 entry — authenticated inherited bootstrap starts the exact persisted machine owner, serves a real owner request and retires endpoint/storage before the native process exits.
pub fn private_startup_serves_and_retires() -> Check {
    let f = std::mem::ManuallyDrop::new(Fixture::new()?);
    // The helper may die after publishing its host. Clean up on parent unwind
    // as well as when the parent itself dies without running Drop.
    let host_guard = crate::host_guard::HostGuard::arm(
        crate::reaper_guard::down_command(&f)?,
        &f.options.state_directory,
        false,
    )?;
    let payload = serde_json::to_string(&(&f.home, &f.store, &f.owner, &f.project, &f.a, &f.b))?;
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command.arg("--startup-without-temp").arg(payload);
    for name in [
        "TEMP",
        "TMP",
        "TMPDIR",
        "SE_SESSION",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
    ] {
        command.env_remove(name);
    }
    for name in [
        "STATEENGINE_STARTUP_FIXTURE",
        "CODEX_STARTUP_FIXTURE",
        "CLAUDE_STARTUP_FIXTURE",
    ] {
        command.env(name, "must-not-enter-the-detached-host");
    }
    // Provider configuration is intentionally inherited; fleet/session variables are not.
    for name in [
        "CODEX_HOME",
        "CLAUDE_CONFIG_DIR",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SSH_AUTH_SOCK",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLOUD_ML_REGION",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "AWS_REGION",
        "ANTHROPIC_BEDROCK_BASE_URL",
        "ANTHROPIC_VERTEX_PROJECT_ID",
        "GOOGLE_CLOUD_PROJECT",
        "VERTEX_REGION_CLAUDE_3_7_SONNET",
    ] {
        command.env(name, "detached-host-provider-canary");
    }
    // Proxy and TLS trust settings cross to the detached host for protocol
    // agents. Synthetic values: no request in this check follows them.
    for (name, value) in [
        ("HTTPS_PROXY", "http://127.0.0.1:9"),
        ("HTTP_PROXY", "http://127.0.0.1:9"),
        ("ALL_PROXY", "http://127.0.0.1:9"),
        ("NO_PROXY", "detached-host-network-canary"),
        ("SSL_CERT_FILE", "/nonexistent/detached-host-canary.pem"),
        ("SSL_CERT_DIR", "/nonexistent/detached-host-canary"),
        (
            "NODE_EXTRA_CA_CERTS",
            "/nonexistent/detached-host-canary.pem",
        ),
    ] {
        command.env(name, value);
        // Proxy names also have distinct lower-case spellings outside Windows.
        #[cfg(not(windows))]
        if name.ends_with("_PROXY") {
            command.env(name.to_ascii_lowercase(), value);
        }
    }
    let output = command.output()?;
    print!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        output.status.success(),
        "private startup without inherited temp failed: {}",
        output.status
    );
    drop(host_guard);
    drop(std::mem::ManuallyDrop::into_inner(f));
    Ok(())
}

fn seed_owner_principal(f: &Fixture) -> Check {
    let (mut direct, lease) = f.direct()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(super::fixture::request(&format!(
                "fixture-host_startup-123-{}",
                serial()
            ))?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Human(f.owner.clone()),
                kind: PrincipalKind::Human,
                owner: f.owner.clone(),
                created_by: None,
                name: "Owner".into(),
                role: "owner".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    drop(direct);
    drop(lease);
    Ok(())
}

#[cfg(target_os = "linux")]
// Independent contract list: do not ask the production collector what
// it decided to forward. Values are compared without printing secrets.
const APPROVED_HOST_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "TZ",
    "TERM",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "CODEX_HOME",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "CLAUDE_CONFIG_DIR",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "ComSpec",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "ProgramFiles",
    "ProgramW6432",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "SSH_AUTH_SOCK",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLOUD_ML_REGION",
    "GOOGLE_APPLICATION_CREDENTIALS",
    // Network context for protocol agents; matched case-insensitively,
    // so the lower-case proxy spellings are covered as well.
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
];

#[cfg(target_os = "linux")]
const APPROVED_HOST_ENV_PREFIXES: &[&str] = &[
    "LC_",
    "AWS_",
    "ANTHROPIC_BEDROCK_",
    "ANTHROPIC_VERTEX_",
    "GOOGLE_CLOUD_",
    "VERTEX_REGION_",
];

#[cfg(target_os = "linux")]
fn verify_linux_host_environment(ready: &host::StartedHost, temporary: &std::path::Path) -> Check {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    assert_eq!(std::fs::metadata(temporary)?.mode() & 0o777, 0o700);
    let environment = std::fs::read(format!("/proc/{}/environ", ready.ready.identity.pid.0))?;
    let mut expected = std::collections::BTreeMap::new();
    for (name, value) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if APPROVED_HOST_ENV
            .iter()
            .any(|key| key.eq_ignore_ascii_case(&text))
            || APPROVED_HOST_ENV_PREFIXES
                .iter()
                .any(|prefix| text.starts_with(prefix))
        {
            expected.insert(name.as_bytes().to_vec(), value.as_bytes().to_vec());
        }
    }
    expected.insert(
        b"TMPDIR".to_vec(),
        temporary.as_os_str().as_bytes().to_vec(),
    );
    let mut observed = std::collections::BTreeMap::new();
    for entry in environment
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let separator = entry
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or("native environment entry has no separator")?;
        let (name, value) = (&entry[..separator], &entry[separator + 1..]);
        let upper = name.to_ascii_uppercase();
        assert!(
            !upper.starts_with(b"STATEENGINE_")
                && upper != b"SE_SESSION"
                && (!upper.starts_with(b"CODEX_") || upper == b"CODEX_HOME")
                && (!upper.starts_with(b"CLAUDE_")
                    || matches!(
                        upper.as_slice(),
                        b"CLAUDE_CONFIG_DIR"
                            | b"CLAUDE_CODE_USE_BEDROCK"
                            | b"CLAUDE_CODE_USE_VERTEX"
                    )),
            "fleet/session environment leaked through {}",
            String::from_utf8_lossy(name)
        );
        assert!(
            observed.insert(name.to_vec(), value.to_vec()).is_none(),
            "duplicate native environment name"
        );
    }
    assert_eq!(
        observed.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>(),
        "native host environment names differ from the approved provider and protected-temp block"
    );
    for (name, value) in expected {
        assert!(
            observed.get(&name) == Some(&value),
            "native host changed approved environment value for {}",
            String::from_utf8_lossy(&name)
        );
    }
    Ok(())
}

fn verify_detachment_and_identity(
    f: &Fixture,
    ready: &host::StartedHost,
    machine: &MachineId,
) -> Check {
    assert_eq!(ready.ready.identity.machine, *machine);
    assert_eq!(ready.endpoint.epoch.owner.fields().machine, *machine);
    assert_eq!(
        ready.endpoint.epoch.owner.fields().pid.get(),
        ready.ready.identity.pid.0
    );
    #[cfg(target_os = "linux")]
    match ready.ready.detachment {
        se_proc::RuntimeDetachment::UserManagerUnit => {
            let scope = ready
                .ready
                .lifetime
                .user_scope
                .as_ref()
                .ok_or("user-manager detachment has no native scope observation")?;
            assert!(ready.ready.lifetime.session_reason.is_none());
            se_proc::verify_runtime_user_scope(scope, ready.ready.identity.pid, bound()?.at())
                .map_err(|error| format!("native runtime user scope: {error:?}"))?;
        }
        se_proc::RuntimeDetachment::SessionOnly { .. } => {
            assert!(ready.ready.lifetime.user_scope.is_none());
        }
        _ => return Err("Linux startup reported a non-Linux detachment mode".into()),
    }
    #[cfg(target_os = "macos")]
    assert!(matches!(
        ready.ready.detachment,
        se_proc::RuntimeDetachment::SessionOnly { .. }
    ));
    let published = match &ready.detachment_record {
        Read::Present { value } => value,
        _ => return Err("native detachment publication missing".into()),
    };
    let files = route::files::Files::open(&f.options.state_directory)?;
    let readback = present(host::read_detachment(&files, &ready.endpoint, &bound()?)?)?;
    assert_eq!(
        serde_json::to_value(&readback)?,
        serde_json::to_value(published)?
    );
    let mut stale = ready.endpoint.clone();
    stale.generation = se_types::Generation::new(ready.endpoint.generation.get() + 1)?;
    assert!(host::read_detachment(&files, &stale, &bound()?).is_err());
    Ok(())
}

fn run_unattested_security_checks(
    f: &Fixture,
    endpoint: &se_host::EndpointRecord,
    credential: &Secret,
) -> Vec<Check> {
    // Saved agent settings need only the natively verified owner peer; a
    // confirmed erasure still needs the attested human terminal.
    let event = se_types::EventId::from_parts(1_700_000_000_000, [7; 10]);
    vec![event.map_err(Into::into).and_then(|event| {
        ipc::forward(
            endpoint,
            se_host::client::lease::ClientCredential::Machine(copy_secret(credential)?),
            se_core::ops::AnyOp::StoreForget(se_core::ops::StoreForget {
                events: vec![event],
                yes: true,
                plan: None,
                idempotency_key: key(&format!("no-presence-forget-{}", f.a))?,
            }),
            &se_core::ops::CliSelections::default(),
            None,
            &options(),
        )
        .map(|_| ())
        .map_err(|error| error.into())
    })]
}

fn verify_post_stop_state(f: &Fixture, security_results: Vec<Check>, before: &[u8]) -> Check {
    for result in security_results {
        let error = result
            .err()
            .ok_or("security-key host write accepted without the native presence pair")?;
        let error = error
            .downcast_ref::<se_types::SeError>()
            .ok_or("security key refused for an unexpected test/setup error")?;
        assert!(
            matches!(
                error.body.detail(),
                se_types::Detail::HumanTerminalRequired(_)
            ),
            "security key refused for the wrong reason: {error}"
        );
    }
    assert_eq!(
        std::fs::read(f.options.state_directory.join("machine.json"))?,
        before
    );
    assert!(
        !f.options
            .state_directory
            .join("endpoint.json")
            .try_exists()?
    );
    let reader = database_check(
        f,
        "private post-stop reader open",
        SqliteFactory::open_reader(&f.options),
    )
    .and_then(present)?;
    let mut read = database_check(
        f,
        "private post-stop message snapshot",
        reader.snapshot(f.self_scope(&f.b)),
    )?;
    let messages = database_check(
        f,
        "private post-stop message page",
        read.messages(query(None, false), budget(10, 65536, None)?),
    )?;
    assert_eq!(messages.items().len(), 1);
    assert!(
        matches!(messages.items()[0].body, StoredText::Present(ref text) if text == "detached native message")
    );
    read.close()?;
    drop(reader);
    drop(Lease::acquire(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
    )?);
    Ok(())
}

fn parse_without_temp_fixture(
    args: &[std::ffi::OsString],
) -> Result<std::mem::ManuallyDrop<Fixture>, Box<dyn std::error::Error>> {
    for name in ["TEMP", "TMP", "TMPDIR"] {
        assert!(
            std::env::var_os(name).is_none(),
            "unexpected inherited {name}"
        );
    }
    let payload = args
        .get(2)
        .and_then(|value| value.to_str())
        .ok_or("native startup fixture identities")?;
    let (home, store, owner, project, a, b): (
        std::path::PathBuf,
        StoreId,
        se_types::HumanId,
        se_types::ProjectId,
        se_types::AgentId,
        se_types::AgentId,
    ) = serde_json::from_str(payload)?;
    Ok(std::mem::ManuallyDrop::new(Fixture {
        options: StoreOptions {
            state_directory: home.join("state"),
            busy_timeout: Duration::from_secs(2),
        },
        home,
        _root: None,
        store,
        owner,
        project,
        a,
        b,
    }))
}

fn credential_lost_before_lease(f: &Fixture, machine: &MachineId) -> Check {
    let root = &f.options.state_directory;
    publish(f, "credential", secret()?.expose())?;
    route::credential::check_start(&route::files::Files::open(root)?)?;
    std::fs::remove_file(root.join("credential"))?;
    let engine = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = engine.block_on(se_host::HostedRuntime::prepare_with_credential_check(
        se_host::initialize_host_process()?,
        start_options(f, epoch(machine.clone())?)?,
        engine.handle().clone(),
        &bound()?,
        Some(|files| {
            let lock = std::fs::File::open(files.0.root().join("runtime.lock"))
                .map_err(|e| se_core::scope::unreadable("runtime lock", &e.to_string()))?;
            assert!(matches!(
                lock.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
            route::credential::check_start(files)
        }),
    ));
    let error = result
        .err()
        .ok_or("prepared a host after losing the checked credential")?;
    assert_eq!(error.code(), se_types::Code::CredentialMissing);
    assert_eq!(error.committed(), se_types::ErrorCommitted::No);
    std::fs::File::open(root.join("runtime.lock"))?.try_lock()?;
    Ok(())
}

fn child_refuses_credential(f: &Fixture, machine: &MachineId, expected: se_types::Code) -> Check {
    // Bypass the public preflight to exercise the authenticated child's own
    // check, as if the credential changed between the two processes.
    let home = &f.options.state_directory;
    let refused = host::start(home, &home.join("config.toml"), machine.clone(), &bound()?)
        .err()
        .ok_or("detached child started without a valid machine credential")?;
    let child = refused
        .child
        .as_ref()
        .ok_or("starter never launched a child")?;
    wait_native_exit(child.identity().ok_or("missing child identity")?)?;
    assert!(!home.join("endpoint.json").try_exists()?);
    std::fs::File::open(home.join("runtime.lock"))?.try_lock()?;
    assert_eq!(refused.error.code(), expected, "{refused:?}");
    assert_eq!(refused.error.committed(), se_types::ErrorCommitted::No);
    if let se_types::Detail::SourceUnreadable(detail) = refused.error.body.detail() {
        assert!(
            detail
                .reason
                .starts_with("credential must contain exactly 32 protected bytes"),
            "{detail:?}"
        );
        assert!(!detail.reason.contains("fix:"));
    }
    Ok(())
}

/// Protects: a caller without TEMP, TMP or TMPDIR still launches a native host that commits its owner message using product-owned temporary storage.
pub fn without_temp_client(args: &[std::ffi::OsString]) -> Check {
    let f = parse_without_temp_fixture(args)?;
    println!("CASE private startup fixture {}", f.home.display());
    seed_owner_principal(&f)?;
    let machine = route::identity::ensure_machine_identity(&f.options.state_directory)?;
    let before = std::fs::read(f.options.state_directory.join("machine.json"))?;
    credential_lost_before_lease(&f, &machine)?;
    child_refuses_credential(&f, &machine, se_types::Code::CredentialMissing)?;
    publish(&f, "credential", &[7; 10])?;
    child_refuses_credential(&f, &machine, se_types::Code::SourceUnreadable)?;
    std::fs::remove_file(f.options.state_directory.join("credential"))?;
    let credential = secret()?;
    publish(&f, "credential", credential.expose())?;
    let ready: host::StartedHost = match host::start(
        &f.options.state_directory,
        &f.options.state_directory.join("config.toml"),
        machine.clone(),
        &bound()?,
    ) {
        Ok(value) => value,
        Err(failure) => {
            eprintln!(
                "retained failed startup fixture {} child={:?}",
                f.home.display(),
                failure.child.as_ref().and_then(|child| child.identity())
            );
            return Err(format!("private startup: {failure:?}").into());
        }
    };
    let _cleanup = crate::host_fixture::ChildCleanup {
        endpoint: &ready.endpoint,
        identity: &ready.ready.identity,
        credential: &credential,
    };
    let temporary = f.options.state_directory.join("tmp");
    drop(se_proc::NativeStateFiles::open(&temporary)?);
    #[cfg(target_os = "linux")]
    verify_linux_host_environment(&ready, &temporary)?;
    verify_detachment_and_identity(&f, &ready, &machine)?;
    let selected = se_core::ops::CliSelections {
        project: Some(f.project.clone()),
        ..Default::default()
    };
    let outcome = ipc::forward(
        &ready.endpoint,
        se_host::client::lease::ClientCredential::Machine(copy_secret(&credential)?),
        se_core::ops::AnyOp::MessageSend(se_core::ops::MessageSend {
            quiet: false,
            to: Some(f.b.as_str().into()),
            body: "detached native message".into(),
            kind: Default::default(),
            refs: vec![],
            reply_to: None,
            supersedes: None,
            work: None,
            idempotency_key: key("detached-message")?,
        }),
        &selected,
        None,
        &options(),
    )
    .map_err(|error| format!("private startup owner message: {error}"));
    let reader = database_check(
        &f,
        "private live reader open",
        SqliteFactory::open_reader(&f.options),
    )
    .and_then(present)?;
    let unchanged_head =
        database_check(&f, "private live head before security", reader.info())?.head;
    let security_results = run_unattested_security_checks(&f, &ready.endpoint, &credential);
    let after_security =
        database_check(&f, "private live head after security", reader.info())?.head;
    drop(reader);
    let presence_outcome = presence_judge::clients(&f).map_err(|error| {
        format!("private startup presence controls/outside grant readback: {error}")
    });
    stop_native(&ready.endpoint, &credential, "detached-stop")
        .map_err(|error| format!("private startup storage stop: {error}"))?;
    wait_native_exit(&ready.ready.identity)
        .map_err(|error| format!("private startup native exit: {error}"))?;
    outcome?;
    presence_outcome?;
    assert_eq!(
        unchanged_head, after_security,
        "unattested security call wrote an event"
    );
    verify_post_stop_state(&f, security_results, &before)?;
    println!(
        "PASS private_startup_serves_and_retires: no inherited TEMP/TMP/TMPDIR, exact native owner, persisted machine, real message, pending full shutdown, outside exit and lease witnesses"
    );
    drop(_cleanup);
    // The launching test owns fixture removal after this subprocess succeeds.
    Ok(())
}
