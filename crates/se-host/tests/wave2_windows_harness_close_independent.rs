//! Native Windows process-boundary judge; a tiny protocol fixture emits one
//! Claude init echo, then idles. The real ClaudeHarness aborts its drain tasks.
//! This is transport custody evidence, not real-provider journey qualification.
//! Build with cargo, then run the produced test exe DIRECTLY: cargo's Windows
//! job object denies the breakaway required by the native process boundary.
#![cfg(all(windows, feature = "listener"))]
use se_host::{
    CallContext, ClaudeHarness, Harness, HarnessAttach, HarnessKind, HarnessRequest, LaunchOutcome,
    ProbeRequest, ProviderIoPlatform, ProviderTransport, SessionIdentity, WindowsProviderIo,
};
use se_proc::*;
use se_types::{Body, IdempotencyKey, NativePath, Read, Secret};
use std::{
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
trait Step<T> {
    fn step(self, step: impl std::fmt::Display) -> Check<T>;
}
impl<T, E: std::fmt::Display> Step<T> for Result<T, E> {
    fn step(self, step: impl std::fmt::Display) -> Check<T> {
        self.map_err(|error| format!("{step}: {error}").into())
    }
}
fn phase(step: &str) {
    eprintln!("native harness judge: {step}");
}
fn clean_files(root: &std::path::Path) -> Check {
    // rustc on MSVC may also emit a PDB. Inspect every immediate entry before
    // removing any; never recurse or follow a link, and preserve surprises.
    let entries = fs::read_dir(root)
        .step(format!("inspect fixture {}", root.display()))?
        .collect::<Result<Vec<_>, _>>()
        .step("read fixture directory entries")?;
    let names = entries
        .iter()
        .map(|entry| entry.file_name())
        .collect::<Vec<_>>();
    eprintln!(
        "native harness judge: cleanup {} entries {names:?}",
        root.display()
    );
    for entry in &entries {
        let path = entry.path();
        let kind = entry
            .file_type()
            .step(format!("inspect fixture entry {}", path.display()))?;
        if !kind.is_file()
            || !matches!(
                entry.file_name().to_str(),
                Some("provider.rs" | "provider.exe" | "provider.pdb")
            )
        {
            return Err(format!(
                "fixture cleanup preserved unexpected entry {} (all entries {names:?})",
                path.display()
            )
            .into());
        }
    }
    for entry in entries {
        let path = entry.path();
        fs::remove_file(&path).step(format!("remove owned fixture file {}", path.display()))?;
    }
    fs::remove_dir(root).step(format!("remove empty owned fixture {}", root.display()))
}
fn native(e: ProcError) -> String {
    format!("{e:?}")
}
fn context() -> Check<CallContext> {
    Ok(CallContext::new(
        se_types::Generation::new(1)?,
        Duration::from_secs(10),
    ))
}
struct Exit;
impl ExitSink for Exit {
    fn notify(&self, _: ExitNotice) {}
}
fn completion(runtime: &NativeProcessRuntime, ticket: &StdioTicket) -> Check<StdioCompletion> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match runtime.take_completion(ticket).map_err(native)? {
            StdioCompletion::Pending if Instant::now() < end => {
                std::thread::park_timeout(Duration::from_millis(2))
            }
            StdioCompletion::Pending => return Err("native completion deadline".into()),
            value => return Ok(value),
        }
    }
}
struct Scope {
    runtime: Arc<NativeProcessRuntime>,
    process: OwnedProcess,
    generation: GenerationId,
    released: bool,
}
impl Scope {
    fn stopped(&self) -> Check<Box<StopWitness>> {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match self.runtime.witness_exit(&self.process).map_err(native)? {
                StopObservation::Complete(witness) => return Ok(witness),
                _ if Instant::now() < until => std::thread::park_timeout(Duration::from_millis(2)),
                _ => return Err("owned native scope exit unproved".into()),
            }
        }
    }
    fn stop(&self) -> Check<Box<StopWitness>> {
        if let StopObservation::Complete(witness) =
            self.runtime.witness_exit(&self.process).map_err(native)?
        {
            return Ok(witness);
        }
        let prepared = self
            .runtime
            .prepare_stop(
                &self.process,
                self.generation,
                Instant::now() + Duration::from_secs(10),
            )
            .map_err(native)?;
        self.runtime
            .request_stop(prepared)
            .map_err(native)?
            .dispatch
            .map_err(native)?;
        self.stopped()
    }
    fn cleanup(&mut self) -> Check {
        if self.released {
            return Ok(());
        }
        if let Some(state) = self.runtime.stdio_state(&self.process).map_err(native)? {
            let close = self
                .runtime
                .begin_close(&state.port, StdioCloseScope::All)
                .map_err(native)?;
            let witness = match completion(&self.runtime, &close)? {
                StdioCompletion::Close {
                    result: Ok(witness),
                    ..
                } => witness,
                _ => return Err("cleanup close lacks exact witness".into()),
            };
            for ticket in self
                .runtime
                .stdio_state(&self.process)
                .map_err(native)?
                .ok_or("cleanup port absent")?
                .operations
            {
                if ticket.operation != close.operation {
                    let _ = completion(&self.runtime, &ticket);
                }
                self.runtime.release_operation(&ticket).map_err(native)?;
            }
            self.runtime
                .release_stdio(&state.port, &witness)
                .map_err(native)?;
        }
        let witness = self.stop()?;
        self.runtime
            .release(&self.process, &witness)
            .map_err(native)?;
        self.released = true;
        Ok(())
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("exact native fixture custody remains: {error}");
        }
    }
}
fn helper(root: &std::path::Path) -> Check<PathBuf> {
    let source = root.join("provider.rs");
    let exe = root.join("provider.exe");
    fs::write(
        &source,
        r#"use std::io::{BufRead,Write};
fn main(){
 let args:Vec<String>=std::env::args().collect();
 if args.get(1).map(String::as_str)==Some("--version"){println!("2.1.287 (Claude Code)");return;}
 let mut input=String::new();std::io::stdin().lock().read_line(&mut input).unwrap();
 std::io::stderr().write_all(&vec![b'x';128*1024]).unwrap();
 std::io::stderr().flush().unwrap();
 println!("{{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"{}\"}}",args[1]);
 std::io::stdout().flush().unwrap();
 loop{std::thread::park_timeout(std::time::Duration::from_secs(60));}
}"#,
    )
    .step(format!("write native helper source {}", source.display()))?;
    let status = std::process::Command::new("rustc")
        .arg("--edition=2024")
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .status()
        .step(format!("run rustc for {}", exe.display()))?;
    if !status.success() {
        return Err("native protocol helper compilation failed".into());
    }
    Ok(exe)
}
fn fixture_root() -> Check<(PathBuf, [u8; 16])> {
    let nonce: [u8; 16] = random_secret()?.expose()[..16].try_into()?;
    let root = std::env::temp_dir().join(format!(
        "se-harness-close-{}-{}",
        std::process::id(),
        se_types::hex_lower(&nonce)
    ));
    eprintln!(
        "native harness judge: exclusively creating fresh fixture {}",
        root.display()
    );
    fs::create_dir(&root).step(format!(
        "create fresh fixture {}; existing directories are never reused",
        root.display()
    ))?;
    let root =
        fs::canonicalize(&root).step(format!("canonicalize fresh fixture {}", root.display()))?;
    Ok((root, nonce))
}

fn open_native_runtime(
    nonce: [u8; 16],
) -> Check<(
    Arc<NativeProcessRuntime>,
    Arc<WindowsProviderIo<NativeProcessRuntime>>,
)> {
    let machine = MachineId::new("independent-harness-close")?;
    let host = HostInstanceId(nonce);
    let runtime = Arc::new(
        NativeProcessRuntime::open(HostConfig {
            machine: machine.clone(),
            instance: host,
            helper_executable: std::env::current_exe()
                .step("resolve native runtime helper executable")?,
            linux_delegation: LinuxDelegation::CurrentScope,
            limits: ResourceLimits {
                max_lifecycles: 2,
                max_diagnostic_members: 8,
                max_observation_bytes: 65536,
                max_stdio_buffer_bytes: 196608,
            },
        })
        .map_err(native)?,
    );
    let io = Arc::new(WindowsProviderIo::new(
        runtime.clone(),
        StdioLimits {
            max_read_bytes: 65536,
            max_write_bytes: 65536,
            max_buffer_bytes: 196608,
        },
    ));
    Ok((runtime, io))
}

fn fixture_identity(nonce: [u8; 16]) -> Check<SessionIdentity> {
    Ok(SessionIdentity {
        project: se_types::ProjectId::from_parts(1_700_000_000_000, nonce[..10].try_into()?)?,
        agent: se_types::AgentId::from_parts(1_700_000_000, nonce[..10].try_into()?)?,
        session: se_types::SessionId::from_parts(1_700_000_000, nonce[..10].try_into()?)?,
    })
}

fn fixture_policy(root: &std::path::Path) -> LaunchPolicy {
    LaunchPolicy {
        containment: ContainmentRequirement::BestAvailable,
        writes: WritePolicy::Workspace {
            roots: vec![root.to_path_buf()],
            scratch: root.to_path_buf(),
        },
        network: NetworkPolicy::Allow,
        hardening: OptionalHardening::Off,
    }
}

fn build_harness_request(
    root: &std::path::Path,
    identity: &SessionIdentity,
    policy: &LaunchPolicy,
    executable: &std::path::Path,
) -> Check<HarnessRequest> {
    Ok(HarnessRequest {
        permissions: Default::default(),
        resolved: se_config::config_policy::ResolvedProfile {
            name: "default".into(),
            sandbox: se_config::config_policy::EffectiveSandbox::WorkspaceWrite,
            approval: se_config::config_policy::Approval::OnRequest,
            network: false,
            bypass: false,
            preset: se_config::config_policy::Preset::Default,
        },
        identity: identity.clone(),
        executable: NativePath::from_local(executable.to_path_buf())?,
        cwd: NativePath::from_local(root.to_path_buf())?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Claude,
            model: None,
            permission: se_store::PermissionProfile::WorkspaceWrite,
            harness: None,
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        policy: policy.clone(),
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "new protocol fixture".into(),
        },
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("one bounded transport input")?,
        launch_credential: Secret::new(vec![17; 32])?,
        mcp_bearer: Secret::new(vec![19; 32])?,
        key: IdempotencyKey::new("independent-idle-close")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    })
}

fn prepare_native_child(
    root: &std::path::Path,
    nonce: [u8; 16],
    runtime: &Arc<NativeProcessRuntime>,
    request: &HarnessRequest,
    policy: LaunchPolicy,
    executable: PathBuf,
) -> Check<(PreparedLaunch, Scope)> {
    let machine = MachineId::new("independent-harness-close")?;
    let host = HostInstanceId(nonce);
    let generation = GenerationId::new(1)?;
    let conversation = se_host::claude_conversation(request)?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, nonce[..10].try_into()?)?;
    let prepared = runtime
        .prepare_launch(
            LaunchReservation {
                format_version: 1,
                lifecycle: lifecycle.clone(),
                host,
                owner: current_process_identity(machine).map_err(native)?,
                generation,
                scope_nonce: nonce,
                parent: ReservationParent::Windows,
                created_at_unix_ns: 1,
            },
            LaunchSpec {
                executable_custody: None,
                lifecycle,
                generation,
                executable,
                arguments: vec![conversation.as_str().into()],
                cwd: root.to_path_buf(),
                environment: Environment { entries: vec![] },
                stdio: StandardIo {
                    stdin: None,
                    stdout: None,
                    stderr: None,
                },
                mode: LaunchMode::Headless,
                window: None,
                policy,
                deadline: Instant::now() + Duration::from_secs(20),
                notifications: Arc::new(Exit),
            },
        )
        .map_err(native)?;
    Ok((
        prepared.prepared,
        Scope {
            runtime: runtime.clone(),
            process: prepared.process,
            generation,
            released: false,
        },
    ))
}

fn begin_native_child(
    runtime: &Arc<NativeProcessRuntime>,
    prepared: PreparedLaunch,
) -> Check<Box<LaunchSuccess>> {
    let ticket = match runtime.begin_launch(prepared) {
        LaunchStart::Pending { ticket, .. } => ticket,
        LaunchStart::Failed(failure) => {
            return Err(format!(
                "begin native child launch (run this exe directly outside cargo job): {:?}",
                failure.error
            )
            .into());
        }
    };
    let end = Instant::now() + Duration::from_secs(10);
    let launched = loop {
        match runtime.poll_launch(&ticket).map_err(native)? {
            LaunchProgress::Started(started) => break started,
            LaunchProgress::Pending if Instant::now() < end => {
                std::thread::park_timeout(Duration::from_millis(2))
            }
            _ => return Err("native provider start pending".into()),
        }
    };
    Ok(launched)
}

struct NativeFixture {
    root: PathBuf,
    runtime: Arc<NativeProcessRuntime>,
    io: Arc<WindowsProviderIo<NativeProcessRuntime>>,
    scope: Scope,
}

async fn probe_and_attach(
    fixture: &NativeFixture,
    request: HarnessRequest,
    launched: Box<LaunchSuccess>,
    transport: ProviderTransport,
) -> Check<(ClaudeHarness, LaunchOutcome)> {
    phase("probe actual ClaudeHarness");
    let harness = ClaudeHarness::new(
        fixture.io.clone(),
        std::env::current_exe().step("resolve harness hook executable")?,
        fixture.root.clone(),
        43210,
    );
    harness
        .probe(
            ProbeRequest {
                kind: HarnessKind::ClaudeCode,
                command: request.executable.to_local()?,
            },
            context()?,
        )
        .await
        .step("probe actual ClaudeHarness")?;
    phase("attach actual ClaudeHarness");
    let mut retained = None;
    let outcome = harness
        .attach(
            HarnessAttach {
                request,
                process: Arc::new(launched.process),
                record: launched.record,
                transport,
                transcript: Read::Absent {
                    checked: "protocol fixture has no transcript".into(),
                },
                provider_exit: Arc::new(
                    || -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
                        Box::pin(async { false })
                    },
                ),
            },
            &mut retained,
            context()?,
        )
        .await
        .step("attach actual ClaudeHarness")?;
    assert!(retained.is_some(), "startup streams have no cleanup owner");
    Ok((harness, outcome))
}

async fn abort_drains_and_release(
    fixture: &mut NativeFixture,
    harness: &ClaudeHarness,
    outcome: &LaunchOutcome,
) -> Check {
    phase("observe both idle drain tickets");
    let until = Instant::now() + Duration::from_secs(5);
    let pending = loop {
        let state = fixture
            .runtime
            .stdio_state(&fixture.scope.process)
            .map_err(native)?
            .ok_or("port vanished before close")?;
        if state.operations.len() == 2 {
            break state
                .operations
                .into_iter()
                .map(|ticket| ticket.operation)
                .collect::<Vec<_>>();
        }
        if Instant::now() >= until {
            return Err("both real idle drain operations were not observed".into());
        }
        tokio::task::yield_now().await;
    };
    // Single-thread runtime: stop/witness the child synchronously without polling
    // either drain again. Native completion can arrive, but its future still owns
    // the ticket when the real harness aborts and joins both tasks next.
    phase("stop exact native child before polling drains");
    let _witness = fixture.scope.stop().step("stop exact native child")?;
    phase("abort and join actual harness drains");
    let closed = harness.close_binding(&outcome.binding, context()?).await;
    let released = fixture
        .runtime
        .stdio_state(&fixture.scope.process)
        .map_err(native)?
        .is_none();
    fixture
        .scope
        .cleanup()
        .step("release exact native fixture custody")?; // even a red result cannot leak kernel operations or a child
    assert!(
        closed.is_ok(),
        "real harness close lost idle operations {pending:?}: {closed:?}"
    );
    assert!(
        released,
        "harness reported closure but its exact native port remains"
    );
    Ok(())
}

/// Protects: both real quiet reads are retained through task abortion, each
/// completion is consumed/released, and exact All-close frees this native port.
#[test]
fn aborting_actual_claude_drains_releases_every_idle_read_and_exact_port() -> Check {
    let (root, nonce) = fixture_root()?;
    phase("compile helper");
    let executable = helper(&root)?;
    let (runtime, io) = open_native_runtime(nonce)?;
    let identity = fixture_identity(nonce)?;
    let policy = fixture_policy(&root);
    let request = build_harness_request(&root, &identity, &policy, &executable)?;
    let (prepared, scope) =
        prepare_native_child(&root, nonce, &runtime, &request, policy, executable)?;
    phase("open native stdio");
    let streams = io
        .open(&scope.process, &identity)
        .step("open native stdio")?;
    runtime
        .bind_stdio(&prepared, streams.child)
        .map_err(native)?;
    phase("begin native child launch");
    let launched = begin_native_child(&runtime, prepared)?;
    let mut fixture = NativeFixture {
        root: root.clone(),
        runtime,
        io,
        scope,
    };
    let engine = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()
        .step("build current-thread Tokio runtime")?;
    engine.block_on(async {
        let (harness, outcome) =
            probe_and_attach(&fixture, request, launched, streams.host).await?;
        abort_drains_and_release(&mut fixture, &harness, &outcome).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    // Only ordinary files were created here. Preserve the fixture on any failure.
    clean_files(&root)?;
    Ok(())
}
