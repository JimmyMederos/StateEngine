//! A Claude probe that outlasts its deadline is a retryable deadline, not a
//! usage error that tells the owner to correct a value they never gave.
#![cfg(all(feature = "listener", unix))]
use se_harness::{
    CallContext, ClaudeHarness, Harness, HarnessRequest, HostFuture, ProviderIo,
    ProviderIoPlatform, ProviderStream, ProviderTransport, SessionIdentity, StreamRead,
    StreamWrite,
};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_types::{Body, Generation, IdempotencyKey, NativePath, Read, Secret};
use std::{
    num::NonZeroU32,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Runs `test` on a fake `claude` running `script`.
fn with_claude(script: &str, test: impl FnOnce(&Path) -> Check) -> Check {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let home = std::env::temp_dir().join(format!("se-claude-probe-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&home)?;
    let claude = home.join("claude");
    std::fs::write(&claude, script)?;
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755))?;
    let tested = test(&claude);
    std::fs::remove_dir_all(&home)?;
    tested
}

fn block_on<T>(work: impl Future<Output = T>) -> Check<T> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(work))
}

fn assert_retryable_deadline(error: &se_types::SeError) {
    assert!(
        matches!(error.body.detail(), se_types::Detail::DeadlineExceeded(_))
            && matches!(error.body.retry(), se_types::Retry::After(_)),
        "{error:?}"
    );
}

#[test]
fn a_slow_version_probe_reports_a_retryable_deadline() -> Check {
    with_claude("#!/bin/sh\nexec sleep 30\n", |claude| {
        let probed = block_on(se_harness::probe_claude_version(
            claude,
            Duration::from_millis(500),
        ))?;
        assert_retryable_deadline(&probed.err().ok_or("a sleeping probe answered")?);
        Ok(())
    })
}

/// An invocation probes before any provider process exists, so no I/O runs.
struct NoIo;
fn no_io<'a, T>() -> HostFuture<'a, T> {
    Box::pin(async {
        Err(se_core::scope::unreadable(
            "synthetic provider I/O",
            "no provider process",
        ))
    })
}
impl ProviderIoPlatform for NoIo {
    fn open(&self, _: &se_proc::OwnedProcess, _: &SessionIdentity) -> se_types::Result<ProviderIo> {
        Err(se_core::scope::unreadable(
            "synthetic provider I/O",
            "no provider process",
        ))
    }
    fn read<'a>(
        &'a self,
        _: &'a ProviderTransport,
        _: ProviderStream,
        _: NonZeroU32,
        _: CallContext,
    ) -> HostFuture<'a, StreamRead> {
        no_io()
    }
    fn write<'a>(
        &'a self,
        _: &'a ProviderTransport,
        _: Vec<u8>,
        _: CallContext,
    ) -> HostFuture<'a, StreamWrite> {
        no_io()
    }
    fn finish_input<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        no_io()
    }
    fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        no_io()
    }
}

/// The launch whose native-default permissions make Claude's settings probed.
fn request(claude: &Path) -> Check<HarnessRequest> {
    let home = claude.parent().ok_or("no fixture home")?;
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
        identity: SessionIdentity {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(claude.to_path_buf())?,
        cwd: NativePath::from_local(home.to_path_buf())?,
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
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::ReadOnly {
                scratch: home.to_path_buf(),
            },
            network: NetworkPolicy::Allow,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "new launch".into(),
        },
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("task")?,
        launch_credential: Secret::new(vec![1; 32])?,
        mcp_bearer: Secret::new(vec![2; 32])?,
        key: IdempotencyKey::new("probe-timeout")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    })
}

#[test]
fn a_silent_sign_in_probe_bounds_the_launch_with_a_retryable_deadline() -> Check {
    const BOUND: Duration = Duration::from_secs(1);
    // Headless launches pass an explicit preset mode, so signing in is the
    // only launch probe; here it never answers.
    let script = "#!/bin/sh\nexec sleep 30\n";
    with_claude(script, |claude| {
        let home = claude.parent().ok_or("no fixture home")?.to_path_buf();
        let harness = ClaudeHarness::new(Arc::new(NoIo), home.join("se"), home, 1);
        let request = request(claude)?;
        let call = CallContext::new(Generation::new(1)?, BOUND);
        let started = Instant::now();
        let invoked = block_on(harness.invocation(&request, call))?;
        let took = started.elapsed();
        assert_retryable_deadline(&invoked.err().ok_or("a sleeping probe answered")?);
        assert!(
            took < Duration::from_secs(3),
            "the probe outlived its bound: {took:?}"
        );
        Ok(())
    })
}
