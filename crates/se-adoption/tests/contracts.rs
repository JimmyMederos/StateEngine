#[cfg(feature = "listener")]
use se_adoption::codex;
use se_adoption::{Action, Input, Kind, Registration, settings, status};
use se_types::{NativePath, ProjectId, ProviderSessionId};
#[cfg(feature = "listener")]
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

type Check = Result<(), Box<dyn std::error::Error>>;
static NEXT: AtomicUsize = AtomicUsize::new(0);
const THREAD: &str = "00000000-0000-4000-8000-000000000001";

struct Home(PathBuf);
impl Home {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        se_proc::initialize_file_creation_owner()?;
        let temp = se_proc::canonicalize_path(std::env::temp_dir())?;
        let path = temp.join(format!(
            "se-adopt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut creation = se_proc::NativeDirectoryCreation::begin();
        let opened = creation.create(&path);
        if let Err(error) = opened {
            for outcome in creation.rollback() {
                if let Err(error) = outcome.result {
                    eprintln!("failed to roll back adoption fixture: {error}");
                }
            }
            return Err(error.into());
        }
        if !creation.paths().contains(&path) {
            return Err("fixture directory was already present".into());
        }
        Ok(Self(path))
    }

    fn registration(&self) -> Result<Registration, Box<dyn std::error::Error>> {
        Ok(Registration {
            schema: 1,
            settings: native(&self.0.join("settings.json"))?,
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

    fn input(&self, kind: Kind, transcript: &Path) -> Result<Input, Box<dyn std::error::Error>> {
        Ok(Input {
            kind,
            project: ProjectId::from_parts(1, [1; 10])?,
            cwd: native(&self.0)?,
            conversation: ProviderSessionId::new(THREAD)?,
            transcript: native(transcript)?,
            action: Action::Start,
            cursor: None,
            offered: Vec::new(),
            context: None,
        })
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("failed to clean adoption fixture: {error}");
        }
    }
}

fn native(path: &Path) -> se_types::Result<NativePath> {
    NativePath::from_local(path.to_owned())
}

#[cfg(feature = "listener")]
fn header(cwd: &Path, thread: &str) -> String {
    json!({"type": "session_meta", "payload": {"id": thread, "cwd": cwd}}).to_string()
}

#[cfg(feature = "listener")]
#[test]
fn codex_discovers_live_and_archived_rollouts_with_pinned_headers() -> Check {
    let home = Home::new()?;
    let registration = home.registration()?;
    for directory in ["sessions", "archived_sessions"] {
        let parent = home.0.join(directory);
        fs::create_dir(&parent)?;
        let path = parent.join("rollout.jsonl");
        let input = home.input(Kind::Codex, &path)?;
        assert!(!codex::current(&registration, &input)?);
        fs::write(
            &path,
            format!("{}\n{{incomplete later turn", header(&home.0, THREAD)),
        )?;
        assert_eq!(codex::transcript(&registration, &input)?, path);
        assert!(codex::current(&registration, &input)?);
        assert!(codex::current(&registration, &input)?);
        fs::remove_file(path)?;
        assert!(!codex::current(&registration, &input)?);
    }
    Ok(())
}

#[cfg(feature = "listener")]
#[test]
fn codex_refuses_wrong_thread_and_distinguishes_a_stale_working_directory() -> Check {
    let home = Home::new()?;
    let elsewhere = Home::new()?;
    let sessions = home.0.join("sessions");
    fs::create_dir(&sessions)?;
    let path = sessions.join("rollout.jsonl");
    let input = home.input(Kind::Codex, &path)?;
    let registration = home.registration()?;

    fs::write(&path, format!("{}\n", header(&elsewhere.0, THREAD)))?;
    assert!(!codex::current(&registration, &input)?);
    fs::write(&path, format!("{}\n", header(&home.0, "different-thread")))?;
    assert!(codex::current(&registration, &input).is_err());
    fs::write(&path, format!("{}\n", header(&home.0, THREAD)))?;
    assert!(codex::current(&registration, &input)?);
    Ok(())
}

#[cfg(feature = "listener")]
#[test]
fn codex_refuses_partial_corrupt_and_missing_cwd_headers() -> Check {
    let home = Home::new()?;
    let sessions = home.0.join("sessions");
    fs::create_dir(&sessions)?;
    let path = sessions.join("rollout.jsonl");
    let registration = home.registration()?;
    let input = home.input(Kind::Codex, &path)?;
    let no_cwd = json!({"type": "session_meta", "payload": {"id": THREAD}});
    for bytes in [
        header(&home.0, THREAD),
        "{bad json}\n".into(),
        format!("{no_cwd}\n"),
    ] {
        fs::write(&path, bytes)?;
        assert!(codex::current(&registration, &input).is_err());
    }
    Ok(())
}

#[cfg(feature = "listener")]
#[test]
fn codex_session_paths_stay_inside_the_registered_history_layout() -> Check {
    let home = Home::new()?;
    let other = Home::new()?;
    let registration = home.registration()?;
    for path in [
        other.0.join("sessions/rollout.jsonl"),
        home.0.join("unrelated/rollout.jsonl"),
        home.0.join("sessions/rollout.json"),
    ] {
        let input = home.input(Kind::Codex, &path)?;
        assert!(codex::transcript(&registration, &input).is_err());
    }
    Ok(())
}

#[cfg(all(feature = "listener", target_os = "linux"))]
#[test]
fn claude_discovery_requires_live_process_birth_conversation_and_root() -> Check {
    let home = Home::new()?;
    let elsewhere = Home::new()?;
    let provider = se_proc::native_ipc::observe_ipc_self()?;
    let sessions = home.0.join("sessions");
    fs::create_dir(&sessions)?;
    let path = sessions.join(format!("{}.json", provider.pid()));
    let input = home.input(Kind::Claude, &home.0.join("transcript.jsonl"))?;
    let registration = home.registration()?;
    assert!(!se_adoption::metadata::current(
        &registration,
        &provider,
        &input
    )?);

    let se_types::StartIdentity::Linux { start_ticks } = provider.started() else {
        return Err("expected Linux birth identity".into());
    };
    let row = json!({
        "pid": provider.pid(),
        "procStart": start_ticks.to_string(),
        "sessionId": THREAD,
        "cwd": home.0,
    });
    fs::write(&path, serde_json::to_vec(&row)?)?;
    se_adoption::metadata::verify(&registration, &provider, &input)?;
    for (field, value) in [
        (
            "procStart",
            json!(start_ticks.saturating_add(1).to_string()),
        ),
        ("sessionId", json!("stale-thread")),
        ("pid", json!(0)),
        ("cwd", json!(elsewhere.0)),
    ] {
        let mut changed = row.clone();
        changed[field] = value;
        fs::write(&path, serde_json::to_vec(&changed)?)?;
        assert!(!se_adoption::metadata::current(
            &registration,
            &provider,
            &input
        )?);
        assert!(se_adoption::metadata::verify(&registration, &provider, &input).is_err());
    }
    for bad in [b"{".to_vec(), vec![b' '; 65537]] {
        fs::write(&path, bad)?;
        assert!(se_adoption::metadata::current(&registration, &provider, &input).is_err());
    }
    Ok(())
}

#[test]
fn repeated_codex_success_keeps_the_same_durable_status_record() -> Check {
    let home = Home::new()?;
    let input = home.input(Kind::Codex, &home.0.join("sessions/rollout.jsonl"))?;
    status::record_for(&home.0, Kind::Codex, &input.project, Action::Start, None)?;
    let status_dir = home.0.join("codex-adoption-status");
    let first = fs::read_dir(&status_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(first.len(), 1);
    let path = first[0].path();
    let bytes = fs::read(&path)?;

    status::record_for(&home.0, Kind::Codex, &input.project, Action::Start, None)?;
    assert_eq!(fs::read(&path)?, bytes);
    assert_eq!(fs::read_dir(&status_dir)?.count(), 1);

    let failure = se_adoption::invalid("synthetic stale transcript");
    status::record_for(
        &home.0,
        Kind::Codex,
        &input.project,
        Action::Start,
        Some(&failure),
    )?;
    let refusal: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    assert!(
        refusal["refusal"]
            .as_str()
            .is_some_and(|s| s.contains("synthetic stale transcript"))
    );
    status::record_for(&home.0, Kind::Codex, &input.project, Action::Start, None)?;
    let cleared: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    assert!(cleared["refusal"].is_null());
    Ok(())
}

#[test]
fn provider_journals_remain_independent_across_republish_and_remove() -> Check {
    let home = Home::new()?;
    let mut claude = home.registration()?;
    let mut codex = claude.clone();
    codex.settings = native(&home.0.join("config.toml"))?;
    assert!(se_adoption::read_for(&home.0, Kind::Claude)?.is_none());
    assert!(se_adoption::read_for(&home.0, Kind::Codex)?.is_none());

    se_adoption::publish_for(&home.0, Kind::Claude, &claude)?;
    se_adoption::publish_for(&home.0, Kind::Codex, &codex)?;
    let codex_path = home.0.join(Kind::Codex.journal());
    let codex_bytes = fs::read(&codex_path)?;

    claude.installed = true;
    for _ in 0..2 {
        se_adoption::publish_for(&home.0, Kind::Claude, &claude)?;
        let restored = se_adoption::read(&home.0)?.ok_or("no Claude registration")?;
        assert!(restored.installed);
        assert_eq!(restored.settings, claude.settings);
        assert_eq!(fs::read(&codex_path)?, codex_bytes);
    }

    for _ in 0..2 {
        se_adoption::remove(&home.0)?;
        assert!(se_adoption::read(&home.0)?.is_none());
        assert_eq!(fs::read(&codex_path)?, codex_bytes);
    }
    let restored = se_adoption::read_for(&home.0, Kind::Codex)?.ok_or("no Codex registration")?;
    assert!(!restored.installed);
    assert_eq!(restored.settings, codex.settings);
    Ok(())
}

#[test]
fn oversized_adoption_journal_cannot_replace_the_last_readable_registration() -> Check {
    let home = Home::new()?;
    let mut registration = home.registration()?;
    se_adoption::publish(&home.0, &registration)?;
    let journal = home.0.join(Kind::Claude.journal());
    let before = fs::read(&journal)?;

    registration.discovery_refusal = Some("x".repeat(1024 * 1024));
    assert!(se_adoption::publish(&home.0, &registration).is_err());
    assert_eq!(fs::read(&journal)?, before);
    assert!(se_adoption::read(&home.0)?.is_some());

    fs::write(&journal, b"{broken")?;
    assert!(se_adoption::read(&home.0).is_err());
    assert!(se_adoption::read_for(&home.0, Kind::Codex)?.is_none());
    Ok(())
}

#[cfg(feature = "listener")]
#[test]
fn codex_retirement_requires_exact_witness_and_forget_is_idempotent() -> Check {
    use se_adoption::metadata::{authorize, forget};

    let home = Home::new()?;
    let provider = se_proc::native_ipc::observe_ipc_self()?;
    let sessions = home.0.join("sessions");
    fs::create_dir(&sessions)?;
    let path = sessions.join("rollout.jsonl");
    let registration = home.registration()?;
    let generation = se_types::Generation::new(1)?;
    let input = home.input(Kind::Codex, &path)?;
    let mut end = input.clone();
    end.action = Action::End;

    assert!(authorize(&home.0, generation, &registration, &provider, &end).is_err());
    fs::write(&path, format!("{}\n", header(&home.0, THREAD)))?;
    for _ in 0..2 {
        authorize(&home.0, generation, &registration, &provider, &input)?;
    }
    let witnesses = fs::read_dir(&home.0)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("observed-provider-")
        })
        .collect::<Vec<_>>();
    assert_eq!(witnesses.len(), 1);
    let witness = witnesses[0].path();
    assert_eq!(fs::metadata(&witness)?.len(), 32);

    fs::remove_file(&path)?;
    assert!(authorize(&home.0, generation, &registration, &provider, &input).is_err());
    authorize(&home.0, generation, &registration, &provider, &end)?;
    assert!(
        authorize(
            &home.0,
            se_types::Generation::new(2)?,
            &registration,
            &provider,
            &end
        )
        .is_err()
    );

    let mut swapped = end.clone();
    swapped.conversation = ProviderSessionId::new("other-thread")?;
    assert!(authorize(&home.0, generation, &registration, &provider, &swapped).is_err());

    for _ in 0..2 {
        forget(&home.0, generation, &provider.binding(), &end)?;
        assert!(!witness.exists());
    }
    assert!(authorize(&home.0, generation, &registration, &provider, &end).is_err());
    Ok(())
}

#[cfg(feature = "listener")]
#[test]
fn codex_header_bound_applies_even_with_a_valid_thread_and_newline() -> Check {
    let home = Home::new()?;
    let sessions = home.0.join("sessions");
    fs::create_dir(&sessions)?;
    let path = sessions.join("rollout.jsonl");
    let input = home.input(Kind::Codex, &path)?;
    let registration = home.registration()?;
    let valid = header(&home.0, THREAD);
    let max = se_mcp::wire::MAX_FRAME_BYTES;

    let mut bytes = valid.into_bytes();
    bytes.resize(max, b' ');
    bytes.push(b'\n');
    fs::write(&path, &bytes)?;
    assert!(codex::current(&registration, &input)?);

    bytes.insert(max, b' ');
    fs::write(&path, &bytes)?;
    assert!(codex::current(&registration, &input).is_err());
    Ok(())
}
