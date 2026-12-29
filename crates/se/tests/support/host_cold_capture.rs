use crate::*;

pub struct Capture<'a> {
    pub machine_key: &'a Secret,
    pub session_key: &'a Secret,
    pub conversation: &'a ProviderSessionId,
    pub transcript: &'a std::path::Path,
    pub first_line: &'a [u8],
    pub source: RecordId,
}

fn session_credential(
    case: &Capture<'_>,
) -> Result<se_host::client::lease::ClientCredential, Box<dyn std::error::Error>> {
    Ok(se_host::client::lease::ClientCredential::Session(
        copy_secret(case.session_key)?,
    ))
}

fn stop_hook(case: &Capture<'_>) -> Result<se_host::ClaudeHookInput, Box<dyn std::error::Error>> {
    Ok(se_host::ClaudeHookInput {
        kind: se_host::ClaudeHookKind::Stop,
        conversation: case.conversation.clone(),
        claimed_transcript: NativePath::from_local(case.transcript.to_path_buf())?,
        payload: serde_json::Value::Null,
    })
}

struct MultiRecordCapture {
    next: serde_json::Value,
    second: Vec<u8>,
    third: Vec<u8>,
    committed: u64,
}

fn verify_multi_record_capture(
    f: &Fixture,
    endpoint: &se_host::EndpointRecord,
    case: &Capture<'_>,
) -> Result<MultiRecordCapture, Box<dyn std::error::Error>> {
    let replay = ipc::forward_hook(
        endpoint,
        session_credential(case)?,
        stop_hook(case)?,
        &options(),
        ipc::PreReplyPolicy::Fresh,
    )?;
    assert!(
        matches!(replay, se_core::ops::AnyOutput::HookClaude(ref value) if value.value.receipt.as_ref().is_some_and(|receipt| matches!(receipt.result, se_core::ops::hook::CaptureResult::Duplicate)))
    );
    let mut next: serde_json::Value = serde_json::from_slice(case.first_line)?;
    next["uuid"] = serde_json::json!("se-test-record-2");
    let second = serde_json::to_vec(&next)?;
    let mut append = std::fs::OpenOptions::new()
        .append(true)
        .open(case.transcript)?;
    append.write_all(&second)?;
    append.write_all(b"\n")?;
    next["uuid"] = serde_json::json!("se-test-record-3");
    let third = serde_json::to_vec(&next)?;
    append.write_all(&third)?;
    append.write_all(b"\n")?;
    append.sync_all()?;
    let before = turn_events(f)?;
    let captured = ipc::forward_hook(
        endpoint,
        session_credential(case)?,
        stop_hook(case)?,
        &options(),
        ipc::PreReplyPolicy::Fresh,
    )?;
    let se_core::ops::AnyOutput::HookClaude(output) = captured else {
        return Err("multi-record capture returned another family".into());
    };
    assert!(
        output.value.stdout.is_empty(),
        "native provider stdout changed"
    );
    let diagnostics = output
        .diagnostics
        .as_ref()
        .ok_or("multi-record capture omitted diagnostics")?;
    assert_eq!(
        diagnostics.capture_commits.len(),
        2,
        "capture lost an earlier record's measured timing"
    );
    let measured = diagnostics
        .capture_commits
        .iter()
        .map(|value| {
            value.write_timings.validate()?;
            Ok(value.event_id.to_string())
        })
        .collect::<se_types::Result<std::collections::BTreeSet<_>>>()?;
    let after = turn_events(f)?;
    assert_eq!(measured, after.difference(&before).cloned().collect());
    let committed = (case.first_line.len() + second.len() + third.len() + 3) as u64;
    verify_capture(f, case.source, 3, committed)?;
    Ok(MultiRecordCapture {
        next,
        second,
        third,
        committed,
    })
}

fn verify_changed_range_and_partial_capture(
    f: &Fixture,
    endpoint: &se_host::EndpointRecord,
    case: &Capture<'_>,
    mut prior: MultiRecordCapture,
) -> Check {
    // An ordinary native read/write handle supplies FILE_WRITE_DATA on
    // Windows; append-only access cannot demonstrate arbitrary rewrites.
    let mut writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(case.transcript)?;
    let start = prior
        .third
        .windows(b"outside provider text".len())
        .position(|bytes| bytes == b"outside provider text")
        .ok_or("provider text fixture drifted")?;
    let tamper_offset = (case.first_line.len() + prior.second.len() + 2 + start) as u64;
    std::io::Seek::seek(&mut writer, std::io::SeekFrom::Start(tamper_offset))?;
    writer.write_all(b"X")?;
    writer.sync_all()?;
    drop(writer);
    let mut append = std::fs::OpenOptions::new()
        .append(true)
        .open(case.transcript)?;
    prior.next["uuid"] = serde_json::json!("se-test-record-4");
    let fourth = serde_json::to_vec(&prior.next)?;
    append.write_all(&fourth)?;
    append.write_all(b"\n")?;
    append.sync_all()?;
    let committed = prior.committed;
    let error = ipc::forward_hook(
        endpoint,
        session_credential(case)?,
        stop_hook(case)?,
        &options(),
        ipc::PreReplyPolicy::Fresh,
    )
    .err()
    .ok_or("changed committed source range advanced capture")?;
    assert!(
        matches!(error.body.detail(), se_types::Detail::SourceUnreadable(_)),
        "wrong source-change refusal: {error}"
    );
    verify_capture(f, case.source, 3, committed)?;
    // Restore exactly this fixture's changed byte. The next complete turn
    // then commits before a following malformed provider line is refused.
    let mut restore = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(case.transcript)?;
    std::io::Seek::seek(&mut restore, std::io::SeekFrom::Start(tamper_offset))?;
    restore.write_all(&prior.third[start..start + 1])?;
    restore.sync_all()?;
    drop(restore);
    append.write_all(b"{malformed-provider-record}\n")?;
    append.sync_all()?;
    let before_partial = turn_events(f)?;
    let partial = ipc::forward_hook(
        endpoint,
        session_credential(case)?,
        stop_hook(case)?,
        &options(),
        ipc::PreReplyPolicy::Fresh,
    )
    .err()
    .ok_or("malformed trailing provider record returned success")?;
    let wire = serde_json::to_value(partial.body.detail())?;
    assert_eq!(
        wire["code"], "capture-incomplete",
        "partial capture lost confirmed work: {partial}"
    );
    let confirmed = wire["detail"]["committed_events"]
        .as_array()
        .ok_or("confirmed capture events")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or("confirmed event string")
        })
        .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
    let after_partial = turn_events(f)?;
    assert_eq!(
        confirmed,
        after_partial.difference(&before_partial).cloned().collect()
    );
    assert_eq!(confirmed.len(), 1);
    let keys = wire["detail"]["natural_keys"]
        .as_array()
        .ok_or("confirmed capture natural keys")?;
    assert_eq!(keys.len(), 1);
    let natural = keys[0].as_str().ok_or("confirmed natural key string")?;
    assert!(natural.contains(case.conversation.as_str()) && natural.contains("se-test-record-4"));
    verify_capture(f, case.source, 4, committed + fourth.len() as u64 + 1)
}

/// Protects: cold native capture — a new authenticated host reopens the prior trusted pin, preserves every multi-record commit timing and confirmed partial key, and refuses changes to the last cursor-anchored raw range without blocking unrelated writes.
/// Returns true only when the detached subcase actually ran. Its caller keeps
/// the coverage that needs no detached host and must not claim this part.
pub fn check(f: &Fixture, case: Capture<'_>) -> Result<bool, Box<dyn std::error::Error>> {
    // This subcase is built on a detached native host. Name it where the venue
    // cannot create one, and let the caller report only what it executed.
    if crate::detachment_venue::hosted_runner_without_breakaway() {
        println!(
            "NOT RUN host_e3::listener_message_working_and_hook::cold_capture: {}",
            crate::detachment_venue::HOSTED_REASON
        );
        return Ok(false);
    }
    let machine =
        route::identity::require_machine(&route::files::Files::open(&f.options.state_directory)?)?;
    let reaper = crate::reaper_guard::arm(f)?;
    let ready = host::start(
        &f.options.state_directory,
        &f.options.state_directory.join("config.toml"),
        machine,
        &bound()?,
    )
    .map_err(|error| format!("cold native startup {error:?}"))?;
    let _cleanup = crate::reaper_guard::ReaperGuard::attach(reaper, &ready, case.machine_key);
    let outcome = (|| -> Check {
        let prior = verify_multi_record_capture(f, &ready.endpoint, &case)?;
        verify_changed_range_and_partial_capture(f, &ready.endpoint, &case, prior)?;
        let independent = ipc::forward(
            &ready.endpoint,
            session_credential(&case)?,
            se_core::ops::AnyOp::MessageSend(se_core::ops::MessageSend {
                quiet: false,
                to: Some(f.b.as_str().into()),
                body: "capture refusal leaves message available".into(),
                kind: Default::default(),
                refs: vec![],
                reply_to: None,
                supersedes: None,
                work: None,
                idempotency_key: key("cold-independent")?,
            }),
            &Default::default(),
            None,
            &options(),
        )?;
        assert_eq!(serde_json::to_value(independent)?["state"], "committed");
        Ok(())
    })();
    stop_native(&ready.endpoint, case.machine_key, "cold-stop")?;
    wait_native_exit(&ready.ready.identity)?;
    outcome?;
    println!(
        "PASS cold_capture: trusted prior pin, native restart, replay/append, every committed timing, exact durable cursor, keyed partial capture, changed-range refusal and independent message"
    );
    Ok(true)
}

fn turn_events(
    f: &Fixture,
) -> Result<std::collections::BTreeSet<String>, Box<dyn std::error::Error>> {
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    let turns = snapshot.turns(f.a.clone(), budget(10, 65536, None)?)?;
    let events = turns
        .items()
        .iter()
        .map(|value| value.header.event.to_string())
        .collect();
    snapshot.close()?;
    Ok(events)
}
