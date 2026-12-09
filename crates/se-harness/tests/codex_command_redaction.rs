//! A captured Codex command keeps no credential, whichever view is read first.
#![cfg(feature = "listener")]
use se_core::ops::transcript::{Position, tool::Target};
use se_harness::tool_capture::codex;
use se_store::{Provider, RecordId, RecordIdentity};
use se_types::{AgentId, SessionId};
use serde_json::{Value, json};

type Check = Result<(), Box<dyn std::error::Error>>;

fn item(command: &str) -> Value {
    json!({"type":"commandExecution","id":"secret-item","command":command,"status":"completed","exitCode":0})
}

#[test]
fn rollout_command_is_redacted_and_still_matches_both_rpc_views() -> Check {
    let conversation = "secret-thread".parse()?;
    let raw = "deploy --token synthetic-rollout-secret";
    let native = json!({"type":"event_msg","payload":{"type":"item_completed",
        "thread_id":"secret-thread","turn_id":"turn","item":item(raw)}});
    let fact =
        codex::decode(&serde_json::to_vec(&native)?, &conversation)?.ok_or("command skipped")?;
    assert!(matches!(&fact.target, Target::Command(text) if text == "deploy --token [redacted]"));
    let session = SessionId::from_parts(1, [1; 10])?;
    let agent = AgentId::from_parts(1, [2; 10])?;
    let source = RecordId::from_parts(1, [4; 10])?;
    let position = Position {
        offset: 0,
        length: 1,
    };
    let record = fact.record((&session, &agent), Provider::Codex, source, position)?;
    assert!(!record.body()?.as_str().contains("synthetic-rollout-secret"));
    let observed = record.captured_tool.as_ref().ok_or("command metadata")?;
    // The raw RPC text redacts to the same command; Codex's own redaction is
    // not a contradiction of the kept record.
    for shown in [raw, "deploy --token [REDACTED_SECRET]"] {
        let rpc = json!({"method":"item/completed","params":{"threadId":"secret-thread",
            "turnId":"turn","item":item(shown)}});
        let notified = codex::notification(&rpc, &conversation)?.ok_or("RPC command skipped")?;
        if shown.contains("[REDACTED_SECRET]") {
            assert!(matches!(&notified.target, Target::Command(text) if text == shown));
        }
        assert!(notified.matches(observed)?, "{shown} no longer matches");
    }
    Ok(())
}
