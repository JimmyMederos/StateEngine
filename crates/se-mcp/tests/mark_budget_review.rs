//! Bug: `stateengine_chief_read` skipped the pre-mark reply budget, so the
//! host could durably mark a large escalation read and the oversized MCP
//! reply then discarded its body; it also refused the advertised `msg_id`.
use se_core::ops::AnyOp;
use se_mcp::{McpBackend, McpReply, dispatch};
use se_types::{Result, Secret};
use serde_json::{Value, json};
use std::sync::Arc;

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

const MESSAGE: &str = "msg_01a20a75-0000-7000-8000-000000000001";
/// The reply room the transport keeps outside the body copies.
const RESERVED: usize = 8192;

/// Records the budget of every marking read that reaches the host.
struct Recorder {
    limit: usize,
    budgets: Vec<u32>,
}

impl McpBackend for Recorder {
    async fn check_session(&mut self, _capability: Arc<Secret>) -> Result<()> {
        Ok(())
    }
    async fn call(&mut self, _capability: Arc<Secret>, operation: AnyOp) -> Result<Value> {
        match operation {
            AnyOp::MessageRead(input) => self.budgets.push(input.budget),
            AnyOp::ChiefRead(input) => self.budgets.push(input.budget),
            other => return Err(se_types::SeError::invalid(other.meta().name, "a mail read")),
        }
        Ok(json!({}))
    }
    fn response_limit(&self) -> usize {
        self.limit
    }
}

async fn read(recorder: &mut Recorder, tool: &str, arguments: Value) -> Result<Value> {
    let request = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                         "params": {"name": tool, "arguments": arguments}});
    let body = serde_json::to_vec(&request)
        .map_err(|error| se_types::SeError::invalid("request", &error.to_string()))?;
    let capability = Arc::new(Secret::new(vec![7; 32])?);
    match dispatch(&body, Some(capability), recorder).await {
        McpReply::Json(reply) => Ok(reply),
        McpReply::Accepted => Err(se_types::SeError::invalid("reply", "a JSON-RPC response")),
    }
}

fn reads() -> [(&'static str, Value); 2] {
    [
        (
            "stateengine_msg_read",
            json!({"message_id": MESSAGE, "budget": 1_048_576}),
        ),
        (
            "stateengine_chief_read",
            json!({"target_project": "demo", "msg_id": MESSAGE, "budget": 1_048_576}),
        ),
    ]
}

/// Every catalogued read that marks mail read is exercised below; a new one
/// fails here until the MCP pre-mark budget covers it.
#[test]
fn the_marking_reads_are_exactly_message_and_chief_read() {
    let mut marking: Vec<&str> = se_core::ops::CATALOGUE
        .iter()
        .filter(|meta| meta.family.name == "se.message-read" && meta.mutates())
        .map(|meta| meta.name)
        .collect();
    marking.sort_unstable();
    assert_eq!(marking, ["chief.read", "message.read"]);
}

#[tokio::test]
async fn both_marking_reads_fit_the_reply_before_the_host_marks() -> Check {
    let limit = 64 * 1024;
    for (tool, arguments) in reads() {
        let mut recorder = Recorder {
            limit,
            budgets: Vec::new(),
        };
        let reply = read(&mut recorder, tool, arguments).await?;
        assert_eq!(reply["result"]["isError"], false, "{tool}: {reply}");
        // One structured and two encoded copies share what the id and the
        // reserved room leave; the id `7` is one byte.
        let expected = u32::try_from((limit - 1 - RESERVED) / 3)?;
        assert_eq!(recorder.budgets, [expected], "{tool}");
    }
    Ok(())
}

#[tokio::test]
async fn a_reply_without_room_refuses_before_any_mark() -> Check {
    for (tool, arguments) in reads() {
        let mut recorder = Recorder {
            limit: RESERVED + 1024,
            budgets: Vec::new(),
        };
        let reply = read(&mut recorder, tool, arguments).await?;
        assert!(reply.get("error").is_some(), "{tool}: {reply}");
        assert!(recorder.budgets.is_empty(), "{tool} reached the host");
    }
    Ok(())
}

/// Every MCP tool whose input names a message by `message_id`, from the
/// catalogue, also decodes the advertised `msg_id` spelling, never both.
#[test]
fn every_message_id_tool_decodes_the_msg_id_alias() -> Check {
    let mut checked = Vec::new();
    for meta in se_core::ops::CATALOGUE {
        let se_core::registry::McpExposure::Tool { name: tool, .. } = meta.mcp else {
            continue;
        };
        let (input, _) = se_core::ops::schemas(meta.name).ok_or("catalogued schema")?;
        let Some(properties) = input.get("properties").and_then(Value::as_object) else {
            continue;
        };
        if !properties.contains_key("message_id") {
            continue;
        }
        let mut arguments = json!({"msg_id": MESSAGE});
        if properties.contains_key("target_project") {
            arguments["target_project"] = json!("demo");
        }
        se_core::ops::decode_tool(tool, arguments.clone())?;
        arguments["message_id"] = json!(MESSAGE);
        assert!(
            se_core::ops::decode_tool(tool, arguments).is_err(),
            "{tool} accepted both spellings"
        );
        checked.push(tool);
    }
    checked.sort_unstable();
    // The Chief of Staff's mail tools are among them, not only stateengine_msg_*.
    assert!(checked.contains(&"stateengine_chief_read"), "{checked:?}");
    assert!(
        checked.contains(&"stateengine_chief_dismiss"),
        "{checked:?}"
    );
    Ok(())
}

#[tokio::test]
async fn escaped_request_id_clamps_and_refuses_before_any_mark() -> Check {
    let capability = Arc::new(Secret::new(vec![7; 32])?);
    // 170,000 U+061C chars are 340,002 bytes in raw JSON but 1,020,002 bytes
    // after terminal JSON escaping: budget must clamp to 6,794 (< 16 KiB).
    let tight_id = "\u{061c}".repeat(170_000);
    let expected = u32::try_from((1_048_576 - 1_020_002 - RESERVED) / 3)?;
    for (tool, arguments) in reads() {
        let mut recorder = Recorder {
            limit: 1_048_576,
            budgets: Vec::new(),
        };
        let request = json!({
            "jsonrpc": "2.0",
            "id": tight_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        });
        let body = serde_json::to_vec(&request)?;
        let McpReply::Json(reply) =
            dispatch(&body, Some(Arc::clone(&capability)), &mut recorder).await
        else {
            return Err("expected json reply".into());
        };
        assert_eq!(reply["result"]["isError"], false, "{tool}: {reply}");
        assert_eq!(recorder.budgets, [expected], "{tool}");
    }
    // 173,500 U+061C chars expand to 1,041,002 bytes (> 1 MiB - RESERVED),
    // so the read must refuse before reaching the host.
    let huge_id = "\u{061c}".repeat(173_500);
    for (tool, arguments) in reads() {
        let mut recorder = Recorder {
            limit: 1_048_576,
            budgets: Vec::new(),
        };
        let request = json!({
            "jsonrpc": "2.0",
            "id": huge_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        });
        let body = serde_json::to_vec(&request)?;
        let McpReply::Json(reply) =
            dispatch(&body, Some(Arc::clone(&capability)), &mut recorder).await
        else {
            return Err("expected json reply".into());
        };
        assert!(reply.get("error").is_some(), "{tool}: {reply}");
        assert!(
            recorder.budgets.is_empty(),
            "{tool} marked mail read despite terminal-escaped request ID exhausting the reply limit"
        );
    }
    Ok(())
}
