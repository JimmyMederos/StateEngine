use se_core::ops::AnyOp;
use se_mcp::{
    McpBackend, McpReply, dispatch,
    prompt::{
        ManagedStartupHeader, StartupAssignmentScope, StartupAssignments, StartupCount, StartupNote,
    },
};
use se_types::{AgentId, ProjectId, Result, SeError, Secret};
use serde_json::{Value, json};
use std::sync::Arc;

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

struct StaticBackend {
    limit: usize,
    reply: Option<std::result::Result<Value, SeError>>,
}

impl McpBackend for StaticBackend {
    async fn check_session(&mut self, _capability: Arc<Secret>) -> Result<()> {
        Ok(())
    }
    async fn call(&mut self, _capability: Arc<Secret>, _operation: AnyOp) -> Result<Value> {
        self.reply
            .take()
            .unwrap_or_else(|| Err(SeError::invalid("test", "reply")))
    }
    fn response_limit(&self) -> usize {
        self.limit
    }
}

async fn send(
    backend: &mut StaticBackend,
    request: Value,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let body = serde_json::to_vec(&request)?;
    let capability = Arc::new(Secret::new(vec![1; 32])?);
    match dispatch(&body, Some(capability), backend).await {
        McpReply::Json(reply) => Ok(reply),
        McpReply::Accepted => Err("expected JSON-RPC reply".into()),
    }
}

#[test]
fn managed_startup_header_sanitizes_seat_and_project_labels() -> Check {
    let header = ManagedStartupHeader {
        seat_name: "lead\u{202e}\u{200b}\u{e0041}".into(),
        agent_id: AgentId::from_parts(1_700_000_000_000, [1; 10])?,
        project_name: "repo\u{200d}\u{00ad}\nfake".into(),
        project_id: ProjectId::from_parts(1_700_000_000_000, [2; 10])?,
        unread_mail: StartupCount::Exact(0),
        assignments: StartupAssignments::Observed {
            scope: StartupAssignmentScope::Own,
            mine_open: 0,
            mine_working: 0,
            mine_blocked: 0,
            project_total: 0,
            complete: true,
        },
        saved_note: StartupNote::None,
        earlier: Ok(None),
        chief: false,
    };
    let rendered = header.render();
    assert!(!rendered.contains('\u{202e}'));
    assert!(!rendered.contains('\u{200b}'));
    assert!(!rendered.contains('\u{e0041}'));
    assert!(!rendered.contains('\u{200d}'));
    assert!(!rendered.contains('\u{00ad}'));
    assert!(rendered.contains("\\u{202e}"));
    assert!(rendered.contains("\\u{e0041}"));
    assert!(rendered.contains("\\nfake"));
    Ok(())
}

#[tokio::test]
async fn oversized_escaped_id_refusal_drops_id_to_null_within_limit() -> Check {
    let limit = 2048;
    let mut backend = StaticBackend {
        limit,
        reply: Some(Ok(json!({"ok": true}))),
    };
    // 500 U+061C chars expand 3x under terminal JSON escaping (> 2048 bytes).
    let huge_id = "\u{061c}".repeat(500);
    let reply = send(
        &mut backend,
        json!({
            "jsonrpc": "2.0",
            "id": huge_id,
            "method": "tools/call",
            "params": {"name": "stateengine_status", "arguments": {}}
        }),
    )
    .await?;
    assert_eq!(reply["id"], Value::Null);
    assert!(reply["error"].is_object(), "expected refusal: {reply}");
    let mut encoded = Vec::new();
    se_types::terminal::write_json(&mut encoded, &reply)?;
    assert!(
        encoded.len() <= limit,
        "refusal exceeded wire limit: {} > {}",
        encoded.len(),
        limit
    );
    Ok(())
}

#[tokio::test]
async fn atlas_error_wire_budget_measures_terminal_escaped_bytes() -> Check {
    let limit = 8192;
    // Fits raw JSON <= 8192 bytes, but U+E0041 expands 3x under terminal escaping.
    let tag_pad = "\u{e0041}".repeat(720);
    let mut backend = StaticBackend {
        limit: 65536,
        reply: Some(Err(SeError::invalid("atlas query", &tag_pad))),
    };
    let reply = send(
        &mut backend,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "stateengine_atlas",
                "arguments": {"query": "demo", "byte_budget": limit}
            }
        }),
    )
    .await?;
    assert!(
        reply["error"].is_object(),
        "expected budget refusal when terminal escaping exceeds byte_budget: {reply}"
    );
    assert_eq!(reply["id"], Value::Null);
    let mut encoded = Vec::new();
    se_types::terminal::write_json(&mut encoded, &reply)?;
    assert!(
        encoded.len() <= limit,
        "encoded {} > {limit}",
        encoded.len()
    );
    Ok(())
}

#[tokio::test]
async fn ping_unknown_and_capability_refusals_respect_wire_budget_for_escaped_id() -> Check {
    let limit = 2048;
    let huge_id = "\u{200b}".repeat(500);
    for (cap, request) in [
        (
            Some(Arc::new(Secret::new(vec![1; 32])?)),
            json!({"jsonrpc": "2.0", "id": huge_id, "method": "ping"}),
        ),
        (
            Some(Arc::new(Secret::new(vec![1; 32])?)),
            json!({"jsonrpc": "2.0", "id": huge_id, "method": "no/such_method"}),
        ),
        (
            None,
            json!({
                "jsonrpc": "2.0",
                "id": huge_id,
                "method": "tools/call",
                "params": {"name": "stateengine_status", "arguments": {}}
            }),
        ),
    ] {
        let mut backend = StaticBackend {
            limit,
            reply: Some(Ok(json!({"ok": true}))),
        };
        let body = serde_json::to_vec(&request)?;
        let McpReply::Json(reply) = dispatch(&body, cap, &mut backend).await else {
            return Err("expected JSON-RPC reply".into());
        };
        assert_eq!(reply["id"], Value::Null, "expected null id: {reply}");
        assert!(reply["error"].is_object(), "expected refusal: {reply}");
        let mut encoded = Vec::new();
        se_types::terminal::write_json(&mut encoded, &reply)?;
        assert!(
            encoded.len() <= limit,
            "reply exceeded wire limit: {} > {}",
            encoded.len(),
            limit
        );
    }
    Ok(())
}
