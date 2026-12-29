//! Request-scoped host-autostart classification on local MCP validation refusals.
use se_core::ops::AnyOp;
use se_mcp::{McpBackend, McpPrincipal, McpReply, dispatch};
use se_types::{ProjectId, Result, Secret};
use serde_json::{Value, json};
use std::sync::Arc;

struct GuestAutostartBackend {
    principal: McpPrincipal,
    next_started_host: bool,
    request_started_host: bool,
    principal_calls: usize,
    calls: usize,
}

impl McpBackend for GuestAutostartBackend {
    async fn check_session(&mut self, _capability: Arc<Secret>) -> Result<()> {
        Ok(())
    }

    async fn call(&mut self, _capability: Arc<Secret>, _operation: AnyOp) -> Result<Value> {
        self.calls += 1;
        Ok(json!({ "ok": true }))
    }

    async fn bound_principal(&mut self, _capability: Arc<Secret>) -> Result<McpPrincipal> {
        self.principal_calls += 1;
        Ok(self.principal.clone())
    }

    fn response_limit(&self) -> usize {
        65_536
    }

    fn capability(
        &mut self,
        _metadata: Option<&Value>,
        _supplied: Option<Arc<Secret>>,
    ) -> Result<Option<Arc<Secret>>> {
        self.request_started_host = self.next_started_host;
        Ok(Some(Arc::new(Secret::new(b"guest-ticket".to_vec())?)))
    }

    fn request_started_host(&self) -> bool {
        self.request_started_host
    }

    fn clear_request_started_host(&mut self) {
        self.request_started_host = false;
    }
}

fn tool_error_payload(reply: McpReply) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let McpReply::Json(envelope) = reply else {
        return Err("expected JSON reply".into());
    };
    assert_eq!(envelope["result"]["isError"], json!(true), "{envelope}");
    let text = envelope["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing tool error text")?;
    Ok(serde_json::from_str(text)?)
}

/// Protects: when resolving a guest capability auto-starts the host, a local
/// argument validation or decode refusal in that same MCP request reports
/// `committed: "unknown"` instead of `"no"`, and the autostart flag clears
/// when the request finishes so the next request still reports `committed: "no"`.
#[tokio::test]
async fn guest_autostart_guards_local_validation_without_leaking_to_next_request()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let bound_project: ProjectId = "prj_00000000-0000-7000-8000-000000000001".parse()?;
    let wrong_project = "prj_00000000-0000-7000-8000-000000000099";
    let mut backend = GuestAutostartBackend {
        principal: McpPrincipal {
            project: bound_project,
            agent: None,
        },
        next_started_host: true,
        request_started_host: false,
        principal_calls: 0,
        calls: 0,
    };

    let mismatched_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "stateengine_status",
            "arguments": { "project_id": wrong_project }
        }
    }))?;

    // Request #1: capability() auto-started the host, then local caller assertion fails.
    let first = tool_error_payload(dispatch(&mismatched_req, None, &mut backend).await)?;
    assert_eq!(backend.principal_calls, 1);
    assert_eq!(first["code"], "usage-invalid-value", "{first}");
    assert!(
        first["message"]
            .as_str()
            .is_some_and(|m| m.contains("project_id") && m.contains("bound value")),
        "{first}"
    );
    assert_eq!(first["committed"], "unknown", "{first}");
    assert!(
        !backend.request_started_host,
        "flag must clear after request"
    );
    assert_eq!(backend.calls, 0);

    // Request #2: host already running (started_host = false); same local refusal stays "no".
    backend.next_started_host = false;
    let second = tool_error_payload(dispatch(&mismatched_req, None, &mut backend).await)?;
    assert_eq!(backend.principal_calls, 2);
    assert_eq!(second["code"], "usage-invalid-value", "{second}");
    assert!(
        second["message"]
            .as_str()
            .is_some_and(|m| m.contains("project_id") && m.contains("bound value")),
        "{second}"
    );
    assert_eq!(second["committed"], "no", "{second}");
    assert_eq!(backend.calls, 0);

    // Request #3 & #4: same isolation for local decode_tool failures (unknown tool).
    let unknown_tool_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "nonexistent_tool",
            "arguments": {}
        }
    }))?;
    backend.next_started_host = true;
    let third = tool_error_payload(dispatch(&unknown_tool_req, None, &mut backend).await)?;
    assert_eq!(third["committed"], "unknown", "{third}");
    assert!(!backend.request_started_host);

    backend.next_started_host = false;
    let fourth = tool_error_payload(dispatch(&unknown_tool_req, None, &mut backend).await)?;
    assert_eq!(fourth["committed"], "no", "{fourth}");
    Ok(())
}
