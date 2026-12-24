//! One ACP session with a turn open, driven over the shared in-memory
//! transport. Its locked policy asks the Owner about all but reading.
use crate::acp_fake_io::{Check, FakeIo, cx};
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    ProviderTransport,
    acp::{Connection, PermissionPolicy, Session, WorkspaceAccess},
    harness::binding::{ApprovalAnswer, ApprovalDecision, PendingApproval},
};
use se_types::Generation;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

/// Locked asks the Owner about everything but reading and searching.
pub fn ask_about_everything() -> PermissionPolicy {
    asking(Preset::Locked)
}

pub fn asking(preset: Preset) -> PermissionPolicy {
    PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    })
}

/// One plain yes and one plain no.
pub fn yes_or_no() -> Value {
    json!([
        {"optionId": "yes", "name": "Allow once", "kind": "allow_once"},
        {"optionId": "no", "name": "Reject", "kind": "reject_once"}])
}

pub struct Acp {
    pub io: Arc<FakeIo>,
    pub session: Arc<Session>,
}

impl Acp {
    pub async fn open() -> Check<Self> {
        Self::open_with(ask_about_everything()).await
    }

    pub async fn open_with(policy: PermissionPolicy) -> Check<Self> {
        Self::open_attached(policy, vec![]).await
    }

    /// The same with these MCP servers attached to the session.
    pub async fn open_attached(policy: PermissionPolicy, servers: Vec<Value>) -> Check<Self> {
        let io = FakeIo::new();
        let (conn, incoming) = Connection::open(
            io.clone(),
            ProviderTransport::console(),
            Generation::new(1)?,
        )
        .await;
        let session = Session::retain(
            conn,
            incoming,
            policy,
            WorkspaceAccess::ReadWrite,
            Arc::new(|| Box::pin(async { false })),
        )
        .await;
        let s = session.clone();
        let (init, reply) = tokio::join!(s.initialize(cx()?), async {
            let request = io.write(0).await?;
            io.emit(json!({"jsonrpc": "2.0", "id": request["id"],
                "result": {"protocolVersion": 1, "agentCapabilities": {}}}))
        });
        init?;
        reply?;
        let (opened, reply) =
            tokio::join!(s.open("/work", servers, None, "", false, cx()?), async {
                let request = io.write(1).await?;
                io.emit(json!({"jsonrpc": "2.0", "id": request["id"],
                    "result": {"sessionId": "conv-1"}}))
            });
        opened?;
        reply?;
        session.prompt("k1".into(), "work".into(), cx()?).await?;
        Ok(Self { io, session })
    }

    pub fn update(&self, update: Value) -> Check {
        self.io
            .emit(json!({"jsonrpc": "2.0", "method": "session/update",
                "params": {"sessionId": "conv-1", "update": update}}))
    }

    pub fn request(&self, id: usize, tool: Value, options: Value) -> Check {
        self.io.emit(json!({"jsonrpc": "2.0", "id": 100 + id,
            "method": "session/request_permission",
            "params": {"sessionId": "conv-1", "toolCall": tool, "options": options}}))
    }

    /// Ask with one yes and one no. `id` approvals must wait already.
    pub async fn ask(&self, id: usize, tool: Value) -> Check<PendingApproval> {
        self.request(id, tool, yes_or_no())?;
        self.waiting(id + 1)
            .await?
            .pop()
            .ok_or("no approval".into())
    }

    pub async fn waiting(&self, count: usize) -> Check<Vec<PendingApproval>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let waiting = self.session.pending_approvals()?;
            if waiting.len() == count {
                return Ok(waiting);
            }
            if tokio::time::Instant::now() >= deadline {
                let failure = self.session.observe()?.failure;
                return Err(format!("{} wait, not {count}: {failure:?}", waiting.len()).into());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub async fn decide(
        &self,
        id: &str,
        decision: ApprovalDecision,
        option_id: Option<&str>,
    ) -> se_types::Result<()> {
        let answer = ApprovalAnswer {
            decision,
            option_id,
            reason: None,
        };
        self.session.resolve_approval(id, answer, cx()?).await
    }

    /// Every answer the agent got for request `id`, once there is one.
    pub async fn replies(&self, id: usize) -> Check<Vec<Value>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let writes = self.io.writes.lock().map_err(|_| "poisoned")?.clone();
            let mut replies = writes;
            replies.retain(|v| v["id"] == 100 + id && v.get("result").is_some());
            if !replies.is_empty() {
                return Ok(replies);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("no answer to request {id}").into());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub async fn outcome(&self, id: usize) -> Check<Value> {
        let replies = self.replies(id).await?;
        assert_eq!(replies.len(), 1, "{replies:?}");
        Ok(replies[0]["result"]["outcome"].clone())
    }
}
