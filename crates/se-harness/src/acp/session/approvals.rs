//! Permission requests that wait for the Owner: what waits, who answers it and
//! when it stops waiting. Every answer is chosen under the session lock, so a
//! request gets exactly one.
use super::*;
use crate::acp::correlate::CallFacts;
use crate::harness::binding::{ApprovalAnswer, ApprovalDecision, PendingApproval};

/// An answer already chosen for a request, not yet written to the agent.
pub(super) struct Reply {
    pub request: u64,
    pub rpc_id: Value,
    pub response: Value,
}

impl Session {
    /// What waits for the Owner; nothing once the session failed, because it
    /// takes no answer anymore.
    pub fn pending_approvals(&self) -> Result<Vec<PendingApproval>> {
        let state = self.lock()?;
        if state.failure.is_some() {
            return Ok(Vec::new());
        }
        let forms = state.forms.waiting();
        Ok(state
            .permissions
            .values()
            .filter(|p| !p.view.response_uncertain)
            .map(|p| PendingApproval {
                harness_request_id: format!("acp:{}", p.view.request),
                tool: p.tool_label(),
                summary: p.summary(),
                grant: se_core::ops::ApprovalGrant::ONE_CALL,
                requested_at_us: p.requested_at_us,
            })
            .chain(forms)
            .collect())
    }

    pub async fn resolve_approval(
        &self,
        harness_request_id: &str,
        answer: ApprovalAnswer<'_>,
        cx: CallContext,
    ) -> Result<()> {
        let request: u64 = harness_request_id
            .strip_prefix("acp:")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                SeError::invalid("ACP approval ID", "a pending `acp:<number>` request")
            })?;
        if cx.timeout.is_zero() {
            return Err(failure(
                "ACP permission",
                "approval response deadline already expired before sending",
            ));
        }
        // An update that already arrived may change the call, so it goes first.
        let until = crate::acp::until(&cx)?;
        self.synchronize(until).await?;
        let cx = remaining(&cx, until)?;
        let reply = {
            let mut state = self.lock()?;
            decide(&mut state, request, &answer)?
        };
        self.signal();
        let sent = self.connection.respond(reply.rpc_id, reply.response, cx);
        if let Err(error) = sent.await {
            if let Ok(mut state) = self.lock() {
                state.permissions.remove(&request);
            }
            let _ = self.fail(error.body.clone());
            self.signal();
            return Err(error);
        }
        self.lock()?.permissions.remove(&request);
        self.signal();
        Ok(())
    }

    /// Write answers that were chosen without the Owner. The host is woken
    /// first, so an approval leaves its list before the agent reads the answer.
    pub(super) async fn send_replies(&self, replies: Vec<Reply>) -> Result<()> {
        if replies.is_empty() {
            return Ok(());
        }
        self.notify_owner();
        for reply in replies {
            self.connection
                .respond(reply.rpc_id, reply.response, self.reply_cx())
                .await?;
            self.lock()?.permissions.remove(&reply.request);
            self.signal();
        }
        Ok(())
    }
}

/// Choose the Owner's answer for a request that still waits for one.
fn decide(state: &mut State, request: u64, answer: &ApprovalAnswer<'_>) -> Result<Reply> {
    ready(state)?;
    let waiting = state.permissions.get_mut(&request);
    let permission = waiting
        .filter(|permission| !permission.view.response_uncertain)
        .ok_or_else(|| {
            SeError::invalid(
                "ACP approval",
                "an active pending permission request on this session",
            )
        })?;
    let option = permission.answer(answer)?.cloned();
    let option_id = option.as_ref().map(|option| option.id.as_str());
    let mut response = permission.select(option_id)?;
    let rpc_id = permission.id.clone();
    match (answer.decision, &option) {
        (ApprovalDecision::Approve, Some(option)) => {
            let detail = permission.describe_approval(option);
            if let Some(active) = state.active.as_mut() {
                active.record_approval(detail)?;
            }
        }
        (ApprovalDecision::Approve | ApprovalDecision::Deny, _) => {
            let reason = answer.reason.filter(|reason| !reason.trim().is_empty());
            let reason = reason
                .or(permission.policy_reason)
                .unwrap_or("Denied by Owner.");
            let reason = permission.describe_refusal(reason);
            let tool = permission.tool_call_id.clone();
            record_permission_refusal(state, request, tool.as_deref(), reason, &mut response)?;
        }
    }
    Ok(Reply {
        request,
        rpc_id,
        response,
    })
}

/// A yes covers the call the Owner read. An update that makes it another call
/// ends every approval still waiting for it, unless the Owner answered first.
pub(super) fn end_changed(state: &mut State, update: &Value) -> Result<Vec<Reply>> {
    let kind = update.get("sessionUpdate").and_then(Value::as_str);
    let id = update.get("toolCallId").and_then(Value::as_str);
    let (Some("tool_call" | "tool_call_update"), Some(id)) = (kind, id) else {
        return Ok(Vec::new());
    };
    if state.permissions.is_empty() {
        return Ok(Vec::new());
    }
    let said = CallFacts::of(update);
    let mut ended = Vec::new();
    for (request, permission) in &mut state.permissions {
        let changed = permission.changed_by(&said);
        if permission.view.response_uncertain
            || permission.tool_call_id.as_deref() != Some(id)
            || changed.is_empty()
        {
            continue;
        }
        let reason = permission.describe_refusal(&format!(
            "The harness changed this tool call ({}) while it waited for the Owner, so its approval was cancelled.",
            changed.join(", ")
        ));
        let reply = Reply {
            request: *request,
            rpc_id: permission.id.clone(),
            response: permission.select(None)?,
        };
        ended.push((reply, reason));
    }
    ended
        .into_iter()
        .map(|(mut reply, reason)| {
            let Reply {
                request, response, ..
            } = &mut reply;
            record_permission_refusal(state, *request, Some(id), reason, response)?;
            Ok(reply)
        })
        .collect()
}

pub(super) fn ensure_permission_slot(state: &State, id: &Value) -> Result<()> {
    let busy = state.active.is_none()
        || state.permissions.len() >= 32
        || state.permissions.values().any(|v| &v.id == id);
    (!busy).then_some(()).ok_or_else(|| {
        failure(
            "ACP permission",
            "no active prompt, duplicate request or permission bound exceeded",
        )
    })
}

pub(super) fn record_permission_refusal(
    state: &mut State,
    request: u64,
    tool: Option<&str>,
    reason: String,
    response: &mut Value,
) -> Result<()> {
    if let Some(active) = state.active.as_mut() {
        if let Some(tool) = tool {
            active.refused_tool(tool)?;
        }
        active.record_refusal(reason.clone())?;
    }
    response["_meta"] = json!({"stateengine.dev/refusal_reason": &reason});
    state.permission_refusal = Some(PermissionRefusal { request, reason });
    Ok(())
}
