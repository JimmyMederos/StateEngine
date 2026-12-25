//! Approvals of a paired machine are the Owner's alone on this side too.
use crate::{owner::*, owner_ipc::*};
use se_host::{IpcRequest, external::ExternalRequest};
use se_types::{
    AgentId, Code, ProjectId,
    remote::{RemoteApprovalDecide, RemoteApprovalList, RemoteTarget},
};
use serde_json::{Value, json};
use std::fs;

const APPROVAL: &str = "apr_0000000000000001";

/// Protects: neither a managed agent, whether it presents its session or hides
/// it, nor an external seat reads or answers what waits on a paired machine.
/// The refusal comes before the machine's name is looked up. A build without
/// remote support has no such command, and its host refuses a seat all the same.
#[test]
fn no_agent_session_reaches_a_paired_machines_approvals() -> Check {
    let owner = Owner::new("owner-remote-approvals")?;
    let results = owner.root.path().join("results.json");
    let mut probes = Vec::new();
    for args in [
        &["remote", "approvals", "--host", "box"][..],
        &["remote", "approve", "--host", "box", APPROVAL],
        &["remote", "deny", "--host", "box", APPROVAL],
    ] {
        for drop_session in [false, true] {
            probes.push(json!({ "args": args, "drop_session": drop_session }));
        }
    }
    let expected = probes.len();
    let probes = Value::from(probes);
    let stub = write_acp_stub(owner.root.path(), "probe.py", &probes, Some(&results))?;
    let command = stub.display().to_string();
    owner.json(&["harness", "add", "probe", "--command", &command])?;
    owner.json(&["agent", "add", "probe", "--harness", "probe"])?;
    owner.json(&["up"])?;
    owner.launch("probe")?;
    let rows: Vec<Value> = eventually("the agent's probes", || {
        Ok(fs::read_to_string(&results)
            .ok()
            .and_then(|found| serde_json::from_str(&found).ok()))
    })?;
    assert_eq!(rows.len(), expected);
    let refused_as = if cfg!(feature = "remote") {
        "owner-required"
    } else {
        "feature-unavailable"
    };
    for row in rows {
        let refusal: Value = serde_json::from_str(&text(&row["stdout"])?)
            .or_else(|_| serde_json::from_str(row["stderr"].as_str().unwrap_or("")))?;
        assert_eq!(refusal["code"], refused_as, "{row}");
    }

    owner.json(&[
        "agent",
        "add",
        "visitor",
        "--provider",
        "claude",
        "--external",
    ])?;
    let (_bridge, seat) = open_external_seat_on_home(&owner.home, &owner.project, "visitor")?;
    let decide = RemoteApprovalDecide {
        target: RemoteTarget {
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: AgentId::from_parts(1_700_000_000_000, [2; 10])?,
        },
        approval_id: APPROVAL.into(),
        approve: true,
        reason: None,
        option_id: None,
        form_response: None,
    };
    for request in [
        ExternalRequest::RemoteApprovalList {
            host: "box".into(),
            request: RemoteApprovalList::default(),
        },
        ExternalRequest::RemoteApprovalDecide {
            host: "box".into(),
            request: Box::new(decide),
        },
    ] {
        let request = IpcRequest::External(Box::new(request));
        let refused = exchange_as_seat(&owner, &seat.capability, request);
        assert_eq!(code_of(refused)?, Code::OwnerRequired);
    }
    Ok(())
}
