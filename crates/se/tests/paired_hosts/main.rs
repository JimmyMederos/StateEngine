//! Two private homes with the installed binary, paired as two machines are:
//! the Owner answers from one what waits on the other, and an agent hears how
//! the helper it sent across ended.
#![cfg(all(feature = "remote", target_os = "linux"))]

mod machines;

use machines::{Check, Fallible, Machine, Pair, eventually, text};
use serde_json::{Value, json};

fn waiting(near: &Machine) -> Fallible<Value> {
    eventually("an approval on the far machine", || {
        let listed = near.json(&["remote", "approvals", "--host", "box"])?;
        Ok(listed["approvals"].get(0).cloned())
    })
}

/// The row of the far agent `worker` in the Owner's list from here.
fn worker(near: &Machine) -> Fallible<Value> {
    let listed = near.json(&["remote", "list", "--host", "box"])?;
    let rows = listed["agents"]["items"].as_array();
    let row = rows.and_then(|rows| rows.iter().find(|row| row["agent_name"] == "worker"));
    row.cloned()
        .ok_or_else(|| format!("the worker is not listed: {listed}").into())
}

/// What the far agent was answered, as its own script recorded it.
fn answered(far: &Machine, count: usize) -> Fallible<Value> {
    eventually("the far agent's answer", || {
        Ok(far.lines("worker.log")?.get(count - 1).cloned())
    })
}

/// Protects: an approval and a form that wait on a paired machine reach the
/// Owner whole, take exactly one answer by exact ID, and pass it on unchanged.
#[test]
fn the_owner_answers_a_paired_machines_agent() -> Check {
    let pair = Pair::new("owner")?;
    let (near, far) = (&pair.near, &pair.far);
    far.add_agent("worker", "asks")?;
    far.json(&["up"])?;
    near.json(&["remote", "add", "fakebox", "--name", "box"])?;
    let empty = near.json(&["remote", "approvals", "--host", "box"])?;
    assert_eq!(empty["approvals"], json!([]));

    far.json(&["launch", "worker", "--detach", "--task", "push it"])?;
    let call = waiting(near)?;
    let id = text(&call["approval_id"])?;
    assert_eq!(call["agent_name"], "worker");
    assert_eq!(
        call["request"]["raw_input"]["command"],
        "git push origin main"
    );
    assert_eq!(call["grant"], json!({"kind": "tool_call", "scope": "once"}));
    let row = &worker(near)?["pending_approvals"]["value"];
    assert_eq!(row["waiting"][0]["approval_id"], *id);
    assert_eq!(row["complete"], true);

    let approve = ["remote", "approve", "--host", "box"];
    let deny = ["remote", "deny", "--host", "box"];
    for wrong in [
        &["apr_0000000000000000"][..],
        &["worker"],
        &[&id, "--form", "{}"],
    ] {
        near.refused(&[&approve[..], wrong].concat())?;
    }
    near.json(&[&approve[..], &[&id]].concat())?;
    let outcome = &answered(far, 1)?["outcome"];
    assert_eq!(*outcome, json!({"outcome": "selected", "optionId": "yes"}));
    near.refused(&[&approve[..], &[&id]].concat())?;
    near.refused(&[&deny[..], &[&id]].concat())?;

    far.json(&["msg", "send", "worker", "ask with a form"])?;
    let form = waiting(near)?;
    let id = text(&form["approval_id"])?;
    assert_eq!(form["grant"]["kind"], "elicitation_form");
    near.refused(&[&approve[..], &[&id]].concat())?;
    near.refused(&[&approve[..], &[&id, "--form", r#"{"branch": 4}"#]].concat())?;
    near.json(&[&approve[..], &[&id, "--form", r#"{"branch": "dev"}"#]].concat())?;
    assert_eq!(
        answered(far, 2)?,
        json!({"action": "accept", "content": {"branch": "dev"}})
    );

    far.json(&["msg", "send", "worker", "push again"])?;
    let id = text(&waiting(near)?["approval_id"])?;
    near.json(&[&deny[..], &[&id, "--reason", "not today"]].concat())?;
    let outcome = &answered(far, 3)?["outcome"];
    assert_eq!(*outcome, json!({"outcome": "selected", "optionId": "no"}));
    Ok(())
}

/// Protects: the agent that sent a helper across is told once, by its own host,
/// that the helper finished, and still cannot read that machine's approvals.
#[test]
fn an_agent_hears_once_how_its_remote_helper_ended() -> Check {
    let pair = Pair::new("helper")?;
    let (near, far) = (&pair.near, &pair.far);
    far.add_agent("worker", "helps")?;
    far.run_acp_helpers()?;
    near.add_agent("lead", "runs")?;
    near.set_delegation("allow")?;
    near.at_a_terminal(&["config", "set", "agent.lead.can-create", "true"])?;
    let project = far.repo.display().to_string();
    let place = format!("fakebox:{project}");
    near.at_a_terminal(&[
        "remote",
        "init",
        &place,
        "--alias",
        "box",
        "--agent",
        "worker",
        "--allow-launch",
    ])?;
    let target = &worker(near)?["target"];
    let target = format!("{}/{}", text(&target["project"])?, text(&target["agent"])?);
    let delegate = json!([
        "remote",
        "delegate",
        "--host",
        "box",
        "--target",
        target,
        "--provider",
        "acp",
        "--profile",
        "locked",
        "--task",
        "Run the tests",
        "--key",
        "job-1"
    ]);
    let approvals = json!(["remote", "approvals", "--host", "box"]);
    let task = json!([delegate, delegate, approvals]).to_string();
    near.json(&["launch", "lead", "--detach", "--task", &task])?;

    let runs = eventually("the lead's commands", || {
        let runs = near.lines("lead.runs")?;
        Ok((runs.len() == 3).then_some(runs))
    })?;
    let state = |run: &Value| run["outcome"]["receipt"]["state"].clone();
    assert_eq!(state(&runs[0]), "committed", "{}", runs[0]);
    assert_eq!(state(&runs[1]), "replayed", "{}", runs[1]);
    assert_eq!(runs[2]["code"], "owner-required", "{}", runs[2]);

    let mail = eventually("the completion notice", || {
        Ok(near.lines("lead.mail")?.first().cloned())
    })?;
    assert_eq!(mail["message"]["kind"], "done", "{mail}");
    let told = text(&mail["message"]["body"]["text"])?;
    assert!(told.contains(" finished.\nMachine: box (paired"), "{told}");
    assert!(told.contains("All 12 tests pass"), "{told}");
    assert!(!told.contains('\u{1b}'), "{told:?}");
    // Two scans of the courier: a repeated notice would arrive with them.
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert_eq!(near.lines("lead.mail")?.len(), 1);
    Ok(())
}
