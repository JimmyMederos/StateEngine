//! Real HTTP MCP `stateengine_msg_wait`: discovery, bounded timeout, zero-wake
//! arrival notification, and cursor progression without marking messages read.
#![cfg(all(feature = "listener", any(target_os = "linux", windows)))]
use se_host::*;
use se_store::*;
use serde_json::json;
use std::time::{Duration, Instant};
#[path = "support/wave2_host_fixture.rs"]
mod support;
use support::*;

fn seed_two_sessions(f: &Fixture) -> Check {
    seed(f)?;
    let session_a = session::session()?;
    let issued_a = credential(
        &session_a,
        "http",
        "wait-bearer-a",
        now()? + 300_000_000,
        now()? + 60_000_000,
    )?;
    let EventBody::CredentialIssued {
        credential: id_a, ..
    } = &issued_a
    else {
        return Err("credential a setup".into());
    };
    let id_a = *id_a;

    let session_b = session::session()?;
    let issued_b = credential(
        &session_b,
        "http",
        "wait-bearer-b",
        now()? + 300_000_000,
        now()? + 60_000_000,
    )?;
    let EventBody::CredentialIssued {
        credential: id_b, ..
    } = &issued_b
    else {
        return Err("credential b setup".into());
    };
    let id_b = *id_b;

    let (mut writer, lease) = direct(f)?;
    writer.append(
        f.batch(
            f.owner_project(),
            Some(fixture::request("msg-wait-sessions")?),
            vec![
                session::prepared(f, &session_a, &f.a),
                issued_a,
                session::activated(&session_a)?,
                EventBody::CredentialActivated {
                    credential: id_a,
                    session: session_a,
                    expected: revision(1)?,
                    first_request: Some(session::record()?),
                },
                session::prepared(f, &session_b, &f.b),
                issued_b,
                session::activated(&session_b)?,
                EventBody::CredentialActivated {
                    credential: id_b,
                    session: session_b,
                    expected: revision(1)?,
                    first_request: Some(session::record()?),
                },
            ],
        )?,
        &*lease,
    )?;
    writer.close()?;
    drop(lease);
    Ok(())
}

async fn verify_wait_flow(port: u16, recipient_a: String) -> Check {
    let listed = rpc(port, "wait-bearer-a", "tools/list", json!({})).await?;
    let tools = listed["result"]["tools"]
        .as_array()
        .ok_or("tools list absent")?;
    require(
        tools.iter().any(|t| t["name"] == "stateengine_msg_wait"),
        "stateengine_msg_wait must appear in tools/list",
    )?;

    let empty = rpc(
        port,
        "wait-bearer-a",
        "tools/call",
        json!({"name": "stateengine_msg_wait", "arguments": {"timeout_seconds": 0}}),
    )
    .await?;
    let empty_sc = &empty["result"]["structuredContent"];
    require(
        empty["result"]["isError"] == json!(false),
        format!("unexpected tool error: {empty}"),
    )?;
    require(
        empty_sc["status"] == "timeout" && empty_sc["timed_out"] == true,
        format!("expected timeout status: {empty_sc}"),
    )?;
    let cursor_before = empty_sc["cursor"]
        .as_str()
        .ok_or("missing cursor")?
        .to_owned();

    let started = Instant::now();
    let waiter = rpc(
        port,
        "wait-bearer-a",
        "tools/call",
        json!({
            "name": "stateengine_msg_wait",
            "arguments": {"timeout_seconds": 10, "after": cursor_before}
        }),
    );
    let sender = async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        rpc(
            port,
            "wait-bearer-b",
            "tools/call",
            json!({
                "name": "stateengine_msg_send",
                "arguments": {"to": recipient_a, "body": "reply ready", "idempotency_key": "msg-wait-send-0001"}
            }),
        )
        .await
    };
    let (wait_reply, send_reply) = tokio::try_join!(waiter, sender)?;
    let elapsed = started.elapsed();
    require(
        send_reply["result"]["isError"] == json!(false),
        format!("send failed: {send_reply}"),
    )?;
    let sent_id = send_reply["result"]["structuredContent"]["message_id"]
        .as_str()
        .ok_or("sent message_id missing")?;
    let wait_sc = &wait_reply["result"]["structuredContent"];
    require(
        wait_sc["status"] == "messages" && wait_sc["timed_out"] == false,
        format!("expected messages wake: {wait_sc}"),
    )?;
    require(
        wait_sc["ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id == sent_id)),
        format!("woken ids missing sent message {sent_id}: {wait_sc}"),
    )?;
    require(
        elapsed < Duration::from_secs(5),
        format!("wait should wake immediately on commit, took {elapsed:?}"),
    )?;
    let cursor_after = wait_sc["cursor"]
        .as_str()
        .ok_or("missing cursor after wake")?
        .to_owned();

    verify_cursor_rechecks(port, cursor_after).await
}

async fn verify_cursor_rechecks(port: u16, cursor_after: String) -> Check {
    let reread = rpc(
        port,
        "wait-bearer-a",
        "tools/call",
        json!({"name": "stateengine_msg_wait", "arguments": {"timeout_seconds": 0}}),
    )
    .await?;
    require(
        reread["result"]["structuredContent"]["status"] == "messages",
        format!("wait must not mark message read: {reread}"),
    )?;
    let after_cursor = rpc(
        port,
        "wait-bearer-a",
        "tools/call",
        json!({
            "name": "stateengine_msg_wait",
            "arguments": {"timeout_seconds": 0, "after": cursor_after}
        }),
    )
    .await?;
    let after_sc = &after_cursor["result"]["structuredContent"];
    require(
        after_sc["status"] == "timeout" && after_sc["timed_out"] == true,
        format!("expected timeout with current cursor: {after_sc}"),
    )
}

#[test]
fn stateengine_msg_wait_discovers_times_out_and_wakes_on_arrival() -> Check {
    let initialized = initialize_host_process()?;
    let f = Fixture::new()?;
    seed_two_sessions(&f)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()?;
    rt.block_on(async {
        let mut host =
            HostedRuntime::prepare(initialized, start(&f)?, rt.handle().clone(), &bound()?).await?;
        let listener = host.listen(rt.handle().clone(), &bound()?).await?;
        let port = host.http_port().ok_or("HTTP port absent")?;
        let stop = host.local_stop();
        let recipient_a = f.a.to_string();
        let consumer = async {
            let result = verify_wait_flow(port, recipient_a).await;
            stop.request();
            result
        };
        let (exit, consumer) = tokio::join!(host.serve(listener), consumer);
        let closed = exit.finish(&bound()?).await;
        require(
            closed.transport_closed && closed.endpoint_retired,
            "host cleanup incomplete",
        )?;
        consumer
    })
}
