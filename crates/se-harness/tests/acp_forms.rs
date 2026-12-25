//! Forms an ACP agent asks its user to fill in, driven through a real session:
//! which wait for the Owner, what the Owner reads, and the one answer each gets.
#![cfg(feature = "listener")]

#[expect(dead_code, reason = "shared fixture; this suite uses part of it")]
#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;
#[expect(dead_code, reason = "shared fixture; this suite uses part of it")]
#[path = "support/acp_waiting.rs"]
mod acp_waiting;

use acp_fake_io::{Check, cx};
use acp_waiting::{Acp, asking, yes_or_no};
use se_config::config_policy::Preset;
use se_core::ops::ApprovalGrant;
use se_harness::{
    acp::PermissionPolicy,
    harness::binding::{ApprovalDecision, FormAnswer, PendingApproval},
};
use serde_json::{Map, Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::Notify;

fn color() -> Value {
    json!({"type": "object", "required": ["color"], "properties": {
        "color": {"type": "string", "enum": ["red", "green"]},
        "count": {"type": "integer", "minimum": 1, "maximum": 5}}})
}

fn form(schema: Value) -> Value {
    json!({"sessionId": "conv-1", "mode": "form", "message": "Pick a color",
        "requestedSchema": schema})
}

fn send(acp: &Acp, id: usize, params: &Value) -> Check {
    acp.io.emit(
        json!({"jsonrpc": "2.0", "id": 100 + id, "method": "elicitation/create",
        "params": params}),
    )
}

async fn parked(acp: &Acp, params: &Value) -> Check<PendingApproval> {
    send(acp, 0, params)?;
    acp.waiting(1).await?.pop().ok_or("no form".into())
}

fn answers(value: Value) -> Check<Map<String, Value>> {
    match value {
        Value::Object(answers) => Ok(answers),
        other => Err(format!("{other} is not an object").into()),
    }
}

async fn accept(acp: &Acp, id: &str, value: Value) -> Check<se_types::Result<()>> {
    let answers = answers(value)?;
    let answer = FormAnswer::Accept(&answers);
    Ok(acp.session.answer_form(id, answer, cx()?).await)
}

async fn answered(acp: &Acp, id: usize) -> Check<Value> {
    let replies = acp.replies(id).await?;
    assert_eq!(replies.len(), 1, "one request, one answer: {replies:?}");
    Ok(replies[0]["result"].clone())
}

/// The refusal the agent got for request `id`.
async fn refused(acp: &Acp, id: usize) -> Check<Value> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let writes = acp.io.writes.lock().map_err(|_| "poisoned")?.clone();
        let error = writes
            .iter()
            .find(|v| v["id"] == 100 + id && v.get("error").is_some());
        if let Some(error) = error {
            return Ok(error["error"].clone());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("request {id} was not refused: {writes:?}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// Protects: the Owner reads the agent's whole question, and the answers reach
/// the agent once, exactly as given.
#[tokio::test]
async fn a_form_waits_and_takes_the_owners_answers() -> Check {
    let acp = Acp::open().await?;
    let pending = parked(&acp, &form(color())).await?;
    assert_eq!(pending.grant, ApprovalGrant::FORM);
    assert_eq!(pending.summary.text, "Pick a color");
    assert!(!pending.summary.complete, "the summary holds no fields");
    assert!(pending.summary.request_complete());
    let shown = &pending.summary.request;
    assert_eq!(shown.kind.as_deref(), Some("elicitation_form"));
    assert_eq!(
        shown.raw_input,
        Some(json!({"message": "Pick a color", "requestedSchema": color()}))
    );

    let sent = json!({"color": "green", "count": 2});
    accept(&acp, &pending.harness_request_id, sent.clone()).await??;
    assert_eq!(
        answered(&acp, 0).await?,
        json!({"action": "accept", "content": sent})
    );
    assert!(acp.session.pending_approvals()?.is_empty());
    let again = accept(&acp, &pending.harness_request_id, sent).await?;
    assert!(again.is_err(), "a second answer was taken");
    answered(&acp, 0).await?;
    Ok(())
}

/// Protects: an answer the agent did not ask for is refused before it is sent,
/// and the form still waits for a right one.
#[tokio::test]
async fn answers_that_do_not_fit_leave_the_form_waiting() -> Check {
    let acp = Acp::open().await?;
    let schema = json!({"type": "object", "required": ["name"], "properties": {
        "name": {"type": "string", "minLength": 2, "maxLength": 4},
        "level": {"type": "string", "oneOf": [{"const": "low", "title": "Low"}]},
        "count": {"type": "integer", "minimum": 1, "maximum": 5},
        "ratio": {"type": "number", "maximum": 1},
        "sure": {"type": "boolean"},
        "tags": {"type": "array", "minItems": 1, "maxItems": 2,
            "items": {"type": "string", "enum": ["a", "b", "c"]}},
        "once": {"type": "array", "uniqueItems": true, "minItems": null,
            "items": {"type": "string", "enum": ["a", "b"]}},
        "short": {"type": "string", "enum": ["ab", "abcde"], "maxLength": 4},
        "titled": {"type": "array", "items": {"anyOf": [{"const": "x", "title": "X"}]}},
        "novel": {"type": "matrix"}}});
    let pending = parked(&acp, &form(schema)).await?;
    let id = pending.harness_request_id.as_str();
    for (field, wrong) in [
        ("name", json!({})),
        ("name", json!({"name": null})),
        ("name", json!({"name": "a"})),
        ("name", json!({"name": "abcde"})),
        ("other", json!({"name": "ok", "other": 1})),
        ("level", json!({"name": "ok", "level": "Low"})),
        ("count", json!({"name": "ok", "count": 6})),
        ("count", json!({"name": "ok", "count": 1.5})),
        ("count", json!({"name": "ok", "count": "2"})),
        ("ratio", json!({"name": "ok", "ratio": 1.01})),
        ("sure", json!({"name": "ok", "sure": "yes"})),
        ("tags", json!({"name": "ok", "tags": []})),
        ("tags", json!({"name": "ok", "tags": ["a", "b", "c"]})),
        ("tags", json!({"name": "ok", "tags": ["z"]})),
        ("tags", json!({"name": "ok", "tags": ["a", 1]})),
        ("once", json!({"name": "ok", "once": ["a", "a"]})),
        ("short", json!({"name": "ok", "short": "abcde"})),
        ("short", json!({"name": "ok", "short": "abc"})),
        ("titled", json!({"name": "ok", "titled": ["X"]})),
        ("novel", json!({"name": "ok", "novel": [[1]]})),
    ] {
        let error = accept(&acp, id, wrong.clone()).await?.err();
        let error = error
            .ok_or_else(|| format!("{wrong} was sent"))?
            .to_string();
        assert!(error.contains(&format!("`{field}`")), "{wrong}: {error}");
        assert_eq!(
            acp.waiting(1).await?,
            std::slice::from_ref(&pending),
            "{wrong}"
        );
    }
    // A permission's answer is no answer to a form.
    let plain = acp.decide(id, ApprovalDecision::Approve, None).await;
    assert!(plain.is_err());
    let good = json!({"name": "ét", "level": "low", "count": 5, "ratio": 0.5, "sure": false,
        "tags": ["a", "a"], "once": ["b", "a"], "short": "ab", "titled": ["x"]});
    accept(&acp, id, good.clone()).await??;
    assert_eq!(answered(&acp, 0).await?["content"], good);
    Ok(())
}

/// Protects: a refusal tells the agent why and is kept in the transcript.
#[tokio::test]
async fn a_declined_form_says_so_to_the_agent_and_the_transcript() -> Check {
    let acp = Acp::open().await?;
    let pending = parked(&acp, &form(color())).await?;
    let decline = FormAnswer::Decline(Some("Not now."));
    acp.session
        .answer_form(&pending.harness_request_id, decline, cx()?)
        .await?;
    assert_eq!(
        answered(&acp, 0).await?,
        json!({"action": "decline", "_meta": {"stateengine.dev/refusal_reason": "Not now."}})
    );
    let turn = format!("{:?}", acp.session.active_progress("k1", 0)?);
    assert!(
        turn.contains("Not now.") && turn.contains("Pick a color"),
        "{turn}"
    );
    Ok(())
}

/// Protects: no profile that never asks the Owner fills a form in or parks it,
/// however much else it allows, and only the others say they take forms.
#[tokio::test]
async fn only_a_session_that_asks_the_owner_takes_forms() -> Check {
    for preset in [Preset::Default, Preset::Locked, Preset::Full] {
        let acp = Acp::open_with(asking(preset)).await?;
        let greeting = acp.io.write(0).await?;
        let said = &greeting["params"]["clientCapabilities"]["elicitation"];
        assert_eq!(said, &json!({"form": {}}), "{preset:?}");
        parked(&acp, &form(color())).await?;
    }
    for (policy, name) in [
        (PermissionPolicy::NeverAsk, "never ask"),
        (PermissionPolicy::Refuse, "refuse"),
    ] {
        let acp = Acp::open_with(policy).await?;
        let greeting = acp.io.write(0).await?;
        let said = &greeting["params"]["clientCapabilities"]["elicitation"];
        assert!(said.is_null(), "{name}: {said}");
        send(&acp, 0, &form(color()))?;
        let reply = answered(&acp, 0).await?;
        assert_eq!(reply["action"], "decline", "{name}");
        assert!(acp.session.pending_approvals()?.is_empty(), "{name}");
    }
    Ok(())
}

/// Protects: what is not a bounded form is refused by name, and the session and
/// its turn go on.
#[tokio::test]
async fn other_modes_and_unbounded_forms_are_refused() -> Check {
    let acp = Acp::open().await?;
    let with = |change: &dyn Fn(&mut Value)| {
        let mut params = form(color());
        change(&mut params);
        params
    };
    let limited = |field: Value| form(json!({"type": "object", "properties": {"a": field}}));
    let list = |key: &str, limit: Value| {
        let mut field = json!({"type": "array", "items": {"type": "string", "enum": ["a"]}});
        field[key] = limit;
        field
    };
    let mut deep = json!({"type": "string"});
    for _ in 0..40 {
        deep = json!({"type": "array", "items": deep});
    }
    let many: Map<String, Value> = (0..65)
        .map(|n| (format!("f{n}"), json!({"type": "boolean"})))
        .collect();
    let cases = [
        (with(&|p| p["mode"] = json!("url")), "mode"),
        (with(&|p| p["mode"] = json!(7)), "mode"),
        (with(&|p| p["sessionId"] = json!("conv-2")), "conversation"),
        (with(&|p| p["message"] = json!("  ")), "message"),
        (
            with(&|p| p["message"] = json!("x".repeat(65 * 1024))),
            "64 KiB",
        ),
        (
            with(&|p| p["requestedSchema"] = json!([])),
            "requestedSchema",
        ),
        (form(json!({"type": "string"})), "object"),
        (form(json!({"type": "object"})), "properties"),
        (
            form(json!({"type": "object", "properties": {"a": deep}})),
            "32 levels",
        ),
        (
            form(json!({"type": "object", "properties": many})),
            "64 fields",
        ),
        (
            form(json!({"type": "object", "properties": {}, "required": ["a"]})),
            "required",
        ),
        (
            form(json!({"type": "object", "properties": {"a\u{1b}b": {"type": "boolean"}}})),
            "field name",
        ),
        (
            form(json!({"type": "object", "properties": {"a": {"type": "string", "enum": []}}})),
            "choices",
        ),
        (
            limited(json!({"type": "integer", "minimum": "10"})),
            "limits",
        ),
        (
            limited(json!({"type": "string", "minLength": true})),
            "limits",
        ),
        (limited(list("maxItems", json!([2]))), "limits"),
        (limited(list("uniqueItems", json!("yes"))), "uniqueItems"),
    ];
    for (id, (params, named)) in cases.into_iter().enumerate() {
        send(&acp, id, &params)?;
        let error = refused(&acp, id).await?;
        assert_eq!(error["code"], -32602, "{named}: {error}");
        let message = error["message"].as_str().unwrap_or_default();
        assert!(message.contains(named), "{named}: {error}");
        assert!(acp.session.pending_approvals()?.is_empty(), "{named}");
    }
    assert!(acp.session.observe()?.failure.is_none());
    let mut bare = form(color());
    if let Some(params) = bare.as_object_mut() {
        params.remove("mode");
    }
    send(&acp, 50, &bare)?;
    acp.waiting(1).await?;
    Ok(())
}

/// Protects: a form belongs to its turn. When the turn ends or is cancelled
/// first, the agent hears `cancel` once and nothing is left to answer.
#[tokio::test]
async fn a_form_ends_with_its_turn() -> Check {
    let ended = Acp::open().await?;
    let pending = parked(&ended, &form(color())).await?;
    let prompt = ended.io.write(2).await?;
    ended.io.emit(json!({"jsonrpc": "2.0", "id": prompt["id"],
        "result": {"stopReason": "end_turn"}}))?;
    assert_eq!(answered(&ended, 0).await?, json!({"action": "cancel"}));
    ended.waiting(0).await?;
    let late = accept(&ended, &pending.harness_request_id, json!({"color": "red"})).await?;
    assert!(late.is_err(), "an answer after the turn was taken");

    let stopped = Acp::open().await?;
    parked(&stopped, &form(color())).await?;
    let wake = Arc::new(Notify::new());
    stopped.session.arm(&wake)?;
    let woken = || tokio::time::timeout(Duration::from_millis(200), wake.notified());
    while woken().await.is_ok() {}
    let session = stopped.session.clone();
    let cancel = cx()?;
    let cancelling = tokio::spawn(async move { session.cancel(cancel).await });
    assert_eq!(answered(&stopped, 0).await?, json!({"action": "cancel"}));
    assert!(woken().await.is_ok(), "the host still lists the form");
    let prompt = stopped.io.write(2).await?;
    stopped
        .io
        .emit(json!({"jsonrpc": "2.0", "id": prompt["id"],
        "result": {"stopReason": "cancelled"}}))?;
    cancelling.await??;
    answered(&stopped, 0).await?;
    stopped.waiting(0).await?;

    let lost = Acp::open().await?;
    parked(&lost, &form(color())).await?;
    lost.io.emit(
        json!({"jsonrpc": "2.0", "id": 100, "method": "elicitation/create",
        "params": form(color())}),
    )?;
    lost.waiting(0).await?;
    assert!(lost.session.observe()?.failure.is_some(), "a reused ID");
    Ok(())
}

/// Protects: forms and tool approvals share one stream of request IDs. A request
/// that reuses an ID still waiting ends the session, and nothing is sent under
/// that ID, since the agent could take it for the answer to the other request.
#[tokio::test]
async fn an_id_that_still_waits_is_never_reused() -> Check {
    let call = json!({"toolCallId": "call-1", "title": "make", "kind": "execute"});
    let malformed = form(json!({"type": "string"}));
    for (case, second) in [
        ("a form, then a call", None),
        ("a call, then a form", Some(form(color()))),
        ("a call, then a malformed form", Some(malformed)),
    ] {
        let acp = Acp::open().await?;
        match &second {
            None => {
                parked(&acp, &form(color())).await?;
                acp.request(0, call.clone(), yes_or_no())?;
            }
            Some(form) => {
                acp.ask(0, call.clone()).await?;
                send(&acp, 0, form)?;
            }
        }
        acp.waiting(0).await.map_err(|e| format!("{case}: {e}"))?;
        let failure = acp.session.observe()?.failure.ok_or("no failure")?;
        assert!(failure.message().contains("duplicate request"), "{case}");
        let writes = acp.io.writes.lock().map_err(|_| "poisoned")?.clone();
        assert!(writes.iter().all(|v| v["id"] != 100), "{case}: {writes:?}");
    }
    Ok(())
}

/// Protects: a hostile form cannot pass a credential or a terminal control to
/// the Owner's screen, and its field names stay readable enough to answer.
#[tokio::test]
async fn a_forms_text_is_cleaned_and_its_fields_stay_answerable() -> Check {
    let acp = Acp::open().await?;
    let mut asked = form(json!({"type": "object", "properties": {
        "api_token": {"type": "string", "title": "Token", "default": "FAKELEAK"},
        "note": {"type": "string", "description": "\u{1b}[2J sk-FAKELEAK"}}}));
    asked["message"] = json!("Log in\u{202e}\u{1b}]0;x\u{7} with sk-FAKELEAK");
    asked["toolCallId"] = json!("call-1");
    let pending = parked(&acp, &asked).await?;
    let request = &pending.summary.request;
    let whole = serde_json::to_string(&**request)?;
    for shown in [&pending.summary.text, &whole] {
        assert!(!shown.contains("FAKELEAK"), "{shown}");
        assert!(!shown.contains(['\u{1b}', '\u{202e}', '\u{7}']), "{shown}");
    }
    assert!(request.redacted && request.terminal_escaped);
    let input = request.raw_input.as_ref().ok_or("no input")?;
    let token = &input["requestedSchema"]["properties"]["api_token"];
    assert_eq!(token["title"], "Token");
    assert_eq!(token["default"], "[REDACTED]");
    let at = "/raw_input/requestedSchema/properties/api_token/default";
    assert!(
        request.redacted_paths.iter().any(|path| path == at),
        "{:?}",
        request.redacted_paths
    );
    assert_eq!(request.metadata["toolCallId"], "call-1");
    accept(&acp, &pending.harness_request_id, json!({"api_token": "t"})).await??;
    let turn = format!("{:?}", acp.session.active_progress("k1", 0)?);
    assert!(turn.contains("Owner filled in a form"), "{turn}");
    Ok(())
}
