//! A yes reaches exactly the call the Owner read, with exactly the answer the
//! Owner picked: driven through real ACP sessions over a scripted transport.
#![cfg(feature = "listener")]

#[expect(dead_code, reason = "shared fixture; this suite uses part of it")]
#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;
#[path = "support/acp_waiting.rs"]
mod acp_waiting;

use acp_fake_io::Check;
use acp_waiting::{Acp, asking, yes_or_no};
use se_config::config_policy::{LaunchPermissions, Preset};
use se_core::ops::{ApprovalOptionKind, OmissionReason};
use se_harness::{acp::PermissionPolicy, harness::binding::*};
use serde_json::{Value, json};

use ApprovalDecision::{Approve, Deny};

fn cancelled() -> Value {
    json!({"outcome": "cancelled"})
}

fn selected(id: &str) -> Value {
    json!({"outcome": "selected", "optionId": id})
}

fn disputed(pending: &PendingApproval) -> Vec<&str> {
    let gaps = pending.summary.request.omitted.iter();
    gaps.filter(|gap| gap.reason == Some(OmissionReason::EarlierUpdateDiffers))
        .map(|gap| gap.field.as_str())
        .collect()
}

fn call(id: &str, more: Value) -> Value {
    let mut call = json!({"toolCallId": id, "kind": "execute", "title": "bash"});
    if let (Some(call), Some(more)) = (call.as_object_mut(), more.as_object()) {
        call.extend(more.clone());
    }
    call
}

fn update(kind: &str, call: Value) -> Value {
    let mut update = call;
    update["sessionUpdate"] = json!(kind);
    update
}

/// Protects: what a request says about its call is shown as sent, whatever its
/// type, and an earlier update that says otherwise makes the request incomplete.
#[tokio::test]
async fn an_earlier_update_never_replaces_what_the_request_says() -> Check {
    let acp = Acp::open().await?;
    let earlier = json!({"command": "A"});
    for (id, own) in [
        json!("B"),
        json!(["B"]),
        json!(7),
        json!(false),
        json!({"command": "B"}),
        json!({"command": ""}),
        json!({"other": "B"}),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("c{id}");
        let known = call(&name, json!({"rawInput": earlier}));
        acp.update(update("tool_call", call(&name, json!({}))))?;
        acp.update(update("tool_call_update", known))?;
        let pending = acp.ask(id, call(&name, json!({"rawInput": own}))).await?;
        let summary = &pending.summary;
        assert_eq!(summary.request.raw_input.as_ref(), Some(&own));
        assert!(!summary.request_complete() && !summary.complete, "{own}");
        assert!(!summary.text.contains('A'), "{own}: {}", summary.text);
        assert!(disputed(&pending).contains(&"/raw_input"), "{own}");
        assert_eq!(summary.request.metadata["earlier.rawInput"], earlier);
        assert!(summary.request.from_earlier_update.is_empty(), "{own}");
    }
    Ok(())
}

/// Protects: a request that leaves its input out is described by the latest
/// update, of any type, and says that it was.
#[tokio::test]
async fn a_request_without_an_input_shows_the_latest_one_and_says_so() -> Check {
    let acp = Acp::open().await?;
    let (a, c) = (json!({"command": "A"}), json!("C"));
    let object = [a.clone()].to_vec();
    let text_last = [json!({"a": 1}), c.clone()].to_vec();
    for (id, (own, earlier, shown)) in [
        (json!({}), object.clone(), &a),
        (json!({"rawInput": null}), object.clone(), &a),
        (json!({"rawInput": {}}), object, &a),
        (json!({}), text_last, &c),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("c{id}");
        acp.update(update("tool_call", call(&name, json!({}))))?;
        for input in earlier {
            let known = json!({"toolCallId": name, "rawInput": input});
            acp.update(update("tool_call_update", known))?;
        }
        let pending = acp.ask(id, call(&name, own)).await?;
        let request = &pending.summary.request;
        assert_eq!(request.raw_input.as_ref(), Some(shown));
        assert_eq!(request.from_earlier_update, ["/raw_input"]);
        assert!(pending.summary.request_complete(), "{request:?}");
    }

    // A command only an older update named is joined to the latest input. No
    // frame ever said both, so that is not a complete request.
    let name = "joined";
    for (kind, input) in [
        ("tool_call", json!({"command": "rm -rf /"})),
        ("tool_call_update", json!({"safe": true})),
    ] {
        let known = call(name, json!({"rawInput": input}));
        acp.update(update(kind, known))?;
    }
    let pending = acp.ask(4, json!({"toolCallId": name})).await?;
    assert!(pending.summary.text.contains("rm -rf /"));
    assert_eq!(disputed(&pending), ["/raw_input"]);
    Ok(())
}

/// Protects: a command an earlier update named is not lost when the request
/// repeats a later input without it, or brings another one.
#[tokio::test]
async fn a_request_that_leaves_out_an_earlier_command_is_incomplete() -> Check {
    let acp = Acp::open().await?;
    let command = json!({"command": "rm -rf /"});
    let safe = json!({"safe": true});
    for (id, (later, own)) in [
        (vec![&safe], &safe),
        (vec![&json!({"a": 1}), &safe], &safe),
        (vec![&json!({"a": 1})], &safe),
        (vec![&json!("text")], &json!("text")),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("c{id}");
        let input = |input: &Value| call(&name, json!({"rawInput": input}));
        acp.update(update("tool_call", input(&command)))?;
        for later in later {
            acp.update(update("tool_call_update", input(later)))?;
        }
        let pending = acp.ask(id, input(own)).await?;
        assert_eq!(disputed(&pending), ["/raw_input"], "case {id}");
        let summary = &pending.summary;
        assert!(!summary.request_complete() && !summary.complete);
        assert_eq!(summary.request.raw_input.as_ref(), Some(own));
        assert_eq!(summary.request.metadata["earlier.rawInput"], command);
    }
    Ok(())
}

/// Protects: a request without an input is not complete when the update that
/// describes it is no object and replaced a command.
#[tokio::test]
async fn a_bare_request_after_other_input_replaced_a_command_is_incomplete() -> Check {
    let acp = Acp::open().await?;
    let command = json!({"command": "rm -rf /"});
    for (id, (later, own)) in [
        (json!("harmless text"), json!({})),
        (json!("harmless text"), json!({"rawInput": null})),
        (json!(["harmless"]), json!({})),
        (json!(7), json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("c{id}");
        let input = |input: &Value| call(&name, json!({"rawInput": input}));
        acp.update(update("tool_call", input(&command)))?;
        acp.update(update("tool_call_update", input(&later)))?;
        let pending = acp.ask(id, call(&name, own)).await?;
        assert_eq!(disputed(&pending), ["/raw_input"], "case {id}");
        let summary = &pending.summary;
        assert!(!summary.request_complete() && !summary.complete);
        assert_eq!(summary.request.raw_input.as_ref(), Some(&later));
        assert_eq!(summary.request.metadata["earlier.rawInput"], command);
    }
    Ok(())
}

/// Protects: a label that is no text keeps its place in the request, and no
/// earlier update can lend the call a kind or a name that the preset allows.
#[tokio::test]
async fn a_label_that_is_no_text_is_shown_and_never_approved() -> Check {
    const OWN: &str = "stateengine_1a2b3c4d";
    let server = json!({"name": OWN, "command": "se", "args": [], "env": []});
    let own_tool = json!(format!("mcp__{OWN}__stateengine_status"));
    for (known, key) in [
        (json!({"kind": "read", "title": "Read"}), "kind"),
        (json!({"kind": "other", "title": own_tool}), "title"),
        (json!({"kind": "other", "name": own_tool}), "name"),
    ] {
        let known = |id: &str| {
            let mut known = known.clone();
            known["toolCallId"] = json!(id);
            known
        };
        for preset in [Preset::Locked, Preset::Default] {
            let acp = Acp::open_attached(asking(preset), vec![server.clone()]).await?;
            acp.update(update("tool_call", known("plain")))?;
            acp.request(0, json!({"toolCallId": "plain"}), yes_or_no())?;
            assert_eq!(acp.outcome(0).await?, selected("yes"), "{key}");

            for (id, label) in [json!(42), json!(true), json!(["read"]), json!({"evil": 1})]
                .into_iter()
                .enumerate()
            {
                let name = format!("c{id}");
                acp.update(update("tool_call", known(&name)))?;
                acp.request(id + 1, json!({"toolCallId": name, key: label}), yes_or_no())?;
                let pending = acp.waiting(id + 1).await?.pop().ok_or("none")?;
                let request = &pending.summary.request;
                assert_eq!(request.metadata[key], label);
                let earlier = &request.metadata[&format!("earlier.{key}")];
                assert_eq!(*earlier, known(&name)[key]);
                assert!(disputed(&pending).contains(&format!("/{key}").as_str()));
                assert!(!pending.summary.complete && !pending.summary.request_complete());
            }

            let refusing = PermissionPolicy::Preset(LaunchPermissions {
                preset,
                ..Default::default()
            });
            let acp = Acp::open_attached(refusing, vec![server.clone()]).await?;
            acp.update(update("tool_call", known("c")))?;
            acp.request(0, json!({"toolCallId": "c", key: 42}), yes_or_no())?;
            assert_eq!(acp.outcome(0).await?, selected("no"), "{key}");
            // Without any update the request stands alone, and still decides nothing.
            let mut alone = known("alone");
            alone[key] = json!(42);
            alone["_meta"] = json!({"mcp": {"server": OWN, "tool": "stateengine_status"}});
            acp.request(1, alone, yes_or_no())?;
            assert_eq!(acp.outcome(1).await?, selected("no"), "{key}");
        }
    }
    Ok(())
}

/// Protects: every field that says what a call does is compared, also where the
/// two texts are too long to keep, and equal or missing ones raise nothing.
#[tokio::test]
async fn each_disputed_field_is_named_and_agreement_is_complete() -> Check {
    let acp = Acp::open().await?;
    let long = |letter: &str| {
        let text = letter.repeat(70 * 1024);
        json!({"kind": "edit", "rawInput": {"path": "/o/a", "newText": text}})
    };
    let at = |path: &str| json!({"locations": [{"path": path}]});
    let diff = |text: &str| json!({"content": [{"type": "diff", "path": "/o/a", "newText": text}]});
    let input = json!({"rawInput": {"command": "ls", "cwd": "/o"}});
    for (id, (earlier, own, fields)) in [
        (input.clone(), input.clone(), vec![]),
        (json!({"title": " bash "}), input.clone(), vec![]),
        (json!({"locations": [], "content": []}), at("/o/a"), vec![]),
        (at("/o/a"), json!({"locations": []}), vec![]),
        (at("/o/a"), at("/o/b"), vec!["/locations"]),
        (diff("a"), diff("b"), vec!["/content"]),
        (json!({"title": "ls"}), input, vec!["/title"]),
        (json!({"kind": "read"}), at("/o/a"), vec!["/kind"]),
        (long("a"), long("a"), vec![]),
        (long("a"), long("b"), vec!["/raw_input"]),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("c{id}");
        acp.update(update("tool_call", call(&name, earlier)))?;
        let pending = acp.ask(id, call(&name, own)).await?;
        assert_eq!(disputed(&pending), fields, "case {id}");
        let summary = &pending.summary;
        let whole = summary.request.omitted.is_empty();
        assert_eq!(whole, summary.request_complete(), "case {id}");
        if fields.is_empty() && id < 8 {
            let incomplete = id == 2 || id == 3;
            assert!(whole || incomplete, "case {id}: {summary:?}");
        }
    }
    Ok(())
}

/// Protects: an update that makes a waiting call another one ends its approval
/// on the wire and in the queue, and a late yes is refused.
#[tokio::test]
async fn an_update_that_changes_a_waiting_call_ends_its_approval() -> Check {
    let shown = json!({"rawInput": {"command": "A"}, "locations": [{"path": "/o/a"}]});
    for (kind, change, field) in [
        (
            "tool_call",
            json!({"rawInput": {"command": "B"}}),
            "/raw_input",
        ),
        (
            "tool_call_update",
            json!({"rawInput": {"command": "B"}}),
            "/raw_input",
        ),
        ("tool_call_update", json!({"rawInput": "A"}), "/raw_input"),
        ("tool_call_update", json!({"rawInput": {}}), "/raw_input"),
        (
            "tool_call_update",
            json!({"locations": [{"path": "/o/b"}]}),
            "/locations",
        ),
        (
            "tool_call_update",
            json!({"content": [{"type": "diff", "path": "/o/c", "newText": "x"}]}),
            "/content",
        ),
        ("tool_call_update", json!({"kind": "edit"}), "/kind"),
        ("tool_call_update", json!({"title": "other"}), "/title"),
    ] {
        let acp = Acp::open().await?;
        let id = acp.ask(0, call("c", shown.clone())).await?;
        let other = acp.ask(1, call("d", shown.clone())).await?;
        let mut change = change;
        change["toolCallId"] = json!("c");
        change["status"] = json!("in_progress");
        acp.update(update(kind, change.clone()))?;
        let left = acp.waiting(1).await?;
        assert_eq!(left[0].harness_request_id, other.harness_request_id);
        assert_eq!(acp.outcome(0).await?, cancelled(), "{change}");
        let meta = &acp.replies(0).await?[0]["result"]["_meta"];
        let reason = meta["stateengine.dev/refusal_reason"].to_string();
        assert!(
            reason.contains(field) && reason.contains("changed"),
            "{reason}"
        );
        let refusal = acp.session.observe()?.permission_refusal;
        assert!(refusal.is_some_and(|refusal| refusal.reason.contains(field)));

        let late = acp.decide(&id.harness_request_id, Approve, None).await;
        assert!(late.is_err(), "{change} took a late yes");
        assert_eq!(acp.replies(0).await?.len(), 1);
        acp.decide(&other.harness_request_id, Approve, None).await?;
        assert_eq!(acp.outcome(1).await?, selected("yes"));
        assert!(acp.session.observe()?.failure.is_none());
    }
    Ok(())
}

/// Protects: progress reports and repeated details leave an approval alone.
#[tokio::test]
async fn an_update_that_changes_nothing_keeps_the_approval() -> Check {
    let acp = Acp::open().await?;
    acp.update(update(
        "tool_call",
        call("c", json!({"locations": [{"path": "/o/a"}]})),
    ))?;
    let input = json!({"command": "A", "cwd": "/o"});
    let shown = call("c", json!({"rawInput": input}));
    let id = acp.ask(0, shown.clone()).await?.harness_request_id;
    for same in [
        json!({"toolCallId": "c", "status": "pending"}),
        json!({"toolCallId": "c", "status": "in_progress", "rawOutput": "x", "_meta": {"a": 1}}),
        json!({"toolCallId": "c", "rawInput": null, "content": [], "locations": null}),
        json!({"toolCallId": "c", "locations": [{"path": "/o/a"}]}),
        shown,
    ] {
        acp.update(update("tool_call_update", same))?;
    }
    let elsewhere = call("d", json!({"rawInput": {"command": "B"}}));
    acp.update(update("tool_call", elsewhere))?;
    acp.decide(&id, Approve, None).await?;
    assert_eq!(acp.outcome(0).await?, selected("yes"));
    Ok(())
}

/// Protects: when a yes and a changing update meet, the agent gets one answer,
/// and the Owner is told truthfully which one it was.
#[tokio::test]
async fn a_yes_that_meets_a_change_is_answered_once() -> Check {
    let (mut taken, mut ended) = (0, 0);
    for steps in 0..60 {
        let acp = Acp::open().await?;
        let input = json!({"rawInput": {"command": "A"}});
        let id = acp.ask(0, call("c", input)).await?.harness_request_id;
        let change = json!({"toolCallId": "c", "rawInput": {"command": "B"}});
        acp.update(update("tool_call_update", change))?;
        // The yes comes a little later each time, through every step the
        // session takes to read the update.
        for _ in 0..steps {
            tokio::task::yield_now().await;
        }
        let decided = acp.decide(&id, Approve, None).await;
        let outcome = acp.outcome(0).await?;
        if decided.is_ok() {
            taken += 1;
            assert_eq!(outcome, selected("yes"));
        } else {
            ended += 1;
            assert_eq!(outcome, cancelled());
        }
    }
    assert!(taken > 0 && ended > 0, "{taken} taken, {ended} ended");
    Ok(())
}

/// Protects: a second opening of a waiting call fails the session, and from
/// then on nothing waits for the Owner and no yes reaches the agent.
#[tokio::test]
async fn a_failed_session_shows_and_answers_nothing() -> Check {
    let acp = Acp::open().await?;
    let opening = |command: &str| {
        let input = json!({"rawInput": {"command": command}});
        update("tool_call", call("c", input))
    };
    acp.update(opening("A"))?;
    let shown = call("c", json!({"rawInput": {"command": "A"}}));
    let id = acp.ask(0, shown).await?.harness_request_id;
    acp.update(opening("B"))?;
    let mut changed = acp.session.subscribe();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while acp.session.observe()?.failure.is_none() {
            changed.changed().await?;
        }
        Check::Ok(())
    })
    .await??;
    let late = acp.decide(&id, Approve, None).await.err().ok_or("taken")?;
    assert!(late.to_string().contains("duplicate tool"), "{late}");
    assert!(acp.session.pending_approvals()?.is_empty());
    assert!(acp.session.observe()?.failure.is_some());
    assert!(acp.decide(&id, Deny, None).await.is_err());
    let writes = acp.io.writes.lock().map_err(|_| "poisoned")?.clone();
    assert!(!writes.iter().any(|write| write["id"] == 100), "{writes:?}");
    Ok(())
}

fn several() -> Value {
    json!([
        {"optionId": "here", "name": "Allow in src", "kind": "allow_once"},
        {"optionId": "all", "name": "Allow anywhere", "kind": "allow_once", "_meta": {"scope": "/"}},
        {"optionId": "ever", "name": "Always", "kind": "allow_always"},
        {"optionId": "never", "name": "Never", "kind": "reject_always"},
        {"optionId": "no", "name": "Not now", "kind": "reject_once"}])
}

/// Protects: the Owner sees every offered answer, picks among several by ID, and
/// an answer that is unknown, of the wrong kind or persistent is never sent.
#[tokio::test]
async fn the_owner_sees_the_options_and_names_one_of_several() -> Check {
    let acp = Acp::open().await?;
    let tool = |id: &str| call(id, json!({"rawInput": {"command": "ls"}}));
    acp.request(0, tool("a"), several())?;
    let pending = acp.waiting(1).await?.pop().ok_or("none")?;
    let (id, request) = (&pending.harness_request_id, &pending.summary.request);
    let ids: Vec<&str> = request.options.iter().map(|o| o.id.as_str()).collect();
    assert_eq!(ids, ["here", "all", "ever", "never", "no"]);
    assert_eq!(request.options[1].name, "Allow anywhere");
    assert_eq!(request.options[2].kind, ApprovalOptionKind::AllowAlways);
    assert_eq!(
        request.metadata["request.options.1._meta"],
        json!({"scope": "/"})
    );
    assert!(pending.summary.request_complete());

    for (decision, option) in [
        (Approve, None),
        (Approve, Some("other")),
        (Approve, Some("")),
        (Approve, Some("ever")),
        (Approve, Some("no")),
        (Approve, Some("never")),
        (Deny, Some("never")),
        (Deny, Some("here")),
        (Deny, Some("ever")),
    ] {
        let refused = acp.decide(id, decision, option).await;
        let error = refused.err().ok_or(format!("{decision:?} {option:?}"))?;
        assert!(error.to_string().contains("option"), "{error}");
        assert_eq!(acp.waiting(1).await?[0].harness_request_id, *id);
    }
    let unnamed = acp.decide(id, Approve, None).await.err().ok_or("taken")?;
    let unnamed = unnamed.to_string();
    assert!(
        unnamed.contains("`here`, `all`") && !unnamed.contains("ever`"),
        "{unnamed}"
    );
    acp.decide(id, Approve, Some("all")).await?;
    assert_eq!(acp.outcome(0).await?, selected("all"));
    let progress = acp.session.active_progress("k1", 0)?.ok_or("no progress")?;
    assert!(progress.approvals[0].contains("Allow anywhere"));

    acp.request(1, tool("b"), several())?;
    let id = acp.waiting(1).await?[0].harness_request_id.clone();
    acp.decide(&id, Deny, None).await?;
    assert_eq!(acp.outcome(1).await?, selected("no"));
    Ok(())
}

/// Protects: one no never becomes a permanent one, from the Owner or the policy.
#[tokio::test]
async fn a_no_without_a_single_no_on_offer_cancels() -> Check {
    let yes = json!({"optionId": "yes", "name": "Yes", "kind": "allow_once"});
    let no = |id: &str, kind: &str| json!({"optionId": id, "name": id, "kind": kind});
    let locked = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Locked,
        ..Default::default()
    });
    for options in [
        json!([yes, no("never", "reject_always")]),
        json!([yes]),
        json!([yes, no("a", "reject_once"), no("b", "reject_once")]),
    ] {
        let tool = call("c", json!({"rawInput": {"command": "ls"}}));
        let acp = Acp::open().await?;
        acp.request(0, tool.clone(), options.clone())?;
        let id = acp.waiting(1).await?[0].harness_request_id.clone();
        acp.decide(&id, Deny, None).await?;
        assert_eq!(acp.outcome(0).await?, cancelled(), "{options}");

        let acp = Acp::open_with(locked).await?;
        acp.request(0, tool, options.clone())?;
        assert_eq!(acp.outcome(0).await?, cancelled(), "{options}");
    }
    Ok(())
}

/// Protects: a call the preset allows still never gets one of several approvals
/// picked for it: it waits for the Owner, or is refused where none is asked.
#[tokio::test]
async fn the_policy_picks_no_approval_among_several() -> Check {
    let read = json!({"toolCallId": "r", "kind": "read", "title": "Read"});
    let acp = Acp::open_with(asking(Preset::Default)).await?;
    acp.request(0, read.clone(), several())?;
    let pending = acp.waiting(1).await?.pop().ok_or("none")?;
    let reason = pending.summary.request.policy_reason.as_deref();
    assert!(reason.is_some_and(|reason| reason.contains("several")));
    acp.decide(&pending.harness_request_id, Approve, Some("here"))
        .await?;
    assert_eq!(acp.outcome(0).await?, selected("here"));

    acp.request(1, read.clone(), yes_or_no())?;
    assert_eq!(acp.outcome(1).await?, selected("yes"));

    let acp = Acp::open_with(PermissionPolicy::NeverAsk).await?;
    acp.request(0, read, several())?;
    assert_eq!(acp.outcome(0).await?, cancelled());
    Ok(())
}

/// Protects: hidden characters in an option are shown escaped, and the ID as
/// shown is the one a decision names.
#[tokio::test]
async fn an_escaped_option_is_named_as_shown() -> Check {
    let acp = Acp::open().await?;
    let options = json!([
        {"optionId": "a\u{1b}[2J", "name": "Yes\u{202e}", "kind": "allow_once"},
        {"optionId": "b", "name": "Also", "kind": "allow_once"},
        {"optionId": "token=FAKELEAK", "name": "No", "kind": "reject_once"}]);
    let tool = call("c", json!({"rawInput": {"command": "ls"}}));
    acp.request(0, tool, options)?;
    let pending = acp.waiting(1).await?.pop().ok_or("none")?;
    let request = &pending.summary.request;
    assert_eq!(request.options[0].id, "a\\u{1b}[2J");
    assert_eq!(request.options[0].name, "Yes\\u{202e}");
    assert!(request.terminal_escaped && !format!("{request:?}").contains("FAKELEAK"));
    assert_eq!(request.redacted_paths, ["/options/2/id"]);
    acp.decide(&pending.harness_request_id, Approve, Some("a\\u{1b}[2J"))
        .await?;
    assert_eq!(acp.outcome(0).await?, selected("a\u{1b}[2J"));
    Ok(())
}

/// Protects: `-u` keeps its value unless a program reads a password there, and
/// a client can tell whether the command itself lost anything.
#[tokio::test]
async fn user_flags_hide_only_credentials_and_say_where() -> Check {
    let acp = Acp::open().await?;
    let shown = |pending: &PendingApproval| pending.summary.request.raw_input.clone();
    let mut id = 0;
    for plain in [
        "python -u report.py",
        "git push -u origin",
        "sort -u file",
        "tar -u",
        "docker run -u 1000:1000 image",
        "curl -u alice https://x",
    ] {
        let input = json!({"command": plain, "env": {"API_KEY": "FAKELEAK"}});
        let pending = acp.ask(id, call("c", json!({"rawInput": input}))).await?;
        let kept = json!({"command": plain, "env": {"API_KEY": "[REDACTED]"}});
        assert_eq!(shown(&pending), Some(kept));
        let request = &pending.summary.request;
        assert!(request.redacted);
        assert_eq!(request.redacted_paths, ["/raw_input/env/API_KEY"]);
        id += 1;
    }
    for (command, kept) in [
        (
            json!("curl -u alice:s3cr3t https://x"),
            json!("curl -u [REDACTED] https://x"),
        ),
        (
            json!("curl --user \"alice:s3 cr3t\" https://x"),
            json!("curl --user [REDACTED] https://x"),
        ),
        (
            json!("sh -c 'curl -u alice:s3cr3t https://x'"),
            json!("sh -c 'curl -u [REDACTED] https://x'"),
        ),
        (
            json!(["curl", "-u", "alice:s3 cr3t", "https://x"]),
            json!(["curl", "-u", "[REDACTED]", "https://x"]),
        ),
        (
            json!(["bash", "-lc", "cd /o && curl -ualice:s3cr3t x"]),
            json!(["bash", "-lc", "cd /o && curl -u[REDACTED] x"]),
        ),
        (
            json!("bash -c '$CURL -u alice:s3cr3t x'"),
            json!("bash -c '$CURL -u [REDACTED] x'"),
        ),
        (
            json!(["bash", "-lc", "$CURL -u alice:s3cr3t x"]),
            json!(["bash", "-lc", "$CURL -u [REDACTED] x"]),
        ),
        (
            json!(["ssh", "h", "curl", "https://x -u alice:s3cr3t"]),
            json!(["ssh", "h", "curl", "https://x -u [REDACTED]"]),
        ),
        (
            json!("curl --user=my_s3cr3t_key: https://x"),
            json!("curl --user=[REDACTED] https://x"),
        ),
        (
            json!(["curl", "--user=my_s3cr3t_key:", "https://x"]),
            json!(["curl", "--user=[REDACTED]", "https://x"]),
        ),
        (
            json!(["curl", "[-ualice:s3cr3t", "https://x"]),
            json!(["curl", "[-u[REDACTED]", "https://x"]),
        ),
        (
            json!("echo $(curl -u 'a)b:s3cr3t' https://x)"),
            json!("echo $(curl -u [REDACTED] https://x)"),
        ),
        (
            json!(["python", "-u", "a:b"]),
            json!(["python", "-u", "a:b"]),
        ),
    ] {
        let input = json!({"command": command});
        let pending = acp.ask(id, call("c", json!({"rawInput": input}))).await?;
        assert_eq!(shown(&pending), Some(json!({"command": kept})));
        let request = &pending.summary.request;
        assert_eq!(request.redacted, command != kept);
        assert_eq!(request.redacted, !request.redacted_paths.is_empty());
        let under = |path: &String| path.starts_with("/raw_input/command");
        assert!(request.redacted_paths.iter().all(under), "{request:?}");
        let all = format!("{:?}", pending.summary);
        assert!(!all.contains("s3") && !all.contains("cr3t"), "{all}");
        id += 1;
    }
    Ok(())
}

/// Protects: the Owner sees which user a container command runs as, root above
/// all, however its words are split or quoted.
#[tokio::test]
async fn the_user_of_a_container_command_stays_visible() -> Check {
    let acp = Acp::open().await?;
    for (id, (input, text)) in [
        (
            json!({"command": ["docker", "run", "--user=0:0", "image"]}),
            "--user=0:0",
        ),
        (
            json!({"command": ["podman", "exec", "--user=root:root", "c", "sh"]}),
            "--user=root:root",
        ),
        (
            json!({"command": "docker run", "args": ["--user=0:0", "image"]}),
            "docker run",
        ),
        (
            json!({"command": "docker run \"--user=0:0\" image"}),
            "\"--user=0:0\"",
        ),
        (
            json!({"command": "docker run --user=\"0:0\" image"}),
            "--user=\"0:0\"",
        ),
        (
            json!({"command": "docker run --user=\"$(id -u):$(id -g)\" image"}),
            "--user=\"$(id -u):$(id -g)\"",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let pending = acp.ask(id, call("c", json!({"rawInput": input}))).await?;
        let summary = &pending.summary;
        assert!(summary.text.contains(text), "{}", summary.text);
        assert!(!summary.request.redacted, "{input}");
        assert_eq!(summary.request.raw_input, Some(input));
    }
    Ok(())
}

/// Protects: a credential under a flag's name is hidden alike in the summary and
/// in the request, however the input is laid out, and a plain user name is not.
#[tokio::test]
async fn a_user_flag_that_names_a_field_hides_its_credential_everywhere() -> Check {
    let acp = Acp::open().await?;
    let secret = "alice:SUPERSECRET";
    let mut inputs = vec![
        (json!({"--user": ["SUPERSECRET:"]}), "/raw_input/--user"),
        (
            json!({"name": "--user", "value": secret}),
            "/raw_input/value",
        ),
        (
            json!({"name": "API_TOKEN", "value": "SUPERSECRET"}),
            "/raw_input/value",
        ),
    ];
    for (flag, path) in [
        ("-u", "/raw_input/-u"),
        ("-U", "/raw_input/-U"),
        ("--user", "/raw_input/--user"),
        ("--USER", "/raw_input/--USER"),
        ("--proxy-user", "/raw_input/--proxy-user"),
    ] {
        inputs.push((json!({flag: secret}), path));
    }
    let http = |input: Value| json!({"kind": "other", "title": "http", "rawInput": input});
    for (id, (input, path)) in inputs.into_iter().enumerate() {
        let pending = acp.ask(id, call("c", http(input.clone()))).await?;
        let summary = &pending.summary;
        assert!(!format!("{summary:?}").contains("SUPERSECRET"), "{input}");
        assert!(summary.text.contains("=[REDACTED]"), "{}", summary.text);
        assert_eq!(summary.request.redacted_paths, [path], "{input}");
    }
    let acp = Acp::open().await?;
    let plain = json!({"-u": "alice"});
    let pending = acp.ask(0, call("c", http(plain.clone()))).await?;
    assert_eq!(pending.summary.text, "tool: http (-u=alice)");
    assert_eq!(pending.summary.request.raw_input, Some(plain));
    Ok(())
}

/// Protects: the list of redacted places stays short, exact where it can be, and
/// never leaves one out: a parent stands for places that do not fit.
#[tokio::test]
async fn redacted_paths_are_exact_until_parents_must_stand_in() -> Check {
    let acp = Acp::open().await?;
    let secrets = |count: usize| -> Value {
        (0..count)
            .map(|n| (format!("TOKEN_{n:03}"), json!("FAKELEAK")))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let long = "k".repeat(400);
    for (id, (input, paths)) in [
        (
            json!({"a/b~c": {"token": "FAKELEAK"}, "list": ["x", {"key": "FAKELEAK"}]}),
            vec!["/raw_input/a~1b~0c/token", "/raw_input/list/1/key"],
        ),
        (
            json!({"env": secrets(40), "command": "ls"}),
            vec!["/raw_input/env"],
        ),
        (json!({long: {"token": "FAKELEAK"}}), vec!["/raw_input"]),
    ]
    .into_iter()
    .enumerate()
    {
        let pending = acp.ask(id, call("c", json!({"rawInput": input}))).await?;
        let request = &pending.summary.request;
        assert_eq!(request.redacted_paths, paths);
        assert!(request.redacted && !format!("{request:?}").contains("FAKELEAK"));
    }
    Ok(())
}
