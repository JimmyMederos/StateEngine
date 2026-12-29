//! What the Owner's connection, and nobody else's, may read about a home.
use crate::{owner::*, owner_ipc::*};
use se_types::Code;
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs};
/// Protects: the Owner's connection reads every registered project page by
/// page, a cursor that is not this read's is refused instead of starting over,
/// and the CLI pages the same way.
#[test]
fn the_owner_pages_through_every_project_over_ipc() -> Check {
    let owner = Owner::new("owner-projects")?;
    assert_eq!(owner.json(&["up"])?["started"], true);
    assert_eq!(owner.json(&["up"])?["started"], false);
    for name in ["second", "third"] {
        owner.add_project(name)?;
    }

    let mut seen = Vec::new();
    let mut cursor = Value::Null;
    loop {
        let mut request = json!({ "all": true, "limit": 1 });
        if !cursor.is_null() {
            request["cursor"] = cursor;
        }
        let page = owner.ask("project.status", request)?["projects"].clone();
        for row in items(&page)? {
            seen.push(text(&row["name"])?);
        }
        assert!(seen.len() <= 3, "a page repeated: {seen:?}");
        cursor = page["next"].clone();
        if cursor.is_null() {
            break;
        }
    }
    seen.sort();
    assert_eq!(seen, ["first", "second", "third"]);

    let first = owner.json(&["status", "--all", "--limit", "2"])?["projects"].clone();
    let next = text(&first["next"])?;
    let rest = owner.json(&["status", "--all", "--cursor", &next])?["projects"].clone();
    assert_eq!((items(&first)?.len(), items(&rest)?.len()), (2, 1));

    owner.json(&["agent", "add", "second-agent", "--provider", "claude"])?;
    let agents = owner.json(&["agent", "list", "--limit", "1"])?;
    let foreign = text(&agents["next"])?;
    for cursor in ["not-a-cursor", &foreign] {
        let refused = owner.ask("project.status", json!({ "all": true, "cursor": cursor }));
        assert_eq!(code_of(refused)?, Code::CursorInvalid, "{cursor}");
        let refused = owner.refused(&["status", "--all", "--cursor", cursor])?;
        assert_eq!(refused["code"], "cursor-invalid", "{refused}");
    }
    for request in [
        json!({ "all": true, "limit": 0 }),
        json!({ "all": true, "limit": 101 }),
        json!({ "limit": 1 }),
        json!({ "cursor": next }),
    ] {
        let refused = owner.ask("project.status", request.clone());
        assert_eq!(code_of(refused)?, Code::UsageInvalidValue, "{request}");
    }
    Ok(())
}

/// Protects: the Owner's connection learns how each harness launches and
/// whether this machine can launch it, and no configured value travels with it.
#[test]
fn the_owner_reads_harness_descriptors_without_any_environment_value() -> Check {
    let owner = Owner::new("owner-harnesses")?;
    let config = owner.home.join("config.toml");
    let mut contents = fs::read_to_string(&config)?;
    contents.push_str(
        r#"
[harnesses.described]
driver = "acp-stdio"
command = "python3"
arguments = ["--acp"]
model_arguments = ["--model", "{model}"]
environment = ["ZED_NAME", "ALPHA_NAME"]

[harnesses.described.permissions.default]
arguments = ["--ask"]
environment = { NATIVE_TOKEN = "fixture-private-value" }
mode = "ask"
"#,
    );
    fs::write(&config, contents)?;
    owner.json(&["up"])?;

    let listed = owner.ask("harness.list", json!({}))?;
    let rows = listed["harnesses"].as_array().ok_or("no harness rows")?;
    let row = rows
        .iter()
        .find(|row| row["name"] == "described")
        .ok_or("the configured harness is not listed")?;
    assert_eq!(row["arguments"], json!(["--acp"]));
    assert_eq!(row["model_arguments"], json!(["--model", "{model}"]));
    assert_eq!(row["environment_keys"], json!(["ALPHA_NAME", "ZED_NAME"]));
    assert_eq!(
        row["permissions"]["default"],
        json!({ "arguments": ["--ask"], "environment_keys": ["NATIVE_TOKEN"], "mode": "ask" })
    );
    assert_eq!(row["driver"], "acp-stdio");
    assert!(row.get("model_environment").is_none(), "{row}");
    assert!(!listed.to_string().contains("fixture-private-value"));
    for row in rows {
        assert_eq!(row["host_supported"], true, "{row}");
        assert!(row.get("unsupported_reason").is_none(), "{row}");
    }
    let cli = owner.json(&["harness", "list"])?;
    assert_eq!(cli["harnesses"], listed["harnesses"]);
    Ok(())
}

/// Protects: machine credential recovery is offline work. A running host
/// refuses it over IPC, even from the verified Owner, and changes nothing.
#[test]
fn a_host_never_recovers_a_machine_credential() -> Check {
    let owner = Owner::new("credential-recover")?;
    owner.json(&["up"])?;
    let credential = owner.home.join("credential");
    let before = fs::read(&credential)?;
    let refused = owner.ask("credential.recover", json!({}));
    assert_eq!(code_of(refused)?, Code::UsageInvalidValue);
    // Compared without printing: a failure must not show the credential.
    assert!(fs::read(&credential)? == before, "the credential changed");
    Ok(())
}

/// Protects: neither query answers a managed agent, whether it presents its
/// session or hides it, nor an external seat.
#[test]
fn no_agent_session_gets_a_home_wide_answer() -> Check {
    let owner = Owner::new("owner-queries-agent")?;
    let results = owner.root.path().join("results.json");
    let mut probes = Vec::new();
    let refusals = ["capability-invalid", "owner-required"];
    for args in [
        &["status", "--all"][..],
        &["status", "--all", "--limit", "1"],
    ] {
        for drop_session in [false, true] {
            probes.push(json!({ "args": args, "drop_session": drop_session }));
        }
    }
    probes.push(json!({ "args": ["harness", "list"], "drop_session": false }));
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
    assert_eq!(rows.len(), 5);
    for row in rows {
        let refusal: Value = serde_json::from_str(&text(&row["stdout"])?)
            .or_else(|_| serde_json::from_str(row["stderr"].as_str().unwrap_or("")))?;
        let code = refusal["code"].as_str().unwrap_or("answered");
        assert!(refusals.contains(&code), "{row}");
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
    for (name, arguments) in [
        ("project.status", json!({ "all": true, "limit": 1 })),
        ("harness.list", json!({})),
    ] {
        let refused = ask_as_seat(&owner, &seat.capability, name, arguments);
        assert_eq!(code_of(refused)?, Code::OwnerRequired, "{name}");
    }
    let own = ask_as_seat(&owner, &seat.capability, "project.status", json!({}))?;
    assert!(own.get("projects").is_none_or(Value::is_null), "{own}");
    Ok(())
}

/// Protects: the filters choose agents before the page limit counts them, and
/// a cursor stays with the filter that made it.
#[test]
fn agent_list_filters_apply_before_the_page_limit() -> Check {
    let owner = Owner::new("list-filters")?;
    owner.add_harnesses(&["asks"])?;
    for name in ["one", "two", "three"] {
        owner.add_agent(name, "asks")?;
    }
    owner.json(&["up"])?;
    let helper = |role: &str| -> Fallible<String> {
        let made = owner.json(&[
            "delegate",
            "--harness",
            "asks",
            "--profile",
            "locked",
            "--role",
            role,
            "--task",
            "begin",
        ])?;
        text(&made["name"])
    };
    let (kept, gone) = (helper("kept")?, helper("gone")?);
    owner.json(&["delegate", "cancel", &gone])?;
    owner.launch("three")?;

    let set = |names: Vec<String>| names.into_iter().collect::<BTreeSet<_>>();
    let expect = |names: &[&str]| set(names.iter().map(|name| (*name).to_owned()).collect());
    let temp = owner.names(&["--only-temp"])?;
    assert_eq!(set(temp), expect(&[&kept]));
    let retired = owner.names(&["--only-temp", "--include-temp"])?;
    assert_eq!(set(retired), expect(&[&kept, &gone]));
    let active = owner.names(&["--only-active"])?;
    assert_eq!(set(active), expect(&[&kept, "three"]));
    let both = owner.names(&["--only-active", "--only-temp", "--include-temp"])?;
    assert_eq!(set(both), expect(&[&kept]));

    // One row a page still reaches every active agent, wherever it is stored.
    let page = owner.json(&["agent", "list", "--only-active", "--limit", "1"])?;
    let next = text(&page["next"])?;
    assert_eq!(items(&page)?.len(), 1);
    let rest = owner.names(&["--only-active", "--limit", "1", "--cursor", &next])?;
    assert_eq!(rest.len(), 1);
    let refused = owner.refused(&["agent", "list", "--cursor", &next])?;
    assert_eq!(refused["code"], "cursor-invalid", "{refused}");
    Ok(())
}

/// Protects: a count the harness left out stays unknown wherever it is shown,
/// an old-style retry still finds its turn, and a complete turn is summed.
#[test]
fn a_published_turn_never_turns_a_missing_count_into_zero() -> Check {
    let owner = Owner::new("unknown-counts")?;
    owner.json(&[
        "agent",
        "add",
        "visitor",
        "--provider",
        "claude",
        "--external",
    ])?;
    owner.json(&["up"])?;
    let (_bridge, seat) = open_external_seat_on_home(&owner.home, &owner.project, "visitor")?;
    let publish = |turn: &str, at: i64, usage: Value| {
        let arguments = json!({
            "idempotency_key": turn, "conversation_id": "conversation",
            "harness": "fixture", "model": { "provider": "fixture", "model": "fixture" },
            "vendor_turn_id": turn, "occurred_at_us": at, "role": "assistant",
            "content_sha256": "0".repeat(64), "usage": usage,
        });
        ask_as_seat(&owner, &seat.capability, "session.publish_turn", arguments)
    };
    let first = publish(
        "first",
        1_795_000_000_000_000,
        json!({ "input_tokens": 7, "output_tokens": 1 }),
    )?;
    let context = owner.seat("visitor")?["context"].clone();
    assert_eq!(context["state"], "unknown", "{context}");
    let why = text(&context["what"])?;
    assert!(
        why.contains("cache_read_tokens") && why.contains("cache_write_tokens"),
        "{why}"
    );
    assert!(!why.contains("input_tokens,"), "{why}");
    // Hosts used to store an absent cache count as zero, under the same key.
    let retried = publish(
        "first",
        1_795_000_000_000_000,
        json!({
            "input_tokens": 7, "output_tokens": 1, "cache_read_tokens": 0, "cache_write_tokens": 0
        }),
    )?;
    assert_eq!(retried["event_id"], first["event_id"]);

    publish("second", 1_795_000_001_000_000, json!({}))?;
    publish(
        "third",
        1_795_000_002_000_000,
        json!({
            "input_tokens": 7, "output_tokens": 1, "cache_read_tokens": 20, "cache_write_tokens": 3
        }),
    )?;
    let context = owner.seat("visitor")?["context"].clone();
    assert_eq!(context["state"], "present", "{context}");
    assert!(context["value"].to_string().contains("30"), "{context}");
    Ok(())
}
