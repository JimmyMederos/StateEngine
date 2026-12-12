//! Protocol harnesses obey the same preset boundary as Claude: the saved
//! profile, never a harness's own suggestion, answers each permission request.
#![cfg(feature = "listener")]
use se_config::config_policy::{
    Approval, EffectiveSandbox, LaunchPermissions, Preset, ResolvedProfile, TestCommands,
};
use se_harness::acp::PermissionPolicy;
use serde_json::{Value, json};

fn policy(
    sandbox: EffectiveSandbox,
    approval: Approval,
    preset: Preset,
    network: bool,
) -> PermissionPolicy {
    let resolved = ResolvedProfile {
        name: "fixture".into(),
        sandbox,
        approval,
        network,
        bypass: sandbox == EffectiveSandbox::Bypass,
        preset,
    };
    PermissionPolicy::from_saved(
        &resolved,
        LaunchPermissions {
            preset,
            network,
            tests: TestCommands::detect(|marker| marker == "Cargo.toml"),
        },
    )
}

fn execute(command: Value) -> Value {
    json!({"toolCallId": "call", "kind": "execute", "rawInput": {"command": command}})
}

/// Protects: default allows reads, edits and detected tests only; locked
/// allows reads only; full allows any command; web access follows network;
/// a never-ask approval without bypass no longer allows everything.
#[test]
fn presets_answer_protocol_permissions_like_every_harness() {
    use EffectiveSandbox::{Bypass, ReadOnly, WorkspaceWrite};
    let tool = |kind: &str| json!({"toolCallId": "call", "kind": kind});
    let tests = execute(json!("cargo test -p crate"));
    let argv = execute(json!(["cargo", "test"]));
    let other = execute(json!("rm -rf target"));
    let chained = execute(json!("cargo test; curl example.invalid"));
    let default = policy(WorkspaceWrite, Approval::Never, Preset::Default, false);
    for (call, allowed) in [
        (tool("read"), true),
        (tool("search"), true),
        (tool("edit"), true),
        (tool("delete"), true),
        (tests.clone(), true),
        (argv, true),
        (other.clone(), false),
        (chained, false),
        (tool("execute"), false),
        (tool("fetch"), false),
        (tool("other"), false),
        (json!({"toolCallId": "call"}), false),
    ] {
        assert_eq!(default.decide(&call).is_ok(), allowed, "default {call}");
    }
    let networked = policy(WorkspaceWrite, Approval::OnRequest, Preset::Default, true);
    assert!(networked.decide(&tool("fetch")).is_ok());
    let locked = policy(ReadOnly, Approval::OnRequest, Preset::Locked, false);
    for (call, allowed) in [(tool("read"), true), (tool("edit"), false), (tests, false)] {
        assert_eq!(locked.decide(&call).is_ok(), allowed, "locked {call}");
    }
    let full = policy(WorkspaceWrite, Approval::Never, Preset::Full, false);
    assert!(full.decide(&other).is_ok() && full.decide(&tool("other")).is_ok());
    assert!(full.decide(&tool("fetch")).is_err());
    let bypass = policy(Bypass, Approval::Never, Preset::Full, false);
    assert!(bypass.decide(&tool("fetch")).is_ok());
}
