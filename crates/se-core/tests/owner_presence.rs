#[path = "../../se-render/src/error.rs"]
mod render_error;

use se_core::admission::{AgentTreeCheck, OwnerObservations, authorize_file_owner};
use se_types::{Code, RenderCx};

type Check = Result<(), Box<dyn std::error::Error>>;

fn owner(stdin_console: bool, stdout_console: bool) -> OwnerObservations {
    OwnerObservations {
        os_owner: "native-owner".into(),
        agent_tree: AgentTreeCheck::Outside,
        stdin_console,
        stdout_console,
        provider_marker: false,
    }
}

/// Protects: a human-only refusal identifies each actual console fact in plain
/// text and JSON; a missing stream never silently becomes human presence.
#[test]
fn console_refusal_reaches_both_public_error_formats() -> Check {
    for (stdin, stdout) in [(false, true), (true, false), (false, false)] {
        let error = authorize_file_owner(
            "installation.uninstall",
            "native-owner",
            false,
            true,
            &owner(stdin, stdout),
        )
        .err()
        .ok_or("missing console admitted a human-only operation")?;
        assert_eq!(error.code(), Code::HumanTerminalRequired);
        for json in [false, true] {
            let (mut output, mut diagnostic) = (Vec::new(), Vec::new());
            assert_eq!(
                render_error::write(
                    &error,
                    &RenderCx::default(),
                    json,
                    &mut output,
                    &mut diagnostic,
                )?,
                1
            );
            let diagnostic = String::from_utf8(diagnostic)?;
            for fact in [
                format!("stdin_console={stdin}"),
                format!("stdout_console={stdout}"),
            ] {
                assert!(
                    diagnostic.contains(&fact),
                    "lost console fact: {diagnostic}"
                );
                if json {
                    let value: serde_json::Value = serde_json::from_slice(&output)?;
                    assert_eq!(value["code"], "human-terminal-required");
                    assert!(
                        value["detail"]["reason"]
                            .as_str()
                            .ok_or("reason")?
                            .contains(&fact)
                    );
                    assert!(value["message"].as_str().ok_or("message")?.contains(&fact));
                }
            }
            assert!(diagnostic.contains("not proof against a determined agent"));
            if !json {
                assert!(output.is_empty());
            }
        }
    }
    Ok(())
}

/// Protects: diagnostic changes preserve the existing owner/session/provider
/// and ancestry checks, and do not add console requirements to ordinary owner work.
#[test]
fn console_diagnostics_preserve_owner_policy() -> Check {
    authorize_file_owner(
        "installation.uninstall",
        "native-owner",
        false,
        true,
        &owner(true, true),
    )?;
    authorize_file_owner(
        "ordinary-owner",
        "native-owner",
        false,
        false,
        &owner(false, false),
    )?;
    authorize_file_owner(
        "ordinary-owner",
        "native-owner",
        false,
        false,
        &OwnerObservations {
            provider_marker: true,
            ..owner(false, false)
        },
    )?;
    let error = authorize_file_owner(
        "installation.uninstall",
        "native-owner",
        false,
        true,
        &OwnerObservations {
            provider_marker: true,
            ..owner(true, true)
        },
    )
    .err()
    .ok_or("provider marker unexpectedly passed human-only admission")?;
    assert_eq!(error.code(), Code::HumanTerminalRequired);
    for (observed, session) in [
        (owner(true, true), true),
        (
            OwnerObservations {
                agent_tree: AgentTreeCheck::Inside {
                    record: "recorded-agent".into(),
                },
                ..owner(true, true)
            },
            false,
        ),
    ] {
        for human_only in [false, true] {
            let error = authorize_file_owner(
                "installation.uninstall",
                "native-owner",
                session,
                human_only,
                &observed,
            )
            .err()
            .ok_or("agent admission unexpectedly passed")?;
            assert_eq!(error.code(), Code::OwnerRequired);
        }
    }
    let error = authorize_file_owner(
        "installation.uninstall",
        "another-owner",
        false,
        true,
        &owner(true, true),
    )
    .err()
    .ok_or("different OS owner admitted")?;
    assert_eq!(error.code(), Code::OsUserMismatch);
    Ok(())
}

#[test]
fn allows_live_pending_custody_only_for_readonly_non_presence_ops() -> Check {
    use se_core::admission::allows_live_pending_custody;
    use se_core::registry::{Effect, HumanPolicy};

    let mut seen_readonly = 0usize;
    let mut seen_strict = 0usize;
    for row in se_core::ops::CATALOGUE {
        let allowed = allows_live_pending_custody(row);
        assert_eq!(
            allowed,
            row.effect == Effect::Read && row.human_only == HumanPolicy::Never,
            "unexpected pending-custody policy for {}",
            row.name
        );
        if matches!(
            row.name,
            "agent.show"
                | "agent.list"
                | "project.status"
                | "message.list"
                | "history.list"
                | "doctor.inspect"
                | "config.get"
        ) {
            assert!(allowed, "{} must allow read-only inspection", row.name);
            seen_readonly += 1;
        }
        if matches!(
            row.name,
            "message.send"
                | "message.read"
                | "agent.create"
                | "agent.launch"
                | "agent.stop"
                | "config.set"
                | "doctor.repair"
                | "store.forget"
                | "store.restore"
                | "project.remove"
                | "installation.uninstall"
                | "runtime.up"
                | "runtime.down"
        ) {
            assert!(!allowed, "{} must stay strict", row.name);
            seen_strict += 1;
        }
    }
    assert_eq!(seen_readonly, 7);
    assert_eq!(seen_strict, 13);
    Ok(())
}
