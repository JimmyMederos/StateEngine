//! Public rendering checks for implied-home hint elision: generated hints omit
//! `--home` only when `home` is `None`, while user/handoff text and JSON
//! envelopes stay untouched.
use se_core::ops::{AnyOutput, HandoffOutput, NextStep, SetupState};
use se_types::{AgentId, Cursor, Detail, Named, RenderCx, SeError, details};
use std::path::Path;

type Check = Result<(), Box<dyn std::error::Error>>;

struct ImpliedSetupRemedy;
impl se_types::OperationCommand for ImpliedSetupRemedy {
    fn cli_argv(&self) -> Vec<String> {
        ["se", "init", "--repo", "/repo"]
            .map(str::to_owned)
            .to_vec()
    }
}
impl se_types::RemedyCommands for ImpliedSetupRemedy {
    fn for_error(&self, error: &se_types::ErrorBody) -> se_types::Result<Option<se_types::Cmd>> {
        (error.code() == se_types::Code::SetupRequired)
            .then(|| se_types::Argv::from_op(self).map(|argv| se_types::Cmd::Se { argv }))
            .transpose()
    }
}

#[test]
fn output_with_home_hint_elides_status_next_home_without_touching_handoff_body() -> Check {
    let body = "Run se --home /u/s up or se --home /u/s.backup up";
    let handoff = HandoffOutput {
        agent: Named {
            id: AgentId::from_parts(1_700_000_000_000, [1; 10])?,
            name: "main".into(),
        },
        session: None,
        text: body.into(),
        bytes: body.len() as u64,
        cursor: Cursor::new("c1")?,
        complete: true,
    };
    let mut msg_out = Vec::new();
    se_render::output_with_home_hint(
        &AnyOutput::from(handoff),
        false,
        false,
        None,
        None,
        &mut msg_out,
    )?;
    assert!(String::from_utf8(msg_out)?.contains(body));

    // `status --all` has no IDs to substitute, so `named::Names` falls back to
    // `next.command`; draining `--home` must still re-render `next.command`.
    let mut status = se_core::ops::status::missing(
        "/default/home".into(),
        "2026-12-19T00:00:00Z".into(),
        "0.1.6".into(),
    );
    status.setup.state = SetupState::Configured;
    status.next = NextStep {
        text: "See all projects".into(),
        command: "se --home /default/home status --all".into(),
        argv: ["se", "--home", "/default/home", "status", "--all"]
            .map(str::to_owned)
            .to_vec(),
    };
    let output = AnyOutput::from(status);
    let mut implied = Vec::new();
    se_render::output_with_home_hint(&output, false, false, None, None, &mut implied)?;
    let implied_text = String::from_utf8(implied)?;
    assert!(
        implied_text.contains("se status --all") && !implied_text.contains("--home"),
        "{implied_text}"
    );

    let mut explicit = Vec::new();
    se_render::output_with_home_hint(
        &output,
        false,
        false,
        Some(Path::new("/default/home")),
        None,
        &mut explicit,
    )?;
    assert!(String::from_utf8(explicit)?.contains("--home /default/home"));
    Ok(())
}

#[test]
fn setup_required_keeps_json_text_and_elides_implied_home_in_human_mode() -> Check {
    let error = SeError::new(Detail::SetupRequired(details::SetupRequired {
        subject: "StateEngine store".into(),
        reason: "not initialized for the selected state home".into(),
        next_step: "Run se --home /default/home init --repo /repo".into(),
    }));
    let cx = RenderCx {
        commands: Some(&ImpliedSetupRemedy),
        ..RenderCx::default()
    };

    let (mut human_out, mut human_err) = (Vec::new(), Vec::new());
    se_render::error::write(&error, &cx, false, &mut human_out, &mut human_err)?;
    let human = String::from_utf8(human_err)?;
    assert!(
        human.contains("Run se init --repo /repo") && !human.contains("--home"),
        "{human}"
    );

    let (mut json_out, mut json_err) = (Vec::new(), Vec::new());
    se_render::error::write(
        &error,
        &RenderCx::default(),
        true,
        &mut json_out,
        &mut json_err,
    )?;
    let json_text = String::from_utf8(json_out)?;
    assert!(
        json_text.contains("Run se --home /default/home init --repo /repo"),
        "{json_text}"
    );

    // Non-UTF-8 / unquotable paths emit HOME_UNAVAILABLE; human mode must never override it.
    let unavailable = SeError::new(Detail::SetupRequired(details::SetupRequired {
        subject: "StateEngine store".into(),
        reason: "not initialized for the selected state home".into(),
        next_step: se_core::ops::AgentCommand::HOME_UNAVAILABLE.into(),
    }));
    let (mut u_out, mut u_err) = (Vec::new(), Vec::new());
    se_render::error::write(&unavailable, &cx, false, &mut u_out, &mut u_err)?;
    let u_text = String::from_utf8(u_err)?;
    assert!(
        u_text.contains(se_core::ops::AgentCommand::HOME_UNAVAILABLE)
            && !u_text.contains("Run se init --repo /repo"),
        "{u_text}"
    );
    Ok(())
}
