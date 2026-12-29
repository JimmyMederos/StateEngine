//! Installation removal reuses public down and keeps its verified stop facts.
use crate::{bootstrap::Bootstrap, route};
use se_core::{ops::*, scope};
use se_types::{Detail, IdempotencyKey, Result, SeError, details};
use std::io;

pub(super) fn execute(
    cx: &Bootstrap,
    key: &IdempotencyKey,
    diagnostic: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Vec<StopFact>> {
    if matches!(
        route::setup::inspect(&cx.home, super::clock())?,
        route::setup::Setup::Absent(_)
    ) {
        // A shared Codex server or Grapt helper outlives the host and its
        // store by design; with no store, no host can adopt and stop it.
        let held = se_host::auxiliary_custody_held(&cx.home).map_err(unproved_custody)?;
        if held {
            return Err(absent_store_refusal(
                "This home has no runtime store, but a shared Codex server or Grapt helper is still recorded beside it and may be running; without a store no host can stop it.".into(),
                RECORDED_STEP.into(),
            ));
        }
        diagnostic("Uninstall: no initialized runtime store and no recorded provider helpers; no runtime shutdown required.\n")
            .map_err(|e| scope::unreadable("uninstall shutdown diagnostic", &e.to_string()))?;
        return Ok(Vec::new());
    }
    diagnostic("Uninstall: stop this home's runtime with ordinary se down; installation removal waits for verified shutdown.\n")
        .map_err(|e| scope::unreadable("uninstall shutdown diagnostic", &e.to_string()))?;
    let stopped =
        route::execute::stop_for_uninstall(cx, RuntimeDown::unconditional(key.clone()), diagnostic)
            .map_err(|error| {
                refusal(format!("Ordinary runtime shutdown failed: {error}")).with_cause(error)
            })?;
    let AnyOutput::RuntimeDown(report) = &stopped else {
        return Err(refusal(
            "Ordinary down returned an unexpected result".into(),
        ));
    };
    let mut rendered = Vec::new();
    crate::render::output(&stopped, false, false, &mut rendered)
        .map_err(|e| scope::unreadable("uninstall shutdown result", &e.to_string()))?;
    let rendered = String::from_utf8(rendered)
        .map_err(|e| scope::unreadable("uninstall shutdown result", &e.to_string()))?;
    diagnostic(&rendered)
        .map_err(|e| scope::unreadable("uninstall shutdown diagnostic", &e.to_string()))?;
    if !report.value.complete
        || report.value.witness.state != WitnessState::Witnessed
        || report
            .value
            .stops
            .iter()
            .any(|stop| !stop.complete || stop.witness.state != WitnessState::Witnessed)
    {
        return Err(refusal(format!(
            "Ordinary runtime shutdown remains unverified: {rendered}"
        )));
    }
    Ok(report.value.stops.clone())
}

const RETAINED: &str = "Installation files, its record and PATH were retained.";
const RECORDED_STEP: &str = "If a backup exists, restore this home's store with se restore, run se down with this same --home and wait for its verified shutdown, then retry se uninstall. Otherwise confirm no StateEngine-started Codex app-server or Grapt helper is still running, move the codex-servers, secode and secode-profiles directories out of this state home to preserve them, and retry se uninstall.";

/// Custody that cannot be read or proved stopped keeps the reader's own
/// targeted step, such as moving one named entry aside. A generic "restore
/// access" step never stands alone: an unmatched service slot or unknown
/// entry is readable, so retrying would refuse forever.
fn unproved_custody(error: SeError) -> SeError {
    let step = match error.body.remedy(&se_types::RenderCx::default()) {
        Ok(remedy) if remedy.text != scope::UNREADABLE_NEXT_STEP => {
            format!("{} Then retry se uninstall.", remedy.text)
        }
        _ => RECORDED_STEP.into(),
    };
    absent_store_refusal(
        format!(
            "Provider helper custody beside the absent store could not be proved stopped: {error}"
        ),
        step,
    )
    .with_cause(error)
}

fn absent_store_refusal(reason: String, step: String) -> SeError {
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: "uninstall runtime shutdown".into(),
        reason,
        next_step: format!("{RETAINED} {step}"),
        stop_conflict: None,
    }))
}

fn refusal(reason: String) -> SeError {
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: "uninstall runtime shutdown".into(),
        reason,
        next_step: "Installation files, its record and PATH were retained. Resolve the named shutdown failure with se status or se stop using this same --home, then retry se uninstall; retained history, conversations and credentials remain available.".into(),
        stop_conflict: None,
    }))
}
