//! The answers an agent offers with a permission request, and which of them a
//! decision sends. Several of one kind differ in ways only their names tell, so
//! none is picked among them. A persistent answer changes what the harness asks
//! about from then on, so a decision about one call never sends it.
use super::{bounded, failure};
use crate::harness::binding::ApprovalDecision;
use se_core::ops::{ApprovalOption, ApprovalOptionKind as Kind};
use se_types::{Result, SeError};
use serde_json::Value;
use std::collections::BTreeSet;

/// Option IDs an error names before it only counts the rest.
const MAX_NAMED: usize = 8;

pub(super) fn parse(params: &Value) -> Result<Vec<ApprovalOption>> {
    let values = params
        .get("options")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= 32)
        .ok_or_else(|| failure("ACP permission", "one to 32 original options required"))?;
    let mut ids = BTreeSet::new();
    let mut options = Vec::with_capacity(values.len());
    for value in values {
        let id = bounded(value, "optionId", 512)?;
        let name = bounded(value, "name", 4096)?;
        let kind = match bounded(value, "kind", 64)?.as_str() {
            "allow_once" => Some(Kind::AllowOnce),
            "allow_always" => Some(Kind::AllowAlways),
            "reject_once" => Some(Kind::RejectOnce),
            "reject_always" => Some(Kind::RejectAlways),
            _ => None,
        };
        let Some(kind) = kind.filter(|_| ids.insert(id.clone())) else {
            return Err(failure("ACP permission", "duplicate or unknown option"));
        };
        options.push(ApprovalOption { id, name, kind });
    }
    Ok(options)
}

/// The one option of `kind`; `None` when the agent offers none or several.
pub(super) fn only(options: &[ApprovalOption], kind: Kind) -> Option<&ApprovalOption> {
    let mut found = options.iter().filter(|option| option.kind == kind);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// The option that carries the Owner's decision, or `None` to cancel the
/// request because the agent offers no single way to refuse one call. `shown`
/// is the same list as the Owner read it, which is what `named` refers to.
pub(super) fn answer<'a>(
    offered: &'a [ApprovalOption],
    shown: &[ApprovalOption],
    decision: ApprovalDecision,
    named: Option<&str>,
) -> Result<Option<&'a ApprovalOption>> {
    let Some(named) = named else {
        return match decision {
            ApprovalDecision::Deny => Ok(only(offered, Kind::RejectOnce)),
            ApprovalDecision::Approve => only(offered, Kind::AllowOnce).map(Some).ok_or_else(|| {
                let ids = ids_of(shown, |kind| kind == Kind::AllowOnce);
                refused(&format!(
                    "an `option_id` (`se approve ID --option OPTION`), because this request offers several `allow_once` answers: {ids}. Nothing was answered"
                ))
            }),
        };
    };
    let mut found = offered
        .iter()
        .zip(shown)
        .filter(|(_, shown)| shown.id == named);
    let (Some((option, _)), None) = (found.next(), found.next()) else {
        let ids = ids_of(shown, |_| true);
        return Err(refused(&format!(
            "the `id` of one answer this request offers: {ids}. Nothing was answered"
        )));
    };
    match (decision, option.kind) {
        (ApprovalDecision::Approve, Kind::AllowOnce)
        | (ApprovalDecision::Deny, Kind::RejectOnce) => Ok(Some(option)),
        (ApprovalDecision::Approve, Kind::AllowAlways)
        | (ApprovalDecision::Deny, Kind::RejectAlways) => Err(refused(
            "an answer for this one call; this one also decides later calls. Set the harness's own permission level for that. Nothing was answered",
        )),
        (ApprovalDecision::Approve, Kind::RejectOnce | Kind::RejectAlways) => Err(refused(
            "an `allow_once` answer to approve; this one rejects. Nothing was answered",
        )),
        (ApprovalDecision::Deny, Kind::AllowOnce | Kind::AllowAlways) => Err(refused(
            "a `reject_once` answer to deny; this one allows. Nothing was answered",
        )),
    }
}

fn refused(expected: &str) -> SeError {
    SeError::invalid("approval option", expected)
}

fn ids_of(shown: &[ApprovalOption], wanted: impl Fn(Kind) -> bool) -> String {
    let ids: Vec<String> = shown
        .iter()
        .filter(|option| wanted(option.kind))
        .map(|option| {
            let id = se_types::terminal::preview_line(&option.id, 80, "...");
            format!("`{id}`")
        })
        .collect();
    let rest = ids.len().saturating_sub(MAX_NAMED);
    let mut named = ids
        .into_iter()
        .take(MAX_NAMED)
        .collect::<Vec<_>>()
        .join(", ");
    if rest > 0 {
        named.push_str(&format!(" and {rest} more"));
    }
    named
}
