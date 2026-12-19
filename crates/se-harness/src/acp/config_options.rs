//! Stateless ACP v1 select config-option parsing, validation, and readback verification.
use se_types::Result;
use serde_json::Value;
use std::collections::BTreeSet;

use super::{failure, valid_id};

#[derive(Clone, Debug)]
pub(super) struct SelectConfigOption {
    pub(super) id: String,
    pub(super) current_value: Option<String>,
    pub(super) choices: Vec<String>,
    pub(super) choices_complete: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) enum SelectOptionSlot {
    #[default]
    Absent,
    Present(SelectConfigOption),
    AmbiguousId(String),
}

impl SelectOptionSlot {
    pub(super) fn current_value(&self) -> Option<&str> {
        match self {
            Self::Present(spec) => spec.current_value.as_deref(),
            Self::Absent | Self::AmbiguousId(_) => None,
        }
    }

    pub(super) fn id(&self) -> Option<&str> {
        match self {
            Self::Present(spec) => Some(spec.id.as_str()),
            Self::Absent | Self::AmbiguousId(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct SelectedModel {
    pub(super) config_id: Option<String>,
    pub(super) expected: String,
    pub(super) observed: Option<String>,
}

impl SelectedModel {
    pub(super) fn new(config_id: Option<String>, model: &str) -> Self {
        Self {
            config_id,
            expected: model.to_owned(),
            observed: Some(model.to_owned()),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum SelectOptionKind {
    Model,
    ThoughtLevel,
}

impl SelectOptionKind {
    pub(super) const fn subject(self) -> &'static str {
        match self {
            Self::Model => "ACP model",
            Self::ThoughtLevel => "ACP reasoning_effort",
        }
    }

    pub(super) const fn category(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::ThoughtLevel => "thought_level",
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::ThoughtLevel => "reasoning_effort",
        }
    }

    pub(super) const fn unsupported_rpc(self) -> &'static str {
        match self {
            Self::Model => "session/set_model or session/set_config_option",
            Self::ThoughtLevel => "session/set_config_option",
        }
    }

    pub(super) const fn recovery(self) -> &'static str {
        match self {
            Self::Model => {
                "Select an advertised model or omit --model to use the harness default, then retry launch."
            }
            Self::ThoughtLevel => {
                "Select one of those values or clear reasoning_effort with `se config set agent.<AGENT>.reasoning_effort null`, then retry launch."
            }
        }
    }

    const fn require_explicit_select(self) -> bool {
        matches!(self, Self::Model)
    }

    pub(super) fn resolve_slot(
        self,
        slot: SelectOptionSlot,
        value: &str,
    ) -> Result<SelectConfigOption> {
        match slot {
            SelectOptionSlot::Present(spec) => Ok(spec),
            SelectOptionSlot::AmbiguousId(id) => Err(failure(
                self.subject(),
                format!(
                    "The selected harness advertised ambiguous duplicate configOptions entries for {} id {id:?}, so {} {value:?} cannot be selected safely. {}",
                    self.category(),
                    self.label(),
                    self.recovery()
                ),
            )),
            SelectOptionSlot::Absent => Err(failure(
                self.subject(),
                match self {
                    Self::Model => format!(
                        "The selected harness does not support ACP session/set_model and advertised no model config option for model {value:?}. Omit --model to use its native default, or configure a {{model}} argv slot or model_environment in its harness descriptor, then retry launch."
                    ),
                    Self::ThoughtLevel => format!(
                        "The selected harness does not advertise a thought_level config option for reasoning_effort {value:?}. Clear it with `se config set agent.<AGENT>.reasoning_effort null` to use the harness default, then retry launch."
                    ),
                },
            )),
        }
    }

    pub(super) fn precheck_spec(self, spec: &SelectConfigOption, value: &str) -> Result<()> {
        if self != Self::Model {
            return Ok(());
        }
        if !spec.choices_complete {
            return Err(failure(
                self.subject(),
                format!(
                    "The agent advertised an incomplete or invalid model config option and cannot verify model {value:?}. {}",
                    self.recovery()
                ),
            ));
        }
        if !spec.choices.iter().any(|choice| choice == value) {
            return Err(failure(
                self.subject(),
                format!(
                    "The agent does not advertise model {value:?} (advertised values: {}). {}",
                    format_choices(&spec.choices),
                    self.recovery()
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn map_rpc_error(
        self,
        spec: &SelectConfigOption,
        value: &str,
        err: se_types::SeError,
    ) -> se_types::SeError {
        if crate::acp::wire::is_protocol_error(&err, crate::acp::wire::METHOD_NOT_FOUND_CODE) {
            failure(
                self.subject(),
                format!(
                    "The selected harness does not support ACP {} for {} {value:?}. {}",
                    self.unsupported_rpc(),
                    self.label(),
                    self.recovery()
                ),
            )
        } else if !spec.choices.is_empty() {
            failure(
                self.subject(),
                format!(
                    "The agent rejected {} {value:?} (advertised values: {}): {}. {}",
                    self.label(),
                    format_choices(&spec.choices),
                    err.body.message(),
                    self.recovery()
                ),
            )
        } else {
            err
        }
    }
}

pub(super) fn matches_select_option(id: &str, entry: &Value, kind: SelectOptionKind) -> bool {
    let kind_ok = match entry.get("category") {
        Some(Value::String(cat)) => cat == kind.category(),
        None | Some(Value::Null) => id == kind.category(),
        Some(_) => false,
    };
    let type_ok = match entry.get("type") {
        Some(Value::String(ty)) => ty == "select",
        None | Some(Value::Null) => !kind.require_explicit_select(),
        Some(_) => false,
    };
    kind_ok && type_ok
}

pub(super) fn parse_select_option_values(entry: &Value) -> (Vec<String>, bool) {
    const CAP: usize = 4096;
    let Some(items) = entry.get("options").and_then(Value::as_array) else {
        return (Vec::new(), false);
    };
    let Some(first) = items.first() else {
        return (Vec::new(), false);
    };
    let grouped = first.get("options").is_some();
    let mut values = Vec::new();
    let mut complete = true;
    for item in items {
        if item.get("options").is_some() != grouped {
            complete = false;
            continue;
        }
        let slice = if grouped {
            match item.get("options").and_then(Value::as_array) {
                Some(group) if !group.is_empty() => group.as_slice(),
                _ => {
                    complete = false;
                    continue;
                }
            }
        } else {
            std::slice::from_ref(item)
        };
        for opt in slice {
            if opt.get("options").is_some() {
                complete = false;
                continue;
            }
            match opt
                .get("value")
                .and_then(Value::as_str)
                .and_then(|v| valid_id(v).ok())
            {
                Some(v) if values.len() < CAP => values.push(v.to_owned()),
                _ => complete = false,
            }
        }
    }
    let ok = complete && !values.is_empty();
    (values, ok)
}

fn parse_select_option(entry: &Value, id: &str) -> Option<SelectConfigOption> {
    let valid = valid_id(id).ok()?;
    let current_value = entry
        .get("currentValue")
        .and_then(Value::as_str)
        .and_then(|v| valid_id(v).ok())
        .map(str::to_owned);
    let (choices, choices_complete) = parse_select_option_values(entry);
    Some(SelectConfigOption {
        id: valid.to_owned(),
        current_value,
        choices,
        choices_complete,
    })
}

fn duplicate_option_ids(options: &[Value]) -> BTreeSet<&str> {
    let mut seen = BTreeSet::new();
    let mut dups = BTreeSet::new();
    for entry in options {
        if let Some(id) = entry.get("id").and_then(Value::as_str)
            && !seen.insert(id)
        {
            dups.insert(id);
        }
    }
    dups
}

/// Extract the first matching `thought_level` and `model` select options by
/// array order across the entire `configOptions` array while rejecting any `id`
/// that appears more than once anywhere in the array.
pub(super) fn parse_select_options(options: &[Value]) -> (SelectOptionSlot, SelectOptionSlot) {
    let dups = duplicate_option_ids(options);
    let mut thought = SelectOptionSlot::Absent;
    let mut model = SelectOptionSlot::Absent;
    for entry in options {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        if matches!(thought, SelectOptionSlot::Absent)
            && matches_select_option(id, entry, SelectOptionKind::ThoughtLevel)
        {
            thought = if dups.contains(id) {
                SelectOptionSlot::AmbiguousId(id.to_owned())
            } else {
                parse_select_option(entry, id)
                    .map_or(SelectOptionSlot::Absent, SelectOptionSlot::Present)
            };
        }
        if matches!(model, SelectOptionSlot::Absent)
            && matches_select_option(id, entry, SelectOptionKind::Model)
        {
            model = if dups.contains(id) {
                SelectOptionSlot::AmbiguousId(id.to_owned())
            } else {
                parse_select_option(entry, id)
                    .map_or(SelectOptionSlot::Absent, SelectOptionSlot::Present)
            };
        }
    }
    (thought, model)
}

/// Refresh the observed value of the exact selected model selector across
/// `configOptions` updates, even when multiple model selectors are reordered.
pub(super) fn sync_selected_model(
    options: &[Value],
    selected: &mut SelectedModel,
    fallback: &SelectOptionSlot,
) {
    let Some(config_id) = selected.config_id.as_deref() else {
        selected.observed = fallback.current_value().map(str::to_owned);
        return;
    };
    let dups = duplicate_option_ids(options);
    if dups.contains(config_id) {
        selected.observed = None;
        return;
    }
    selected.observed = options
        .iter()
        .find(|entry| {
            entry.get("id").and_then(Value::as_str) == Some(config_id)
                && matches_select_option(config_id, entry, SelectOptionKind::Model)
        })
        .and_then(|entry| entry.get("currentValue").and_then(Value::as_str))
        .and_then(|v| valid_id(v).ok())
        .map(str::to_owned);
}

mod manual_approval;
pub(super) use manual_approval::*;

pub(super) fn format_choices(choices: &[String]) -> String {
    const CAP: usize = 32;
    let shown: Vec<&str> = choices.iter().take(CAP).map(String::as_str).collect();
    if choices.len() > CAP {
        format!("{shown:?} ({} total)", choices.len())
    } else {
        format!("{shown:?}")
    }
}

pub(super) fn verify_select_option_applied(
    result: &Value,
    config_id: &str,
    expected: &str,
    observed: &SelectOptionSlot,
    kind: SelectOptionKind,
) -> Result<()> {
    let options = result.get("configOptions").and_then(Value::as_array);
    let id_count = options.map_or(0, |items| {
        items
            .iter()
            .filter(|entry| entry.get("id").and_then(Value::as_str) == Some(config_id))
            .count()
    });
    if id_count > 1 {
        return Err(failure(
            kind.subject(),
            format!(
                "Configured {} {expected:?}, but the agent returned ambiguous duplicate configOptions entries for id {config_id:?}. {}",
                kind.label(),
                kind.recovery()
            ),
        ));
    }
    let response_entry = options.and_then(|items| {
        items.iter().find(|entry| {
            entry.get("id").and_then(Value::as_str) == Some(config_id)
                && matches_select_option(config_id, entry, kind)
        })
    });
    let response_current = response_entry
        .and_then(|entry| entry.get("currentValue").and_then(Value::as_str))
        .and_then(|v| valid_id(v).ok());
    let observed_spec = match observed {
        SelectOptionSlot::Present(spec) if spec.id == config_id => Some(spec),
        SelectOptionSlot::AmbiguousId(id) => {
            return Err(failure(
                kind.subject(),
                format!(
                    "Configured {} {expected:?}, but the agent reported ambiguous duplicate configOptions entries for id {id:?}. {}",
                    kind.label(),
                    kind.recovery()
                ),
            ));
        }
        _ => None,
    };
    let observed_current = observed_spec.and_then(|spec| spec.current_value.as_deref());
    let (choices, _) = response_entry
        .map(parse_select_option_values)
        .unwrap_or_default();
    let advertised = if !choices.is_empty() {
        format_choices(&choices)
    } else {
        observed_spec
            .map(|spec| format_choices(&spec.choices))
            .unwrap_or_else(|| "[]".into())
    };
    if response_current != Some(expected) || observed_current != Some(expected) {
        let reported = response_current.or(observed_current);
        return Err(failure(
            kind.subject(),
            format!(
                "Configured {} {expected:?}, but the agent reported {reported:?} (advertised values: {advertised}). {}",
                kind.label(),
                kind.recovery()
            ),
        ));
    }
    Ok(())
}
