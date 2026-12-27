//! Trusted CLI selections are reapplied inside the admitted host snapshot;
//! model JSON never supplies these routing fields.
use super::*;
use crate::registry::CliExposure;
use se_types::{Detail, Result, SeError, details};

/// Strip option values (`--flag=value` or `-fvalue`) before echoing in usage errors.
pub fn diagnostic_word(word: &str) -> &str {
    if !word.starts_with('-') {
        return word;
    }
    let option = word.split('=').next().unwrap_or(word);
    if option.starts_with("--") {
        return option;
    }
    option
        .char_indices()
        .nth(2)
        .map_or(option, |(end, _)| &option[..end])
}

pub fn unknown_flag(flag: &str, command: &str, reason: &str) -> SeError {
    SeError::new(Detail::UsageUnknownFlag(details::UsageUnknownFlag {
        flag: diagnostic_word(flag).into(),
        command: command_name(command),
        reason: reason.into(),
    }))
}

/// Public CLI spelling for diagnostics, derived from the live catalogue.
pub fn command_name(operation: &str) -> String {
    CATALOGUE
        .iter()
        .find(|meta| meta.name == operation)
        .and_then(|meta| match meta.cli {
            CliExposure::Leaf { path, .. } if !path.is_empty() => {
                Some(format!("se {}", path.join(" ")))
            }
            _ => None,
        })
        .unwrap_or_else(|| "se".into())
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MailSelection {
    #[serde(rename = "mail_to")]
    pub to: Option<String>,
    #[serde(rename = "mail_list")]
    pub list: bool,
    #[serde(rename = "mail_follow", skip_serializing_if = "std::ops::Not::not")]
    pub follow: bool,
}

/// Authenticated CLI routing metadata, separate from model-facing operation DTOs.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CliSelections {
    pub preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume_agent: Option<String>,
    /// Resolved from CLI project policy before forwarding; never an authority.
    /// The host must select/check this scope before opening an admitted snapshot.
    pub project: Option<se_types::ProjectId>,
    pub agent: Option<String>,
    #[serde(flatten)]
    pub mail: MailSelection,
    pub status_all: bool,
    pub control_all: bool,
    pub stop_release: bool,
    pub launch_provider: Option<se_config::config_policy::Provider>,
    /// `--as <seat>`: the verified Owner acting as one registered external
    /// seat. Only narrows authority; both the CLI and the host re-check it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act_as: Option<String>,
    /// Where an Atlas question that names no project is asked from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<se_types::NativePath>,
}
impl CliSelections {
    /// Whether applying these selections makes the call need a human
    /// terminal: `--release` turns a stop into an ownership release.
    pub fn requires_human_terminal(&self) -> bool {
        self.stop_release
    }
    pub fn validate(&self) -> Result<()> {
        for (name, selector) in [
            ("agent", &self.agent),
            ("to", &self.mail.to),
            ("preview", &self.preview),
            ("resume agent", &self.resume_agent),
            ("as", &self.act_as),
        ] {
            if let Some(selector) = selector {
                bounded(name, selector, 512, false)?;
            }
        }
        if self.status_all && self.project.is_some() {
            return Err(SeError::invalid(
                "--all",
                "no simultaneous project selector",
            ));
        }
        if self.act_as.is_some()
            && (self.agent.is_some()
                || self.mail.to.is_some()
                || self.mail.follow
                || self.status_all
                || self.control_all)
        {
            return Err(SeError::invalid(
                "--as",
                "the seat's own inbox and state, without --agent, --to, --follow or --all",
            ));
        }
        if self.mail.follow && (!self.mail.list || self.mail.to.is_some()) {
            return Err(SeError::invalid("--follow", "your own inbox without --to"));
        }
        Ok(())
    }
    /// Called only by the authenticated CLI route inside its admitted finite read.
    /// The same metadata crosses IPC separately; MCP arguments never carry it.
    pub fn apply<R: se_store::Snapshot>(
        &self,
        op: &mut AnyOp,
        cx: &mut crate::commit::Cx<'_, R>,
    ) -> Result<()> {
        self.validate()?;
        if let Some(project) = &self.project
            && cx.admission.scope != se_store::Scope::Project(project.clone())
        {
            return Err(SeError::invalid(
                "CLI project routing",
                "the resolved project must match the verified admission scope before reading",
            ));
        }
        if self.status_all {
            let AnyOp::ProjectStatus(input) = op else {
                return Err(unknown_flag(
                    "--all",
                    op.meta().name,
                    "only status accepts all-project routing",
                ));
            };
            input.scope = StatusScope::All;
        }
        if let Some(target) = &self.resume_agent {
            return match op {
                AnyOp::Resume(_) => super::reopen::refuse(cx, target),
                _ => Err(unknown_flag(
                    "resume agent",
                    op.meta().name,
                    "only resume accepts this selector",
                )),
            };
        }
        self.apply_preview(op, cx)?;
        if self.control_all {
            match op {
                AnyOp::AgentStop(input) => input.all = true,
                AnyOp::ProjectRemove(input) if input.all => (),
                _ => {
                    return Err(unknown_flag(
                        "--all",
                        op.meta().name,
                        "only stop or remove accepts control-all selection",
                    ));
                }
            }
        }
        if self.stop_release {
            let AnyOp::AgentStop(input) = op else {
                return Err(unknown_flag(
                    "--release",
                    op.meta().name,
                    "only a single-agent stop can release ownership",
                ));
            };
            input.release = true;
        }
        if let Some(provider) = self.launch_provider {
            let AnyOp::AgentLaunch(input) = op else {
                return Err(unknown_flag(
                    "--provider",
                    op.meta().name,
                    "this control selection is only a launch override",
                ));
            };
            input.owner_provider = Some(provider);
        }
        self.apply_agent(op, cx)?;
        self.apply_mail(op, cx)
    }
    fn apply_preview<R: se_store::Snapshot>(
        &self,
        op: &mut AnyOp,
        cx: &mut crate::commit::Cx<'_, R>,
    ) -> Result<()> {
        if let Some(target) = &self.preview {
            if !matches!(cx.admission.actor, se_store::Actor::Human(_)) {
                return Err(SeError::new(se_types::Detail::OwnerRequired(
                    se_types::details::OwnerRequired {
                        op: "continuity preview".into(),
                    },
                )));
            }
            match op {
                AnyOp::Resume(input) => {
                    let se_store::Actor::Agent(agent) = crate::scope::selected_actor(cx, target)?
                    else {
                        return Err(SeError::invalid("preview", "a saved agent"));
                    };
                    input.preview_agent = Some(agent);
                }
                _ => {
                    return Err(unknown_flag(
                        "--preview",
                        op.meta().name,
                        "preview is only a read-only continuity operation",
                    ));
                }
            }
        }
        Ok(())
    }
    fn apply_agent<R: se_store::Snapshot>(
        &self,
        op: &mut AnyOp,
        cx: &mut crate::commit::Cx<'_, R>,
    ) -> Result<()> {
        if let Some(selector) = &self.agent {
            match op {
                // Keep control selection in its own path: the core planner's
                // control_target read applies the current direct-creator grant.
                AnyOp::AgentLaunch(input) => input.owner_agent = Some(selector.clone()),
                AnyOp::AgentStop(input) => input.owner_agent = Some(selector.clone()),
                AnyOp::AgentWake(input) => input.owner_agent = Some(selector.clone()),
                AnyOp::WorkingStateGet(_)
                | AnyOp::WorkingStateSet(_)
                | AnyOp::AgentShow(_)
                | AnyOp::HistoryList(_)
                | AnyOp::HistorySearch(_) => {
                    let actor = crate::scope::selected_actor(cx, selector)?;
                    let se_store::Actor::Agent(agent) = actor else {
                        return Err(SeError::invalid("agent", "a project agent, not the owner"));
                    };
                    crate::scope::working_agent(cx.admission, Some(&agent), op.meta().name)?;
                    match op {
                        AnyOp::AgentShow(input) => input.target_agent_id = Some(agent),
                        AnyOp::HistoryList(input) => input.owner_agent = Some(agent),
                        AnyOp::HistorySearch(input) => input.owner_agent = Some(agent),
                        AnyOp::WorkingStateGet(input) => input.owner_agent = Some(agent),
                        AnyOp::WorkingStateSet(input) => input.owner_agent = Some(agent),
                        _ => (),
                    }
                }
                _ => {
                    return Err(unknown_flag(
                        "--agent",
                        op.meta().name,
                        "this operation has no agent selector",
                    ));
                }
            }
        }
        Ok(())
    }
    fn apply_mail<R: se_store::Snapshot>(
        &self,
        op: &mut AnyOp,
        cx: &mut crate::commit::Cx<'_, R>,
    ) -> Result<()> {
        if self.mail.list || self.mail.to.is_some() {
            let AnyOp::MessageList(input) = op else {
                return Err(unknown_flag(
                    "--to",
                    op.meta().name,
                    "this operation has no mail filter",
                ));
            };
            input.cli_list = self.mail.list;
            input.owner_to = self.mail.to.clone();
            if self.mail.follow {
                if !matches!(cx.admission.actor, se_store::Actor::Human(_)) {
                    return Err(SeError::new(se_types::Detail::OwnerRequired(
                        se_types::details::OwnerRequired {
                            op: "msg list --follow".into(),
                        },
                    )));
                }
                if !matches!(input.mailbox, MessageBox::Inbox) {
                    return Err(SeError::invalid(
                        "--follow",
                        "your own inbox, not --box sent",
                    ));
                }
                // A read mark in another terminal must not hide new mail.
                input.cli_list = false;
                input.view = MessageView::All;
            }
        }
        Ok(())
    }
}
