//! Owner-only live tool-approval CLI (`se approve [TARGET]` and `se deny <TARGET>`).
use se_core::ops::PendingApprovalView;
use se_host::external::{ExternalRequest, ToolApprovalDecideOutput, ToolApprovalListOutput};
use se_types::{Result, SeError, terminal};
use std::{
    io::{self, Write},
    path::PathBuf,
    time::Duration,
};

#[cfg(feature = "remote")]
mod paired;
#[cfg(feature = "remote")]
pub(crate) use paired::run as run_remote;

pub(crate) fn run(sub: &clap::ArgMatches, approve: bool) -> io::Result<u8> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let json = sub.get_flag("json");
    let opts = ApprovalOptions {
        home: sub.get_one::<String>("home").map(PathBuf::from),
        project: sub.get_one::<String>("project").cloned(),
        act_as: sub.get_one::<String>("as").is_some(),
        option: sub.get_one::<String>("option").cloned(),
        action: match (approve, sub.get_one::<String>("target").cloned()) {
            (true, None) => ApprovalAction::List,
            (true, Some(target)) => ApprovalAction::Approve {
                target,
                form: sub.get_one::<String>("form").cloned(),
            },
            (false, target) => ApprovalAction::Deny {
                target,
                reason: sub.get_one::<String>("reason").cloned(),
            },
        },
        output: OutputMode::of(sub),
    };
    let result = dispatch(opts, &mut stdout);
    crate::external::finish(result, json, &mut stdout, &mut stderr)
}

enum ApprovalAction {
    List,
    Approve {
        target: String,
        form: Option<String>,
    },
    Deny {
        target: Option<String>,
        reason: Option<String>,
    },
}

#[derive(Clone, Copy)]
enum OutputMode {
    Human,
    Json,
    Quiet,
}

impl OutputMode {
    fn of(matches: &clap::ArgMatches) -> Self {
        if matches.get_flag("json") {
            Self::Json
        } else if matches.get_flag("quiet") {
            Self::Quiet
        } else {
            Self::Human
        }
    }
}

struct ApprovalOptions {
    home: Option<PathBuf>,
    project: Option<String>,
    act_as: bool,
    option: Option<String>,
    action: ApprovalAction,
    output: OutputMode,
}

fn dispatch(opts: ApprovalOptions, stdout: &mut impl Write) -> Result<()> {
    let ApprovalOptions {
        home,
        project: project_arg,
        act_as,
        option: option_id,
        action,
        output,
    } = opts;
    if act_as {
        return Err(SeError::invalid(
            "--as",
            "Owner approval without --as: only the Owner outside managed agent trees may approve or deny tool requests",
        ));
    }
    let json = matches!(output, OutputMode::Json);
    let cx =
        crate::bootstrap::Bootstrap::resolve_owner(home, false, json, "tool approval control")?;
    let explicit_id = match &action {
        ApprovalAction::Approve { target: t, .. }
        | ApprovalAction::Deny {
            target: Some(t), ..
        } => t.starts_with("apr_"),
        _ => false,
    };
    let project = if explicit_id && project_arg.is_none() {
        None
    } else {
        crate::external::resolve_optional_project(&cx, project_arg.as_deref())?
    };
    let request = match action {
        ApprovalAction::List => ExternalRequest::ToolApprovalList { project },
        ApprovalAction::Approve { target, form } => ExternalRequest::ToolApprovalDecide {
            project,
            target,
            approve: true,
            reason: None,
            exact_id: false,
            option_id,
            form_response: form.as_deref().map(form_answers).transpose()?,
        },
        ApprovalAction::Deny {
            target: Some(target),
            reason,
        } => ExternalRequest::ToolApprovalDecide {
            project,
            target,
            approve: false,
            reason,
            exact_id: false,
            option_id,
            form_response: None,
        },
        ApprovalAction::Deny { target: None, .. } => {
            return Err(SeError::invalid(
                "approval target",
                "a pending approval ID (`apr_...`) or agent name",
            ));
        }
    };
    let out = crate::external::send_owner_external(&cx, request, Duration::from_secs(30))?;
    render_output(&out.schema, out.value, &cx.home, output, stdout)
}

/// The `--form` answers as the host takes them.
pub(crate) fn form_answers(text: &str) -> Result<se_host::external::FormResponse> {
    serde_json::from_str(text).map_err(|_| {
        SeError::invalid(
            "--form",
            "a JSON object with one entry per field, such as '{\"name\": \"value\", \"count\": 3}'",
        )
    })
}

fn render_output(
    schema: &str,
    value: serde_json::Value,
    home: &std::path::Path,
    output: OutputMode,
    stdout: &mut impl Write,
) -> Result<()> {
    match schema {
        "se.approval-list/v1" => {
            let listed: ToolApprovalListOutput = serde_json::from_value(value)
                .map_err(|e| se_core::scope::unreadable("approval list", &e.to_string()))?;
            write_list(&listed, home, output, stdout)
                .map_err(|e| se_core::scope::unreadable("stdout", &e.to_string()))
        }
        "se.approval-decide/v1" => {
            let decided: ToolApprovalDecideOutput = serde_json::from_value(value)
                .map_err(|e| se_core::scope::unreadable("approval decision", &e.to_string()))?;
            write_decision(&decided, output, stdout)
                .map_err(|e| se_core::scope::unreadable("stdout", &e.to_string()))
        }
        other => Err(se_core::scope::unreadable(
            "approval output",
            &format!("unexpected schema `{other}`"),
        )),
    }
}

fn write_list(
    listed: &ToolApprovalListOutput,
    home: &std::path::Path,
    output: OutputMode,
    stdout: &mut impl Write,
) -> io::Result<()> {
    match output {
        OutputMode::Json => return terminal::write_json_line(stdout, listed),
        OutputMode::Quiet => return Ok(()),
        OutputMode::Human => {}
    }
    write_waiting(
        &listed.approvals,
        listed.omitted_approvals,
        stdout,
        |item, out| se_render::approval::pending(item, home, out),
    )
}

fn write_waiting<W: Write>(
    approvals: &[PendingApprovalView],
    omitted: u64,
    stdout: &mut W,
    show: impl Fn(&PendingApprovalView, &mut W) -> io::Result<()>,
) -> io::Result<()> {
    if approvals.is_empty() {
        return writeln!(stdout, "No pending tool approvals.");
    }
    for item in approvals {
        show(item, stdout)?;
    }
    if omitted > 0 {
        writeln!(
            stdout,
            "{omitted} newer approvals did not fit in this list. Answer some of these, then run it again."
        )?;
    }
    Ok(())
}

fn write_decision(
    decided: &ToolApprovalDecideOutput,
    output: OutputMode,
    stdout: &mut impl Write,
) -> io::Result<()> {
    match output {
        OutputMode::Json => return terminal::write_json_line(stdout, decided),
        OutputMode::Quiet => return Ok(()),
        OutputMode::Human => {}
    }
    write_answered(&decided.decision, &decided.approval, stdout)
}

fn write_answered(
    decision: &str,
    approval: &PendingApprovalView,
    stdout: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        stdout,
        "{} {} for {} ({} — {})",
        terminal::line(decision),
        terminal::line(&approval.approval_id),
        terminal::line(&approval.agent_name),
        terminal::line(&approval.tool),
        terminal::line(&approval.summary),
    )
}
