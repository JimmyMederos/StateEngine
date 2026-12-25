//! The Owner's approvals on a paired machine: `se remote approvals`, `approve`
//! and `deny`. The host sends each request over the Owner's own connection.
use super::*;
use se_types::remote::{
    RemoteApprovalDecide, RemoteApprovalDecideBody, RemoteApprovalDecision, RemoteApprovalList,
    RemoteApprovalListBody,
};

/// Opening an SSH connection first can take most of this.
const TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) fn run(name: &str, sub: &clap::ArgMatches) -> io::Result<u8> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let result = dispatch(name, sub, &mut stdout);
    crate::external::finish(result, sub.get_flag("json"), &mut stdout, &mut stderr)
}

fn dispatch(name: &str, sub: &clap::ArgMatches, stdout: &mut impl Write) -> Result<()> {
    let text = |name: &str| sub.get_one::<String>(name).cloned();
    let machine = text("host")
        .ok_or_else(|| SeError::invalid("--host", "the saved name of a connected machine"))?;
    if text("as").is_some() || text("project").is_some() {
        return Err(SeError::invalid(
            "remote approval",
            "--host alone: a paired machine's approvals belong to its Owner, and --as and --project select things on this one",
        ));
    }
    let output = OutputMode::of(sub);
    let json = matches!(output, OutputMode::Json);
    let cx = crate::bootstrap::Bootstrap::resolve_owner(
        text("home").map(PathBuf::from),
        false,
        json,
        "remote approval control",
    )?;
    let list = |compact: bool| {
        let request = RemoteApprovalList {
            compact,
            ..Default::default()
        };
        let request = ExternalRequest::RemoteApprovalList {
            host: machine.clone(),
            request,
        };
        send::<RemoteApprovalListBody>(&cx, request)
    };
    if name == "approvals" {
        let listed = list(false)?;
        return write_list(&listed, &cx.home, &machine, output, stdout).map_err(unwritten);
    }
    let approval_id = text("target")
        .filter(|id| se_types::approval::is_exact_approval_id(id))
        .ok_or_else(|| {
            SeError::invalid(
                "remote approval ID",
                "an exact approval ID (`apr_` and 16 lowercase hex digits) from `se remote approvals`",
            )
        })?;
    // The answer names the agent too, so the host over there can refuse an ID
    // that belongs to another one.
    let waiting = list(true)?;
    let found = waiting
        .approvals
        .iter()
        .find(|view| view.approval_id == approval_id);
    let view = found.ok_or_else(|| not_waiting(waiting.omitted_approvals, &machine))?;
    let request = RemoteApprovalDecide {
        target: se_types::remote::RemoteTarget {
            project: view.project_id.clone(),
            agent: view.agent_id.clone(),
        },
        approval_id,
        approve: name == "approve",
        reason: optional(sub, "reason"),
        option_id: text("option"),
        form_response: optional(sub, "form")
            .as_deref()
            .map(form_answers)
            .transpose()?,
    };
    let request = ExternalRequest::RemoteApprovalDecide {
        host: machine,
        request: Box::new(request),
    };
    let decided: RemoteApprovalDecideBody = send(&cx, request)?;
    match output {
        OutputMode::Json => terminal::write_json_line(&mut *stdout, &decided),
        OutputMode::Quiet => Ok(()),
        OutputMode::Human => {
            let decision = match decided.decision {
                RemoteApprovalDecision::Approved => "approved",
                RemoteApprovalDecision::Denied => "denied",
            };
            write_answered(decision, &decided.approval, stdout)
        }
    }
    .map_err(unwritten)
}

/// An argument only one of the two answers has.
fn optional(sub: &clap::ArgMatches, name: &str) -> Option<String> {
    sub.try_get_one::<String>(name).ok().flatten().cloned()
}

fn not_waiting(omitted: u64, machine: &str) -> SeError {
    let expected = if omitted == 0 {
        format!(
            "an approval that still waits there; this one was answered, withdrawn or never listed. Run `se remote approvals --host {machine}` to see what waits now"
        )
    } else {
        format!(
            "one of the older approvals there; {omitted} newer ones do not fit in the list. Answer some of those `se remote approvals --host {machine}` shows first"
        )
    };
    SeError::invalid("remote approval ID", &expected)
}

fn send<T: serde::de::DeserializeOwned>(
    cx: &crate::bootstrap::Bootstrap,
    request: ExternalRequest,
) -> Result<T> {
    let reply = crate::external::send_owner_external(cx, request, TIMEOUT)?;
    serde_json::from_value(reply.value)
        .map_err(|e| se_core::scope::unreadable("remote approval reply", &e.to_string()))
}

fn unwritten(error: io::Error) -> SeError {
    se_core::scope::unreadable("stdout", &error.to_string())
}

fn write_list(
    listed: &RemoteApprovalListBody,
    home: &std::path::Path,
    machine: &str,
    output: OutputMode,
    stdout: &mut impl Write,
) -> io::Result<()> {
    match output {
        OutputMode::Json => terminal::write_json_line(stdout, listed),
        OutputMode::Quiet => Ok(()),
        OutputMode::Human => write_waiting(
            &listed.approvals,
            listed.omitted_approvals,
            stdout,
            |item, out| se_render::approval::pending_remote(item, home, machine, out),
        ),
    }
}
