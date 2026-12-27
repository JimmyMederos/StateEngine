use super::{identity::Identity, types::*};
use crate::{
    commit::Cx,
    ops::{
        AgentCommand,
        inputs::{MessageBox, MessageList, MessageView},
        message, receipt,
    },
    scope,
    store_error::store_error,
};
use se_store::{Actor, EventBody, ReadBudget, Snapshot, StoredText};
use se_types::{OmissionReason, PageRequest, Read, Result, SeError, Window};
use std::{num::NonZeroU32, time::Duration};

pub(super) struct Gathered {
    pub seat: SeatContext,
    pub working: Read<ContinuityWorkingState>,
    pub unread: se_types::Page<crate::ops::MessageRow>,
    pub unread_total: u64,
    pub turns: Vec<RecentTurn>,
    pub summary: Option<RecentTurn>,
    pub transcript: super::super::transcript::View,
    pub window: Window,
    pub cursor: se_types::Cursor,
    pub omissions: Vec<Omission>,
    pub attention: Vec<String>,
    pub failures: Vec<se_types::ErrorBody>,
}
/// Every continuity page admits its newest row whole: a turn's text is at most
/// the stored cap and its metadata is bounded far below that same size.
const PAGE_BYTES: u32 = 2 * se_types::SESSION_TURN_MAX_TEXT_BYTES as u32;
pub(super) fn budget(limit: u32) -> Result<ReadBudget> {
    Ok(ReadBudget {
        page: PageRequest {
            after: None,
            limit: NonZeroU32::new(limit)
                .ok_or_else(|| SeError::invalid("continuity limit", "positive"))?,
            max_bytes: NonZeroU32::new(PAGE_BYTES)
                .ok_or_else(|| SeError::invalid("continuity bytes", "positive"))?,
        },
        deadline: Duration::from_millis(250),
    })
}
pub(super) fn unread<R: Snapshot>(
    identity: &Identity,
    limit: u16,
    byte_budget: u32,
    cx: &mut Cx<'_, R>,
) -> Result<crate::ops::MessagePage> {
    let mut mail = message::list(
        MessageList {
            cli_list: identity.principal.preview,
            view: MessageView::Unread,
            mailbox: MessageBox::Inbox,
            from: None,
            kind: None,
            full: false,
            limit,
            preview_chars: Some(if byte_budget <= DEFAULT_BYTES {
                100
            } else {
                400
            }),
            cursor: None,
            newest: false,
            owner_to: identity
                .principal
                .preview
                .then(|| identity.principal.agent.id.to_string()),
        },
        cx,
    )?;
    let mut rows = mail.page.items().to_vec();
    for row in &mut rows {
        if row.body.argv.is_some() {
            let mut command = mail_command(identity)?.argv;
            command.extend(["--limit".into(), limit.to_string()]);
            // Keep the typed list's recovery selector; never parse shell text.
            let command = AgentCommand::from_argv(command)
                .ok_or_else(|| SeError::invalid("continuity mail command", "portable arguments"))?;
            row.body.command = Some(command.command);
            row.body.argv = Some(command.argv);
        }
    }
    mail.page = se_types::Page::new(rows, mail.page.window().clone(), mail.page.next().cloned())?;
    Ok(mail)
}
pub(super) fn checkpoint<R: Snapshot>(
    agent: &se_types::AgentId,
    since: Option<&se_types::Cursor>,
    cx: &mut Cx<'_, R>,
) -> Result<(
    Option<se_store::StorePosition>,
    se_store::ResumeHead,
    se_types::Cursor,
)> {
    let purpose = se_store::PositionPurpose::Continuity(agent.clone());
    let since = since
        .map(|cursor| cx.read.cursor_position(cursor, purpose.clone()))
        .transpose()
        .map_err(|error| super::cursor::store_cursor_error(&error))?;
    // The store's global head may be another agent's private event. The
    // target's resume head advances with its own turns, state, sessions and
    // mail, and is the admitted checkpoint for this target-bound cursor.
    let resume_head = scope::require_present(
        cx.read
            .resume_head(Actor::Agent(agent.clone()))
            .map_err(|e| store_error(&e))?,
        "continuity checkpoint",
        "Restore the selected agent's registered resume head before retrying context.",
    )?;
    let cursor = cx
        .read
        .position_cursor(&resume_head.through, purpose)
        .map_err(|e| store_error(&e))?;
    Ok((since, resume_head, cursor))
}
pub(super) fn gather<R: Snapshot>(
    input: &Resume,
    identity: &Identity,
    limit: u16,
    orient: bool,
    cx: &mut Cx<'_, R>,
) -> Result<Gathered> {
    let agent = &identity.principal.agent.id;
    let (since, resume_head, cursor) = checkpoint(agent, input.since.as_ref(), cx)?;
    // A caller's cursor is a saved-work baseline only when both positions come
    // from this store the cursor already belongs to. Anything else is unknown,
    // never rounded to "unchanged".
    let working_baseline = match (&since, &resume_head.working_state) {
        (Some(cursor), Some(working)) => Some((cursor.sequence(), working.sequence())),
        _ => None,
    };
    let mut attention = Vec::new();
    cursor_attention(agent, &mut attention, cx)?;
    let working = receipt::working_state_get(agent.clone(), cx)?
        .value
        .map(|value| working_entry(value, working_baseline, input.since.is_some()));
    let compact = orient && limit <= DEFAULT_RESUME_LIMIT && input.byte_budget <= DEFAULT_BYTES;
    // The exact unread count is independent of this preview page.
    let mut mail = unread(
        identity,
        if compact { 1 } else { limit },
        input.byte_budget,
        cx,
    )?;
    if identity.principal.preview {
        mail.unread_total = Some(resume_head.unread);
    }
    let unread_total = unread_report(&mail, &mut attention)?;
    let mut omissions = Vec::new();
    let mut failures = Vec::new();
    match &working {
        Read::Unknown { what } => failures.push(scope::unreadable("working state", what).body),
        Read::Unreadable { source, reason, .. } => {
            failures.push(scope::unreadable(source, reason).body)
        }
        Read::Present { .. } | Read::Absent { .. } => (),
    }
    let transcript = super::super::transcript::read(agent, None, cx);
    if let Read::Present { value } = &transcript.last_compaction {
        attention.push(format!(
            "Provider compaction recorded at native transcript byte {} (event {}).",
            value.record.position.offset, value.event_id
        ));
    }
    let compacted = transcript.compacted.clone().filter(|_| orient);
    let summary = new_summary(identity, input, compacted, &since, &mut failures, cx);
    let turns = if orient {
        super::conversation::turns(agent, since, limit, cx)?
    } else {
        cx.read
            .recent_turns(agent.clone(), since, budget(u32::from(limit))?)
            .map_err(|e| store_error(&e))?
    };
    window_omission(
        "recent_turns",
        identity.principal.preview
            && orient
            && limit == DEFAULT_RESUME_LIMIT
            && input.byte_budget == DEFAULT_BYTES
            && input.since.is_none(),
        turns.window(),
        &identity.history()?,
        "stateengine_event_read",
        &mut omissions,
    );
    let window = turns.window().clone();
    let (recent, unreadable_turns, previewed_turns) = recent_turns(
        agent,
        &cx.admission.scope,
        identity,
        turns,
        &mut failures,
        orient && input.byte_budget <= DEFAULT_BYTES,
    )?;
    let window = turn_omissions(
        window,
        &recent,
        unreadable_turns,
        previewed_turns,
        identity,
        &mail,
        &mut omissions,
    )?;
    let seat = if orient {
        seat_context(agent, cx, &mut failures)
    } else {
        SeatContext::default()
    };
    Ok(Gathered {
        seat,
        working,
        unread: mail.page,
        unread_total,
        turns: recent,
        summary,
        transcript,
        window,
        cursor,
        omissions,
        attention,
        failures,
    })
}

/// The summary of a compaction, unless the caller saw it before the cursor
/// `since`, or is the Grapt session that wrote it: Grapt asks again right after
/// one, with its summary still in front of it. One that cannot be read is a
/// failure of its own: the rest of the packet stands without it.
fn new_summary<R: Snapshot>(
    identity: &Identity,
    input: &Resume,
    compacted: Option<crate::ops::transcript::Compacted>,
    since: &Option<se_store::StorePosition>,
    failures: &mut Vec<se_types::ErrorBody>,
    cx: &mut Cx<'_, R>,
) -> Option<RecentTurn> {
    let seen = since.as_ref().map(se_store::StorePosition::sequence);
    let compacted = compacted.filter(|it| seen.is_none_or(|seen| it.at.sequence() > seen))?;
    let principal = &identity.principal;
    if !principal.preview
        && identity.harness == se_store::Provider::Grapt.id()
        && compacted.header.session == principal.session_id
    {
        return None;
    }
    let width = summary_width(input.byte_budget);
    match super::summary::shown(identity, compacted, width, cx) {
        Ok(found) => found,
        Err(error) => {
            failures.push(error.body);
            None
        }
    }
}

/// What a provider's summary may take of a packet, before anything is cut.
fn summary_width(byte_budget: u32) -> usize {
    match byte_budget {
        0..=4096 => SUMMARY_MIN,
        4097..=DEFAULT_BYTES => 2048,
        more => more as usize / 4,
    }
}
/// A shorter piece of it says too little to keep.
pub(super) const SUMMARY_MIN: usize = 512;

#[derive(Default)]
pub(super) struct SeatContext {
    pub assignments: Vec<se_types::code::AssignmentLink>,
    pub more_assignments: bool,
    pub captain: Option<se_types::ActorRef>,
    pub active_peers: Option<u64>,
}

fn seat_context<R: Snapshot>(
    agent: &se_types::AgentId,
    cx: &mut Cx<'_, R>,
    failures: &mut Vec<se_types::ErrorBody>,
) -> SeatContext {
    let (assignments, more_assignments) = match crate::ops::assignment::held(agent, cx) {
        Ok(held) => held,
        Err(error) => {
            failures.push(error.body);
            (Vec::new(), true)
        }
    };
    let captain = match crate::ops::captain::show(cx) {
        Ok(output) => output.captain,
        Err(error) => {
            failures.push(error.body);
            None
        }
    };
    let active_peers = match cx.read.active_peer_count(agent) {
        Ok(count) => Some(count),
        Err(error) => {
            failures.push(store_error(&error).body);
            None
        }
    };
    SeatContext {
        assignments,
        more_assignments,
        captain,
        active_peers,
    }
}

fn cursor_attention<R: Snapshot>(
    agent: &se_types::AgentId,
    attention: &mut Vec<String>,
    cx: &mut Cx<'_, R>,
) -> Result<()> {
    match cx
        .read
        .cursor(agent.clone(), "continuity".into())
        .map_err(|e| store_error(&e))?
    {
        Read::Present { value } if value.acknowledged.is_none() => attention.push(
            "The previous issued context window is not acknowledged. This read does not acknowledge a packet or mark mail read.".into(),
        ),
        Read::Present { .. } | Read::Absent { .. } => (),
        other => {
            scope::require_present(
                other,
                "continuity cursor head",
                "Restore its issuing and acknowledgment facts; issuance alone is not a read.",
            )?;
        }
    }
    Ok(())
}

fn working_entry(
    value: crate::ops::WorkingStateValue,
    baseline: Option<(u64, u64)>,
    has_since: bool,
) -> ContinuityWorkingState {
    // No cursor asks no question, so there is no comparison to report.
    // A cursor whose saved-work checkpoint is missing gets the unknown
    // answer by name instead of a guessed "unchanged".
    let (changed, changed_why) = match baseline {
        Some((cursor, working)) => (Some(working > cursor), None),
        None if !has_since => (None, None),
        None => (
            None,
            Some("this cursor has no saved-work checkpoint to compare against".into()),
        ),
    };
    ContinuityWorkingState {
        bytes: value.text.len() as u64,
        value,
        complete: true,
        changed,
        changed_why,
        command: None,
        argv: None,
    }
}

fn unread_report(mail: &crate::ops::MessagePage, attention: &mut Vec<String>) -> Result<u64> {
    let unread_total = mail.unread_total.ok_or_else(|| {
        scope::unreadable(
            "continuity unread count",
            "the exact matching count was not supplied",
        )
    })?;
    if unread_total > 0 {
        attention.push(format!("{unread_total} unread message(s) require reading; listing and context construction do not mark them read."));
    }
    Ok(unread_total)
}

fn recent_turns(
    agent: &se_types::AgentId,
    admission_scope: &se_store::Scope,
    identity: &Identity,
    turns: se_types::Page<se_store::StoredEvent>,
    failures: &mut Vec<se_types::ErrorBody>,
    compact: bool,
) -> Result<(Vec<RecentTurn>, u64, u64)> {
    let mut recent = Vec::new();
    let mut unreadable_turns = 0u64;
    let mut previewed_turns = 0u64;
    for event in turns.into_items() {
        let EventBody::SessionTurn {
            agent: target,
            provider,
            text,
            role,
            ..
        } = event.body
        else {
            return Err(scope::unreadable(
                "recent turns",
                "the targeted turn read returned another kind",
            ));
        };
        if target != *agent || event.header.scope != *admission_scope {
            return Err(scope::unreadable(
                "recent turns",
                "the targeted read returned another agent or project",
            ));
        }
        let StoredText::Present(text) = text else {
            unreadable_turns += 1;
            failures.push(
                scope::unreadable(
                    "recent turn",
                    "captured content was erased; the packet is incomplete",
                )
                .body,
            );
            continue;
        };
        let command = identity.command([
            "history".into(),
            "--event".into(),
            event.header.event.to_string(),
        ])?;
        let said = super::conversation::words(provider.id(), role, &text);
        let said = (!said.is_empty() && said.len() < text.len()).then(|| said.to_owned());
        let mut turn = RecentTurn::whole(event.header, role, text, command)?;
        if let Some(said) = said {
            turn.show(said);
        }
        previewed_turns += u64::from(turn.shrink(if compact { 320 } else { 1600 }));
        recent.push(turn);
    }
    Ok((recent, unreadable_turns, previewed_turns))
}

fn turn_omissions(
    window: Window,
    recent: &[RecentTurn],
    unreadable_turns: u64,
    previewed_turns: u64,
    identity: &Identity,
    mail: &crate::ops::MessagePage,
    omissions: &mut Vec<Omission>,
) -> Result<Window> {
    let mut window = window;
    if unreadable_turns > 0 {
        let mut fields = window.fields().cloned().ok_or_else(|| {
            scope::unreadable("continuity window", "source accounting is missing")
        })?;
        fields.returned = recent.len() as u64;
        fields.unreadable += unreadable_turns;
        window = Window::new(fields)?;
    }
    if previewed_turns > 0 {
        omissions.push(omission(
            "recent_turn_content",
            Some(previewed_turns),
            "UTF-8 content preview",
            identity.history()?,
            "stateengine_event_read",
        ));
    }
    window_omission(
        "unread",
        false,
        mail.page.window(),
        &mail_command(identity)?,
        "stateengine_msg_list",
        omissions,
    );
    Ok(window)
}

pub(super) fn clip(text: &str, maximum: usize) -> &str {
    let mut end = maximum.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}
/// The last at most `maximum` bytes of `text`, starting on a UTF-8 boundary.
pub(super) fn suffix(text: &str, maximum: usize) -> &str {
    let mut start = text.len().saturating_sub(maximum);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}
pub(super) fn omission(
    section: &str,
    count: Option<u64>,
    reason: &str,
    command: AgentCommand,
    tool: &str,
) -> Omission {
    Omission {
        section: section.into(),
        count,
        unit: None,
        reason: reason.into(),
        tool: tool.into(),
        argv: command.argv,
        command: command.command,
    }
}
fn window_omission(
    section: &str,
    default_tail: bool,
    window: &Window,
    command: &AgentCommand,
    tool: &str,
    out: &mut Vec<Omission>,
) {
    if !window.complete() {
        let reason = match window.omitted().reason {
            Some(OmissionReason::Budget) => "source byte budget",
            Some(OmissionReason::Limit) if default_tail => DEFAULT_TAIL_REASON,
            Some(OmissionReason::Limit) => "source row limit",
            Some(OmissionReason::Unreadable) => "source unreadable",
            _ => "source incomplete",
        };
        out.push(omission(
            section,
            window.omitted().count,
            reason,
            command.clone(),
            tool,
        ));
    }
}

pub(super) fn mail_command(identity: &Identity) -> Result<AgentCommand> {
    let mut words = vec!["msg".into(), "list".into(), "--full".into()];
    if identity.principal.preview {
        words.extend(["--to".into(), identity.principal.agent.id.to_string()]);
    }
    identity.command(words)
}

/// This target's resume from the same cursor, within `limit` turns and `bytes`.
pub(super) fn resume_command(
    identity: &Identity,
    since: Option<&se_types::Cursor>,
    limit: u16,
    bytes: usize,
) -> Result<AgentCommand> {
    let mut words = vec![
        "resume".into(),
        "--limit".into(),
        limit.to_string(),
        "--budget".into(),
        bytes.to_string(),
    ];
    if identity.principal.preview {
        words.extend(["--preview".into(), identity.principal.agent.id.to_string()]);
    }
    if let Some(cursor) = since {
        words.extend(["--since".into(), cursor.to_string()]);
    }
    identity.command(words)
}
struct BudgetRecovery(AgentCommand);
impl se_types::OperationCommand for BudgetRecovery {
    fn cli_argv(&self) -> Vec<String> {
        self.0.argv.clone()
    }
}
pub(super) fn budget_refusal(
    identity: &Identity,
    input: &Resume,
    needed: usize,
) -> Result<SeError> {
    let retry = needed <= MAX_BYTES as usize;
    let mut error = SeError::too_large(
        "continuity JSON structural metadata and first unread item",
        input.byte_budget as usize,
        needed,
    );
    error.body=error.body.with_remedy(se_types::Remedy {
        text:if retry {format!("Retry the CLI JSON response with --budget {needed}, preserving the selected agent, limit and cursors.")}
            else {format!("The minimum {needed}-byte JSON response exceeds the {MAX_BYTES}-byte supported cap. Read working-state, mail and history separately with their paged commands.")},
        command:Some(if retry {se_types::Cmd::Se {argv:se_types::Argv::from_op(&BudgetRecovery(resume_command(identity,input.since.as_ref(),input.limit,needed)?))?}} else {se_types::Cmd::Manual}),
    });
    Ok(error)
}
#[cfg(test)]
mod recovery_tests {
    use super::*;
    fn identity() -> Result<Identity> {
        Ok(Identity {
            command_home: None,
            principal: ContinuityPrincipal {
                project: se_types::Named {
                    id: se_types::ProjectId::from_parts(1, [1; 10])?,
                    name: "Project with spaces".into(),
                },
                agent: se_types::Named {
                    id: se_types::AgentId::from_parts(2, [2; 10])?,
                    name: "Agent with spaces".into(),
                },
                session_id: None,
                preview: true,
            },
            role: None,
            harness: "claude".into(),
            model: None,
            conversation: None,
        })
    }
    #[test]
    fn emitted_retry_round_trips_through_production_cli_grammar()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut identity = identity()?;
        identity.command_home = Some(std::path::PathBuf::from("/selected home ' 日本語"));
        let input = Resume {
            source_failure: None,
            limit: 2,
            byte_budget: 1024,
            preview_agent: Some(identity.principal.agent.id.clone()),
            since: Some(se_types::Cursor::new("since-cursor")?),
        };
        let error = budget_refusal(&identity, &input, 8192)?;
        let se_types::Cmd::Se { argv } = error
            .body
            .recovery_command()
            .ok_or("missing typed recovery")?
        else {
            return Err("CLI recovery required".into());
        };
        let argv = argv.as_slice();
        assert_eq!(
            argv[..4],
            ["se", "--home", "/selected home ' 日本語", "--project"]
        );
        assert_eq!(argv[4], identity.principal.project.id.as_str());
        assert_eq!(argv[5..10], ["resume", "--limit", "2", "--budget", "8192"]);
        assert_eq!(
            argv[10..12],
            ["--preview", identity.principal.agent.id.as_str()]
        );
        assert_eq!(argv[12..], ["--since", "since-cursor"]);
        let error = budget_refusal(&identity, &input, MAX_BYTES as usize + 1)?;
        assert!(matches!(
            error.body.recovery_command(),
            Some(se_types::Cmd::Manual)
        ));
        assert!(matches!(
            error.body.remedy(&se_types::RenderCx::default())?.command,
            Some(se_types::Cmd::Manual)
        ));
        Ok(())
    }
}
