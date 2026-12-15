//! Read-only mail views. The store enforces the admitted private scope and keyset.
use super::{
    inputs::{MessageBox, MessageList, MessageView, Validate},
    outputs::*,
    receipt,
};
use crate::{commit::Cx, scope, store_error::store_error};
use schemars::JsonSchema;
use se_store::{
    Actor, MailDirection, MessageQuery, MessageRecord, ReadBudget, Snapshot, StoredText,
};
use se_types::{Cursor, Detail, MessageId, Page, PageRequest, Result, SeError, details};
use serde::{Deserialize, Serialize};
use std::{num::NonZeroU32, time::Duration};

/// Successful display names live only for this finite page's read snapshot.
#[derive(Default)]
struct ActorRefs(Vec<(Actor, ActorRef)>);
impl ActorRefs {
    fn get<R: Snapshot>(&mut self, read: &mut R, actor: &Actor) -> Result<ActorRef> {
        if let Some((_, value)) = self.0.iter().find(|(known, _)| known == actor) {
            return Ok(value.clone());
        }
        let value = receipt::actor_ref(read, actor)?;
        self.0.push((actor.clone(), value.clone()));
        Ok(value)
    }
}

pub fn list<R: Snapshot>(input: MessageList, cx: &mut Cx<'_, R>) -> Result<MessagePage> {
    list_at_home(input, None, cx)
}

/// List mail; the full-message hint names `home` when the caller selected one.
pub fn list_at_home<R: Snapshot>(
    input: MessageList,
    home: Option<&std::path::Path>,
    cx: &mut Cx<'_, R>,
) -> Result<MessagePage> {
    input.validate()?;
    scope::project(cx.admission)?;
    let from = input
        .from
        .as_deref()
        .map(|name| scope::selected_actor(cx, name))
        .transpose()?;
    let selected_to = input
        .owner_to
        .as_deref()
        .map(|name| scope::selected_actor(cx, name))
        .transpose()?;
    let sent = matches!(input.mailbox, MessageBox::Sent);
    let requested_from = from.clone().filter(|_| !sent);
    let (to, from) = if sent {
        if let Some(from) = &from
            && from != &cx.admission.actor
        {
            return Err(scope_denied(
                cx,
                &format!("from {} in sent box", from.wire().to_owned()),
            ));
        }
        (
            selected_to.filter(|_| input.cli_list),
            Some(cx.admission.actor.clone()),
        )
    } else if input.cli_list {
        (selected_to, from)
    } else {
        (Some(cx.admission.actor.clone()), from)
    };
    if matches!(cx.admission.actor, Actor::Agent(_))
        && to.as_ref().is_some_and(|to| to != &cx.admission.actor)
        && from
            .as_ref()
            .is_some_and(|from| from != &cx.admission.actor)
    {
        return Err(scope_denied(
            cx,
            "both sender and recipient name other principals",
        ));
    }
    let kind = input
        .kind
        .as_ref()
        .map(|kind| {
            serde_json::to_value(kind)
                .map_err(|e| scope::unreadable("message kind", &e.to_string()))
                .and_then(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| SeError::invalid("kind", "registered string"))
                })
        })
        .transpose()?;
    let full_command = full_command(&input, cx, home, &to, &from, &kind)?;
    let full_command = full_command.as_deref();
    let query = MessageQuery {
        recipient: to.clone(),
        sender: from.clone(),
        kind,
        unread_only: matches!(input.view, MessageView::Unread),
        full_body: true,
        direction: if input.newest {
            MailDirection::NewestFirst
        } else {
            MailDirection::OldestFirst
        },
    };
    // "Unread messages" means mail awaiting the caller. `--to` and the sent
    // box only choose which rows are listed; they never redirect this count.
    let count_query = MessageQuery {
        unread_only: true,
        recipient: Some(cx.admission.actor.clone()),
        sender: requested_from,
        ..query.clone()
    };
    let unread_total = cx
        .read
        .message_count(count_query)
        .map_err(|e| store_error(&e))?;
    let page = fetch_page(cx.read, &input, query)?;
    let window = page.window().clone();
    let next = page.next().cloned();
    let (items, mut actors) = render_rows(&input, full_command, cx, page)?;
    let view = page_view(&input, cx, &to, &from, &mut actors)?;
    Ok(MessagePage {
        view,
        consistency: "live-keyset".into(),
        page: Page::new(items, window, next)?,
        unread_total: Some(unread_total),
    })
}

fn full_command<R: Snapshot>(
    input: &MessageList,
    cx: &Cx<'_, R>,
    home: Option<&std::path::Path>,
    to: &Option<Actor>,
    from: &Option<Actor>,
    kind: &Option<String>,
) -> Result<Option<Vec<String>>> {
    // The Chief of Staff reads an attached project through its own command,
    // so no project message list can repeat this read.
    if matches!(cx.admission.actor, Actor::Chief(_)) {
        return Ok(None);
    }
    let mut command = vec!["se".into()];
    if let Some(home) = home {
        // The hint is optional advice: a home that cannot be one argument
        // drops the hint and never fails the read itself.
        let Some(home) = super::AgentCommand::home_argument(home) else {
            return Ok(None);
        };
        command.extend(["--home".into(), home.into()]);
    }
    command.extend([
        "--project".into(),
        scope::project(cx.admission)?.to_string(),
    ]);
    // A session-less agent is the Owner acting as an external seat (`--as`).
    if let (Actor::Agent(_), None) = (&cx.admission.actor, &cx.admission.session) {
        command.extend(["--as".into(), cx.admission.actor.wire().to_owned()]);
    }
    command.extend([
        "msg".into(),
        "list".into(),
        "--full".into(),
        "--limit".into(),
        input.limit.to_string(),
    ]);
    let sent = matches!(input.mailbox, MessageBox::Sent);
    if sent {
        command.extend(["--box".into(), "sent".into()]);
    }
    let to_selector = input.owner_to.as_deref().filter(|_| input.cli_list);
    for (flag, actor, original) in [
        ("--to", to, to_selector),
        (
            "--from",
            if sent { &None } else { from },
            input.from.as_deref(),
        ),
    ] {
        if let Some(actor) = actor {
            let selector = match actor {
                Actor::Human(_) => original.unwrap_or("owner").to_owned(),
                Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
                    actor.wire().to_owned()
                }
            };
            command.extend([flag.into(), selector]);
        }
    }
    if let Some(kind) = kind {
        command.extend(["--kind".into(), kind.clone()]);
    }
    if matches!(input.view, MessageView::All) {
        command.push("--all".into());
    }
    if input.newest {
        command.push("--newest".into());
    }
    if let Some(cursor) = &input.cursor {
        command.extend(["--cursor".into(), cursor.to_string()]);
    }
    Ok(Some(command))
}
fn fetch_page<R: Snapshot>(
    read: &mut R,
    input: &MessageList,
    query: MessageQuery,
) -> Result<Page<MessageRecord>> {
    read.messages(
        query,
        ReadBudget {
            page: PageRequest {
                after: input.cursor.clone(),
                limit: NonZeroU32::new(u32::from(input.limit))
                    .ok_or_else(|| SeError::invalid("limit", "positive"))?,
                max_bytes: NonZeroU32::new(256 * 1024)
                    .ok_or_else(|| SeError::invalid("body budget", "positive"))?,
            },
            deadline: Duration::from_secs(5),
        },
    )
    .map_err(|e| {
        let mut error = store_error(&e);
        if let Detail::CursorInvalid(detail) = error.body.detail() {
            let mut detail = detail.clone();
            detail.next_step =
                "Remove or replace --cursor, then rerun the same message list (MCP: cursor)."
                    .into();
            error.body = se_types::ErrorBody::new(Detail::CursorInvalid(detail));
        }
        error
    })
}
fn render_rows<R: Snapshot>(
    input: &MessageList,
    full_command: Option<&[String]>,
    cx: &mut Cx<'_, R>,
    page: Page<MessageRecord>,
) -> Result<(Vec<MessageRow>, ActorRefs)> {
    let mut items = Vec::with_capacity(page.items().len());
    let mut actors = ActorRefs::default();
    for record in page.into_items() {
        items.push(render_row(input, full_command, cx, &mut actors, record)?);
    }
    Ok((items, actors))
}
fn render_row<R: Snapshot>(
    input: &MessageList,
    full_command: Option<&[String]>,
    cx: &mut Cx<'_, R>,
    actors: &mut ActorRefs,
    record: MessageRecord,
) -> Result<MessageRow> {
    let event = scope::require_present(
        cx.read
            .event(record.event.clone())
            .map_err(|e| store_error(&e))?,
        "mail sent event",
        "Read the original message event in the same project, then retry this inbox/list cursor; do not send another message.",
    )?;
    let from = if matches!(record.sender, Actor::Remote(_)) {
        // Remote provenance belongs to each message, not just its sender.
        receipt::mail_sender_ref(cx.read, &record)?
    } else {
        actors.get(cx.read, &record.sender)?
    };
    let StoredText::Present(body) = record.body else {
        return Err(scope::unreadable(
            "message body",
            "content is erased; it cannot be represented as an empty preview",
        ));
    };
    let from = if matches!(record.sender, Actor::Remote(_)) {
        from
    } else {
        automated_notice_sender(event.header.door, &body, from)
    };
    if !record.body_complete {
        return Err(scope::unreadable(
            "message body",
            "the full-body store read returned a truncated body",
        ));
    }
    let bytes = body.len() as u64;
    let preview_end = if input.full {
        body.len()
    } else {
        body.char_indices()
            .nth(usize::from(input.preview_chars.unwrap_or(400)))
            .map(|(offset, _)| offset)
            .unwrap_or(body.len())
    };
    let complete = preview_end == body.len();
    let kind = serde_json::from_value(serde_json::Value::String(record.kind))
        .map_err(|e| scope::unreadable("stored message kind", &e.to_string()))?;
    let full_command = full_command.filter(|_| !complete);
    let body_command = full_command.map(command_text);
    let body_argv = full_command.map(<[String]>::to_vec);
    let delivery = Delivery {
        state: delivery_state(&record.recipient, record.delivered.is_some()).into(),
        at: None,
    };
    let disposition = Delivery {
        state: disposition_state(
            record.superseded_by.is_some(),
            record.dismissed.is_some(),
            record.read.is_some(),
        )
        .into(),
        at: None,
    };
    Ok(MessageRow {
        channel_reply: channel_reply(cx, &record.message, &record.recipient)?,
        remote_reply: remote_reply_from(&from, &record.message),
        id: record.message,
        event_id: record.event,
        from,
        to: if record.work.is_some() {
            receipt::floor_ref()
        } else {
            actors.get(cx.read, &record.recipient)?
        },
        for_recipient: if record.work.is_some() {
            Some(actors.get(cx.read, &record.recipient)?)
        } else {
            None
        },
        work: record.work,
        kind,
        sent_at: receipt::timestamp(if event.header.door == se_store::Door::Import {
            event.header.occurred_at_us
        } else {
            event.recorded_at_us
        })?,
        reply_to: record.reply_to,
        refs: record.refs,
        delivery,
        disposition,
        notification: receipt::notification(cx.read, record.quiet, record.notifications)?,
        body: MessageBody {
            text: body[..preview_end].into(),
            complete,
            bytes,
            command: body_command,
            argv: body_argv,
        },
        unreadable: None,
    })
}
/// The Owner reads mail without a delivery, the Chief of Staff is woken through
/// its coordination home, and a remote principal is answered through the remote
/// outbox, so none of them has a delivery in a project.
/// Host-emitted automated notices carry `Door::Host` (unforgeable by human or
/// agent callers). Label their sender as `system` (or the finishing agent's
/// name) instead of repeating `owner -> owner`.
pub(crate) fn automated_notice_sender(
    door: se_store::Door,
    body: &str,
    from: ActorRef,
) -> ActorRef {
    const PREFIX: &str = "[StateEngine automated notice]";
    const TEMP_PREFIX: &str = "[StateEngine automated notice] Temporary agent ";
    if door != se_store::Door::Host || !body.starts_with(PREFIX) {
        return from;
    }
    if let Some(rest) = body.strip_prefix(TEMP_PREFIX)
        && let Some((name, after)) = rest.split_once(" (")
        && !name.is_empty()
        && name.len() <= 64
        && let Some((id, _)) = after.split_once(')')
        && !id.is_empty()
        && id.len() <= 64
    {
        return ActorRef {
            kind: "system".into(),
            id: id.into(),
            name: name.into(),
        };
    }
    ActorRef {
        kind: "system".into(),
        id: "system".into(),
        name: "system".into(),
    }
}

pub(crate) fn delivery_state(recipient: &Actor, delivered: bool) -> &'static str {
    if matches!(
        recipient,
        Actor::Human(_) | Actor::Chief(_) | Actor::Remote(_)
    ) {
        "not-applicable"
    } else if delivered {
        "delivered"
    } else {
        "pending"
    }
}
fn disposition_state(superseded: bool, dismissed: bool, read: bool) -> &'static str {
    if superseded {
        "superseded"
    } else if dismissed {
        "dismissed"
    } else if read {
        "read"
    } else {
        "unread"
    }
}
fn page_view<R: Snapshot>(
    input: &MessageList,
    cx: &mut Cx<'_, R>,
    to: &Option<Actor>,
    from: &Option<Actor>,
    actors: &mut ActorRefs,
) -> Result<MessagePageView> {
    let to_ref = to
        .as_ref()
        .map(|actor| actors.get(cx.read, actor))
        .transpose()?;
    let from_ref = from
        .as_ref()
        .map(|actor| actors.get(cx.read, actor))
        .transpose()?;
    Ok(MessagePageView {
        op: "list".into(),
        recipient: to_ref.clone(),
        disposition: if matches!(input.view, MessageView::Unread) {
            "unread"
        } else {
            "all"
        }
        .into(),
        r#box: match input.mailbox {
            MessageBox::Sent => "sent",
            MessageBox::Inbox if input.cli_list => "any",
            MessageBox::Inbox => "inbox",
        }
        .into(),
        filter: MessageFilter {
            to: to_ref,
            from: from_ref,
            kind: input.kind.clone(),
        },
        inspection: matches!(cx.admission.actor, Actor::Human(_))
            && to.as_ref().is_some_and(|to| to != &cx.admission.actor),
        full: input.full,
        scope: if matches!(cx.admission.actor, Actor::Human(_)) {
            "project"
        } else {
            "own"
        }
        .into(),
    })
}
fn scope_denied<R: Snapshot>(cx: &Cx<'_, R>, filter: &str) -> SeError {
    match &cx.admission.actor {
        Actor::Agent(agent) => {
            SeError::new(Detail::MessageScopeDenied(details::MessageScopeDenied {
                filter: filter.into(),
                agent: agent.clone(),
            }))
        }
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => SeError::invalid(
            "--from with --box sent",
            "your own sent mail only (omit --from or omit --box sent)",
        ),
    }
}

fn command_text(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if !arg.is_empty()
                && arg
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-.:/".contains(&byte))
            {
                arg.clone()
            } else if cfg!(windows) {
                format!("'{}'", arg.replace('\'', "''"))
            } else {
                format!("'{}'", arg.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn channel_reply<R: se_store::Snapshot>(
    cx: &mut Cx<'_, R>,
    id: &se_types::MessageId,
    recipient: &Actor,
) -> se_types::Result<Option<super::outputs::ChannelReply>> {
    // Message visibility includes sent mail; channel routes remain private to
    // the recipient and native Owner. Do not request them for sender views.
    if !matches!(cx.admission.actor, Actor::Human(_)) && &cx.admission.actor != recipient {
        return Ok(None);
    }
    if cx.read.info().schema_version < 5 {
        return Ok(None);
    }
    let route = cx
        .read
        .channel_reply_route(id)
        .map_err(|e| se_core_store_error(&e))?;
    // This version runs no phone transport, so a saved pairing is history: a
    // reply is ordinary local mail and never reaches the phone.
    Ok(route.map(|r| super::outputs::ChannelReply {
        instruction: "This message came from a phone channel that this version no longer runs; a mail reply stays saved locally and does not reach that phone.".into(),
        to: r.owner,
        reply_to: r.original,
        active: false,
    }))
}
fn se_core_store_error(error: &se_store::StoreError) -> se_types::SeError {
    crate::store_error::store_error(error)
}
pub fn remote_reply_from(
    from: &super::outputs::ActorRef,
    id: &se_types::MessageId,
) -> Option<super::outputs::RemoteReply> {
    (from.kind == "remote_agent").then(|| {
        let to = from.id.clone();
        super::outputs::RemoteReply {
            instruction: format!("Reply with stateengine_msg_send to {to} and set reply_to to {id}. The reply is saved durably and reaches this source agent when its connection resumes."),
            to, reply_to:id.clone(),
        }
    })
}

/// Exit status reflects unread totals, unreadable bodies and page completeness.
pub(crate) fn exit_code(value: &super::MessagePage) -> u8 {
    let page = &value.page;
    let unread = page
        .items()
        .iter()
        .filter(|row| row.disposition.state == "unread")
        .count() as u64;
    if page
        .items()
        .iter()
        .any(|row| row.unreadable.is_some() || (value.view.full && !row.body.complete))
        || (value.view.r#box == "inbox" && value.unread_total.is_none_or(|total| total > unread))
    {
        2
    } else {
        page.window().exit_code(false)
    }
}

/// Default bounded wait duration for `stateengine_msg_wait` when omitted.
pub const DEFAULT_MESSAGE_WAIT_SECONDS: u64 = 30;
/// Hard upper bound for `stateengine_msg_wait` timeout.
pub const MAX_MESSAGE_WAIT_SECONDS: u64 = 60;

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageWait {
    /// Cursor from a previous `stateengine_msg_wait` call; waits until unread
    /// mail advances past this cursor.
    #[serde(default)]
    pub after: Option<Cursor>,
    /// Maximum wait duration in seconds (default 30, clamped to 0..=60).
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

impl MessageWait {
    pub fn bounded_timeout_seconds(&self) -> u64 {
        self.timeout_seconds
            .unwrap_or(DEFAULT_MESSAGE_WAIT_SECONDS)
            .min(MAX_MESSAGE_WAIT_SECONDS)
    }
}

impl Validate for MessageWait {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct MessageWaitOutput {
    /// `"messages"` when unread mail is available, or `"timeout"` when the wait elapsed.
    pub status: String,
    pub timed_out: bool,
    pub ids: Vec<MessageId>,
    pub cursor: Cursor,
    pub complete: bool,
}
