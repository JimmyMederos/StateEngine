//! Forms that wait for the Owner: which ones wait, who answers them and when
//! they stop waiting. An answer is chosen under the session lock and written
//! after it is released, so a form gets exactly one.
use super::*;
use crate::acp::elicitation::{self, Form};
use crate::harness::binding::{FormAnswer, PendingApproval};

/// Marks a form's key apart from a permission request's `acp:<number>`.
const KEY: &str = "acp-form:";
/// Each form may hold 64 KiB, so few wait at once.
const MAX_WAITING: usize = 8;

/// An answer already chosen, not yet written to the agent.
pub(super) struct Reply {
    form: u64,
    rpc_id: Value,
    response: Value,
}

/// The forms of the active turn, by the number in their key.
#[derive(Default)]
pub(super) struct Forms(BTreeMap<u64, Form>);

impl Forms {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn holds(&self, id: &Value) -> bool {
        self.0.values().any(|form| &form.rpc_id == id)
    }

    pub(super) fn waiting(&self) -> impl Iterator<Item = PendingApproval> {
        self.0
            .iter()
            .filter(|(_, form)| form.waiting())
            .map(|(number, form)| PendingApproval {
                harness_request_id: format!("{KEY}{number}"),
                tool: "elicitation_form".into(),
                summary: form.view.clone(),
                grant: se_core::ops::ApprovalGrant::FORM,
                requested_at_us: form.requested_at_us,
            })
    }

    /// Choose `cancel` for every form still waiting.
    pub(super) fn withdraw(&mut self) -> Vec<Reply> {
        self.0
            .iter_mut()
            .filter(|(_, form)| form.waiting())
            .filter_map(|(number, form)| {
                let (rpc_id, response) = form.answer(elicitation::cancelled()).ok()?;
                Some(Reply {
                    form: *number,
                    rpc_id,
                    response,
                })
            })
            .collect()
    }
}

/// What to do with a form request that just arrived.
enum Arrived {
    Parked,
    Answer(std::result::Result<Value, (i64, String)>),
}

/// Say that forms are answered here, and only where the Owner can be asked.
pub(super) fn advertise(policy: PermissionPolicy, mut capabilities: Value) -> Value {
    if asks_owner(policy) {
        capabilities["elicitation"] = json!({"form": {}});
    }
    capabilities
}

fn asks_owner(policy: PermissionPolicy) -> bool {
    match policy {
        PermissionPolicy::PresetWithApproval(_) => true,
        PermissionPolicy::NeverAsk | PermissionPolicy::Refuse | PermissionPolicy::Preset(_) => {
            false
        }
    }
}

impl Session {
    pub(super) async fn handle_form_request(&self, id: Value, params: Value) -> Result<()> {
        let arrived = self.park_form(&id, &params)?;
        self.signal();
        match arrived {
            Arrived::Parked => Ok(()),
            Arrived::Answer(outcome) => self.connection.answer(id, outcome, self.reply_cx()).await,
        }
    }

    fn park_form(&self, id: &Value, params: &Value) -> Result<Arrived> {
        let refused = |reason: &str| {
            Ok(Arrived::Answer(Err((
                elicitation::INVALID_PARAMS,
                reason.to_owned(),
            ))))
        };
        {
            let state = self.lock()?;
            ready(&state)?;
            // Not even a refusal may go to a reused ID: the agent would take it
            // for the answer to the request that still waits under it.
            if state.holds_request(id) {
                return Err(failure("ACP form", "duplicate request identity"));
            }
        }
        let form = match Form::parse(id.clone(), params) {
            Ok(form) => form,
            Err(reason) => return refused(reason),
        };
        let mut state = self.lock()?;
        ready(&state)?;
        let named = params.get("sessionId").filter(|id| !id.is_null());
        if named.is_some_and(|id| id.as_str() != state.open.conversation()) {
            return refused("the form names another conversation");
        }
        // No preset and no bypass fills in a form: it asks for words, not for leave.
        if !asks_owner(self.policy) {
            let reason = format!(
                "The agent asked the user to fill in a form, and this session's saved profile never asks the Owner, so it was declined: {}",
                form.view.text
            );
            let response = elicitation::declined(Some(&reason));
            if let Some(active) = state.active.as_mut() {
                active.record_refusal(reason)?;
            }
            return Ok(Arrived::Answer(Ok(response)));
        }
        if named.is_none()
            || state.active.is_none()
            || state.cancelling != Cancellation::None
            || state.forms.0.len() >= MAX_WAITING
        {
            return Ok(Arrived::Answer(Ok(elicitation::cancelled())));
        }
        state.next_permission = state
            .next_permission
            .checked_add(1)
            .ok_or_else(|| failure("ACP form", "identity space exhausted"))?;
        let number = state.next_permission;
        state.forms.0.insert(number, form);
        Ok(Arrived::Parked)
    }

    /// Send the Owner's answer to one waiting form. Answers that do not fit the
    /// form are refused here and leave it waiting.
    pub async fn answer_form(
        &self,
        harness_request_id: &str,
        answer: FormAnswer<'_>,
        cx: CallContext,
    ) -> Result<()> {
        let number: u64 = harness_request_id
            .strip_prefix(KEY)
            .and_then(|number| number.parse().ok())
            .ok_or_else(|| SeError::invalid("ACP form ID", "a waiting `acp-form:<number>`"))?;
        if cx.timeout.is_zero() {
            return Err(failure(
                "ACP form",
                "answer deadline already expired before sending",
            ));
        }
        let reply = choose(&mut *self.lock()?, number, answer)?;
        self.signal();
        self.send_form_replies(vec![reply], cx).await
    }

    /// A form belongs to its turn: when the turn ends first, nobody answers it.
    pub(super) async fn withdraw_ended_forms(&self) -> Result<()> {
        let replies = {
            let mut state = self.lock()?;
            if state.active.is_some() || state.failure.is_some() {
                return Ok(());
            }
            state.forms.withdraw()
        };
        if replies.is_empty() {
            return Ok(());
        }
        // As in `send_replies`: the form leaves the host's list first.
        self.notify_owner();
        self.send_form_replies(replies, self.reply_cx()).await
    }

    pub(super) async fn send_form_replies(
        &self,
        replies: Vec<Reply>,
        cx: CallContext,
    ) -> Result<()> {
        if replies.is_empty() {
            return Ok(());
        }
        let until = crate::acp::until(&cx)?;
        for reply in replies {
            let sent = match remaining(&cx, until) {
                Ok(cx) => {
                    self.connection
                        .respond(reply.rpc_id, reply.response, cx)
                        .await
                }
                Err(expired) => Err(expired),
            };
            self.lock()?.forms.0.remove(&reply.form);
            if let Err(error) = sent {
                // The agent may hold part of an answer, so no other one may follow.
                self.fail(error.body.clone())?;
                return Err(error);
            }
            self.signal();
        }
        Ok(())
    }
}

fn choose(state: &mut State, number: u64, answer: FormAnswer<'_>) -> Result<Reply> {
    ready(state)?;
    let form = state
        .forms
        .0
        .get_mut(&number)
        .filter(|form| form.waiting())
        .ok_or_else(|| SeError::invalid("ACP form", "a form still waiting on this session"))?;
    let asked = form.view.text.clone();
    let (rpc_id, response) = match answer {
        FormAnswer::Accept(answers) => {
            form.check(answers)?;
            form.answer(elicitation::accepted(answers))?
        }
        FormAnswer::Decline(reason) => form.answer(elicitation::declined(reason))?,
    };
    if let Some(active) = state.active.as_mut() {
        // The answers stay out of the transcript; only that they were given is kept.
        match answer {
            FormAnswer::Accept(_) => {
                active.record_approval(format!("Owner filled in a form: {asked}"))?
            }
            FormAnswer::Decline(reason) => active.record_refusal(format!(
                "{} {asked}",
                reason.unwrap_or("Owner declined a form:")
            ))?,
        }
    }
    Ok(Reply {
        form: number,
        rpc_id,
        response,
    })
}
