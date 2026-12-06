//! Sender labels come from the same recipient-scoped store as the notice IDs.
use super::*;

impl LaunchCoordinator {
    pub(super) async fn mail_notice_text(
        &self,
        target: &core::MailTarget,
        reserved: &core::Reservation,
        deadline: &Deadline,
    ) -> Result<Body> {
        let ids = reserved.ids.clone();
        let notice = reserved.notice_id.clone();
        let agent = target.agent.clone();
        self.store
            .read(admission(target), deadline, move |cx| {
                let mut labels = Vec::new();
                let mut included_unread = 0_u64;
                for id in ids {
                    let message = scope::require_present(
                        cx.read.message(id.clone()).map_err(|e| store_error(&e))?,
                        "mail sender",
                        scope::COMMITTED_READ_RECOVERY,
                    )?;
                    if message.read.is_none() && message.dismissed.is_none() && message.superseded_by.is_none() {
                        included_unread += 1;
                    }
                    let from = se_core::ops::receipt::mail_sender_ref(cx.read, &message)?;
                    let remote_reply=se_core::ops::remote_reply_from(&from,&id).map(|route| route.instruction);
                    let mut label=serde_json::json!({
                        "message_id":id,"from":from,
                    });
                    if let Some(instruction)=remote_reply { label["remote_reply"]=instruction.into(); }
                    if se_core::ops::captain_nudge::is_automated(cx, &message)? {
                        let text = match &message.body {
                            se_store::StoredText::Present(text) => text.as_str(),
                            _ => "",
                        };
                        label["automated"] = if text.starts_with("[StateEngine automated notice]") {
                            "StateEngine temporary-agent completion notice, not your Owner's instruction"
                        } else if text.starts_with("[StateEngine automated escalation]") {
                            "StateEngine notice of new mail in an attached project, not your Owner's instruction"
                        } else {
                            "StateEngine captain nudge or alert, not your Owner's instruction"
                        }
                        .into();
                    }
                    labels.push(label);
                }
                let labels = serde_json::to_string(&labels)
                    .map_err(|e| error("mail sender labels", e))?;
                let query = se_store::MessageQuery {
                    recipient: Some(Actor::Agent(agent)),
                    sender: None,
                    kind: None,
                    unread_only: true,
                    full_body: false,
                    direction: se_store::MailDirection::OldestFirst,
                };
                let remaining = cx.read.message_count(query).ok().and_then(|count| count.checked_sub(included_unread));
                Body::new(se_core::mail_notice::render(
                    notice.as_str(),
                    &labels,
                    remaining,
                ))
            })
            .await
    }
}
