//! HTTP-only, finite reads under the same current credential/generation checks
//! as MCP. No transaction or machine credential leaves this blocking job.
use super::*;
use se_store::{
    Snapshot,
    mail::{MailSnapshot, MailThrough},
};
use std::time::Duration;

impl AdmissionContext {
    pub(crate) fn mail_page(&self, secret: &se_types::Secret) -> Result<crate::http::mail::Page> {
        self.mail_page_for_purpose(secret, crate::MCP_BEARER_PURPOSE, None, None)
    }

    /// `after`, when given, must decode as a mail cursor for this recipient's scope.
    pub(crate) fn mail_page_for_purpose(
        &self,
        secret: &se_types::Secret,
        purpose: &'static str,
        external_peer: Option<&external::ExternalPeerIdentity>,
        after: Option<&se_types::Cursor>,
    ) -> Result<crate::http::mail::Page> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let admitted = (|| {
            self.check_generation(&phase)?;
            let admission = if purpose == crate::external::EXTERNAL_SESSION_CAPABILITY {
                let peer = external_peer.ok_or_else(|| {
                    SeError::invalid(
                        "external seat",
                        "native peer identity proof for external session mail wait",
                    )
                })?;
                self.external_session_for_peer(&phase, peer, secret)?
            } else {
                self.credential(&phase, secret, purpose)?
            };
            let hash: [u8; 32] = Hasher::digest(secret.expose()).into();
            let credential = se_core::scope::require_present(
                phase.credential(hash).map_err(|e| store_error(&e))?,
                "parked wait credential",
                "Use the active session capability.",
            )?;
            Ok((admission, credential.credential))
        })();
        let (admission, credential) = match admitted {
            Ok(admission) => admission,
            Err(error) => return super::super::executor::close_read(Err(error), phase.close()),
        };
        read_mail_page(phase, admission, credential, after)
    }

    /// The Owner acting as an external seat with no live lease reads that
    /// seat's inbox under the seat's own visibility, with no session.
    pub(crate) fn mail_page_for_seat(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        after: Option<&se_types::Cursor>,
    ) -> Result<Inbox> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        if let Err(error) = self.check_generation(&phase) {
            return super::super::executor::close_read(Err(error), phase.close());
        }
        let admission = Admission {
            scope: Scope::Project(project.clone()),
            actor: Actor::Agent(agent.clone()),
            session: None,
            generation: self.generation.get(),
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&admission))
            .map_err(|e| store_error(&e))?;
        let result = read_inbox(&mut read, agent, after);
        super::super::executor::close_read(result, read.close())
    }

    pub(crate) fn mail_page_for_active_external(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        session: &se_types::SessionId,
        credential: se_store::RecordId,
        after: Option<&se_types::Cursor>,
    ) -> Result<crate::http::mail::Page> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let admission = Admission {
            scope: Scope::Project(project.clone()),
            actor: Actor::Agent(agent.clone()),
            session: Some(session.clone()),
            generation: self.generation.get(),
        };
        if let Err(error) = self.check_generation(&phase) {
            return super::super::executor::close_read(Err(error), phase.close());
        }
        let verify_phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let mut snap = verify_phase
            .into_snapshot(se_core::admission::read_scope(&admission))
            .map_err(|e| store_error(&e))?;
        let checked = (|| {
            let rec = se_core::scope::require_present(
                snap.session(session.clone()).map_err(|e| store_error(&e))?,
                "external seat session",
                "Reconnect your external bridge and re-approve with `se external approve`.",
            )?;
            if !matches!(
                rec.current.body,
                se_store::EventBody::SessionActivated { .. }
            ) {
                return Err(SeError::invalid(
                    "external mail wait",
                    "this seat's active session was revoked, replaced, expired, or disconnected",
                ));
            }
            Ok(())
        })();
        if let Err(error) = super::super::executor::close_read(checked, snap.close()) {
            return super::super::executor::close_read(Err(error), phase.close());
        }
        read_mail_page(phase, admission, credential, after)
    }
}

fn read_mail_page(
    phase: se_store::ReadPhase,
    admission: Admission,
    credential: se_store::RecordId,
    after: Option<&se_types::Cursor>,
) -> Result<crate::http::mail::Page> {
    let Actor::Agent(agent) = &admission.actor else {
        return super::super::executor::close_read(
            Err(SeError::invalid(
                "mail authority",
                "an active recipient session",
            )),
            phase.close(),
        );
    };
    let Scope::Project(project) = &admission.scope else {
        return super::super::executor::close_read(
            Err(SeError::invalid(
                "mail authority",
                "one bound recipient project",
            )),
            phase.close(),
        );
    };
    let recipient = super::super::mail::MailRecipient {
        project: project.clone(),
        agent: agent.clone(),
    };
    let session = admission
        .session
        .clone()
        .ok_or_else(|| SeError::invalid("mail session", "present"))?;
    let mut read = phase
        .into_snapshot(se_core::admission::read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let result = read_inbox(&mut read, agent, after).map(|inbox| crate::http::mail::Page {
        session,
        recipient,
        credential,
        ids: inbox.ids,
        cursor: inbox.cursor,
        complete: inbox.complete,
        sent_after: inbox.sent_after,
    });
    super::super::executor::close_read(result, read.close())
}

/// One bounded page of a recipient's unread mail IDs and its checked cursor.
pub(crate) struct Inbox {
    pub(crate) ids: Vec<se_types::MessageId>,
    pub(crate) cursor: se_types::Cursor,
    pub(crate) complete: bool,
    /// Pending mail was sent after the checked `after` cursor (or there is no
    /// cursor); the listing then includes it. Unrelated commits move `cursor`,
    /// never this.
    pub(crate) sent_after: bool,
}

fn read_inbox(
    read: &mut se_store::SqliteSnapshot,
    agent: &se_types::AgentId,
    after: Option<&se_types::Cursor>,
) -> Result<Inbox> {
    let checked = after
        .map(|after| check_wait_cursor(read, after))
        .transpose()?;
    let oldest = pending_page(read, agent, None)?;
    let complete = oldest.window().complete();
    // A backlog larger than one page lists the mail sent after the caller's
    // cursor instead, so newer mail is never hidden behind older unread mail.
    let (page, sent_after) = match &checked {
        None => (oldest, true),
        Some(checked) if complete => {
            let newer = oldest
                .items()
                .iter()
                .any(|item| item.sent.sequence() > checked.sequence());
            (oldest, newer)
        }
        Some(checked) => {
            let newer = pending_page(read, agent, Some(checked))?;
            if newer.items().is_empty() {
                (oldest, false)
            } else {
                (newer, true)
            }
        }
    };
    let window = page.window().fields().ok_or_else(|| {
        se_core::scope::unreadable("mail wait", "the query has no measured window")
    })?;
    // An incomplete listing ends at its last listed message, so the cursor
    // never passes mail this reply did not list, and never moves back past
    // the caller's own cursor.
    let through = match page.items().last() {
        Some(last) if !page.window().complete() => last.sent.sequence(),
        _ => window.to.get(),
    }
    .max(
        checked
            .as_ref()
            .map_or(0, se_store::StorePosition::sequence),
    );
    let info = read.info();
    let cursor = read
        .mail_cursor(&MailThrough {
            store: info.id,
            incarnation: info.incarnation,
            sequence: through,
        })
        .map_err(|e| store_error(&e))?;
    let ids: Vec<_> = page
        .items()
        .iter()
        .map(|item| item.message.clone())
        .collect();
    // The same bound as the encoded wait reply's IDs, cursor and completeness.
    let encoded = serde_json::to_vec(&serde_json::json!({
        "ids": ids,
        "cursor": cursor,
        "complete": complete,
    }))
    .map_err(|e| se_core::scope::unreadable("mail wait encoding", &e.to_string()))?;
    if encoded.len() > 8192 {
        return Err(SeError::too_large(
            "complete mail IDs notification; use paginated msg list",
            8192,
            encoded.len(),
        ));
    }
    Ok(Inbox {
        ids,
        cursor,
        complete,
        sent_after,
    })
}

impl AdmissionContext {
    pub(crate) fn http_proof(
        &self,
        nonce: [u8; 32],
        origin: String,
        image: se_types::Sha256,
    ) -> Result<serde_json::Value> {
        use hmac::{Hmac, Mac};
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let result = (|| {
            self.check_generation(&phase)?;
            let owner = se_core::scope::require_present(
                phase.runtime_owner().map_err(|e| store_error(&e))?,
                "HTTP proof owner",
                "Reconnect to the protected native endpoint.",
            )?;
            let at = super::super::start::now_unix_micros()?;
            let payload = serde_json::json!({ "domain": "se.http.server/v1", "nonce": nonce, "origin": origin, "image_sha256": image, "epoch": owner.epoch, "generation": self.generation, "issued_at_us": at });
            let bytes = serde_json::to_vec(&payload)
                .map_err(|e| se_core::scope::unreadable("HTTP proof", &e.to_string()))?;
            let key = self.machine_key()?;
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.expose())
                .map_err(|_| SeError::invalid("HTTP server proof", "a protected machine key"))?;
            mac.update(b"se.http.server/v1\0");
            mac.update(&bytes);
            Ok(
                serde_json::json!({ "challenge": payload, "mac": se_types::hex_lower(&mac.finalize().into_bytes()) }),
            )
        })();
        super::super::executor::close_read(result, phase.close())
    }
}

/// One bounded oldest-first page of the recipient's pending mail, optionally
/// only mail sent after `after`.
fn pending_page(
    read: &mut se_store::SqliteSnapshot,
    agent: &se_types::AgentId,
    after: Option<&se_store::StorePosition>,
) -> Result<se_types::Page<se_store::MessageRecord>> {
    let budget = crate::read_budget(None, 32, 262_144, Duration::from_secs(1));
    let page = match after {
        None => read.mail_pending(agent.clone(), budget),
        Some(after) => read.mail_pending_after(agent.clone(), after, budget),
    }
    .map_err(|e| store_error(&e))?;
    if page.items().is_empty() && !page.window().complete() {
        return Err(se_core::scope::unreadable(
            "mail wait",
            "an empty incomplete page is not an empty inbox",
        ));
    }
    Ok(page)
}

/// A wait cursor must decode as a checked position for this recipient scope:
/// a malformed, other-store, other-scope or beyond-head token is refused
/// instead of echoed back. The scope is bound; the position itself is not.
fn check_wait_cursor(
    read: &se_store::SqliteSnapshot,
    after: &se_types::Cursor,
) -> Result<se_store::StorePosition> {
    match read.cursor_position(after, se_store::PositionPurpose::Checked) {
        Ok(position) => Ok(position),
        Err(error)
            if matches!(
                error.code,
                se_store::StoreErrorCode::CursorInvalid | se_store::StoreErrorCode::CursorStale
            ) =>
        {
            Err(SeError::invalid(
                "mail wait cursor",
                "a cursor returned by a previous `se msg wait` for this seat; omit --after to wait from now",
            ))
        }
        Err(error) => Err(store_error(&error)),
    }
}
