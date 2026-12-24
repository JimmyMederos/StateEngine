//! Tells an agent how a temporary helper it started on a paired machine ended.
//! The wait is saved with the launch and settled by one notice, so a restart, a
//! reconnect or a second courier neither loses that notice nor repeats it.
use super::*;
use se_store::{EventBody, InputText, remote::RemoteHelper};
use se_types::{Read, RetirementReason, terminal};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// How long a machine that cannot report endings gets, past the helper's
/// lifetime, to have stopped it.
const GRACE_US: i64 = 10 * 60 * 1_000_000;
/// How long past that lifetime an unreachable machine is still asked.
const SILENCE_US: i64 = 24 * 60 * 60 * 1_000_000;
/// Shorter than the courier's own limit on one job.
const ASK: Duration = Duration::from_secs(8);
const NAME_BYTES: usize = 64;
const REASON_BYTES: usize = 300;

enum Answer {
    Running,
    Ended {
        reason: RetirementReason,
        notice: Read<String>,
    },
    /// That machine has no such helper of this agent.
    Absent,
    /// That machine is too old to be asked.
    Unsupported,
}

enum Ending {
    Known {
        reason: RetirementReason,
        notice: Read<String>,
    },
    Unknown {
        why: String,
    },
}

impl Mailboxes {
    /// Save who started a helper before the caller hears that it runs. Returns
    /// why the courier could not start; the agent's next call starts it again.
    pub async fn remember_helper(
        self: &Arc<Self>,
        host: &Arc<dyn ReturnMailHost>,
        source: &VerifiedSourceSession,
        alias: &str,
        delegated: &RemoteDelegateBody,
    ) -> Result<Option<SeError>> {
        let started = match &delegated.outcome {
            RemoteLaunchOutcome::Pending { launch, .. } => launch,
            RemoteLaunchOutcome::Started { receipt } => match receipt.committed_value() {
                Some(started) => started,
                None => return Ok(None),
            },
        };
        let lifetime = delegated
            .worker
            .ttl_seconds
            .min(REMOTE_DELEGATE_MAX_TTL_SECONDS);
        let name = terminal::preview_line(&delegated.worker.name, NAME_BYTES, "");
        let record = RemoteHelper {
            source: source.source().address(),
            peer: delegated.attribution.host,
            target: started.target.clone(),
            session: started.session.clone(),
            name: if name.is_empty() {
                "helper".into()
            } else {
                name
            },
            alias: alias.into(),
            expires_at_us: session::now()?.saturating_add(i64::from(lifetime) * 1_000_000),
        };
        let (key, intent) = identity("remote-helper-started", &record)?;
        write::commit(
            host.as_ref(),
            source_admission(source),
            key,
            "remote.helper.record",
            intent,
            vec![EventBody::RemoteMailboxRecorded {
                change: MailboxChange::HelperStarted { record },
            }],
        )
        .await?;
        self.note_saved(host.as_ref());
        Ok(self.start_mail(host, source.clone()).await.err())
    }

    pub(super) async fn follow_helper(
        &self,
        host: &dyn ReturnMailHost,
        source: &VerifiedSourceSession,
        helper: &RemoteHelper,
    ) -> Result<Progress> {
        let answer = tokio::time::timeout(ASK, ask(host, source, helper))
            .await
            .unwrap_or_else(|_| {
                Err(refused(
                    "the paired machine did not say in time how a helper ended; it is asked again later",
                ))
            });
        let overdue = session::now()?.saturating_sub(helper.expires_at_us);
        let ending = match answer {
            Ok(Answer::Running) => return Ok(Progress::Later),
            Ok(Answer::Unsupported) if overdue <= GRACE_US => return Ok(Progress::Later),
            Ok(Answer::Ended { reason, notice }) => Ending::Known { reason, notice },
            Ok(Answer::Unsupported) => Ending::Unknown {
                why: "That machine's StateEngine is too old to report endings, and the agent's lifetime has passed.".into(),
            },
            Ok(Answer::Absent) => Ending::Unknown {
                why: "That machine has no record of this agent that this pairing may read.".into(),
            },
            Err(error) if overdue <= SILENCE_US => return Err(error),
            Err(error) => Ending::Unknown {
                why: format!(
                    "That machine did not answer for a day past the agent's lifetime. Last failure: {}",
                    terminal::preview_line(&error.to_string(), REASON_BYTES, "...")
                ),
            },
        };
        source.context().check_current()?;
        tell(host, helper, &ending).await?;
        Ok(Progress::Done)
    }
}

async fn ask(
    host: &dyn ReturnMailHost,
    source: &VerifiedSourceSession,
    helper: &RemoteHelper,
) -> Result<Answer> {
    let (_, client) = worker::connect(host, source, &helper.alias, helper.peer).await?;
    if !client.capabilities().await?.helper_notice {
        return Ok(Answer::Unsupported);
    }
    let request = RemoteHelperOutcome {
        target: helper.target.clone(),
        session: helper.session.clone(),
    };
    let result = client.helper_outcome(source.context(), request).await?;
    source.context().check_current()?;
    check_size(&result, 32768)?;
    if result.schema != RemoteHelperOutcomeResult::SCHEMA
        || result.target != helper.target
        || result.session != helper.session
    {
        return Err(refused(
            "the paired machine answered about a different helper; it is asked again later",
        ));
    }
    match result.body.helper {
        Read::Present { value } => Ok(match value {
            RemoteHelperState::Running => Answer::Running,
            RemoteHelperState::Ended { reason, notice } => Answer::Ended { reason, notice },
        }),
        Read::Absent { .. } => Ok(Answer::Absent),
        Read::Unreadable { reason, .. } | Read::Unknown { what: reason } => Err(refused(&format!(
            "the paired machine cannot read how a helper ended: {}",
            terminal::preview_line(&reason, REASON_BYTES, "...")
        ))),
    }
}

/// One commit tells the sender and ends the wait. It is written as the host's
/// own automated notice, as a local helper's ending is.
async fn tell(host: &dyn ReturnMailHost, helper: &RemoteHelper, ending: &Ending) -> Result<()> {
    let (key, intent) = identity("remote-helper-complete", helper)?;
    let now = session::now()?;
    let message = se_types::MessageId::from_parts(
        u64::try_from(now / 1000).map_err(|_| refused("negative return-mail clock"))?,
        session::entropy()?,
    )?;
    let kind = match ending {
        Ending::Known { .. } => "done",
        Ending::Unknown { .. } => "note",
    };
    let admission = Admission {
        scope: Scope::Project(helper.source.project.clone()),
        actor: Actor::Human(host.owner()),
        session: None,
        generation: host.generation(),
    };
    write::commit(
        host,
        admission,
        key,
        "remote.helper.complete",
        intent,
        vec![
            EventBody::MessageSent {
                message,
                recipient: Actor::Agent(helper.source.agent.clone()),
                body: InputText::Inline(notice(helper, ending)),
                kind: kind.into(),
                refs: Vec::new(),
                reply_to: None,
                quiet: false,
            },
            EventBody::RemoteMailboxRecorded {
                change: MailboxChange::HelperEnded {
                    helper: helper.id(),
                },
            },
        ],
    )
    .await?;
    Ok(())
}

/// The same first line as a local helper's notice, written here from what this
/// machine recorded, then the paired machine's own account of the ending.
fn notice(helper: &RemoteHelper, ending: &Ending) -> String {
    let (reason, commands, details) = match ending {
        Ending::Known {
            reason,
            notice: Read::Present { value },
        } => (
            Some(*reason),
            "; any command below runs there",
            account(value),
        ),
        Ending::Known { reason, .. } => (
            Some(*reason),
            "",
            "That machine kept no further account of it.".into(),
        ),
        Ending::Unknown { why } => (None, "", why.clone()),
    };
    let headline =
        se_core::ops::delegate::notice_headline(&helper.name, &helper.target.agent, reason);
    format!(
        "{headline}\nMachine: {} (paired{commands})\n{details}",
        terminal::line(&helper.alias),
    )
}

/// The paired machine's notice without its own first line.
fn account(text: &str) -> String {
    let clean = terminal::preview_text(text, REMOTE_HELPER_NOTICE_BYTES, "...");
    match clean.split_once('\n') {
        Some((first, rest)) if first.starts_with(se_core::ops::delegate::NOTICE_PREFIX) => {
            rest.to_owned()
        }
        _ => clean,
    }
}

/// The key and intent that every attempt to write about this helper shares.
fn identity(operation: &str, helper: &RemoteHelper) -> Result<(IdempotencyKey, serde_json::Value)> {
    let intent = serde_json::to_value(helper.id()).map_err(|_| poisoned())?;
    let digest = se_types::hex_lower(&Sha256::digest(
        serde_json::to_vec(&intent).map_err(|_| poisoned())?,
    ));
    Ok((
        IdempotencyKey::new(format!("{operation}-{digest}"))?,
        intent,
    ))
}
