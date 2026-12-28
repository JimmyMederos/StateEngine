//! An Owner's greeting while an agent launch is being recorded. Until that
//! launch's process is on record, nobody can tell whether the caller runs
//! inside it, so the greeting waits for the record instead of being refused.
use super::{
    AcceptedPeer, AuthorizedConnection, AuthorizedStop, HandshakeInput, HostedConnection,
    HostedRouter, envelope,
};
use crate::{PendingIpcHandshake, client::lease::Deadline, runtime::admission::ConnectionGrant};
use se_types::{Result, SeError};
use std::{future::Future, time::Duration};
use tokio::sync::watch;

/// Kept from the greeting's own clock to check once more and to refuse, so the
/// caller reads the reason rather than a closed connection.
const REFUSAL_RESERVE: Duration = Duration::from_secs(2);

impl HostedRouter {
    pub(super) async fn accept_greeting(
        &self,
        pending: PendingIpcHandshake,
        deadline: &Deadline,
    ) -> Result<AcceptedPeer> {
        let (pending, grant) = self.greet(pending, deadline).await?;
        let grant = match grant {
            Ok(grant) => grant,
            Err(error) => {
                pending.refuse(envelope(&error)?).await?;
                return Err(error);
            }
        };
        let claim = grant.external_claim.clone();
        let active = grant.external_active.clone();
        let result = async {
            if let Err(error) = self.check_open() {
                let error = crate::guard_prior_write(claim.is_some(), error);
                pending.refuse(envelope(&error)?).await?;
                return Err(error);
            }
            if matches!(pending.input(), HandshakeInput::Stop(_)) {
                return Ok(AcceptedPeer::Stop(Box::new(AuthorizedStop { pending })));
            }
            let connection = pending
                .finish_with_guest(
                    AuthorizedConnection { _private: () },
                    self.response_bytes,
                    grant.connection_ticket(),
                    self.store_id.as_deref(),
                    claim.is_some(),
                )
                .await?;
            Ok(AcceptedPeer::Operation(Box::new(HostedConnection {
                connection,
                grant,
            })))
        }
        .await;
        if result.is_err()
            && let Some(claim) = claim
        {
            crate::external::dispatch::close_bridge_and_revoke(
                self,
                Some(&claim.claim_id),
                &active,
                "external handshake failed",
                None,
            )
            .await;
        }
        result
    }

    /// Judge one greeting, again after each commit while only an unrecorded
    /// launch withholds it. Every pass is the complete ancestry check.
    pub(super) async fn greet(
        &self,
        pending: PendingIpcHandshake,
        deadline: &Deadline,
    ) -> Result<(PendingIpcHandshake, Result<ConnectionGrant>)> {
        let commits = self.execution.mail_waits.commits.subscribe();
        let wait = deadline.remaining()?.saturating_sub(REFUSAL_RESERVE);
        let admission = deadline.stage(
            deadline
                .remaining()?
                .saturating_sub(Duration::from_millis(100)),
        )?;
        once_recorded(commits, wait, pending, |mut pending| {
            let context = self.context.clone();
            let pool = &self.execution.blocking;
            let bound = &admission;
            async move {
                let permit = match pool.admit_owned(bound).await {
                    Ok(permit) => permit,
                    Err(error) => return Ok((pending, Err(error))),
                };
                pool.run_admitted_owned(permit, move || {
                    let grant = context.handshake(&mut pending);
                    Ok((pending, grant))
                })
                .await
            }
        })
        .await
    }
}

/// Repeat `check` on `subject` after each commit for up to `wait`, for as long
/// as its answer is that a launch is unrecorded, and once more at the end:
/// custody kept beside the store settles without a commit of its own.
async fn once_recorded<S, T, F: Future<Output = Result<(S, Result<T>)>>>(
    mut commits: watch::Receiver<u64>,
    wait: Duration,
    subject: S,
    mut check: impl FnMut(S) -> F,
) -> Result<(S, Result<T>)> {
    let until = tokio::time::Instant::now() + wait;
    let mut subject = subject;
    loop {
        // Seen before the check, so a commit during it is not waited for again.
        commits.borrow_and_update();
        let (returned, answer) = check(subject).await?;
        if !answer.as_ref().is_err_and(unrecorded_launch) {
            return Ok((returned, answer));
        }
        subject = returned;
        let committed = tokio::time::timeout_at(until, commits.changed()).await;
        if !matches!(committed, Ok(Ok(()))) {
            return check(subject).await;
        }
    }
}

fn unrecorded_launch(error: &SeError) -> bool {
    crate::owner_inventory::is_live_pending_conflict(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };

    const WAIT: Duration = Duration::from_millis(400);

    /// A check that answers "unrecorded" until `recorded_at` checks have run.
    fn launch(
        checks: &Arc<AtomicU32>,
        recorded_at: u32,
    ) -> impl FnMut(()) -> std::future::Ready<Result<((), Result<u32>)>> + use<> {
        let checks = checks.clone();
        move |()| {
            let run = checks.fetch_add(1, Ordering::SeqCst) + 1;
            let answer = match run >= recorded_at {
                true => Ok(run),
                false => Err(crate::owner_inventory::live_pending_conflict()),
            };
            std::future::ready(Ok(((), answer)))
        }
    }

    #[tokio::test]
    async fn a_greeting_is_answered_as_soon_as_the_launch_is_recorded() -> Result<()> {
        let (sender, commits) = watch::channel(0);
        let checks = Arc::new(AtomicU32::new(0));
        let started = std::time::Instant::now();
        let wait = Duration::from_secs(30);
        let greeting = tokio::spawn(once_recorded(commits, wait, (), launch(&checks, 2)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            checks.load(Ordering::SeqCst),
            1,
            "no polling between commits"
        );
        sender.send_modify(|commits| *commits += 1);
        let ((), answer) = greeting
            .await
            .map_err(|error| SeError::invalid("greeting task", &error.to_string()))??;
        assert_eq!(answer?, 2);
        assert!(started.elapsed() < wait, "answered before the wait ended");
        Ok(())
    }

    #[tokio::test]
    async fn an_unrecorded_launch_is_still_refused_when_the_wait_ends() -> Result<()> {
        let (_sender, commits) = watch::channel(0);
        let checks = Arc::new(AtomicU32::new(0));
        let started = std::time::Instant::now();
        let ((), answer) = once_recorded(commits, WAIT, (), launch(&checks, 9)).await?;
        assert!(answer.is_err_and(|error| unrecorded_launch(&error)));
        assert!(started.elapsed() >= WAIT);
        assert_eq!(checks.load(Ordering::SeqCst), 2, "one check, then the last");
        Ok(())
    }

    #[tokio::test]
    async fn any_other_refusal_is_final_at_once() -> Result<()> {
        let (_sender, commits) = watch::channel(0);
        let checks = Arc::new(AtomicU32::new(0));
        let ((), answer) = once_recorded(commits, WAIT, (), |()| {
            checks.fetch_add(1, Ordering::SeqCst);
            let refused = SeError::invalid("owner", "outside every agent tree");
            std::future::ready(Ok(((), Err::<(), _>(refused))))
        })
        .await?;
        assert!(answer.is_err());
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
