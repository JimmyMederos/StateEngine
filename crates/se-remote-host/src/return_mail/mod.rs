//! Optional source couriers retain only bounded native-admitted active routes.
use crate::{
    ReturnMailHost, return_mail_background_read as background_read, return_mail_read as read,
    session, *,
};
use se_core::{admission::HumanTerminal, ops::remote::*};
use se_remote::broker::{Binding, VerifiedSourceSession};
use se_store::remote::{MailContact, MailRoute as Route, MailboxChange, PendingContact};
use se_store::{Actor, Admission, RecordIdentity, Scope};
use se_types::{IdempotencyKey, Receipt};
use se_types::{Result, SeError};
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
mod contact;
mod helper;
mod push;
mod receive;
mod scheduler;
mod worker;
mod write;

struct MailTask {
    source: RemoteAgentAddress,
    task: tokio::task::JoinHandle<Result<()>>,
    /// Set by a courier that found nothing left to do and is returning.
    ended: bool,
    error: Arc<Mutex<Option<se_types::ErrorBody>>>,
}
#[derive(Default)]
pub struct Mailboxes {
    writes: tokio::sync::Mutex<()>,
    tasks: Mutex<HashMap<String, MailTask>>,
    /// Counts what was saved for a courier to carry or follow.
    saved: AtomicU64,
}
impl Mailboxes {
    pub async fn close(&self) -> Result<()> {
        let tasks: Vec<_> = self
            .tasks
            .lock()
            .map_err(|_| poisoned())?
            .drain()
            .map(|(_, v)| v)
            .collect();
        for task in &tasks {
            task.task.abort();
        }
        let mut failure = None;
        for task in tasks {
            match task.task.await {
                Ok(Ok(())) => (),
                Err(error) if error.is_cancelled() => (),
                Ok(Err(error)) => {
                    failure.get_or_insert(error);
                }
                Err(_) => {
                    failure.get_or_insert_with(|| {
                        refused("return-mail courier did not close cleanly")
                    });
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub async fn start_mail(
        self: &Arc<Self>,
        host: &Arc<impl ReturnMailHost>,
        source: VerifiedSourceSession,
    ) -> Result<Option<se_types::ErrorBody>> {
        host.check_open()?;
        source.context().check_current()?;
        let address = source.source().address();
        let finished: Vec<_> = {
            let mut tasks = self.tasks.lock().map_err(|_| poisoned())?;
            let keys: Vec<_> = tasks
                .iter()
                .filter(|(_, t)| t.ended || t.task.is_finished())
                .map(|(key, _)| key.clone())
                .collect();
            keys.into_iter()
                .filter_map(|key| tasks.remove(&key))
                .collect()
        };
        let mut failure = None;
        for task in finished {
            let same_source = task.source == address;
            match task.task.await {
                Ok(Ok(())) => (),
                Ok(Err(error)) => {
                    if failure.is_none() {
                        failure = Some(if same_source {
                            error
                        } else {
                            refused(
                                "a source courier ended unexpectedly; retry to restore the current source courier",
                            )
                        });
                    }
                }
                Err(_) => {
                    if failure.is_none() {
                        failure = Some(refused(
                            "return-mail courier ended without a completion witness; retry through the current source session",
                        ));
                    }
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        let key = serde_json::to_string(&(source.source(), source.credential().as_bytes()))
            .map_err(|_| poisoned())?;
        {
            let tasks = self.tasks.lock().map_err(|_| poisoned())?;
            if let Some(task) = tasks.get(&key) {
                return Ok(task.error.lock().map_err(|_| poisoned())?.clone());
            }
        }
        let lookup = address.clone();
        if !read(host.as_ref(), move |p| p.has_remote_mail_for(&lookup)).await? {
            return Ok(None);
        }
        let mut tasks = self.tasks.lock().map_err(|_| poisoned())?;
        if let Some(task) = tasks.get(&key) {
            return Ok(task.error.lock().map_err(|_| poisoned())?.clone());
        }
        if tasks.len() >= MAX_SOURCES {
            return Err(refused(
                "return-mail source capacity reached; finish an older source session before starting another",
            ));
        }
        let mailboxes = self.clone();
        let host = host.clone();
        let error = Arc::new(Mutex::new(None));
        let state = error.clone();
        let name = key.clone();
        let task = tokio::spawn(async move { mailboxes.courier(host, source, name, state).await });
        tasks.insert(
            key,
            MailTask {
                source: address,
                task,
                ended: false,
                error,
            },
        );
        Ok(None)
    }

    /// Call once something is committed and before starting its courier.
    fn note_saved(&self, host: &impl ReturnMailHost) {
        host.enable_return_mail();
        self.saved.fetch_add(1, Ordering::Release);
    }

    /// Let a courier with nothing left to do end, unless something was saved
    /// since it looked. The next start then begins a new one.
    fn end_idle(&self, key: &str, looked_at: u64) -> Result<bool> {
        let mut tasks = self.tasks.lock().map_err(|_| poisoned())?;
        if self.saved.load(Ordering::Acquire) != looked_at {
            return Ok(false);
        }
        if let Some(task) = tasks.get_mut(key) {
            task.ended = true;
        }
        Ok(true)
    }
}

/// How one job left its route, contact or helper.
enum Progress {
    Done,
    /// Nothing failed, but it must be asked again.
    Later,
}

fn source_admission(source: &VerifiedSourceSession) -> Admission {
    Admission {
        scope: Scope::Project(source.source().project.clone()),
        actor: Actor::Agent(source.source().agent.clone()),
        session: Some(source.source().session.clone()),
        generation: source.source().generation.get(),
    }
}

const MAX_SOURCES: usize = 64;
fn poisoned() -> SeError {
    refused("return-mail state is unreadable")
}
fn refused(reason: &str) -> SeError {
    se_remote::authority_refused(reason)
}
fn check_size(value: &impl serde::Serialize, budget: u32) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| poisoned())?;
    if bytes.len() > budget as usize {
        return Err(SeError::too_large(
            "remote response",
            budget as usize,
            bytes.len(),
        ));
    }
    Ok(())
}
