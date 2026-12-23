//! One successful version qualification, retained only for this warm harness.
//! Mutable shell, authentication, policy and actual readiness stay outside it.
use super::*;
use crate::Deadline;
use se_proc::native_ipc::ExecutableStamp;

pub(super) struct Qualified {
    stamped: Option<(ExecutableStamp, (u16, u16, u16), ProviderVersion)>,
    pub version: ProviderVersion,
}
impl CodexHarness {
    async fn image_stamp(
        &self,
        command: &Path,
        deadline: &Deadline,
    ) -> Result<Option<ExecutableStamp>> {
        let command = command.to_owned();
        self.pool
            .run_owned(deadline, move || {
                ExecutableStamp::observe(&command).map_err(|e| {
                    se_core::scope::unreadable("Codex qualification image", &e.to_string())
                })
            })
            .await
    }
    pub(super) async fn qualify(
        &self,
        request: ProbeRequest,
        cx: CallContext,
        stamp: Option<ExecutableStamp>,
    ) -> Result<ProviderVersion> {
        let deadline = Deadline::idle()?.stage(cx.timeout)?;
        if stamp
            .as_ref()
            .is_some_and(|stamp| stamp.path() != request.command)
        {
            return Err(SeError::invalid(
                "Codex qualification image",
                "the resolved invocation's own file stamp",
            ));
        }
        let cached = {
            let qualified = self.probed.lock().map_err(|_| poisoned())?;
            qualified
                .as_ref()
                .and_then(|entry| entry.stamped.as_ref())
                .filter(|(cached_stamp, minimum, _)| {
                    stamp.as_ref() == Some(cached_stamp) && *minimum == crate::CODEX_MINIMUM_VERSION
                })
                .map(|(_, _, version)| version.clone())
        };
        let (mut found, reused) = match cached {
            Some(version) => (version, true),
            None => (
                probe::probe(&request.command, deadline.remaining()?).await?,
                false,
            ),
        };
        #[cfg(windows)]
        {
            let environment = input::provider_environment();
            let candidates = self
                .pool
                .run_owned(&deadline, move || windows_shell::candidates(&environment))
                .await?;
            let mut selected = None;
            for shell in candidates {
                if windows_shell::probe(
                    &shell,
                    &self.pool,
                    &context(cx.generation, deadline.remaining()?),
                )
                .await?
                {
                    selected = Some(shell);
                    break;
                }
            }
            let shell = selected.ok_or_else(|| {
                incompatible(
                    "no standard unpackaged PowerShell candidate qualifies",
                    "Install the PowerShell MSI and retry; the sandbox will not be widened.",
                )
            })?;
            *self.windows_shell.lock().map_err(|_| poisoned())? = Some(shell);
        }
        if stamp.is_some()
            && (!reused || cfg!(windows))
            && self.image_stamp(&request.command, &deadline).await? != stamp
        {
            return Err(incompatible(
                "Codex executable changed during version qualification",
                "Retry the launch with the current executable.",
            ));
        }
        deadline.remaining()?;
        found.protocol = if cfg!(unix) {
            "app-server/private-unix-websocket"
        } else {
            "app-server/stdio-json-lines"
        }
        .into();
        // Keep any previously verified native-image stamp when probing an alias
        // or script (`stamp: None`), so alias checks on its resolved image still
        // reuse the stamped qualification while `attach` sees the latest version.
        let mut guard = self.probed.lock().map_err(|_| poisoned())?;
        let stamped = match stamp {
            Some(stamp) => Some((stamp, crate::CODEX_MINIMUM_VERSION, found.clone())),
            None => guard.as_ref().and_then(|entry| entry.stamped.clone()),
        };
        *guard = Some(Qualified {
            stamped,
            version: found.clone(),
        });
        Ok(found)
    }
}
