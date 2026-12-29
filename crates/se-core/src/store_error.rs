//! One store-domain to public-catalogue mapping; the original cause is never dropped.
use se_store::{StoreError, StoreErrorCode as C};
use se_types::{Detail, SeError, details};
pub fn store_error(error: &StoreError) -> SeError {
    if let se_store::StoreDetail::PrincipalNameConflict {
        project,
        name,
        existing,
    } = &error.detail
    {
        return principal_name_conflict(project, name, existing).with_cause(error.clone());
    }
    if let se_store::StoreDetail::LeftBehind { directory, first } = &error.detail {
        let mut without = error.clone();
        without.detail = first.as_ref().clone();
        return left_behind(store_error(&without), directory);
    }
    let ctx = Fallback {
        subject: format!("store {:?}", error.code),
        reason: error.cause.clone(),
        next_step: error.remedy.text.clone(),
    };
    let mut mapped = SeError::new(mapped_detail(error, ctx)).with_cause(error.clone());
    if error.code == C::InvalidTransition {
        // Refused inside the transaction that is then rolled back.
        mapped = mapped.with_committed(se_types::ErrorCommitted::No);
    }
    if matches!(error.code, C::EventInvalid | C::BodyTooLarge) && !error.remedy.text.is_empty() {
        mapped.body = mapped.body.with_remedy(error.remedy.clone());
    }
    if matches!(
        error.detail,
        se_store::StoreDetail::NativeContention { .. } | se_store::StoreDetail::BusyWait { .. }
    ) {
        mapped.body = mapped.body.with_retry(error.retry.clone());
    }
    mapped
}

/// Keep the error's own remedy and add what to do about the copy.
fn left_behind(mut error: SeError, directory: &std::path::Path) -> SeError {
    let delete = format!(
        "Also delete {}: it is a private copy of the store that could not be removed.",
        directory.display()
    );
    let text = match error.body.remedy(&se_types::RenderCx::default()) {
        Ok(remedy) => format!("{}. {delete}", remedy.text.trim_end_matches('.')),
        Err(_) => delete,
    };
    let command = error.body.recovery_command().cloned();
    error.body = error.body.with_remedy(se_types::Remedy { text, command });
    error
}

/// A taken name refuses the same way whether it is found before a write is
/// planned or by the write itself.
pub(crate) fn principal_name_conflict(
    project: &se_types::ProjectId,
    name: &str,
    existing: &se_store::Actor,
) -> SeError {
    let se_store::Actor::Agent(agent) = existing else {
        return SeError::new(Detail::StateConflict(details::StateConflict {
            subject: format!("principal name {name}"),
            reason: "this name belongs to an existing human in the selected project".into(),
            next_step: "Choose another name for the new agent.".into(),
            stop_conflict: None,
        }))
        .with_committed(se_types::ErrorCommitted::No);
    };
    let command = match se_types::Argv::from_op(&ExistingAgent { project, agent }) {
        Ok(argv) => se_types::Cmd::Se { argv },
        Err(cause) => return cause,
    };
    SeError::from(
        se_types::ErrorBody::new(Detail::AgentNameConflict(details::AgentNameConflict {
            name: name.to_string(),
            agent: agent.clone(),
            project: project.clone(),
        }))
        .with_remedy(se_types::Remedy {
            text: "Choose another name for the new agent, or use the existing agent.".into(),
            command: Some(command),
        }),
    )
}

struct Fallback {
    subject: String,
    reason: String,
    next_step: String,
}

fn mapped_detail(error: &StoreError, ctx: Fallback) -> Detail {
    match error.code {
        C::Absent | C::ReferenceMissing => Detail::TargetUnknown(details::TargetUnknown {
            subject: ctx.subject,
            reason: ctx.reason,
            next_step: ctx.next_step,
        }),
        C::Corrupt => corrupt_detail(error, ctx.subject, ctx.reason),
        C::Busy | C::Backpressure => busy_detail(error, ctx.reason, ctx.next_step),
        C::WriterClosed | C::NotReady | C::GenerationChanged => {
            Detail::RuntimeNotRunning(details::RuntimeNotRunning {
                op: ctx.subject,
                reason: ctx.reason,
            })
        }
        C::CursorInvalid | C::CursorStale => Detail::CursorInvalid(details::CursorInvalid {
            reason: ctx.reason,
            next_step: "Remove or replace the invalid cursor used by this read.".into(),
        }),
        C::LocationUnsafe => conflict(ctx),
        C::DiskFull => disk_full_detail(error, ctx.reason),
        C::TooNew | C::VersionUnsupported => version_too_new_detail(error, ctx),
        C::MigrationRequired => migration_required_detail(error, ctx),
        C::RevisionConflict => revision_conflict_detail(error, ctx),
        C::ProjectRemoved => project_removed_detail(error, ctx),
        C::MessageRateOverCap => message_rate_detail(error, ctx),
        C::ScopeMismatch | C::CreatorControlRefused => {
            let subject = match error.code {
                C::ScopeMismatch => "project scope",
                _ if ctx.reason.contains("delegat")
                    || ctx.reason.contains("depth limit")
                    || ctx.reason.contains("temporary") =>
                {
                    "delegation"
                }
                _ => "agent authority",
            };
            Detail::CapabilityInvalid(details::CapabilityInvalid {
                subject: subject.into(),
                reason: ctx.reason,
                next_step: ctx.next_step,
            })
        }
        C::EventInvalid | C::BodyTooLarge => {
            Detail::UsageInvalidValue(details::UsageInvalidValue {
                argument: if error.code == C::EventInvalid {
                    "event input"
                } else {
                    "request payload"
                }
                .into(),
                got: "[redacted]".into(),
                expected: ctx.reason,
            })
        }
        C::CommitOutcomeUnknown => commit_outcome_detail(error, ctx.subject),
        C::IdempotencyKeyReused => idempotency_reused_detail(error, ctx),
        C::AlreadyExists | C::EventIdConflict | C::NaturalKeyConflict | C::InvalidTransition => {
            conflict(ctx)
        }
        C::Unreadable
        | C::ApplicationMismatch
        | C::PragmaRefused
        | C::ProjectionInconsistent
        | C::ReadBudgetTooSmall
        | C::ReadIncomplete
        | C::SourceChanged
        | C::MigrationFailed
        | C::BackupFailed
        | C::RecoveryIncomplete
        | C::ContentErased
        | C::ErasureIncomplete
        | C::ErasureExternalCopies
        | C::ErasurePlanChanged
        | C::ErasurePhysicalGuaranteeUnavailable => {
            Detail::SourceUnreadable(details::SourceUnreadable {
                subject: ctx.subject,
                reason: ctx.reason,
                next_step: ctx.next_step,
            })
        }
    }
}

fn conflict(ctx: Fallback) -> Detail {
    Detail::StateConflict(details::StateConflict {
        subject: ctx.subject,
        reason: ctx.reason,
        next_step: ctx.next_step,
        stop_conflict: None,
    })
}

fn corrupt_detail(error: &StoreError, subject: String, reason: String) -> Detail {
    Detail::StoreCorrupt(details::StoreCorrupt {
        path: match &error.detail {
            se_store::StoreDetail::Io { path, .. } => path.clone(),
            _ => subject,
        },
        check: reason,
    })
}

fn busy_detail(error: &StoreError, reason: String, next_step: String) -> Detail {
    Detail::StoreBusy(details::StoreBusy {
        waited_ms: match error.detail {
            se_store::StoreDetail::NativeContention { waited_ms }
            | se_store::StoreDetail::BusyWait { waited_ms, .. } => waited_ms,
            _ => 0,
        },
        replay: None,
        reason,
        next_step,
    })
}

fn disk_full_detail(error: &StoreError, reason: String) -> Detail {
    Detail::StoreDiskFull(details::StoreDiskFull {
        path: match &error.detail {
            se_store::StoreDetail::Io { opened_path, .. } => opened_path.clone(),
            _ => reason,
        },
        free_bytes: None,
    })
}

fn version_too_new_detail(error: &StoreError, ctx: Fallback) -> Detail {
    match &error.detail {
        se_store::StoreDetail::Version { found, maximum, .. } => {
            Detail::StoreTooNew(details::StoreTooNew {
                store_version: u64::from(*found),
                supported: u64::from(*maximum),
            })
        }
        _ => conflict(ctx),
    }
}

fn migration_required_detail(error: &StoreError, ctx: Fallback) -> Detail {
    match &error.detail {
        se_store::StoreDetail::Version { found, minimum, .. } => {
            Detail::StoreMigrationRequired(details::StoreMigrationRequired {
                from: u64::from(*found),
                to: u64::from(*minimum),
            })
        }
        se_store::StoreDetail::NeedsMigration {
            database,
            found,
            expected,
            backups,
            newest_backup,
        } => Detail::NeedsMigration(details::NeedsMigration {
            path: database.display().to_string(),
            schema_version: *found,
            expected_schema_version: *expected,
            backup_directory: backups.display().to_string(),
            existing_backup: newest_backup.clone(),
        }),
        _ => conflict(ctx),
    }
}

fn revision_conflict_detail(error: &StoreError, ctx: Fallback) -> Detail {
    match &error.detail {
        se_store::StoreDetail::Conflict { expected, observed } => {
            Detail::RevisionConflict(details::RevisionConflict {
                entity: ctx.subject,
                expected: format!("{expected:?}"),
                current: observed
                    .map(|r| r.value.to_string())
                    .unwrap_or_else(|| "absent".into()),
            })
        }
        _ => conflict(ctx),
    }
}

fn project_removed_detail(error: &StoreError, ctx: Fallback) -> Detail {
    match &error.detail {
        se_store::StoreDetail::ProjectRemoved { project, at } => {
            Detail::ProjectRemoved(details::ProjectRemoved {
                project: project.clone(),
                at: *at,
            })
        }
        _ => conflict(ctx),
    }
}

fn message_rate_detail(error: &StoreError, ctx: Fallback) -> Detail {
    match &error.detail {
        se_store::StoreDetail::MessageRateOverCap {
            from,
            to,
            count,
            limit,
            window_minutes,
        } => Detail::MessageRateOverCap(details::MessageRateOverCap {
            from: from.clone(),
            to: to.clone(),
            count: *count,
            limit: *limit,
            window_minutes: *window_minutes,
        }),
        _ => conflict(ctx),
    }
}

fn commit_outcome_detail(error: &StoreError, subject: String) -> Detail {
    Detail::CommitOutcomeUnknown(details::CommitOutcomeUnknown {
        operation: subject,
        key: match &error.detail {
            se_store::StoreDetail::Request { key, .. } => Some(key.to_string()),
            _ => None,
        },
        natural_events: vec![],
    })
}

fn idempotency_reused_detail(error: &StoreError, ctx: Fallback) -> Detail {
    match &error.detail {
        se_store::StoreDetail::Request {
            key,
            original_event: Some(original_event),
            ..
        } => Detail::IdempotencyKeyReused(details::IdempotencyKeyReused {
            key: key.to_string(),
            original_event: original_event.clone(),
        }),
        _ => Detail::SourceUnreadable(details::SourceUnreadable {
            subject: ctx.subject,
            reason: format!(
                "{}; retained key conflict has no original event",
                ctx.reason
            ),
            next_step: ctx.next_step,
        }),
    }
}
/// The adapter retains these submitted identities around append/await; lost ACK
/// never mints a key or claims a definite rollback.
pub fn write_error(
    error: &StoreError,
    operation: &str,
    key: Option<&se_types::IdempotencyKey>,
    natural_events: &[se_types::EventId],
) -> SeError {
    if error.code == C::CommitOutcomeUnknown {
        return SeError::new(Detail::CommitOutcomeUnknown(
            details::CommitOutcomeUnknown {
                operation: operation.into(),
                key: key.map(ToString::to_string),
                natural_events: natural_events.to_vec(),
            },
        ))
        .with_cause(error.clone());
    }
    retain_write_identity(store_error(error), operation, key, natural_events)
}

/// A refused write retains the caller's original replay identity. Reads and
/// pre-authentication capacity errors have no admitted write identity to attach.
pub fn retain_write_identity(
    mut error: SeError,
    operation: &str,
    key: Option<&se_types::IdempotencyKey>,
    natural_events: &[se_types::EventId],
) -> SeError {
    if let Detail::StoreBusy(detail) = error.body.detail() {
        let mut detail = detail.clone();
        detail.replay = Some(Box::new(se_types::WriteRetryIdentity {
            operation: operation.into(),
            key: key.map(ToString::to_string),
            natural_events: natural_events.to_vec(),
        }));
        let replay = match key {
            Some(key) => format!(
                "Original operation {operation}; repeat the same command with --key {key} (CLI) or idempotency_key {key} (MCP)."
            ),
            None => format!(
                "Repeat the same natural operation {operation}, retaining original event IDs: {}.",
                natural_events
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        detail.next_step = format!("{} {replay}", detail.next_step);
        error.body = se_types::ErrorBody::new(Detail::StoreBusy(detail))
            .with_retry(se_types::Retry::AfterReread);
    }
    error
}

struct ExistingAgent<'a> {
    project: &'a se_types::ProjectId,
    agent: &'a se_types::AgentId,
}
impl se_types::OperationCommand for ExistingAgent<'_> {
    fn cli_argv(&self) -> Vec<String> {
        crate::ops::AgentCommand::launch(self.agent, None, Some(self.project), true).argv
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_store::{StoreDetail, StoreErrorCode};
    use se_types::{Remedy, Retry};

    fn busy(detail: StoreDetail) -> Box<StoreError> {
        Box::new(StoreError {
            code: StoreErrorCode::Busy,
            cause: "database is locked".into(),
            detail,
            remedy: Remedy {
                text: "retry the original operation".into(),
                command: None,
            },
            retry: Retry::AfterReread,
        })
    }
    fn waited_ms(error: &StoreError) -> u64 {
        let mapped = store_error(error);
        let Detail::StoreBusy(detail) = mapped.body.detail() else {
            panic!("expected StoreBusy, got {:?}", mapped.body.detail())
        };
        detail.waited_ms
    }
    #[test]
    fn a_copy_left_behind_is_named_beside_the_refusals_own_remedy() -> se_types::Result<()> {
        let needs = StoreDetail::NeedsMigration {
            database: "/home/state.db".into(),
            found: 4,
            expected: 5,
            backups: "/home/backups".into(),
            newest_backup: se_types::Read::Absent {
                checked: "no backup".into(),
            },
        };
        let too_new = StoreDetail::Version {
            application_id: 1,
            found: 9,
            minimum: 1,
            maximum: 5,
        };
        let cx = se_types::RenderCx::default();
        for (code, first, public) in [
            (C::MigrationRequired, needs, se_types::Code::NeedsMigration),
            (C::TooNew, too_new, se_types::Code::StoreTooNew),
            (
                C::VersionUnsupported,
                StoreDetail::None,
                se_types::Code::StateConflict,
            ),
        ] {
            let mut error = busy(first.clone());
            error.code = code;
            let ordinary = store_error(&error);
            let own = ordinary.body.remedy(&cx)?.text;
            // Nothing left behind: exactly the remedy the refusal always had.
            assert_eq!(
                own,
                ordinary.code().remedy(ordinary.body.detail(), &cx)?.text
            );
            error.detail = StoreDetail::LeftBehind {
                directory: "/tmp/copy".into(),
                first: Box::new(first),
            };
            let mapped = store_error(&error);
            assert_eq!(mapped.code(), public);
            assert_eq!(mapped.body.detail(), ordinary.body.detail());
            let text = mapped.body.remedy(&cx)?.text;
            assert!(text.starts_with(own.trim_end_matches('.')), "{text}");
            assert!(text.contains("delete /tmp/copy"), "{text}");
        }
        Ok(())
    }
    #[test]
    fn a_consumed_busy_wait_reports_the_configured_bound() {
        let error = busy(StoreDetail::BusyWait {
            waited_ms: 250,
            extended_code: 5,
        });
        assert_eq!(waited_ms(&error), 250);
    }
    #[test]
    fn an_unmeasured_busy_refusal_stays_zero() {
        let error = busy(StoreDetail::None);
        assert_eq!(waited_ms(&error), 0);
    }
    #[test]
    fn native_contention_keeps_its_measured_wait() {
        let error = busy(StoreDetail::NativeContention { waited_ms: 7 });
        assert_eq!(waited_ms(&error), 7);
    }
}
