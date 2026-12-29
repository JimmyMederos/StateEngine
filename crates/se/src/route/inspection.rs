//! Looking at a home without creating or writing any file in it: `--read-only`
//! status, the schema check behind `se up --no-migrate`, and the checks a
//! credential recovery makes before it may write.
use super::{
    execute::{self, OpenedStore},
    setup::{self, Setup, UntouchedHome},
};
use crate::bootstrap::Bootstrap;
use se_core::{
    ops::{
        AnyOp, AnyOutput, NextStep, PendingFact, RuntimeUp, SchemaCompatibility, SetupState,
        StatusOutput, receipt, status,
    },
    store_error::store_error,
};
use se_store::{SchemaFit, SqliteReader, StoreSchema};
use se_types::{Code, Detail, ErrorCommitted, Read, Remedy, RenderCx, Result, SeError, details};
use std::{
    ops::ControlFlow,
    path::Path,
    time::{Duration, Instant},
};

/// How long to keep copying a store that another process keeps changing.
const SETTLE_WAIT: Duration = Duration::from_secs(5);

pub(super) fn observe(home: &Path) -> Result<UntouchedHome> {
    let deadline = Instant::now() + SETTLE_WAIT;
    let mut pause = Duration::from_millis(2);
    loop {
        let at = receipt::timestamp(execute::now_us()?)?;
        match setup::inspect_untouched(home, at) {
            Err(error) if error.code() == Code::StoreBusy && Instant::now() < deadline => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(50));
            }
            Err(error) => {
                return Err(error.with_committed(ErrorCommitted::No));
            }
            Ok(observed) => return Ok(observed),
        }
    }
}

/// Open the store for a `--read-only` status, or answer at once when there is
/// no store or this build cannot read its schema.
pub(super) fn open_status(cx: &Bootstrap) -> Result<ControlFlow<AnyOutput, OpenedStore>> {
    let (files, store) = match observe(&cx.home)? {
        Setup::Absent(output) => {
            let mut output = *output;
            report_schema(cx, &mut output, None);
            return Ok(ControlFlow::Break(output.into()));
        }
        Setup::Present(present) => present,
    };
    let Some((phase, reader)) = store.reader else {
        let mut output = unreadable_schema(cx, store.schema, store.idle.is_some())?;
        report_schema(cx, &mut output, Some(store.schema));
        return Ok(ControlFlow::Break(output.into()));
    };
    Ok(ControlFlow::Continue((files, reader, phase, store.idle)))
}

/// What a read-only status still owes when its read ends, however it ends.
pub(super) struct Inspection(Option<(StoreSchema, Option<SqliteReader>)>);

impl Inspection {
    /// Nothing is owed by a command that is not `--read-only`.
    pub(super) fn begin(cx: &Bootstrap, (_, reader, phase, _): &OpenedStore) -> Self {
        Self(
            cx.read_only()
                .then(|| (phase.schema(), reader.private_copy())),
        )
    }

    /// Remove the private copy, and say so if it would not go.
    pub(super) fn end(
        self,
        cx: &Bootstrap,
        read: Result<ControlFlow<AnyOutput, AnyOp>>,
    ) -> Result<ControlFlow<AnyOutput, AnyOp>> {
        let Some((schema, copy)) = self.0 else {
            return read;
        };
        let retired = copy
            .map_or(Ok(()), SqliteReader::retire)
            .map_err(|error| store_error(&error));
        match (read, retired) {
            (Ok(ControlFlow::Break(mut output)), retired) => {
                describe(cx, &mut output, schema, retired);
                Ok(ControlFlow::Break(output))
            }
            (read, retired) => settled(read, retired),
        }
    }
}

/// `error`, also telling its reader what else went wrong, such as a private copy
/// that stays behind. A cause alone is never shown, so the remedy says it too.
pub(super) fn leaving(mut error: SeError, left: SeError) -> SeError {
    if let Ok(mut remedy) = error.body.remedy(&RenderCx::default()) {
        remedy.text = format!(
            "{}. Also: {}",
            remedy.text.trim_end_matches('.'),
            told(&left)
        );
        error.body = error.body.with_remedy(remedy);
    }
    if error.cause.is_none() {
        return error.with_cause(left);
    }
    error
}

/// `outcome`, also reporting a private copy that would not go.
pub(super) fn settled<T>(outcome: Result<T>, retired: Result<()>) -> Result<T> {
    match (outcome, retired) {
        (outcome, Ok(())) => outcome,
        (Ok(_), Err(left)) => Err(left),
        (Err(error), Err(left)) => Err(leaving(error, left)),
    }
}

/// What went wrong and what to do about it.
fn told(error: &SeError) -> String {
    let message = error.body.message();
    match error.body.remedy(&RenderCx::default()) {
        Ok(remedy) => format!("{message}. {}", remedy.text),
        Err(_) => message,
    }
}

/// Add what only a read-only inspection reports to an ordinary status.
/// `retired` is how the read ended: a private copy it left behind is named.
fn describe(cx: &Bootstrap, output: &mut AnyOutput, schema: StoreSchema, retired: Result<()>) {
    let AnyOutput::ProjectStatus(status) = output else {
        return;
    };
    if let Err(error) = retired {
        status.value.pending.push(PendingFact {
            recovery: None,
            what: "private copy".into(),
            since: None,
            detail: told(&error),
        });
    }
    report_schema(cx, &mut status.value, Some(schema));
    // A status of every project never asks the host, with or without the flag.
    if status.value.runtime.state == "running" && !cx.selections.status_all {
        status.value.pending.push(PendingFact { recovery: None,
            what: "running host".into(),
            since: None,
            detail: "A --read-only status does not ask the running host, so its Atlas index, resource use and live provider activity are not reported.".into(),
        });
    }
}

fn report_schema(cx: &Bootstrap, output: &mut StatusOutput, schema: Option<StoreSchema>) {
    output.schema_version = schema.map(|schema| schema.recorded);
    output.supported_schema_version = Some(StoreSchema::SUPPORTED);
    output.schema_compatibility = Some(match schema.map(StoreSchema::fit) {
        None => SchemaCompatibility::Absent,
        Some(SchemaFit::Current) => SchemaCompatibility::Current,
        Some(SchemaFit::MigrationRequired) => SchemaCompatibility::MigrationRequired,
        Some(SchemaFit::Newer) => SchemaCompatibility::Newer,
        Some(SchemaFit::Unsupported) => SchemaCompatibility::Unsupported,
    });
    if let Some(fault) = &cx.config_fault {
        output.pending.push(PendingFact { recovery: None,
            what: "configuration".into(),
            since: None,
            detail: format!(
                "The selected configuration could not be used, so built-in defaults apply to this status: {}",
                fault.message()
            ),
        });
    }
}

/// The status of a home whose schema this build cannot read: the versions, the
/// lease and nothing invented about its projects.
fn unreadable_schema(cx: &Bootstrap, schema: StoreSchema, idle: bool) -> Result<StatusOutput> {
    let StoreSchema { recorded } = schema;
    let reason = format!(
        "The store uses schema {recorded}; this se reads schemas {} to {}. Its projects and agents were not read.",
        StoreSchema::OLDEST,
        StoreSchema::SUPPORTED
    );
    let mut output = status::missing(
        cx.home.display().to_string(),
        receipt::timestamp(execute::now_us()?)?,
        "no project selected; --all covers the whole home".into(),
    );
    output.setup.state = SetupState::Configured;
    output.setup.reason = Some(reason.clone());
    if cx.selections.status_all {
        output.scope = "all".into();
    } else {
        output.project = Read::Unreadable {
            source: "state store".into(),
            reason: reason.clone(),
            error: None,
        };
    }
    output.pending.push(PendingFact {
        recovery: None,
        what: "projects".into(),
        since: None,
        detail: reason,
    });
    if idle {
        output.runtime.state = "stopped".into();
    } else {
        output.pending.push(PendingFact { recovery: None,
            what: "runtime observation".into(),
            since: None,
            detail: "This se cannot check the recorded runtime owner in this store's schema, so it does not say whether a host is running.".into(),
        });
    }
    output.next = NextStep {
        text: "Read this home with the se release that wrote it, or a later one. This one is:"
            .into(),
        command: "se --version".into(),
        argv: vec!["se".into(), "--version".into()],
    };
    Ok(output)
}

/// `se up --no-migrate`: refuse, before any file in the home changes, unless a
/// host of this build can serve the store at the schema it already has. A home
/// without a store has nothing to upgrade; the ordinary route answers for it.
/// The host checks again under its own lease before it opens the store.
pub(crate) fn check_start(input: &RuntimeUp, home: &Path) -> Result<()> {
    if !input.no_migrate {
        return Ok(());
    }
    let Setup::Present((_, store)) = observe(home)? else {
        return Ok(());
    };
    let refusal = store
        .needs_migration(home)
        .map(|error| store_error(&error))
        .or_else(|| unsupported_schema(store.schema, home));
    let retired = store.retire().map_err(|error| store_error(&error));
    let allowed = refusal.map_or(Ok(()), |refusal| {
        Err(refusal.with_committed(ErrorCommitted::No))
    });
    settled(allowed, retired)
}

/// The refusal owed to a store whose schema this build cannot read.
pub(super) fn unsupported_schema(schema: StoreSchema, home: &Path) -> Option<SeError> {
    let database = home.join("state.db").display().to_string();
    match schema.fit() {
        SchemaFit::Current | SchemaFit::MigrationRequired => None,
        SchemaFit::Newer => {
            let mut error = SeError::new(Detail::StoreTooNew(details::StoreTooNew {
                store_version: schema.recorded.into(),
                supported: StoreSchema::SUPPORTED.into(),
            }));
            error.body = error.body.with_remedy(Remedy {
                text: format!(
                    "Upgrade se: this one supports schema {}. {database} was not changed",
                    StoreSchema::SUPPORTED
                ),
                command: None,
            });
            Some(error)
        }
        SchemaFit::Unsupported => Some(SeError::new(Detail::RuntimeIncompatible(
            details::RuntimeIncompatible {
                subject: "store schema".into(),
                reason: format!(
                    "{database} uses schema {}, older than the oldest this se can upgrade ({}); it supports {}",
                    schema.recorded,
                    StoreSchema::OLDEST,
                    StoreSchema::SUPPORTED
                ),
                next_step: "Preserve this home and use the se release that wrote it".into(),
            },
        ))),
    }
}
