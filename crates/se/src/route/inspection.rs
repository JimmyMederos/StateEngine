//! Looking at a home without creating or writing any file in it: `--read-only`
//! status, and the schema check behind `se up --no-migrate`.
use super::{
    execute::{self, OpenedStore},
    setup::{self, Setup, UntouchedHome},
};
use crate::bootstrap::Bootstrap;
use se_core::ops::{
    AnyOp, AnyOutput, NextStep, PendingFact, SchemaCompatibility, SetupState, StatusOutput,
    receipt, status,
};
use se_store::{SchemaFit, SqliteFactory, StoreSchema};
use se_types::{Code, Detail, ErrorCommitted, Read, Remedy, Result, SeError, details};
use std::{
    ops::ControlFlow,
    path::Path,
    time::{Duration, Instant},
};

/// How long to wait for a process that is opening or closing the store.
const SETTLE_WAIT: Duration = Duration::from_secs(5);

fn observe(home: &Path) -> Result<UntouchedHome> {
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
                return Err(
                    setup::with_recovery_remedy(error, home).with_committed(ErrorCommitted::No)
                );
            }
            Ok(observed) => return Ok(observed),
        }
    }
}

/// Open the store for a `--read-only` status, or answer at once when there is
/// no store or this build cannot read its schema.
pub(super) fn open_status(cx: &Bootstrap) -> Result<ControlFlow<AnyOutput, OpenedStore>> {
    let (files, (store, lock)) = match observe(&cx.home)? {
        Setup::Absent(output) => {
            let mut output = *output;
            report_schema(cx, &mut output, None);
            return Ok(ControlFlow::Break(output.into()));
        }
        Setup::Present(present) => present,
    };
    let Some((reader, phase)) = store.reader else {
        let mut output = unreadable_schema(cx, store.schema, lock.is_some())?;
        report_schema(cx, &mut output, Some(store.schema));
        return Ok(ControlFlow::Break(output.into()));
    };
    Ok(ControlFlow::Continue((files, reader, phase, lock)))
}

/// Add what only a read-only inspection reports to an ordinary status.
pub(super) fn describe(cx: &Bootstrap, output: &mut AnyOutput, recorded: u32) {
    let AnyOutput::ProjectStatus(status) = output else {
        return;
    };
    report_schema(cx, &mut status.value, Some(StoreSchema { recorded }));
    // A status of every project never asks the host, with or without the flag.
    if status.value.runtime.state == "running" && !cx.selections.status_all {
        status.value.pending.push(PendingFact {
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
        output.pending.push(PendingFact {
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
        what: "projects".into(),
        since: None,
        detail: reason,
    });
    if idle {
        output.runtime.state = "stopped".into();
    } else {
        output.pending.push(PendingFact {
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
pub(crate) fn check_start(operation: &AnyOp, home: &Path) -> Result<()> {
    if !matches!(operation, AnyOp::RuntimeUp(input) if input.no_migrate) {
        return Ok(());
    }
    let schema = match observe(home)? {
        Setup::Absent(_) => return Ok(()),
        Setup::Present((_, (store, _))) => store.schema,
    };
    let database = home.join("state.db").display().to_string();
    match schema.fit() {
        SchemaFit::Current => Ok(()),
        SchemaFit::MigrationRequired => Err(SeError::new(Detail::NeedsMigration(
            details::NeedsMigration {
                path: database,
                schema_version: schema.recorded,
                expected_schema_version: StoreSchema::SUPPORTED,
                backup_directory: home.join("backups").display().to_string(),
                existing_backup: existing_backup(home),
            },
        ))),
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
            Err(error)
        }
        SchemaFit::Unsupported => Err(SeError::new(Detail::RuntimeIncompatible(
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

fn existing_backup(home: &Path) -> Read<String> {
    let index = home.join("backups");
    match SqliteFactory::newest_recorded_backup(home) {
        Ok(Some(path)) => Read::Present {
            value: path.display().to_string(),
        },
        Ok(None) => Read::Absent {
            checked: format!("no backup is recorded in {}", index.display()),
        },
        Err(error) => Read::Unreadable {
            source: index.display().to_string(),
            reason: error.cause,
            error: None,
        },
    }
}
