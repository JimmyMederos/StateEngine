//! Narrow metadata-only recovery before store admission. No custody inventory,
//! store bytes or owner capability is inferred from a permission observation.
use super::{check, refused};
use crate::bootstrap::Bootstrap;
use se_core::{
    ops::{AnyOp, AnyOutput, doctor::*},
    scope,
};
use se_proc::{PermissionKind, PermissionRepairPin};
use se_types::{Result, SeError};
use std::path::Path;

struct Target {
    pin: PermissionRepairPin,
    check: DiagnosisCheck,
}
fn native(error: impl std::fmt::Display) -> SeError {
    scope::unreadable("doctor permission metadata", &error.to_string())
}
fn target(path: &Path, id: &str, title: &str, kind: PermissionKind, at: &str) -> Result<Target> {
    let pin = PermissionRepairPin::open(path)
        .map_err(native)?
        .ok_or_else(|| {
            refused(
                id,
                "the named installation object is absent; permission repair does not create it",
            )
        })?;
    describe(pin, id, title, kind, at)
}
fn open(path: &Path) -> Result<Option<PermissionRepairPin>> {
    match PermissionRepairPin::open(path) {
        Ok(pin) => Ok(pin),
        Err(error) if error.code == se_proc::StateFileErrorCode::Unsupported => Ok(None),
        Err(error) => Err(native(error)),
    }
}
pub(super) fn unsupported(id: &str, title: &str, at: &str) -> DiagnosisCheck {
    let mut value = check(id, title, CheckState::Unmeasured,
        "Native metadata-only permission repair is unavailable on this platform; other diagnosis checks continue".into(), at);
    value.measured_at = None;
    value.reason = value.observed.clone();
    value
}
fn describe(
    pin: PermissionRepairPin,
    id: &str,
    title: &str,
    kind: PermissionKind,
    at: &str,
) -> Result<Target> {
    let path = pin.path();
    if pin.snapshot().kind != kind {
        return Err(refused(
            id,
            "unexpected native object type; no permission change was attempted",
        ));
    }
    let protected = pin.is_owner_only().map_err(native)?;
    let mut value = check(
        id,
        title,
        if protected {
            CheckState::Ok
        } else {
            CheckState::Failed
        },
        format!(
            "{}: {}",
            path.display(),
            protection(&pin.snapshot().protection)
        ),
        at,
    );
    value.expected = Some(
        if kind == PermissionKind::Directory {
            "Current OS owner; exact owner-only directory protection (Unix 0700, no Linux default ACL)"
        } else {
            "Current OS owner; owner-only file protection (Unix 0600, or 0700 retaining existing owner execute access)"
        }
        .into(),
    );
    let owner_access = match pin.snapshot().protection {
        se_proc::PermissionProtection::UnixMode { mode, .. } => {
            let required = if kind == PermissionKind::Directory {
                0o700
            } else {
                0o600
            };
            mode & required == required
        }
        #[cfg(target_os = "macos")]
        se_proc::PermissionProtection::MacOsAcl { mode, .. } => {
            let required = if kind == PermissionKind::Directory {
                0o700
            } else {
                0o600
            };
            mode & required == required
        }
        _ => true,
    };
    if !protected && !owner_access {
        let mode = if kind == PermissionKind::Directory {
            "0700"
        } else {
            "0600"
        };
        let argv = vec![
            "chmod".to_owned(),
            mode.to_owned(),
            "--".to_owned(),
            path.display().to_string(),
        ];
        value.reason =
            Some("Owner access is missing; automatic tightening cannot add permissions".into());
        value.fix = Some(CheckFix {
            text: format!(
                "As OS owner {}, restore mode {mode} on this exact object, then rerun se doctor for this home. Tighten-only repair cannot restore missing owner access.",
                pin.snapshot().owner
            ),
            command: None,
            argv: Some(argv),
        });
        return Ok(Target { pin, check: value });
    }
    value.repairable = !protected;
    if !protected {
        value.fix = Some(CheckFix {text: "Tighten only this pinned object; preserve its owner, contents and descendants, then independently reopen its name".into(), command: None,
            argv: Some(vec!["se".into(), "doctor".into(), "--fix".into(), id.into(), "--home".into(), if kind == PermissionKind::Directory { path } else { path.parent().unwrap_or(path) }.display().to_string()])});
    }
    Ok(Target { pin, check: value })
}
fn protection(value: &se_proc::PermissionProtection) -> String {
    match value {
        se_proc::PermissionProtection::UnixMode { mode, group } => {
            format!("Unix mode {mode:04o}, group {group}")
        }
        #[cfg(target_os = "macos")]
        se_proc::PermissionProtection::MacOsAcl { mode, group, .. } => {
            format!("Unix mode {mode:04o}, group {group}, with a macOS access-control list")
        }
        se_proc::PermissionProtection::WindowsDacl { .. } => {
            "Windows access-control list checked".into()
        }
    }
}
const REGULAR: [(&str, &str, &str, bool); 2] = [
    (
        "credential.permissions",
        "Machine credential protection",
        "credential",
        true,
    ),
    (
        "runtime.endpoint.permissions",
        "Runtime endpoint protection",
        "endpoint.json",
        false,
    ),
];
/// These files require the ordinary complete-inventory owner guard. Only
/// metadata is observed; loose credential or endpoint bytes are never read.
pub(super) fn checks(cx: &Bootstrap, at: &str) -> Result<Vec<DiagnosisCheck>> {
    REGULAR.iter().map(|(id, title, leaf, required)| {
        let path = cx.home.join(leaf);
        match PermissionRepairPin::open(&path) {
            Err(error) if error.code == se_proc::StateFileErrorCode::Unsupported => Ok(unsupported(id, title, at)),
            Err(error) => Err(native(error)),
            Ok(Some(pin)) => Ok(describe(pin, id, title, PermissionKind::File, at)?.check),
            Ok(None) => Ok(check(id, title, if *required { CheckState::Failed } else { CheckState::NotApplicable },
                if *required { "The machine credential is absent; permission repair never creates or rotates it" } else { "No endpoint file is present; no permission repair is needed" }.into(), at)),
        }
    }).collect()
}
pub(super) fn is_regular(id: &str) -> bool {
    REGULAR.iter().any(|(name, _, _, _)| *name == id)
}
pub(super) fn repair<R: se_store::ReadStore>(
    cx: &Bootstrap,
    files: &super::Files,
    reader: &R,
    caller: &super::Caller,
    id: &str,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<RepairOutput> {
    let (_, title, leaf, _) = REGULAR
        .iter()
        .find(|(name, _, _, _)| *name == id)
        .ok_or_else(|| refused(id, "unknown file permission check"))?;
    let owner = caller
        .owner
        .as_ref()
        .ok_or_else(|| refused(id, "normal complete-inventory owner admission is required"))?;
    owner.authorize(
        "doctor.repair",
        owner.os_owner(),
        cx.session.is_some(),
        true,
    )?;
    let at = se_core::ops::receipt::timestamp(crate::route::execute::now_us()?)?;
    let mut current = target(&cx.home.join(leaf), id, title, PermissionKind::File, &at)?;
    let effect = tighten(&mut current, id, &at, cx.json, diagnostic)?;
    let after = super::observe(cx, files, reader, &[])?.diagnosis;
    let complete = after
        .checks
        .iter()
        .any(|check| check.id == id && check.state == CheckState::Ok);
    let remaining = after
        .checks
        .into_iter()
        .filter(|check| !matches!(check.state, CheckState::Ok | CheckState::NotApplicable))
        .collect();
    Ok(repair_output(id, effect, complete, remaining))
}

fn repair_output(
    id: &str,
    (plan, fact, readback, changed): (RepairPlan, RepairFact, RepairFact, bool),
    complete: bool,
    remaining_checks: Vec<DiagnosisCheck>,
) -> RepairOutput {
    RepairOutput {
        check_id: id.into(),
        plan,
        complete,
        applied: if changed { vec![fact.clone()] } else { vec![] },
        skipped: if changed { vec![] } else { vec![fact] },
        readbacks: vec![readback],
        remaining_checks,
    }
}
fn tighten(
    current: &mut Target,
    id: &str,
    at: &str,
    json_output: bool,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<(RepairPlan, RepairFact, RepairFact, bool)> {
    if current.check.state == CheckState::Failed && !current.check.repairable {
        return Err(refused(
            id,
            current
                .check
                .fix
                .as_ref()
                .map_or("No supported automatic repair is available", |fix| {
                    fix.text.as_str()
                }),
        ));
    }
    let before = current.pin.snapshot().clone();
    let path = current.pin.path().to_owned();
    use se_proc::PermissionProtection as Native;
    let protection = match before.protection.clone() {
        Native::UnixMode { mode, group } => PermissionProtection::Unix { mode, group },
        #[cfg(target_os = "macos")]
        Native::MacOsAcl { mode, group, acl } => PermissionProtection::Macos { mode, group, acl },
        Native::WindowsDacl { sddl, control } => PermissionProtection::Windows { sddl, control },
    };
    let plan = RepairPlan::TightenPermissions(PermissionRepairPlan {
        check_id: id.into(),
        target: path.display().to_string(),
        expected_before: PermissionBefore {
            native_object: se_types::hex_lower(&before.object),
            owner: before.owner.clone(),
            protection,
        },
        expected_after: PermissionAfter {
            ownership: OwnershipAfter {
                same_native_object: true,
                same_owner: true,
                owner_only: true,
            },
            retain_existing_owner_execute: before.kind == PermissionKind::File,
            contents_unchanged: true,
            descendants_unchanged: true,
        },
    });
    super::plan::emit(&plan, json_output, diagnostic)?;
    let witness = current.pin.tighten_owner_only(&before).map_err(native)?;
    let after = target(&path, id, &current.check.title, before.kind, at)?;
    if after.check.state != CheckState::Ok
        || witness.after.object != before.object
        || witness.after.owner != before.owner
    {
        return Err(refused(
            id,
            "independent named metadata readback did not verify the exact original object with owner-only protection",
        ));
    }
    let changed = witness.before != witness.after;
    Ok((plan, RepairFact {
        subject: path.display().to_string(),
        outcome: if changed { "tightened" } else { "already-correct" }.into(),
        detail: serde_json::to_string(&witness).map_err(|error| scope::unreadable("doctor metadata witness", &error.to_string()))?,
    }, RepairFact {
        subject: path.display().to_string(), outcome: "owner-only".into(),
        detail: "Independent no-follow reopen verified the same native identity and owner with exact private protection".into(),
    }, changed))
}
fn unmeasured(at: &str, reason: &str) -> DiagnosisCheck {
    check(
        "store.open",
        "Store and custody admission",
        CheckState::Unmeasured,
        reason.into(),
        at,
    )
}
/// Some returns a complete bounded diagnosis or exactly one named tightening.
/// None continues ordinary owner-human admission, including the full inventory.
pub(in crate::route) fn recover(
    cx: &Bootstrap,
    op: &AnyOp,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<Option<AnyOutput>> {
    let at = se_core::ops::receipt::timestamp(crate::route::execute::now_us()?)?;
    // A missing ancestor is measured by the ordinary setup reader, which also
    // supplies se init. Do not turn it into a permission mutation target.
    if let Err(error) = std::fs::symlink_metadata(&cx.home)
        && error.kind() == std::io::ErrorKind::NotFound
    {
        return Ok(None);
    }
    let Some(pin) = open(&cx.home)? else {
        return Ok(None);
    };
    let mut root = describe(
        pin,
        "home.permissions",
        "Protected state home",
        PermissionKind::Directory,
        &at,
    )?;
    let selected = match op {
        AnyOp::DoctorRepair(value) => Some(value.check_id.as_str()),
        _ => None,
    };
    let root_loose = root.check.state == CheckState::Failed;
    // Do not walk into an unprotected root just to diagnose another object.
    let mut database = if root_loose {
        None
    } else {
        let Some(pin) = open(&cx.home.join("state.db"))? else {
            return Ok(None);
        };
        Some(describe(
            pin,
            "store.permissions",
            "Protected database",
            PermissionKind::File,
            &at,
        )?)
    };
    let db_loose = database
        .as_ref()
        .is_some_and(|value| value.check.state == CheckState::Failed);
    if !root_loose
        && !db_loose
        && !matches!(selected, Some("home.permissions" | "store.permissions"))
    {
        return Ok(None);
    }
    let Some(id) = selected else {
        let mut checks = vec![root.check.clone()];
        checks.extend(database.iter().map(|db| db.check.clone()));
        checks.push(unmeasured(&at,"Store bytes and custody inventory have not been opened; permission metadata supplies no admission authority"));
        return Ok(Some(
            Diagnosis::new(
                at,
                DiagnosisScope {
                    home: cx.home.display().to_string(),
                    project: None,
                },
                checks,
            )?
            .into(),
        ));
    };
    let authority = authorize(cx, id, &root, database.as_ref(), &at)?;
    let current = if id == "home.permissions" {
        &mut root
    } else {
        database.as_mut().ok_or_else(|| {
            refused(
                id,
                "state root protection must be restored before opening the database path",
            )
        })?
    };
    let effect = tighten(current, id, &at, cx.json, diagnostic)?;
    drop(authority);
    let remaining = resume_custody(cx, &at);
    Ok(Some(
        repair_output(id, effect, remaining.is_empty(), remaining).into(),
    ))
}
struct PinnedStore {
    _database: PermissionRepairPin,
    _runtime: PermissionRepairPin,
    _runtime_lock: std::fs::File,
}

fn require_no_store(home: &Path, id: &str) -> Result<()> {
    match PermissionRepairPin::open(&home.join("state.db")).map_err(native)? {
        Some(_) => Err(refused(
            id,
            "state.db appeared during permission repair admission",
        )),
        None => crate::route::setup::require_no_prior_store_metadata(home),
    }
}

/// Admits one named tightening only for an interactive owner at the selected
/// installation; it never grants store or custody authority.
fn authorize(
    cx: &Bootstrap,
    id: &str,
    root: &Target,
    observed_database: Option<&Target>,
    at: &str,
) -> Result<Option<PinnedStore>> {
    crate::route::setup::uncommitted((|| {
        if !matches!(id, "home.permissions" | "store.permissions") {
            return Err(refused(
                id,
                "restore the named permission invariant first; other repairs require normal store and custody admission",
            ));
        }
        if cx.session.is_some() {
            return Err(refused(
                id,
                "permission repair requires native owner presence",
            ));
        }
        let owner = &root.pin.snapshot().owner;
        crate::runtime::Installation::verify_repair_marker(&cx.home, owner)?;
        if root.check.state == CheckState::Ok
            && observed_database.is_some_and(|database| database.check.state == CheckState::Ok)
        {
            let caller = protected_custody(cx, at)?
                .and_then(|caller| caller.owner)
                .ok_or_else(|| refused(id, "protected owner admission is unavailable"))?;
            caller.authorize("doctor.repair", owner, false, true)?;
            return Ok(None);
        }
        se_proc::verify_repair_read(&root.pin).map_err(native)?;

        let database = match observed_database {
            Some(target) => Some(target.pin.reopen_unchanged().map_err(native)?),
            None => PermissionRepairPin::open(&cx.home.join("state.db")).map_err(native)?,
        };
        let Some(database) = database else {
            crate::route::setup::require_no_prior_store_metadata(&cx.home)?;
            crate::route::owner::without_store(&cx.home)?.authorize(
                "doctor.repair",
                owner,
                false,
                true,
            )?;
            require_no_store(&cx.home, id)?;
            return Ok(None);
        };
        let runtime = PermissionRepairPin::open(&cx.home.join("runtime.lock"))
            .map_err(native)?
            .ok_or_else(|| refused(id, "the initialized home's runtime lock is missing"))?;
        let (inventory, runtime_lock) = se_store::SqliteFactory::permission_repair_owner_guard(
            &database,
            &runtime,
            crate::route::owner::budget()?,
        )
        .map_err(|error| se_core::store_error::store_error(&error))?;
        if inventory.owners.len() != 1 {
            return Err(refused(id, "expected one protected owner registration"));
        }
        crate::route::owner::from_inventory(&inventory)?.authorize(
            "doctor.repair",
            owner,
            false,
            true,
        )?;
        Ok(Some(PinnedStore {
            _database: database,
            _runtime: runtime,
            _runtime_lock: runtime_lock,
        }))
    })())
}

fn protected_custody(cx: &Bootstrap, at: &str) -> Result<Option<super::Caller>> {
    use crate::route::{admit, execute, setup};
    use se_core::store_error::store_error;
    let setup::Setup::Present((files, (_reader, mut phase))) =
        setup::inspect_diagnostic(&cx.home, at.to_owned())?
    else {
        return Ok(None);
    };
    let result = admit::observe(cx, &mut phase, &files);
    execute::finish_read(result, phase.close().map_err(|error| store_error(&error))).map(Some)
}

/// Any custody failure remains an obligation after the achieved tightening.
fn resume_custody(cx: &Bootstrap, at: &str) -> Vec<DiagnosisCheck> {
    match protected_custody(cx, at) {
        Ok(Some(_)) => Vec::new(),
        Ok(None) => vec![super::setup_check(cx, at)],
        Err(error) => vec![unmeasured(at, &error.to_string())],
    }
}
