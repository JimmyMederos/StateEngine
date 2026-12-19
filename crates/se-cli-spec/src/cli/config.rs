//! Decoding for `config.*` and `harness.*` CLI commands.
use super::*;

pub(super) fn decode(
    name: &str,
    m: &ArgMatches,
    common: &CommonArgs,
    key: &impl Fn() -> Result<IdempotencyKey>,
) -> Result<Option<AnyOp>> {
    let reject_project = |op_name| {
        if common.project.is_some() {
            return Err(unknown_flag(
                "--project",
                op_name,
                "[delegation] settings apply to the whole machine, not a project; run it without --project",
            ));
        }
        Ok(())
    };
    let op = match name {
        // `[delegation]` is home-wide owner policy in config.toml, not a saved agent record.
        "config.set" => {
            let setting_key = required(m, "setting_key")?;
            let value = required(m, "setting_value")?;
            if setting_key.starts_with("delegation.") {
                if common.selections.act_as.is_some() {
                    se_core::external_seat::check_operation("config.delegation_set")?;
                }
                reject_project(name)?;
                if common.key.is_some() {
                    return Err(unknown_flag(
                        "--key",
                        name,
                        "[delegation] settings replace config.toml directly and do not support --key; omit --key and retry",
                    ));
                }
                AnyOp::DelegationSet(DelegationSet {
                    setting: DelegationSetting::from_key(&setting_key)?,
                    value,
                })
            } else {
                AnyOp::ConfigSet(ConfigSet {
                    key: setting_key,
                    value,
                    idempotency_key: key()?,
                })
            }
        }
        "config.get" => {
            let key = required(m, "setting_key")?;
            if key.starts_with("delegation.") {
                reject_project(name)?;
            }
            AnyOp::ConfigGet(ConfigGet {
                key,
                origin: flag(m, "origin"),
            })
        }
        "harness.add" => AnyOp::HarnessAdd(se_core::ops::HarnessAdd {
            name: required(m, "harness_name")?,
            command: required(m, "command")?,
            arguments: many(m, "arg"),
            environment: many(m, "env"),
        }),
        "harness.list" => AnyOp::HarnessList(se_core::ops::HarnessList {}),
        "config.list" => AnyOp::ConfigList(ConfigList {
            origin: flag(m, "origin"),
            limit: required(m, "limit")?
                .parse()
                .map_err(|_| SeError::invalid("limit", "1..500"))?,
            cursor: text(m, "cursor").map(Cursor::new).transpose()?,
        }),
        _ => return Ok(None),
    };
    Ok(Some(op))
}
