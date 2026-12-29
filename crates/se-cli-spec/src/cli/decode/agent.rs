//! Agent and delegation commands.
use super::*;

pub(super) fn decode(
    name: &str,
    m: &ArgMatches,
    common: &CommonArgs,
    key: &impl Fn() -> Result<IdempotencyKey>,
) -> Result<Option<AnyOp>> {
    let op = match name {
        "agent.list" => AnyOp::AgentList(AgentList {
            limit: required(m, "limit")?
                .parse()
                .map_err(|_| SeError::invalid("limit", "1..100"))?,
            cursor: text(m, "cursor").map(Cursor::new).transpose()?,
            include_temp: flag(m, "include-temp"),
            only_temp: flag(m, "only-temp"),
            only_active: flag(m, "only-active"),
        }),
        "agent.show" => AnyOp::AgentShow(AgentShow {
            target_agent_id: None,
        }),
        "agent.launch" => AnyOp::AgentLaunch(AgentLaunch {
            target_agent_id: None,
            resume: se_types::ResumeSelection::from_cli(text(m, "resume"))?,
            model: text(m, "model"),
            task: text(m, "task"),
            detach: flag(m, "detach"),
            override_live: flag(m, "override_live"),
            force_selection: None,
            expected_harness: None,
            expected_model: None,
            expected_profile: None,
            idempotency_key: key()?,
            owner_agent: text(m, "agent"),
            owner_provider: common.selections.launch_provider,
        }),
        "agent.stop" => AnyOp::AgentStop(AgentStop {
            target_agent_id: None,
            expected_session_id: text(m, "expected_session")
                .map(|value| {
                    value
                        .parse()
                        .map_err(|_| SeError::invalid("expected-session", "a canonical session ID"))
                })
                .transpose()?,
            if_idle: flag(m, "if_idle"),
            idempotency_key: key()?,
            owner_agent: if flag(m, "all") {
                None
            } else {
                Some(stop_target(m)?)
            },
            all: flag(m, "all"),
            release: flag(m, "release"),
        }),
        "agent.wake" => AnyOp::AgentWake(AgentWake {
            target_agent_id: None,
            owner_agent: Some(required(m, "agent")?),
            directive: None,
        }),
        "agent.create" => create(m, key()?)?,
        "delegate.start" => delegate_start(m, key)?,
        "delegate.cancel" => AnyOp::DelegateCancel(DelegateCancel {
            agent: required(m, "agent")?,
            expected_creator_session_id: text(m, "expected_creator_session")
                .map(|session| {
                    session.parse().map_err(|_| {
                        SeError::invalid("expected-creator-session", "a canonical session ID")
                    })
                })
                .transpose()?,
            idempotency_key: key()?,
        }),
        "agent.rename" => AnyOp::AgentRename(AgentRename {
            agent: required(m, "agent")?,
            name: required(m, "name")?,
            idempotency_key: key()?,
        }),
        "agent.configure" => AnyOp::AgentConfigure(AgentConfigure {
            agent: required(m, "agent")?,
            harness: text(m, "harness"),
            model: text(m, "model"),
            reasoning_effort: text(m, "reasoning-effort"),
            profile: text(m, "profile"),
            role: text(m, "role"),
            expected_harness: text(m, "expected-harness"),
            expected_model: text(m, "expected-model"),
            expected_profile: text(m, "expected-profile"),
            idempotency_key: key()?,
        }),
        _ => return Ok(None),
    };
    Ok(Some(op))
}
fn create(m: &ArgMatches, idempotency_key: IdempotencyKey) -> Result<AnyOp> {
    Ok(AnyOp::AgentCreate(AgentCreate {
        provider_settings: Box::new(se_types::ProviderSettings {
            model_provider: text(m, "model-provider"),
            base_url: text(m, "base-url"),
            wire_api: text(m, "wire-api"),
            reasoning_effort: text(m, "reasoning-effort"),
            context_window: text(m, "context-window")
                .map(|value| {
                    value
                        .parse::<u64>()
                        .map_err(|_| SeError::invalid("context-window", "a positive token count"))
                })
                .transpose()?,
        }),
        harness: text(m, "harness"),
        name: required(m, "name")?,
        provider: text(m, "provider")
            .map(|value| {
                serde_json::from_value(serde_json::Value::String(value))
                    .map_err(|_| SeError::invalid("provider", provider_list()))
            })
            .transpose()?,
        model: text(m, "model"),
        profile: text(m, "profile"),
        role: text(m, "role"),
        external: flag(m, "external"),
        temporary: flag(m, "temporary"),
        idle_ttl_seconds: text(m, "idle-ttl")
            .map(|value| {
                value.parse::<u64>().map_err(|_| {
                    SeError::invalid("idle-ttl", "a whole number of seconds (1..=2592000)")
                })
            })
            .transpose()?,
        can_create: flag(m, "can-create"),
        idempotency_key,
    }))
}
fn delegate_start(m: &ArgMatches, key: &impl Fn() -> Result<IdempotencyKey>) -> Result<AnyOp> {
    let handoff_from = text(m, "handoff_from");
    let handoff_budget = text(m, "handoff_budget")
        .map(|v| {
            v.parse::<u32>()
                .map_err(|_| SeError::invalid("handoff-budget", "256..=8192"))
        })
        .transpose()?;
    let handoff_since = text(m, "handoff_since")
        .map(se_core::ops::continuity::resume_since)
        .transpose()?;
    let handoff = if flag(m, "handoff")
        || handoff_from.is_some()
        || handoff_budget.is_some()
        || handoff_since.is_some()
    {
        Some(Box::new(DelegateHandoff {
            from: handoff_from,
            budget: handoff_budget,
            since: handoff_since,
        }))
    } else {
        None
    };
    Ok(AnyOp::DelegateStart(DelegateStart {
        task: required(m, "task")?,
        role: text(m, "role"),
        provider: text(m, "provider")
            .map(|value| {
                serde_json::from_value(serde_json::Value::String(value))
                    .map_err(|_| SeError::invalid("provider", provider_list()))
            })
            .transpose()?,
        harness: text(m, "harness"),
        model: text(m, "model"),
        profile: text(m, "profile"),
        handoff,
        ttl_seconds: text(m, "ttl")
            .map(|v| {
                v.parse::<u32>()
                    .map_err(|_| SeError::invalid("ttl", "1..=86400 seconds"))
            })
            .transpose()?,
        worktree: flag(m, "worktree"),
        idempotency_key: key()?,
    }))
}

fn stop_target(m: &ArgMatches) -> Result<String> {
    text(m, "agent").ok_or_else(|| {
        let mut error = SeError::new(Detail::UsageMissingArgument(
            details::UsageMissingArgument {
                command: "se stop".into(),
                argument: "an agent name/ID or --all".into(),
            },
        ));
        error.body = error.body.with_remedy(se_types::Remedy {
            text: "Use se stop AGENT for one agent, or se stop --all for all agents in the selected project. Use se down only to stop the background runtime.".into(),
            command: None,
        });
        error
    })
}
