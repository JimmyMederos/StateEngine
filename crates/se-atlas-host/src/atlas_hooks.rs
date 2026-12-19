//! Best-effort, index-only context on the provider's critical path. No text
//! search, source body or HitBody API is used; permission decisions are untouched.
use crate::service::{HookRead, Root};
use crate::{
    atlas_queries::{principal, readable, request_project},
    atlas_runtime::{read_port::AtlasOwnerPort, record_fence::RecordFeedTicket},
};
use se_core::ops::{AtlasAugment, AtlasHookOutput, AtlasHookTarget};
use se_store::{Admission, Scope, Snapshot};
use se_types::{Result, code::*};

pub fn owner_augment<R: Snapshot>(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    input: &AtlasAugment,
    read: &mut R,
    admission: &Admission,
) -> Result<AtlasHookOutput> {
    let Some(end) = input
        .deadline
        .filter(|end| *end > std::time::Instant::now())
    else {
        return Ok(AtlasHookOutput::default());
    };
    // An uncertain index/authority/IO/deadline is no augmentation, never a block.
    // Public Atlas operations retain these errors; this private hint is optional.
    let text = augment_v5(owner, ticket, input, read, admission, end)
        .ok()
        .flatten();
    Ok(AtlasHookOutput {
        stdout: text
            .filter(|_| std::time::Instant::now() < end)
            .unwrap_or_default(),
    })
}

/// Index-only context for the target; never starts a build or reads source.
/// Store reads are interrupted at `end`, and a cold build is never scanned.
fn augment_v5<R: Snapshot>(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    input: &AtlasAugment,
    read: &mut R,
    admission: &Admission,
    end: std::time::Instant,
) -> Result<Option<String>> {
    let Scope::Project(project) = &admission.scope else {
        return Ok(None);
    };
    let root = input.root.as_ref();
    request_project(owner, read, project, root)?;
    let summary = owner.summary(project, root)?;
    if !readable(&summary) || matches!(summary.state, IndexState::ColdIndexing { .. }) {
        return Ok(None);
    }
    // A mention count from a feed that lags core would be a guess.
    let counted = owner.records.is_root_current(project, &summary, ticket)?;
    let engine = owner.engine(project, root)?;
    let hook = HookRead::new(principal(admission)?, end);
    match &input.target {
        AtlasHookTarget::Symbol(name) => symbol(&engine, name.as_str(), counted, &hook),
        AtlasHookTarget::File(path) => outline(&engine, &path.to_local()?, counted, &hook),
    }
}

fn encode(text: &str) -> Option<String> {
    let value = serde_json::json!({
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": text}
    });
    let mut output = Vec::new();
    se_types::terminal::write_json(&mut output, &value).ok()?;
    if output.len() > 600 {
        return None;
    }
    String::from_utf8(output).ok()
}
/// Repository names and paths reach the model as prose: escape controls,
/// BiDi and invisible characters so they cannot hide or reorder context.
fn shown(value: &str) -> std::borrow::Cow<'_, str> {
    se_types::terminal::line(value)
}
fn add(text: &mut String, line: String) {
    let next = format!("{text}\n{line}");
    if encode(&next).is_some() {
        *text = next;
    }
}
fn linked(text: &mut String, mentions: usize) {
    if mentions != 0 {
        add(text, format!("linked (sample): {mentions} messages"));
    }
}
fn symbol(engine: &Root, name: &str, counted: bool, hook: &HookRead) -> Result<Option<String>> {
    let Some(found) = engine.hook_symbol(name, hook)? else {
        return Ok(None);
    };
    let mut text = format!(
        "Atlas indexed context (sample): definition {} {}:{}",
        shown(&found.name),
        shown(&found.path),
        found.line
    );
    if counted {
        linked(&mut text, found.mentions);
    }
    for caller in found.callers {
        add(&mut text, format!("caller {}", shown(&caller)));
    }
    Ok(encode(&text))
}
fn outline(
    engine: &Root,
    path: &std::path::Path,
    counted: bool,
    hook: &HookRead,
) -> Result<Option<String>> {
    let Ok(relative) = path.strip_prefix(&engine.spec().source) else {
        return Ok(None);
    };
    let Some(relative) = relative.to_str() else {
        return Ok(None);
    };
    let relative = relative.replace(std::path::MAIN_SEPARATOR, "/");
    let Some(found) = engine.hook_outline(&relative, hook)? else {
        return Ok(None);
    };
    let mut text = format!("Atlas outline (sample): {}", shown(&found.path));
    if counted {
        linked(&mut text, found.mentions);
    }
    for (name, line) in found.symbols {
        add(&mut text, format!("{}:{line}", shown(&name)));
    }
    Ok(encode(&text))
}

/// Classify only simple search tools and explicit single-file reads. Shell text
/// is never executed here, and ambiguous shell syntax is intentionally ignored:
/// a search names its pattern among ordinary options, quotes and paths.
pub fn classify(payload: &serde_json::Value) -> Option<AtlasHookTarget> {
    if payload.get("hook_event_name")?.as_str()? != "PreToolUse" {
        return None;
    }
    let name = payload.get("tool_name")?.as_str()?;
    let input = payload.get("tool_input")?;
    let symbol = |name: &str| {
        let query = QueryText::new(name).ok()?;
        let request = AtlasAugment {
            target: AtlasHookTarget::Symbol(query),
            root: None,
            deadline: None,
        };
        se_core::ops::inputs::Validate::validate(&request).ok()?;
        Some(request.target)
    };
    let file = |value: &str| {
        let value = std::path::PathBuf::from(value);
        let value = if value.is_absolute() {
            value
        } else {
            let cwd = std::path::PathBuf::from(payload.get("cwd")?.as_str()?);
            if !cwd.is_absolute() {
                return None;
            }
            cwd.join(value)
        };
        if value
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        Some(AtlasHookTarget::File(
            se_types::NativePath::from_local(value).ok()?,
        ))
    };
    match name {
        "Grep" if input.get("-i").and_then(serde_json::Value::as_bool) != Some(true) => {
            symbol(input.get("pattern")?.as_str()?)
        }
        "Read" | "read_file" | "mcp__filesystem__read_file" => file(
            input
                .get("file_path")
                .or_else(|| input.get("path"))?
                .as_str()?,
        ),
        "Bash" | "exec_command" => {
            let command = input
                .get("command")
                .or_else(|| input.get("cmd"))?
                .as_str()?;
            match shell::command(command)? {
                shell::Command::Search(pattern) => symbol(&pattern),
                shell::Command::Read(path) => file(&path),
            }
        }
        _ => None,
    }
}
/// Both providers accept the same nonblocking PreToolUse additionalContext.
/// No permissionDecision, updatedInput or blocking exit is emitted.
pub fn hook_configuration(
    executable: &std::path::Path,
    home: &std::path::Path,
) -> Option<serde_json::Value> {
    let quote = |path: &std::path::Path| {
        let text = path.to_str()?;
        if cfg!(windows) {
            // The command runs through a provider shell. Refuse shell expansion
            // spellings rather than altering a trusted executable/home path.
            (!text.contains(['"', '%', '!', '$', '`', '\n', '\r'])).then(|| format!("\"{text}\""))
        } else {
            Some(format!("'{}'", text.replace('\'', "'\\''")))
        }
    };
    let command = format!(
        "{} --stateengine-private-atlas-hook {}",
        quote(executable)?,
        quote(home)?
    );
    Some(
        serde_json::json!({"PreToolUse":[{"matcher":"^(Grep|Read|Bash|exec_command|read_file|mcp__filesystem__read_file)$","hooks":[{"type":"command","command":command,"timeout":1}]}]}),
    )
}

mod shell;
#[cfg(test)]
mod tests;
