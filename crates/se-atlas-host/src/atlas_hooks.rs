//! Best-effort context on the provider's critical path, from the index plus,
//! for a symbol, its one defining file read through custody to name the
//! same-file callers. No text search, source body or HitBody API is used;
//! permission decisions are untouched.
use crate::service::{HookRead, Root};
use crate::{
    atlas_queries::{principal, readable, request_project},
    atlas_runtime::{read_port::AtlasOwnerPort, record_fence::RecordFeedTicket},
    delegate_worktree::{agent, own_root},
};
use se_atlas::contained::contained;
use se_core::ops::{AtlasAugment, AtlasHookOutput, AtlasHookTarget};
use se_store::{Admission, Scope, Snapshot};
use se_types::{AgentId, Result, code::*};

/// What an error calls the read a hook makes.
const HINT: &str = "a hint beside an edit or a search";

pub fn owner_augment<R: Snapshot>(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    input: &AtlasAugment,
    read: &mut R,
    admission: &Admission,
) -> Result<AtlasHookOutput> {
    let editor = agent(admission);
    owner_augment_for(owner, ticket, input, read, admission, editor)
}

/// [`owner_augment`] for a call made by `editor`, which the host has proved.
/// An adopted session reads as the owner, so its agent is named here.
pub fn owner_augment_for<R: Snapshot>(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    input: &AtlasAugment,
    read: &mut R,
    admission: &Admission,
    editor: Option<&AgentId>,
) -> Result<AtlasHookOutput> {
    let Some(end) = input
        .deadline
        .filter(|end| *end > std::time::Instant::now())
    else {
        return Ok(AtlasHookOutput::default());
    };
    // An uncertain index/authority/IO/deadline is no augmentation, never a block.
    // Public Atlas operations retain these errors; this private hint is optional.
    let hint = || augment_v5(owner, ticket, input, read, admission, editor, end);
    let text = contained(HINT, hint, |_| ()).ok().flatten();
    Ok(AtlasHookOutput {
        stdout: text
            .filter(|_| std::time::Instant::now() < end)
            .unwrap_or_default(),
    })
}

/// Context for the target from the index; never starts a build. The one source
/// read is a symbol's defining file, through custody and only while it is the
/// indexed revision, to name its same-file callers. Store reads are
/// interrupted at `end`, that file's scan stops there too, and a cold build is
/// never scanned.
fn augment_v5<R: Snapshot>(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    input: &AtlasAugment,
    read: &mut R,
    admission: &Admission,
    editor: Option<&AgentId>,
    end: std::time::Instant,
) -> Result<Option<String>> {
    let Scope::Project(project) = &admission.scope else {
        return Ok(None);
    };
    // The caller's own worktree, so its edits there are matched and noted.
    let root = match &input.root {
        Some(root) => Some(root.clone()),
        None => own_root(owner, read, project, editor)?,
    };
    let root = root.as_ref();
    request_project(owner, read, project, root)?;
    if let (AtlasHookTarget::Edit(path), Some(editor)) = (&input.target, editor) {
        let engine = owner.engine(project, root)?;
        if let Some(path) = relative(&engine, &path.to_local()?) {
            // An unreadable name leaves the agent's ID to speak for it.
            let name = crate::records::author_name(read, editor).unwrap_or(None);
            engine.contained(HINT, || engine.expect_edit(&path, editor, name))?;
        }
    }
    let summary = owner.summary(project, root)?;
    if !readable(&summary) || matches!(summary.state, IndexState::ColdIndexing { .. }) {
        return Ok(None);
    }
    // A mention count from a feed that lags core would be a guess.
    let counted = owner.records.is_root_current(project, &summary, ticket)?;
    let engine = owner.engine(project, root)?;
    let hook = HookRead::new(principal(admission)?, end).for_editor(editor.cloned());
    engine.contained(HINT, || match &input.target {
        AtlasHookTarget::Symbol(name) => symbol(&engine, name.as_str(), counted, &hook),
        AtlasHookTarget::File(path) => outline(&engine, &path.to_local()?, counted, &hook),
        AtlasHookTarget::Edit(path) => {
            let Some(relative) = relative(&engine, &path.to_local()?) else {
                return Ok(None);
            };
            let now = edit::now_ms();
            let recent = now.map(|now| now.saturating_sub(edit::RECENT_MS));
            let Some(found) = engine.hook_edit(&relative, recent, &hook)? else {
                return Ok(None);
            };
            Ok(edit::heads_up(&found, counted, now).and_then(|t| encode(&t)))
        }
    })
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
/// Append one line unless it repeats a line already given or overflows.
fn add(text: &mut String, line: String) {
    if text.lines().any(|given| given == line) {
        return;
    }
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
    for caller in &found.local_callers {
        add(&mut text, format!("same-file caller {}", shown(caller)));
    }
    if !found.local_complete && !found.local_callers.is_empty() {
        add(&mut text, "same-file callers: more not listed".into());
    }
    for caller in found.callers {
        add(&mut text, format!("caller {}", shown(&caller)));
    }
    Ok(encode(&text))
}
/// The root-relative, `/`-separated spelling of a path inside the root.
fn is_directory_spelling(path: &std::path::Path) -> bool {
    path.to_str().is_none_or(|raw| {
        matches!(
            raw.rsplit(['/', std::path::MAIN_SEPARATOR]).next(),
            Some("" | "." | "..")
        )
    })
}
fn relative(engine: &Root, path: &std::path::Path) -> Option<String> {
    if is_directory_spelling(path) {
        return None;
    }
    let relative = path.strip_prefix(&engine.spec().source).ok()?;
    // Rejoined from its components, `a/./b` and `a//b` are the indexed `a/b`.
    let parts: Option<Vec<&str>> = relative.iter().map(std::ffi::OsStr::to_str).collect();
    Some(parts?.join("/"))
}
fn outline(
    engine: &Root,
    path: &std::path::Path,
    counted: bool,
    hook: &HookRead,
) -> Result<Option<String>> {
    let Some(relative) = relative(engine, path) else {
        return Ok(None);
    };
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

/// Classify only simple search tools, explicit single-file reads and
/// single-file edits. Shell text is never executed here, and ambiguous shell
/// syntax is intentionally ignored: a search names its pattern among ordinary
/// options, quotes and paths.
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
    let payload_cwd = || {
        let cwd = std::path::PathBuf::from(payload.get("cwd")?.as_str()?);
        (cwd.is_absolute()
            && !cwd
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)))
        .then_some(cwd)
    };
    let resolve_in = |base: Option<&std::path::Path>, value: &std::path::Path| {
        let value = if value.is_absolute() {
            value.to_path_buf()
        } else {
            let base = match base {
                Some(dir) => dir.to_path_buf(),
                None => payload_cwd()?,
            };
            base.join(value)
        };
        if value
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        se_types::NativePath::from_local(value).ok()
    };
    let local = |value: &std::path::Path| resolve_in(None, value);
    let named = || {
        let path = std::path::Path::new(
            input
                .get("file_path")
                .or_else(|| input.get("path"))?
                .as_str()?,
        );
        (!is_directory_spelling(path)).then(|| local(path))?
    };
    match name {
        "Grep" if input.get("-i").and_then(serde_json::Value::as_bool) != Some(true) => {
            let pattern = input.get("pattern")?.as_str()?;
            symbol(&identifier(pattern, shell::Syntax::Extended)?)
        }
        "Read" | "read_file" | "mcp__filesystem__read_file" => named().map(AtlasHookTarget::File),
        "Edit"
        | "MultiEdit"
        | "Write"
        | "edit_file"
        | "write_file"
        | "mcp__filesystem__edit_file"
        | "mcp__filesystem__write_file" => named().map(AtlasHookTarget::Edit),
        "Bash" | "exec_command" => {
            let tool_dir = shell_workdir(input, &resolve_in)?;
            let command = input
                .get("command")
                .or_else(|| input.get("cmd"))?
                .as_str()?;
            match shell::command(command)? {
                shell::Command::Search { pattern, syntax } => {
                    if let Some(dir) = tool_dir.as_deref() {
                        let cwd = payload_cwd()?;
                        if dir.strip_prefix(&cwd).is_err() {
                            return None;
                        }
                    }
                    symbol(&identifier(&pattern, syntax)?)
                }
                shell::Command::Read(path) => (!is_directory_spelling(&path))
                    .then(|| resolve_in(tool_dir.as_deref(), &path))
                    .flatten()
                    .map(AtlasHookTarget::File),
            }
        }
        _ => None,
    }
}

/// The identifier a search pattern looks for: the pattern itself, or the first
/// of its alternatives that is a plain identifier or declares one (`fn name`),
/// with `^`, `$`, `\b` anchors and one group around the whole pattern trimmed.
/// A group around part of it makes each alternative only a piece of what is
/// searched for, so any other parenthesis refuses.
fn identifier(pattern: &str, syntax: shell::Syntax) -> Option<String> {
    let (bar, open, close) = match syntax {
        shell::Syntax::Extended => ("|", "(", ")"),
        shell::Syntax::Basic => ("\\|", "\\(", "\\)"),
        shell::Syntax::Fixed => return Some(declared(pattern).unwrap_or(pattern).to_owned()),
    };
    if !pattern.contains(bar) {
        return Some(named(pattern).unwrap_or(pattern).to_owned());
    }
    // An escaped bar is text here, as is a bar after an escaped backslash.
    let literal_bar = syntax == shell::Syntax::Extended && pattern.contains("\\|");
    if literal_bar || pattern.contains("\\\\") {
        return None;
    }
    let pattern = pattern
        .strip_prefix(open)
        .and_then(|inner| inner.strip_suffix(close))
        .unwrap_or(pattern);
    if pattern.contains(open) || pattern.contains(close) {
        return None;
    }
    pattern
        .split(bar)
        .find_map(|alternative| named(alternative).map(str::to_owned))
}

/// The identifier one alternative names, inside its anchors.
fn named(alternative: &str) -> Option<&str> {
    let mut text = alternative.trim_start_matches('^').trim_end_matches('$');
    text = text.strip_prefix("\\b").unwrap_or(text);
    text = text.strip_suffix("\\b").unwrap_or(text);
    plain(text).or_else(|| declared(text))
}

fn plain(text: &str) -> Option<&str> {
    let first = text.chars().next()?;
    ((first.is_ascii_alphabetic() || first == '_')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(text)
}

/// The name in a declaration's opening words: one declaring keyword after any
/// modifiers, then one plain identifier (`pub async fn name`, `class Name`).
fn declared(text: &str) -> Option<&str> {
    const MODIFIERS: &[&str] = &[
        "pub", "async", "unsafe", "const", "export", "default", "abstract",
    ];
    const DECLARES: &[&str] = &[
        "fn",
        "def",
        "func",
        "function",
        "class",
        "struct",
        "enum",
        "trait",
        "type",
        "interface",
        "const",
        "static",
    ];
    let (head, name) = text.rsplit_once(' ')?;
    let (modifiers, keyword) = head.rsplit_once(' ').unwrap_or(("", head));
    let opens = DECLARES.contains(&keyword)
        && (modifiers.is_empty() || modifiers.split(' ').all(|word| MODIFIERS.contains(&word)));
    if DECLARES.contains(&name) || MODIFIERS.contains(&name) {
        return None;
    }
    plain(name).filter(|_| opens)
}

fn shell_workdir(
    input: &serde_json::Value,
    resolve_in: &impl Fn(Option<&std::path::Path>, &std::path::Path) -> Option<se_types::NativePath>,
) -> Option<Option<std::path::PathBuf>> {
    let parse = |key: &str| -> Option<Option<std::path::PathBuf>> {
        match input.get(key) {
            None | Some(serde_json::Value::Null) => Some(None),
            Some(value) => {
                let raw = value.as_str()?;
                if raw.is_empty() || raw.starts_with('~') {
                    return None;
                }
                let local = resolve_in(None, std::path::Path::new(raw))?
                    .to_local()
                    .ok()?;
                Some(Some(local))
            }
        }
    };
    match (parse("workdir")?, parse("cwd")?) {
        (Some(a), Some(b)) if a != b => None,
        (Some(dir), _) | (None, Some(dir)) => Some(Some(dir)),
        (None, None) => Some(None),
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
        serde_json::json!({"PreToolUse":[{"matcher":se_core::ops::atlas_hook::HOOK_MATCHER,"hooks":[{"type":"command","command":command,"timeout":1}]}]}),
    )
}

mod edit;
mod shell;
#[cfg(test)]
mod tests;
