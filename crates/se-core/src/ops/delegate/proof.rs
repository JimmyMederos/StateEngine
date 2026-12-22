//! What the host itself saw of a finished temporary agent: the state of its
//! worktree and the activity in its captured session. Agents choose file,
//! branch and tool names, so every one is sanitized and bounded here.
use super::CaptureOutcome;
use crate::{
    commit::Cx,
    ops::{
        AgentCommand,
        transcript::{self, tool},
    },
    store_error::store_error,
};
use schemars::JsonSchema;
use se_store::{
    EventBody, EventKind, HistoryDirection, HistoryQuery, ReadBudget, Role, Snapshot, StoredEvent,
    TranscriptFilter,
};
use se_types::{Page, PageRequest, Result, SessionId, terminal};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
    time::Duration,
};

const MAX_LABEL_BYTES: usize = 200;
const MAX_REASON_BYTES: usize = 400;
const MAX_TOOL_NAMES: usize = 6;
const TOOL_RECORDS: NonZeroU32 = NonZeroU32::MIN.saturating_add(255);
const TOOL_BYTES: NonZeroU32 = NonZeroU32::MIN.saturating_add(256 * 1024 - 1);

/// How the host left a temporary agent's worktree once the agent was done.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DelegateWorktreeReport {
    pub path: String,
    pub branch: String,
    /// Commit the branch started at.
    pub base_sha: String,
    #[serde(flatten)]
    pub outcome: WorktreeOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WorktreeOutcome {
    /// Nothing had changed, so the folder and its branch were removed.
    Cleaned {
        /// Part of that cleanup that did not finish.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// It was already gone, so nothing in it was inspected.
    Gone {
        /// Part of the cleanup that did not finish.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// The folder and its branch are still there, for these reasons.
    Retained {
        reasons: Vec<String>,
        changes: WorktreeChanges,
    },
    /// The state could not be read. This says nothing about what is in it.
    Unreadable { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WorktreeChanges {
    pub head_sha: String,
    pub commits_ahead: usize,
    pub staged: usize,
    pub unstaged: usize,
    pub untracked: usize,
    pub ignored: usize,
    /// The first changed files against the base commit, committed or not.
    pub files: Vec<WorktreeFile>,
    pub more_files: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WorktreeFile {
    pub path: String,
    pub change: String,
    /// Absent when lines were not counted, as for a binary or large file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<usize>,
}

impl DelegateWorktreeReport {
    /// Whether nothing of it is left for anyone to deal with.
    pub fn is_removed(&self) -> bool {
        match self.outcome {
            WorktreeOutcome::Cleaned { .. } | WorktreeOutcome::Gone { .. } => true,
            WorktreeOutcome::Retained { .. } | WorktreeOutcome::Unreadable { .. } => false,
        }
    }

    /// Terminal-safe lines for the completion notice and `delegate cancel`.
    pub fn text(&self) -> String {
        match &self.outcome {
            WorktreeOutcome::Cleaned { note } => {
                format!("Worktree: cleaned (no changes){}", noted(note.as_deref()))
            }
            WorktreeOutcome::Gone { note } => format!(
                "Worktree: already removed (nothing was left to inspect){}",
                noted(note.as_deref())
            ),
            WorktreeOutcome::Retained { reasons, changes } => self.retained_text(reasons, changes),
            WorktreeOutcome::Unreadable { reason } => format!(
                "Worktree: unreadable ({})\n{}\nCheck that folder yourself before you remove it: {}",
                clip(reason, MAX_REASON_BYTES),
                self.place(),
                self.command("se worktree remove")
            ),
        }
    }

    fn retained_text(&self, reasons: &[String], changes: &WorktreeChanges) -> String {
        let mut text = format!(
            "Worktree: retained ({})\n{}\nCommits: base {} -> HEAD {} ({} ahead)\nWorking tree: {} staged, {} unstaged, {} untracked",
            clip(&reasons.join("; "), MAX_REASON_BYTES),
            self.place(),
            short(&self.base_sha),
            short(&changes.head_sha),
            changes.commits_ahead,
            changes.staged,
            changes.unstaged,
            changes.untracked
        );
        if changes.ignored > 0 {
            text.push_str(&format!(", {} ignored", changes.ignored));
        }
        if !changes.files.is_empty() {
            text.push_str("\nChanged files against the base commit:");
        }
        for file in &changes.files {
            text.push_str(&format!(
                "\n  {} {}",
                clip(&file.change, MAX_LABEL_BYTES),
                clip(&file.path, MAX_LABEL_BYTES)
            ));
            if let (Some(added), Some(removed)) = (file.added, file.removed) {
                text.push_str(&format!(" (+{added} -{removed})"));
            }
        }
        if changes.more_files > 0 {
            text.push_str(&format!("\n  and {} more", changes.more_files));
        }
        let discard = changes.staged + changes.unstaged + changes.untracked + changes.ignored > 0;
        let review = self.command("git -C");
        text.push_str(&format!(
            "\nReview: {review} status; {review} diff {}\nRemove when done: {}{}",
            short(&self.base_sha),
            self.command("se worktree remove"),
            if discard {
                " (add --force to discard uncommitted files; the branch stays)"
            } else {
                " (the branch stays)"
            }
        ));
        text
    }

    fn place(&self) -> String {
        format!(
            "Path: {}\nBranch: {}",
            terminal::line(&self.path),
            clip(&self.branch, MAX_LABEL_BYTES)
        )
    }

    /// A command on the worktree path, unless its spelling needed escaping and
    /// a pasted copy would name another path.
    fn command(&self, prefix: &str) -> String {
        match AgentCommand::quoted_word(&self.path) {
            Some(word) if terminal::line(&self.path) == self.path => format!("{prefix} {word}"),
            Some(_) | None => format!("{prefix} <path above>"),
        }
    }
}

fn noted(note: Option<&str>) -> String {
    note.map_or_else(String::new, |note| {
        format!("\nCleanup note: {}", clip(note, MAX_REASON_BYTES))
    })
}

fn short(sha: &str) -> String {
    terminal::preview_line(sha, 12, "")
}

fn clip(value: &str, max_bytes: usize) -> String {
    terminal::preview_line(value, max_bytes, "...")
}

/// What the captured session shows the agent did, or why nothing is known.
/// `turns` is the newest page of its conversation.
pub(super) fn activity<R: Snapshot>(
    capture: CaptureOutcome,
    session: &SessionId,
    turns: Option<&Page<StoredEvent>>,
    cx: &mut Cx<'_, R>,
) -> String {
    let turns = match (capture, turns) {
        (CaptureOutcome::Verified, Some(turns)) => turns,
        (CaptureOutcome::Verified | CaptureOutcome::Incomplete, _) => {
            return "Session activity: unobserved (capture is incomplete)".into();
        }
        (CaptureOutcome::Disabled, _) => {
            return "Session activity: unobserved (capture is disabled)".into();
        }
    };
    let mut roles = BTreeMap::new();
    for event in turns.items() {
        if let EventBody::SessionTurn { role, .. } = &event.body {
            *roles.entry(role_order(*role)).or_insert(0_usize) += 1;
        }
    }
    let total: usize = roles.values().sum();
    let split = join(
        roles
            .iter()
            .map(|((_, role), count)| format!("{count} {role}")),
    );
    let tools = tools(session, cx).unwrap_or_else(|error| {
        format!("tool calls unreadable ({})", clip(&error.to_string(), 200))
    });
    format!(
        "Session activity: {}{total} captured {}{split}; {tools}",
        if turns.next().is_some() {
            "at least "
        } else {
            ""
        },
        if total == 1 { "turn" } else { "turns" },
    )
}

fn role_order(role: Role) -> (u8, &'static str) {
    let order = match role {
        Role::User => 0,
        Role::Assistant => 1,
        Role::Tool => 2,
        Role::System => 3,
    };
    (order, role.as_str())
}

/// Tool calls by name. One native call is counted once, however many records
/// describe it; a record without a native identity supports no count.
fn tools<R: Snapshot>(session: &SessionId, cx: &mut Cx<'_, R>) -> Result<String> {
    let page = cx
        .read
        .history(
            HistoryQuery {
                agent: None,
                kinds: vec![EventKind::SessionTurn],
                families: Vec::new(),
                session: Some(session.clone()),
                transcript: TranscriptFilter::Metadata,
                since: None,
                direction: HistoryDirection::NewestFirst,
            },
            ReadBudget {
                page: PageRequest {
                    after: None,
                    limit: TOOL_RECORDS,
                    max_bytes: TOOL_BYTES,
                },
                deadline: Duration::from_secs(2),
            },
        )
        .map_err(|error| store_error(&error))?;
    let more = page.next().is_some();
    let mut calls: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut anonymous = false;
    for event in page.into_items() {
        let Some(seen) = transcript::event(event)?.record.captured_tool else {
            continue;
        };
        if matches!(seen.native, tool::NativeIdentity::Unknown(_)) {
            anonymous = true;
            continue;
        }
        let identity = format!("{:?}", seen.native);
        let name = match seen.tool {
            tool::ToolName::Known(name) => Some(name),
            tool::ToolName::Unknown(_) => None,
        };
        let known = calls.entry(identity).or_default();
        *known = known.take().or(name);
    }
    let least = if more || anonymous { "at least " } else { "" };
    if calls.is_empty() {
        return Ok(if more || anonymous {
            "tool calls were captured without a usable identity".into()
        } else {
            "no tool calls captured".into()
        });
    }
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    for name in calls.values() {
        *names
            .entry(
                name.as_deref()
                    .map_or_else(|| "unnamed".into(), |name| clip(name, 40)),
            )
            .or_default() += 1;
    }
    // Most used first, then by name, so the same records always read the same.
    let ranked: BTreeSet<_> = names
        .iter()
        .map(|(name, count)| (std::cmp::Reverse(*count), name))
        .collect();
    let hidden = ranked.len().saturating_sub(MAX_TOOL_NAMES);
    let listed = ranked
        .iter()
        .take(MAX_TOOL_NAMES)
        .map(|(count, name)| format!("{name} {}", count.0))
        .chain((hidden > 0).then(|| format!("{hidden} other tools")));
    Ok(format!(
        "{least}{} tool {}{}",
        calls.len(),
        if calls.len() == 1 { "call" } else { "calls" },
        join(listed)
    ))
}

fn join(parts: impl Iterator<Item = String>) -> String {
    let joined = parts.collect::<Vec<_>>().join(", ");
    if joined.is_empty() {
        joined
    } else {
        format!(" ({joined})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retained(path: &str, file: &str) -> DelegateWorktreeReport {
        DelegateWorktreeReport {
            path: path.into(),
            branch: "se/delegate/tmp-helper-0a1b2c3d".into(),
            base_sha: "a".repeat(40),
            outcome: WorktreeOutcome::Retained {
                reasons: vec!["it has uncommitted changes".into()],
                changes: WorktreeChanges {
                    head_sha: "a".repeat(40),
                    commits_ahead: 0,
                    staged: 0,
                    unstaged: 1,
                    untracked: 0,
                    ignored: 0,
                    files: vec![WorktreeFile {
                        path: file.into(),
                        change: "modified".into(),
                        added: Some(3),
                        removed: Some(1),
                    }],
                    more_files: 4,
                },
            },
        }
    }

    #[test]
    fn retained_text_names_place_proof_and_next_step() {
        let text = retained("/home/x/worktrees/p/a", "src/lib.rs").text();
        for part in [
            "Worktree: retained (it has uncommitted changes)",
            "Path: /home/x/worktrees/p/a",
            "Branch: se/delegate/tmp-helper-0a1b2c3d",
            "Commits: base aaaaaaaaaaaa -> HEAD aaaaaaaaaaaa (0 ahead)",
            "modified src/lib.rs (+3 -1)",
            "and 4 more",
            "se worktree remove '/home/x/worktrees/p/a' (add --force",
        ] {
            assert!(text.contains(part), "missing {part:?} in {text}");
        }
    }

    #[test]
    fn agent_chosen_names_cannot_control_the_terminal_or_grow_the_notice() {
        let hostile = format!("a\u{1b}[2J\u{202e}\nWorktree: cleaned{}", "x".repeat(9_000));
        let text = retained("/home/\u{1b}]0;x\u{7}/a", &hostile).text();
        assert!(!text.contains(['\u{1b}', '\u{202e}', '\u{7}']), "{text}");
        assert!(!text.lines().any(|line| line == "Worktree: cleaned"));
        assert!(text.contains("se worktree remove <path above>"), "{text}");
        assert!(text.len() < 2_000, "{}", text.len());
    }
}
