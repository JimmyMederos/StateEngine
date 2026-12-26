//! Ask in compact text: how each question was read, then its answer. Several
//! answers share the byte budget: a short one leaves its room to a long one,
//! and one that is cut says so.
use se_atlas::{
    errors::AtlasResult,
    render::{self, Surface, escape},
};
use se_core::ops::{
    AskAnswer, AskReply, AtlasAskOutput, FileList, INSPECT_MIN_BYTES, Missing, ReadAs,
};
use se_types::{SeError, code::*, terminal};

/// The longest question repeated in a heading.
const QUESTION_BYTES: usize = 160;
/// Said under lines read while the index was still being built.
const LIVE: &str = "[the index is still being built: these lines are from a live scan; ask again shortly for definitions, callers and tests]\n";
/// The same under a definition found in the part already indexed.
const BUILDING: &str =
    "[the index is still being built: callers and tests may be missing; ask again shortly]\n";

pub(super) fn text_checked(
    output: &AtlasAskOutput,
    max_bytes: usize,
    explain: bool,
    surface: Surface,
) -> AtlasResult<(String, bool)> {
    let several = output.answers.len() > 1;
    let mut headings = Vec::new();
    let mut bodies = Vec::new();
    let mut truncated = false;
    for answer in &output.answers {
        let heading = heading(answer, several);
        // The host fitted each reply to less than this, so it renders whole;
        // what several take together is cut afterwards.
        let room = max_bytes
            .saturating_sub(heading.len())
            .max(INSPECT_MIN_BYTES as usize);
        headings.push(heading);
        // Its heading says all there is.
        let (piece, body_cut) = if answer.read_as == ReadAs::DefinesName {
            (String::new(), false)
        } else {
            body(&answer.reply, room, explain, surface)?
        };
        truncated |= body_cut;
        bodies.push(piece);
    }
    if several {
        share_footer(&mut bodies);
    }
    let taken: usize = headings.iter().map(String::len).sum();
    let room = fair(&bodies, max_bytes.saturating_sub(taken));
    let mut text = String::new();
    for (heading, body) in headings.iter().zip(&bodies) {
        text.push_str(heading);
        let (piece, was_cut) = cut_checked(body, room, several);
        truncated |= was_cut;
        text.push_str(&piece);
    }
    Ok((text, truncated))
}

/// How the question was read, naming it when there are several.
fn heading(answer: &AskAnswer, several: bool) -> String {
    if let Some(missing) = &answer.missing {
        let missed = missed(answer, missing);
        return if several {
            format!("## {missed}\n")
        } else {
            format!("[{missed}]\n")
        };
    }
    let read_as = match answer.read_as {
        ReadAs::File => "file",
        ReadAs::Line => "the code at this line",
        ReadAs::Name => "name",
        ReadAs::Text => "exact text",
        ReadAs::Regex => "regex",
        ReadAs::Description => "description; best matches first",
        ReadAs::Files => "several files end in this path",
        ReadAs::Folder => "folder; these files are in it",
        ReadAs::Elsewhere => "name; that file does not define it, this is where it is defined",
        ReadAs::DefinesName => {
            "file; the name asked with it was looked up here, ask the file alone for the rest of it"
        }
        ReadAs::UnknownName | ReadAs::UnknownPath => "not in the index; searched for it instead",
        ReadAs::UnknownScope => "not in that scope; searched for its last part instead",
        ReadAs::Callers => "who calls it",
        ReadAs::Calls => "what it calls",
        ReadAs::CallPath => "how one reaches the other",
        ReadAs::MissingText => "no line found as written; searched for its words instead",
    };
    if !several {
        return format!("[read as: {read_as}]\n");
    }
    let question = terminal::preview_line(answer.question.as_str(), QUESTION_BYTES, "…");
    format!("## {question} [{read_as}]\n")
}

/// What the index does not have, the nearest names it does have, and what the
/// answer shows instead.
fn missed(answer: &AskAnswer, missing: &Missing) -> String {
    let name = terminal::preview_line(&missing.name, QUESTION_BYTES, "…");
    let here = match &answer.reply {
        AskReply::Find(found) if !found.answer.index.negative_complete() => "in what is indexed",
        _ => "here",
    };
    let what = match (answer.read_as, &missing.file) {
        (ReadAs::UnknownPath, _) => format!("no file `{name}` {here}"),
        (_, Some(file)) => format!("no definition of `{name}` in {}", escape(file)),
        (_, None) => format!("no definition of `{name}` {here}"),
    };
    let close = match missing.close.as_slice() {
        [] => String::new(),
        close => format!("; close names: {}", escape(&close.join(", "))),
    };
    let then = match &answer.reply {
        AskReply::Find(found) if found.nothing() => "no file or text has it either",
        _ if answer.read_as == ReadAs::UnknownScope => "searched the files for its last part",
        _ => "searched the files for it",
    };
    format!("{what}{close}; {then}")
}

fn body(
    reply: &AskReply,
    max_bytes: usize,
    explain: bool,
    surface: Surface,
) -> AtlasResult<(String, bool)> {
    Ok(match reply {
        AskReply::Inspect(found) => {
            let mut text = crate::inspect(found, max_bytes, surface)?;
            if found.index().is_some_and(building) {
                text.push_str(BUILDING);
            }
            (text, false)
        }
        AskReply::Find(found) => {
            let mut text = render::search(&found.answer, max_bytes, explain, surface)?;
            if building(&found.answer.index) {
                text.push_str(LIVE);
            }
            (text, false)
        }
        AskReply::Files(found) => (files(found), false),
        AskReply::Trace(found) => match render::trace_checked(&found.answer, max_bytes, surface) {
            Ok(rendered) => rendered,
            Err(error) => (refused(&error.body)?, true),
        },
        AskReply::Refused(error) => (refused(error)?, false),
    })
}

fn building(index: &IndexSummary) -> bool {
    matches!(
        index.state,
        IndexState::Opening | IndexState::ColdIndexing { .. }
    )
}

/// The refusal and its remedy, as any other answer would give them.
fn refused(error: &se_types::ErrorBody) -> AtlasResult<String> {
    let error = SeError {
        body: error.clone(),
        cause: None,
    };
    let remedy = error.body.remedy(&se_types::RenderCx::default())?;
    Ok(format!(
        "no answer: {}\n  fix: {}\n",
        escape(&error.to_string()),
        escape(&remedy.text)
    ))
}

fn files(found: &FileList) -> String {
    let mut text = String::new();
    for path in &found.paths {
        text.push_str(&escape(path.as_str()));
        text.push('\n');
    }
    if !found.complete {
        text.push_str("[more files: ask with more of the path]\n");
    }
    text
}

/// The index line most answers end with is printed once, under the last.
fn share_footer(bodies: &mut [String]) {
    let footer = |body: &str| {
        let line = body.trim_end().rsplit('\n').next()?;
        line.starts_with("index: ").then(|| line.to_owned())
    };
    let Some((last, others)) = bodies.split_last_mut() else {
        return;
    };
    let Some(shared) = footer(last) else {
        return;
    };
    for body in others {
        if footer(body).as_ref() == Some(&shared) {
            body.truncate(body.trim_end().len() - shared.len());
        }
    }
}

/// The most bytes one body may keep so that all of them fit `room`, with
/// what short bodies leave over going to the long ones.
fn fair(bodies: &[String], room: usize) -> usize {
    let mut lengths: Vec<usize> = bodies.iter().map(String::len).collect();
    lengths.sort_unstable();
    let mut left = room;
    for (index, length) in lengths.iter().enumerate() {
        let share = left / (lengths.len() - index);
        if *length > share {
            return share;
        }
        left -= length;
    }
    room
}

/// The whole lines of `body` that fit `room`, saying so when some are left out.
#[cfg(test)]
fn cut(body: &str, room: usize, several: bool) -> String {
    cut_checked(body, room, several).0
}

fn cut_checked(body: &str, room: usize, several: bool) -> (String, bool) {
    if body.len() <= room {
        return (body.to_owned(), false);
    }
    let note = if several {
        "[cut: the questions share one byte budget; ask this one alone for the rest]\n"
    } else {
        "[cut to the byte budget; raise it for the rest]\n"
    };
    const FENCE: &str = "```\n";
    let end = body.floor_char_boundary(room.saturating_sub(note.len() + FENCE.len()));
    let end = body[..end].rfind('\n').map_or(0, |at| at + 1);
    let mut kept = body[..end].to_owned();
    if kept.lines().filter(|line| line.starts_with("```")).count() % 2 == 1 {
        kept.push_str(FENCE);
    }
    if kept.len() + note.len() <= room {
        kept.push_str(note);
    }
    (kept, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_answer_leaves_its_room_to_a_long_one() {
        let bodies = ["a".repeat(100), "b".repeat(5_000), "c".repeat(900)];
        assert_eq!(fair(&bodies, 6_000), 6_000);
        assert_eq!(fair(&bodies, 3_000), 2_000);
        assert_eq!(fair(&bodies, 300), 100);
    }

    #[test]
    fn a_cut_answer_keeps_whole_lines_closes_its_fence_and_says_so() {
        let body = format!(
            "# definition\n```\n{}```\nrest\n",
            "let a = 1;\n".repeat(40)
        );
        let (kept, truncated) = cut_checked(&body, 200, true);
        assert!(truncated);
        assert!(kept.len() <= 200, "{kept}");
        assert!(kept.contains("let a = 1;\n```\n[cut: "), "{kept}");
        assert_eq!(cut_checked("short\n", 200, true), ("short\n".into(), false));
        assert_eq!(cut("short\n", 200, true), "short\n");
    }

    #[test]
    fn the_shared_index_line_is_printed_once() {
        let mut bodies = [
            "one\nindex: current\n".to_owned(),
            "two\nindex: updating\n".to_owned(),
            "three\nindex: current\n".to_owned(),
        ];
        share_footer(&mut bodies);
        assert_eq!(
            bodies,
            ["one\n", "two\nindex: updating\n", "three\nindex: current\n"]
        );
    }

    #[test]
    fn compact_trace_truncation_reports_truncated_for_trace_and_ask() -> se_types::Result<()> {
        let project = se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let root = RootId::from_parts(1_700_000_000_000, [2; 10])?;
        let mut places = vec![TracePlace {
            path: RelativePath::new("src/root.rs")?,
            name: "root_fn".into(),
            kind: Some(SymbolKind::Function),
            lines: (1, 10),
            role: None,
            level: 0,
            unfollowed: false,
        }];
        let mut calls = Vec::new();
        for idx in 1..=20u32 {
            places.push(TracePlace {
                path: RelativePath::new(format!("src/caller_{idx}.rs"))?,
                name: format!("caller_function_with_long_name_{idx}"),
                kind: Some(SymbolKind::Function),
                lines: (idx, idx + 5),
                role: None,
                level: 1,
                unfollowed: false,
            });
            calls.push(TraceCall {
                from: idx,
                to: 0,
                line: idx + 1,
                text: format!("root_fn(argument_one_{idx}, argument_two_{idx});"),
                link: TraceLink::Calls,
                certain: true,
                choices: 1,
                more: 0,
            });
        }
        let answer = Answer {
            index: IndexSummary {
                project,
                root,
                epoch: None,
                generation: None,
                state: IndexState::Current,
                coverage: Coverage::default(),
                memory: None,
                worktree: None,
            },
            epoch_retired: false,
            snapshot_advanced: false,
            data: se_types::Read::Present {
                value: Trace {
                    from: None,
                    to: Some(TraceEnd {
                        name: "root_fn".into(),
                        places: vec![0],
                        omitted: 0,
                        declarations: 1,
                    }),
                    places,
                    calls,
                    ways: None,
                    depth: 1,
                    omitted_calls: 0,
                    unclear_uses: 0,
                    outside_names: 0,
                    files_read: 21,
                    unparsed: None,
                    own_read: Some(true),
                    complete: true,
                },
            },
        };
        let trace_out: se_core::ops::AnyOutput = se_core::ops::AtlasTraceOutput {
            answer: answer.clone(),
        }
        .into();
        let (_, trace_cut) = crate::compact_checked(&trace_out, 512, false, Surface::Cli)?
            .ok_or_else(|| SeError::invalid("trace", "compact text"))?;
        assert!(trace_cut, "compact AtlasTrace truncation must report cut");

        let ask_out: se_core::ops::AnyOutput = AtlasAskOutput {
            answers: vec![AskAnswer {
                question: QueryText::new("who calls root_fn")?,
                read_as: ReadAs::Callers,
                missing: None,
                reply: AskReply::Trace(Box::new(se_core::ops::AtlasTraceOutput { answer })),
            }],
        }
        .into();
        let (_, ask_cut) = crate::compact_checked(&ask_out, 1_100, false, Surface::Cli)?
            .ok_or_else(|| SeError::invalid("ask", "compact text"))?;
        assert!(ask_cut, "compact AtlasAsk trace truncation must report cut");
        Ok(())
    }

    fn sample_trace_place(
        path: &str,
        name: String,
        line: u32,
        level: u32,
    ) -> se_types::Result<TracePlace> {
        Ok(TracePlace {
            path: RelativePath::new(path)?,
            name,
            kind: Some(SymbolKind::Function),
            lines: (line, line + 10),
            role: None,
            level,
            unfollowed: false,
        })
    }

    #[test]
    fn ask_trace_render_error_reports_truncated_for_require_complete() -> se_types::Result<()> {
        let project = se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let root = RootId::from_parts(1_700_000_000_000, [2; 10])?;
        let long_path = format!("src/{}very_long_module_name.rs", "deep_dir/".repeat(24));
        let mut places = Vec::new();
        let mut calls = Vec::new();
        for idx in 0..=40u32 {
            places.push(sample_trace_place(
                &long_path,
                format!("step_{idx}_{}", "a".repeat(160)),
                10 + idx * 10,
                idx,
            )?);
        }
        for idx in 0..40u32 {
            calls.push(TraceCall {
                from: idx,
                to: idx + 1,
                line: 12 + idx * 10,
                text: format!("step_{}({});", idx + 1, "x".repeat(120)),
                link: TraceLink::Calls,
                certain: true,
                choices: 1,
                more: 0,
            });
        }
        let answer = Answer {
            index: IndexSummary {
                project,
                root,
                epoch: None,
                generation: None,
                state: IndexState::Current,
                coverage: Coverage::default(),
                memory: None,
                worktree: None,
            },
            epoch_retired: false,
            snapshot_advanced: false,
            data: se_types::Read::Present {
                value: Trace {
                    from: Some(TraceEnd {
                        name: "step_0".into(),
                        places: vec![0],
                        omitted: 0,
                        declarations: 1,
                    }),
                    to: Some(TraceEnd {
                        name: "step_40".into(),
                        places: vec![40],
                        omitted: 0,
                        declarations: 1,
                    }),
                    places,
                    calls,
                    ways: Some(TraceWays::Found(vec![(0..40).collect()])),
                    depth: 40,
                    omitted_calls: 0,
                    unclear_uses: 0,
                    outside_names: 0,
                    files_read: 1,
                    unparsed: None,
                    own_read: Some(true),
                    complete: true,
                },
            },
        };
        let room = INSPECT_MIN_BYTES as usize;
        assert!(
            render::trace_checked(&answer, room, Surface::Cli).is_err(),
            "test fixture must trigger trace_checked Err path"
        );
        let ask_out: se_core::ops::AnyOutput = AtlasAskOutput {
            answers: vec![AskAnswer {
                question: QueryText::new("path from step_0 to step_40")?,
                read_as: ReadAs::CallPath,
                missing: None,
                reply: AskReply::Trace(Box::new(se_core::ops::AtlasTraceOutput { answer })),
            }],
        }
        .into();
        let (rendered, cut) = crate::compact_checked(&ask_out, room, false, Surface::Cli)?
            .ok_or_else(|| SeError::invalid("ask", "compact text"))?;
        assert!(
            rendered.contains("no answer:"),
            "expected refusal:\n{rendered}"
        );
        assert!(cut, "trace render error inside ask must report truncated");
        Ok(())
    }
}
