//! Ask in compact text: how each question was read, then its answer. Several
//! answers share the byte budget: a short one leaves its room to a long one,
//! and one that is cut says so.
use se_atlas::{
    errors::AtlasResult,
    render::{self, Surface, escape},
};
use se_core::ops::{
    AskAnswer, AskReply, AtlasAskOutput, FileList, INSPECT_MIN_BYTES, LiveScan, Missing, ReadAs,
};
use se_types::{SeError, code::*, terminal};

/// The longest question repeated in a heading.
const QUESTION_BYTES: usize = 160;
/// Said under lines read while the index was still being built.
const LIVE: &str = "[the index is still being built: these lines are from a live scan; ask again shortly for definitions, callers and tests]\n";
/// The same under a definition found in the part already indexed.
const BUILDING: &str =
    "[the index is still being built: callers and tests may be missing; ask again shortly]\n";

pub(super) fn text(
    output: &AtlasAskOutput,
    max_bytes: usize,
    explain: bool,
    surface: Surface,
) -> AtlasResult<String> {
    let several = output.answers.len() > 1;
    let mut headings = Vec::new();
    let mut bodies = Vec::new();
    for answer in &output.answers {
        let heading = heading(answer, several);
        // The host fitted each reply to less than this, so it renders whole;
        // what several take together is cut afterwards.
        let room = max_bytes
            .saturating_sub(heading.len())
            .max(INSPECT_MIN_BYTES as usize);
        headings.push(heading);
        // Its heading says all there is.
        bodies.push(if answer.read_as == ReadAs::DefinesName {
            String::new()
        } else {
            body(&answer.reply, room, explain, surface)?
        });
    }
    if several {
        share_footer(&mut bodies);
    }
    let taken: usize = headings.iter().map(String::len).sum();
    let room = fair(&bodies, max_bytes.saturating_sub(taken));
    let mut text = String::new();
    for (heading, body) in headings.iter().zip(&bodies) {
        text.push_str(heading);
        text.push_str(&cut(body, room, several));
    }
    Ok(text)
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
        AskReply::Find(found) if !found.answer.index.negative_complete() => {
            "in what is indexed so far"
        }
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
) -> AtlasResult<String> {
    Ok(match reply {
        AskReply::Inspect(found) => {
            let mut text = crate::inspect(found, max_bytes, surface)?;
            if found.index().is_some_and(building) {
                text.push_str(BUILDING);
            }
            text
        }
        AskReply::Find(found) => {
            let mut text = render::search(&found.answer, max_bytes, explain, surface)?;
            if building(&found.answer.index) {
                text.push_str(LIVE);
            }
            text
        }
        AskReply::Files(found) => files(found),
        AskReply::Scan(found) => scan(found),
        AskReply::Trace(found) => render::trace(&found.answer, max_bytes, surface)
            .or_else(|error| refused(&error.body))?,
        AskReply::Refused(error) => refused(error)?,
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

fn scan(found: &LiveScan) -> String {
    let mut text = String::new();
    let mut file = "";
    for line in &found.lines {
        if line.path.as_str() != file {
            file = line.path.as_str();
            text.push_str(&escape(file));
            text.push('\n');
        }
        if line.line > 0 {
            text.push_str(&format!(
                "  L{} {}\n",
                line.line,
                terminal::preview_line(line.text.trim(), QUESTION_BYTES, " …")
            ));
        }
    }
    match (found.lines.is_empty(), found.complete) {
        (true, true) => text.push_str("no matches\n"),
        (true, false) => text.push_str("no matches yet (the scan stopped early)\n"),
        (false, false) => text.push_str("[partial: more lines may match]\n"),
        (false, true) => {}
    }
    text.push_str(LIVE);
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
fn cut(body: &str, room: usize, several: bool) -> String {
    if body.len() <= room {
        return body.to_owned();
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
    kept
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
        let kept = cut(&body, 200, true);
        assert!(kept.len() <= 200, "{kept}");
        assert!(kept.contains("let a = 1;\n```\n[cut: "), "{kept}");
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
}
