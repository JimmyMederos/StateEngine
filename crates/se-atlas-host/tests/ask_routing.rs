#![cfg(feature = "listener")]
//! One question, or several, answered by a live engine in the form each one
//! needs: a name or place is inspected, everything else is searched for, and
//! nothing a call cannot answer hides the rest.

mod support;

use se_atlas_host::atlas_queries::{Surface, compact, execute};
use se_core::ops::{
    AnyOutput, AskReply, AtlasAsk, AtlasAskOutput, AtlasOptions, AtlasRead, Questions, ReadAs,
    Validate as _,
};
use se_types::code::{AtlasCursor, AtlasFormat, AtlasPrincipal, InspectSection};
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const STORE: &str = "pub struct Store;\n\nimpl Store {\n    /// Open the database file.\n    pub fn open(path: &str) -> Store {\n        read_header(path);\n        Store\n    }\n}\n\npub fn read_header(path: &str) -> usize {\n    // connection refused while reading\n    path.len()\n}\n";
const USES: &str = "use crate::store::read_header;\n\npub fn first() -> usize {\n    read_header(\"a\")\n}\n\npub fn second() -> usize {\n    read_header(\"b\")\n}\n";

fn start(label: &str) -> Outcome<LiveRoot> {
    let live = LiveRoot::start(
        label,
        &[
            ("src/lib.rs", "pub mod store;\npub mod uses;\n"),
            ("src/store.rs", STORE),
            ("src/uses.rs", USES),
            ("tests/store.rs", "// retry the header check\n"),
            ("benches/deep/uses.rs", "pub fn bench() {}\n"),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    Ok(live)
}

fn input(questions: &[&str], format: AtlasFormat) -> Outcome<AtlasAsk> {
    let input = AtlasAsk {
        query: Questions::new(questions.iter().map(|q| (*q).to_owned()).collect())?,
        section: None,
        options: AtlasOptions {
            root: None,
            cursor: None,
            limit: None,
            byte_budget: 16384,
            format,
            explain: false,
            require_complete: false,
        },
    };
    input.validate()?;
    Ok(input)
}

fn run(live: &LiveRoot, input: AtlasAsk) -> Outcome<AnyOutput> {
    Ok(execute(
        live.root()?,
        &AtlasRead::Ask(input),
        &DenyAllRecords,
        &AtlasPrincipal::Guest,
    )?)
}

fn answers(live: &LiveRoot, input: AtlasAsk) -> Outcome<AtlasAskOutput> {
    match run(live, input)? {
        AnyOutput::AtlasAsk(output) => Ok(output.value),
        other => Err(format!("not an ask answer: {other:?}").into()),
    }
}

fn text(live: &LiveRoot, questions: &[&str]) -> Outcome<String> {
    let output = run(live, input(questions, AtlasFormat::Compact)?)?;
    compact(&output, 16384 - 256, false, Surface::Cli)?.ok_or_else(|| "no compact text".into())
}

#[test]
fn each_question_is_answered_in_the_form_it_reads_as() -> TestResult {
    let live = start("ask-forms")?;
    for (question, read_as, shows) in [
        (
            "read_header",
            ReadAs::Name,
            "L4 in first: read_header(\"a\")",
        ),
        (
            "read_header()",
            ReadAs::Name,
            "L8 in second: read_header(\"b\")",
        ),
        (
            "who calls read_header?",
            ReadAs::Callers,
            "read_header(\"a\")",
        ),
        (
            "callers of read_header",
            ReadAs::Callers,
            "read_header(\"b\")",
        ),
        ("what does first call", ReadAs::Calls, "read_header"),
        (
            "how does first reach read_header",
            ReadAs::CallPath,
            "read_header(\"a\")",
        ),
        (
            "first -> read_header",
            ReadAs::CallPath,
            "read_header(\"a\")",
        ),
        (
            "Store::open to read_header",
            ReadAs::CallPath,
            "read_header(path)",
        ),
        ("who calls first?", ReadAs::Name, "pub fn first()"),
        ("who calls Store?", ReadAs::Name, "pub struct Store;"),
        ("from first to second", ReadAs::Description, "src/uses.rs"),
        ("from header to file", ReadAs::Description, "src/store.rs"),
        ("Store::open", ReadAs::Name, "read_header(path);"),
        ("src/uses.rs", ReadAs::File, "second"),
        ("deep/uses.rs", ReadAs::File, "bench"),
        ("deep/uses.rs:1", ReadAs::Line, "bench"),
        ("uses.rs", ReadAs::Files, "benches/deep/uses.rs"),
        ("src/uses.rs:8", ReadAs::Line, "second"),
        ("\"connection refused\"", ReadAs::Text, "L12"),
        ("fn (first|second)", ReadAs::Regex, "L7"),
        ("open the database", ReadAs::Description, "src/store.rs"),
    ] {
        let found = answers(&live, input(&[question], AtlasFormat::Compact)?)?;
        let [answer] = found.answers.as_slice() else {
            return Err(format!("{question}: {} answers", found.answers.len()).into());
        };
        assert_eq!(answer.read_as, read_as, "{question}");
        let shown = text(&live, &[question])?;
        assert!(shown.contains(shows), "{question} lacks {shows}:\n{shown}");
    }
    Ok(())
}

/// A name with the file it is in is one question, not a name and a tour of
/// the file; a file that only uses the name is still described.
#[test]
fn a_name_and_the_file_that_declares_it_are_one_question() -> TestResult {
    let live = start("ask-placed")?;
    let read_as = |questions: &[&str]| -> Outcome<Vec<ReadAs>> {
        let found = answers(&live, input(questions, AtlasFormat::Compact)?)?;
        Ok(found.answers.iter().map(|answer| answer.read_as).collect())
    };
    let asked = ["read_header", "src/store.rs"];
    assert_eq!(read_as(&asked)?, [ReadAs::Name, ReadAs::DefinesName]);
    let shown = text(&live, &asked)?;
    assert!(shown.contains("path.len()"), "{shown}");
    assert!(!shown.contains("Struct Store"), "{shown}");
    let elsewhere = ["read_header", "src/uses.rs"];
    assert_eq!(read_as(&elsewhere)?, [ReadAs::Name, ReadAs::File]);
    for question in [
        "where is read_header used in src/store.rs?",
        "where is read_header used in store.rs?",
        "where is read_header used in src/uses.rs?",
    ] {
        assert_eq!(read_as(&[question])?, [ReadAs::Name], "{question}");
        let shown = text(&live, &[question])?;
        assert!(shown.contains("path.len()"), "{question}:\n{shown}");
    }
    Ok(())
}

/// Every language's own spelling of a name reaches the symbol, alone or in a
/// question; a spelling nothing has is still searched for.
#[test]
fn a_name_with_its_scope_or_marks_is_a_name() -> TestResult {
    let live = LiveRoot::start(
        "ask-scopes",
        &[
            (
                "plugin/notes.vim",
                "function! s:AlignText(col)\n  return a:col\nendfunction\n\nfunction! s:save()\n  call s:AlignText(1)\nendfunction\n",
            ),
            (
                "lib/cart.rb",
                "class Cart\n  def empty?\n    @items.none?\n  end\n\n  def total\n    return 0 if empty?\n  end\nend\n",
            ),
            (
                "shop.lisp",
                "(defun shop::pay (x)\n  x)\n\n(defun shop::twice (x)\n  (shop::pay x))\n",
            ),
            ("text.scm", "(define (list->text items)\n  items)\n"),
            (
                "app/Services/User.php",
                "<?php\nnamespace App\\Services;\n\nclass User {\n    public function load() {}\n}\n",
            ),
            (
                "src/shop/core.clj",
                "(ns shop.core)\n(defn pay! [x] x)\n(defn run [] (pay! 1))\n",
            ),
            (
                "src/com/shop/Invoice.java",
                "package com.shop;\n\npublic class Invoice {\n    int total() { return 0; }\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    for (question, shows) in [
        ("s:AlignText", "plugin/notes.vim:1-3"),
        ("AlignText", "plugin/notes.vim:1-3"),
        ("who calls s:save?", "plugin/notes.vim:5-7"),
        (
            "where is s:AlignText used in plugin/notes.vim",
            "L6 in save",
        ),
        ("empty?", "lib/cart.rb:2-4"),
        ("shop::pay", "shop.lisp:1-2"),
        ("list->text", "text.scm:1-2"),
        ("App\\Services\\User", "app/Services/User.php:4"),
        ("\\App\\Services\\User", "app/Services/User.php:4"),
        ("com.shop.Invoice", "src/com/shop/Invoice.java:3"),
        ("shop.core/pay!", "src/shop/core.clj:2"),
        ("core/pay!", "src/shop/core.clj:2"),
    ] {
        let found = answers(&live, input(&[question], AtlasFormat::Compact)?)?;
        let read_as: Vec<ReadAs> = found.answers.iter().map(|one| one.read_as).collect();
        let shown = text(&live, &[question])?;
        assert_eq!(read_as, [ReadAs::Name], "{question}:\n{shown}");
        assert!(shown.contains(shows), "{question} lacks {shows}:\n{shown}");
    }
    // The wrong scope is said to be wrong, and what is there is shown.
    let shown = text(&live, &["g:AlignText"])?;
    let missed = "no definition of `g:AlignText` here";
    assert!(shown.contains(missed), "{shown}");
    assert!(
        shown.contains("searched the files for its last part"),
        "{shown}"
    );
    assert!(shown.contains("s:AlignText"), "{shown}");
    let shown = text(&live, &["qqz::wwkkxx"])?;
    assert!(shown.contains("no file or text has it either"), "{shown}");
    Ok(())
}

#[test]
fn an_absolute_path_inside_the_project_reads_as_its_file() -> TestResult {
    let live = start("ask-absolute")?;
    let path = live.repo.join("src/uses.rs");
    let path = path.to_str().ok_or("a UTF-8 path")?;
    let found = answers(&live, input(&[path], AtlasFormat::Compact)?)?;
    if cfg!(unix) {
        assert_eq!(found.answers[0].read_as, ReadAs::File);
    }
    Ok(())
}

#[test]
fn an_unknown_name_is_searched_for_in_the_same_call() -> TestResult {
    let live = start("ask-unknown")?;
    let found = answers(&live, input(&["read_haeder"], AtlasFormat::Compact)?)?;
    assert_eq!(found.answers[0].read_as, ReadAs::UnknownName);
    let shown = text(&live, &["read_haeder"])?;
    assert!(
        shown.starts_with("[no definition of `read_haeder` here; close names: read_header; searched the files for it]\n"),
        "{shown}"
    );
    assert!(shown.contains("read_header"), "{shown}");
    let shown = text(&live, &["zz_nothing_like_it"])?;
    assert!(
        shown.starts_with(
            "[no definition of `zz_nothing_like_it` here; no file or text has it either]\n"
        ),
        "{shown}"
    );
    let shown = text(&live, &["src/nowhere.rs"])?;
    assert!(
        shown.starts_with("[no file `src/nowhere.rs` here"),
        "{shown}"
    );
    // Text that is nowhere as written is looked for by its words.
    let shown = text(&live, &["\"check the header\""])?;
    assert!(shown.contains("no line found as written"), "{shown}");
    assert!(shown.contains("tests/store.rs"), "{shown}");
    Ok(())
}

#[test]
fn several_questions_share_one_answer_and_one_failure_hides_none() -> TestResult {
    let live = start("ask-several")?;
    let asked = ["Store::open", ".env", "fn (first|second)", "read_header"];
    let shown = text(&live, &asked)?;
    for heading in [
        "## Store::open [name]",
        "## fn (first|second) [regex]",
        "## read_header [name]",
    ] {
        assert!(shown.contains(heading), "{heading} is missing:\n{shown}");
    }
    let private = shown.split("## .env [file]").nth(1).unwrap_or_default();
    let said = "\nunknown: .env is private; Atlas never opens it\n## ";
    assert!(private.starts_with(said), "{shown}");
    assert_eq!(shown.matches("\nindex: ").count(), 1, "{shown}");
    let output = run(&live, input(&asked, AtlasFormat::Compact)?)?;
    assert_eq!(output.atlas_exit(false), Some(0));
    assert_ne!(output.atlas_exit(true), Some(0));
    Ok(())
}

#[test]
fn a_cursor_continues_the_question_it_was_printed_for() -> TestResult {
    let live = start("ask-cursor")?;
    let mut asked = input(&["read_header"], AtlasFormat::Compact)?;
    asked.options.limit = Some(1);
    let found = answers(&live, asked.clone())?;
    let AskReply::Inspect(first) = &found.answers[0].reply else {
        return Err("a name was not inspected".into());
    };
    let refs = present(first.refs.clone().ok_or("no refs")?.data)?;
    let next = refs.next().ok_or("one row of two left no cursor")?.clone();
    asked.options.cursor = Some(AtlasCursor::new(next.as_str())?);
    let found = answers(&live, asked)?;
    let AskReply::Inspect(second) = &found.answers[0].reply else {
        return Err("a refs cursor left the name".into());
    };
    assert!(second.refs.is_some() && second.focus.is_none() && second.impact.is_none());

    // An answer's own hint, `--section NAME`, works on the same question.
    let mut asked = input(&["read_header"], AtlasFormat::Compact)?;
    asked.section = Some(InspectSection::Outline);
    let found = answers(&live, asked)?;
    let AskReply::Inspect(outline) = &found.answers[0].reply else {
        return Err("a section left the name".into());
    };
    assert!(outline.outline.is_some() && outline.refs.is_none() && outline.focus.is_none());

    let mut asked = input(&["fn"], AtlasFormat::Compact)?;
    asked.options.cursor = Some(AtlasCursor::new("fv6_1-")?);
    let found = answers(&live, asked)?;
    assert!(matches!(found.answers[0].reply, AskReply::Find(_)));

    let mut several = input(&["fn", "path"], AtlasFormat::Compact)?;
    several.options.cursor = Some(AtlasCursor::new("fv6_1-")?);
    assert!(several.validate().is_err(), "one cursor for two questions");
    Ok(())
}

#[test]
fn several_json_answers_stay_inside_the_byte_budget() -> TestResult {
    let live = start("ask-json")?;
    let mut asked = input(
        &["Store", "read_header", "first", "second", "src/uses.rs"],
        AtlasFormat::Json,
    )?;
    asked.options.byte_budget = 8192;
    let output = run(&live, asked)?;
    let bytes = serde_json::to_vec(&se_mcp::presented(&output))?.len();
    assert!(bytes <= 8192, "{bytes} bytes");
    let AnyOutput::AtlasAsk(found) = output else {
        return Err("not an ask answer".into());
    };
    let kept = |a: &&se_core::ops::AskAnswer| !matches!(a.reply, AskReply::Refused(_));
    assert_eq!(found.value.answers.len(), 5);
    assert!(found.value.answers.iter().filter(kept).count() >= 1);
    let refused = found.value.answers.iter().find_map(|a| match &a.reply {
        AskReply::Refused(error) => Some(error),
        _ => None,
    });
    let refused = refused.ok_or("nothing was left out")?;
    let next = refused.remedy(&se_types::RenderCx::default())?.text;
    let refused = format!("{refused}; {next}");
    assert!(
        refused.contains("larger than allowed") && refused.contains("--budget"),
        "says that it is about size, and what to do: {refused}"
    );
    Ok(())
}

/// Protects: an answer that shows every use does not send the reader back for
/// files that only reach the name through those uses; one that was cut does.
#[test]
fn only_a_cut_answer_names_the_impact_section() -> TestResult {
    let live = LiveRoot::start(
        "ask-hint",
        &[
            ("src/lib.rs", "pub mod base;\npub mod mid;\npub mod top;\n"),
            ("src/base.rs", "pub fn level() -> u8 {\n    1\n}\n"),
            (
                "src/mid.rs",
                "use crate::base::level;\n\npub fn middle() -> u8 {\n    level()\n}\n\npub fn again() -> u8 {\n    level()\n}\n",
            ),
            (
                "src/top.rs",
                "use crate::mid::middle;\n\npub fn upper() -> u8 {\n    middle()\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let whole = text(&live, &["level"])?;
    assert!(whole.contains("src/mid.rs"), "{whole}");
    assert!(!whole.contains("--section impact"), "{whole}");
    let mut one_row = input(&["level"], AtlasFormat::Compact)?;
    one_row.options.limit = Some(1);
    let cut = compact(&run(&live, one_row)?, 16384 - 256, false, Surface::Cli)?;
    let cut = cut.ok_or("no compact text")?;
    assert!(cut.contains("--section impact"), "{cut}");
    Ok(())
}

/// Protects: a description asked as a question gets the same short page of
/// guesses as find gives, unless the call names a page size.
#[test]
fn a_description_gets_as_few_guesses_as_find_gives() -> TestResult {
    let shop = |n: usize| {
        format!(
            "pub struct Shop{n};\n\nimpl Shop{n} {{\n    /// Work out the discount a loyal customer gets on an order.\n    pub fn price{n}(&self) -> u32 {{\n        {n}\n    }}\n}}\n"
        )
    };
    let shops: Vec<(String, String)> = (1..=14)
        .map(|n| (format!("src/shop{n}.rs"), shop(n)))
        .collect();
    let files: Vec<(&str, &str)> = shops
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let live = LiveRoot::start("ask-guesses", &files)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let asked = "discount for a loyal customer order";
    let shown = text(&live, &[asked])?;
    assert_eq!(shown.matches(" · guess: ").count(), 8, "{shown}");
    let mut named = input(&[asked], AtlasFormat::Compact)?;
    named.options.limit = Some(12);
    let shown = compact(&run(&live, named)?, 16384 - 256, false, Surface::Cli)?;
    let shown = shown.ok_or("no compact text")?;
    assert_eq!(shown.matches(" · guess: ").count(), 12, "{shown}");
    Ok(())
}
