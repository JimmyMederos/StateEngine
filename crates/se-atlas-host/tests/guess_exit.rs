#![forbid(unsafe_code)]
#![cfg(feature = "listener")]
//! An answer with guesses in it is never complete, on any of its pages, so a
//! caller that requires a complete answer is told.
mod support;

use se_atlas::render;
use se_atlas_host::atlas_queries::execute;
use se_core::ops::{AnyOutput, AtlasFind, AtlasRead};
use se_types::{
    Read,
    code::{AtlasPrincipal, SearchResults},
};
use serde_json::json;
use std::time::Instant;
use support::{DenyAllRecords, LiveRoot, SETTLE_TIMEOUT, STOP_TIMEOUT, TestResult, wait_current};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// Ask, again while a busy machine leaves files unread.
fn ask(live: &LiveRoot, input: &serde_json::Value) -> Outcome<(AnyOutput, String, SearchResults)> {
    let until = Instant::now() + SETTLE_TIMEOUT;
    loop {
        let read = AtlasRead::Find(serde_json::from_value::<AtlasFind>(input.clone())?);
        let viewer = AtlasPrincipal::Guest;
        let output = execute(live.root()?, &read, &DenyAllRecords, &viewer)?;
        let AnyOutput::AtlasFind(found) = &output else {
            return Err("not a search".into());
        };
        let answer = &found.value.answer;
        let shown = render::search(answer, 65_536, false, render::Surface::Cli)?;
        let Read::Present { value } = &answer.data else {
            return Err(shown.into());
        };
        let late = value
            .text
            .as_ref()
            .is_some_and(|text| text.time_limited_files > 0);
        if !late || Instant::now() > until {
            let value = value.clone();
            return Ok((output, shown, value));
        }
    }
}

#[test]
fn an_answer_with_guesses_is_never_complete_and_its_pages_reach_them_all() -> TestResult {
    let texts: Vec<(String, String)> = (0..12)
        .map(|n| {
            let text = format!(
                "/// Approve the removal of kind {n} when it is safe.\n\
                 pub fn approve_{n}(removal: &Removal) -> bool {{\n    true\n}}\n"
            );
            (format!("src/rule_{n:02}.rs"), text)
        })
        .chain((0..9).map(|n| {
            let text = format!("let x{n} = \"approve: safe removal\";\n");
            (format!("src/use_{n}.rs"), text)
        }))
        .collect();
    let files: Vec<(&str, &str)> = texts
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let mut live = LiveRoot::start("guess-floor", &files)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let question = "approve safe removal";
    let (_, _, whole) = ask(&live, &json!({"query": question, "limit": 200}))?;
    assert_eq!(whole.text.as_ref().ok_or("no counts")?.matches, 9);
    let mut asked = json!({"query": question, "limit": 5});
    let mut paged = 0;
    loop {
        let (output, shown, found) = ask(&live, &asked)?;
        let stats = found.text.as_ref().ok_or("no counts")?;
        let items = found.page.items();
        paged += items.len();
        assert_eq!(output.atlas_exit(false), Some(0));
        assert!(!shown.contains("partial"), "{shown}");
        assert_eq!((stats.matches, stats.guesses), (9, 12), "{shown}");
        assert!(!found.page.window().complete(), "{found:?}");
        assert_eq!(output.atlas_exit(true), Some(2), "{shown}");
        let Some(next) = found.page.next() else {
            break;
        };
        asked["cursor"] = next.as_str().into();
    }
    assert_eq!(paged, whole.page.items().len());
    live.stop(STOP_TIMEOUT)
}
