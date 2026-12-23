#![forbid(unsafe_code)]
//! The page a description gets: a few guesses unless the caller names a page
//! size, each saying whose it is, short enough to read at a glance, with the
//! count of the rest and a cursor that reaches every one of them once.
mod support;

use se_atlas::render::{self, Surface};
use se_types::{
    Cursor,
    code::{
        ATLAS_GUESS_PAGE, AtlasCursor, AtlasText as _, FindQuery, HitTarget, SearchKind,
        SearchResults,
    },
};
use std::collections::BTreeSet;
use support::*;

/// Fourteen shops, each with a method of the same name that fits.
fn shops() -> Vec<(String, String)> {
    let shop = |n: usize| {
        format!(
            "pub struct Shop{n};\n\n\
             impl From<Ledger{n}> for Shop{n} {{\n\
             \x20   /// Work out the discount a loyal customer gets on an order.\n\
             \x20   fn from(ledger: Ledger{n}, with_a_long_argument_name: LongTypeName, \
             another_long_argument: AnotherLongTypeName, last: Last) -> Self {{\n\
             \x20       ledger.discount(customer, order)\n\
             \x20   }}\n\
             }}\n"
        )
    };
    (1..=14)
        .map(|n| (format!("src/shop{n}.rs"), shop(n)))
        .collect()
}

fn ask(guesses: Option<u16>, max_results: u16) -> se_types::Result<FindQuery> {
    let query = "discount for a loyal customer order";
    let mut query = find_query(SearchKind::All, query, budget(max_results, 65_536)?, None)?;
    query.guesses = guesses;
    Ok(query)
}

fn cursor_to_atlas(cursor: &Cursor) -> se_types::Result<AtlasCursor> {
    AtlasCursor::new(cursor.as_str())
}

fn places(results: &SearchResults) -> Vec<String> {
    let place = |hit: &se_types::code::SearchHit| match &hit.target {
        HitTarget::Code(code) => format!("{:?}", code.pointer),
        other => format!("{other:?}"),
    };
    results.page.items().iter().map(place).collect()
}

#[test]
fn a_description_shows_a_few_guesses_and_how_to_get_the_rest() -> TestResult {
    let shops = shops();
    let files: Vec<(&str, &str)> = shops
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let mut live = LiveRoot::start("guess-page", &files)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;

    let mut query = ask(Some(ATLAS_GUESS_PAGE), 20)?;
    let answer = live.root()?.find(&query, &DenyAllRecords)?;
    let page = render::search(&answer, 65_536, false, Surface::Cli)?;
    assert_eq!(page.matches(" · guess: ").count(), 8, "{page}");
    assert!(
        page.contains(" in impl From<Ledger") && page.contains("> for Shop"),
        "a generic name says whose it is: {page}"
    );
    assert!(page.contains("more fit less well: --limit "), "{page}");
    assert!(page.contains("more: --cursor "), "{page}");
    assert!(
        !page.contains("another_long_argument: AnotherLongTypeName"),
        "a long declaration is cut: {page}"
    );
    let guesses = page.lines().filter(|line| line.contains(" · guess: "));
    for line in guesses {
        assert!(line.len() < 260, "{line}");
    }

    let whole = present(live.root()?.find(&ask(None, 200)?, &DenyAllRecords)?.data)?;
    let whole = places(&whole);
    assert!(whole.len() >= 14, "{whole:#?}");
    let mut paged = Vec::new();
    for _ in 0..20 {
        let results = present(live.root()?.find(&query, &DenyAllRecords)?.data)?;
        paged.extend(places(&results));
        query.next = results.page.next().map(cursor_to_atlas).transpose()?;
        if query.next.is_none() {
            break;
        }
    }
    assert!(query.next.is_none(), "paging did not end");
    let unique: BTreeSet<&String> = paged.iter().collect();
    assert_eq!(unique.len(), paged.len(), "a place came twice");
    assert_eq!(paged, whole, "pages are cut from the same list");

    let named = present(live.root()?.find(&ask(None, 12)?, &DenyAllRecords)?.data)?;
    assert_eq!(named.page.items().len(), 12, "a named page size wins");
    live.stop(STOP_TIMEOUT)
}
