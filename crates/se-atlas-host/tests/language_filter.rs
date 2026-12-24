//! `find --language` keeps any language by the name people give it, and
//! refuses a name no file could carry instead of answering "no matches".
mod support;

use se_types::{
    StopReason,
    code::{AtlasText, HitTarget, Language, SearchKind},
};
use support::*;

#[test]
fn any_language_filters_by_its_name_and_a_misspelt_one_is_refused() -> TestResult {
    let mut live = LiveRoot::start(
        "language-filter",
        &[
            (
                "app/queue.rb",
                "class Queue\n  def shared_name\n  end\nend\n",
            ),
            ("src/queue.rs", "pub fn shared_name() {}\n"),
            ("src/queue.cpp", "int shared_name() { return 1; }\n"),
            (
                "src/queue.mylang",
                "fun shared_name() {\n  go(1)\n}\nfun other() {\n  go(2)\n}\n",
            ),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let find = |names: &[&str]| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut query = find_query(SearchKind::Symbol, "shared_name", budget(20, 65_536)?, None)?;
        for name in names {
            query.scope.languages.push(Language::parse(name)?);
        }
        // A busy machine may cut a search short, which is then asked again.
        let results = wait_until(SETTLE_TIMEOUT, "a whole search", || {
            let found = present(live.root()?.find(&query, &DenyAllRecords)?.data)?;
            let stop = found
                .page
                .window()
                .fields()
                .map(|window| window.stop_reason);
            Ok((stop != Some(StopReason::Deadline)).then_some(found))
        })?;
        let mut paths: Vec<String> = results
            .page
            .items()
            .iter()
            .filter_map(|hit| match &hit.target {
                HitTarget::Code(code) => Some(code.pointer.path.as_str().to_owned()),
                _ => None,
            })
            .collect();
        paths.sort();
        Ok(paths)
    };
    assert_eq!(find(&["ruby"])?, ["app/queue.rb"]);
    assert_eq!(find(&["rb", "Rust"])?, ["app/queue.rb", "src/queue.rs"]);
    assert_eq!(find(&["C++"])?, ["src/queue.cpp"]);
    assert_eq!(find(&["code"])?, ["src/queue.mylang"]);
    assert!(find(&["rust", "rubby"]).is_err());
    live.stop(STOP_TIMEOUT)
}
