//! Call traces as an agent reads them: the live index, the wire answer and
//! its compact text, with every gap said.
mod support;

use se_atlas::render::{self, Surface};
use se_types::{
    Read,
    code::{Answer, AtlasTarget, QueryText, Trace, TraceQuery, TraceRole, TraceWays},
};
use support::{LiveRoot, SETTLE_TIMEOUT, STOP_TIMEOUT, TestResult, budget, wait_current};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const FILES: &[(&str, &str)] = &[
    ("Cargo.toml", "[package]\nname = \"app\"\n"),
    (
        "src/main.rs",
        "mod store;\nfn main() {\n    serve();\n}\nfn serve() {\n    let store = store::Store::open();\n    store.save();\n}\nfn idle() {}\n",
    ),
    (
        "src/store.rs",
        "pub struct Store;\nimpl Store {\n    pub fn open() -> Self {\n        Self\n    }\n    pub fn save(&self) {\n        self.sync();\n    }\n    fn sync(&self) {}\n}\n#[cfg(test)]\nmod tests {\n    use super::Store;\n    #[test]\n    fn saves() {\n        Store::open().save();\n    }\n}\n",
    ),
];

fn query(from: Option<&str>, to: Option<&str>, bytes: u32) -> Outcome<TraceQuery> {
    let end = |name: Option<&str>| -> Outcome<Option<AtlasTarget>> {
        Ok(name.map(QueryText::new).transpose()?.map(AtlasTarget::Auto))
    };
    Ok(TraceQuery {
        from: end(from)?,
        to: end(to)?,
        depth: 3,
        budget: budget(200, bytes)?,
    })
}

fn found(answer: Answer<Read<Trace>>) -> Outcome<Trace> {
    match answer.data {
        Read::Present { value } => Ok(value),
        other => Err(format!("no trace: {other:?}").into()),
    }
}

#[test]
fn callers_calls_and_ways_read_as_places_to_open() -> TestResult {
    let mut live = LiveRoot::start("trace-answers", FILES)?;
    let root = live.root()?;
    let _ = wait_current(root, SETTLE_TIMEOUT)?;

    let callers = root.trace(&query(None, Some("Store::save"), 16_384)?)?;
    let text = render::trace(&callers, 8_192, Surface::Cli)?;
    for line in [
        "callers of Store::save (src/store.rs:6) · depth 3\n",
        "\nsrc/main.rs:7 serve: store.save();\n",
        "\n  L3 main [main]: serve();\n",
        "\ntests: src/store.rs:16 saves\n",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
    let callers = found(callers)?;
    assert!(callers.complete, "{callers:?}");
    let role = |name: &str| {
        let place = callers.places.iter().find(|place| place.name == name);
        place.and_then(|place| place.role.clone())
    };
    assert_eq!(role("main"), Some(TraceRole::Main));

    let calls = root.trace(&query(Some("serve"), None, 16_384)?)?;
    let text = render::trace(&calls, 8_192, Surface::Cli)?;
    assert!(
        text.contains("\nL7 Store::save (src/store.rs:6): store.save();\n"),
        "{text}"
    );

    let way = root.trace(&query(Some("main"), Some("Store::sync"), 16_384)?)?;
    let text = render::trace(&way, 8_192, Surface::Tool)?;
    assert!(
        text.contains("way 1: 3 calls\n  src/main.rs:3 main → serve: serve();\n"),
        "{text}"
    );

    let none = root.trace(&query(Some("idle"), Some("Store::sync"), 16_384)?)?;
    let text = render::trace(&none, 8_192, Surface::Cli)?;
    assert!(text.contains("no way found\n"), "{text}");
    assert!(text.contains("no calls left to follow"), "{text}");
    assert!(matches!(found(none)?.ways, Some(TraceWays::None(_))));
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_small_budget_counts_what_it_cut_and_a_wrong_target_says_why() -> TestResult {
    let mut many = String::from("mod wide;\n");
    for n in 0..120 {
        many.push_str(&format!("fn caller_{n}() {{\n    wide::goal();\n}}\n"));
    }
    let mut live = LiveRoot::start(
        "trace-budget",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            ("src/main.rs", &many),
            ("src/wide.rs", "pub fn goal() {}\npub type Id = u32;\n"),
        ],
    )?;
    let root = live.root()?;
    let _ = wait_current(root, SETTLE_TIMEOUT)?;

    let cut = root.trace(&query(None, Some("goal"), 8_192)?)?;
    let text = render::trace(&cut, 2_048, Surface::Cli)?;
    assert!(text.len() <= 2_048);
    let kept = text.matches(": wide::goal();").count();
    // Callers with none of their own are listed as every answer lists lines.
    assert!(
        text.contains("\nsrc/main.rs\n  L3 in caller_0: wide::goal();\n  L6 in caller_1: "),
        "{text}"
    );
    let cut = found(cut)?;
    assert_eq!(cut.calls.len() as u64 + cut.omitted_calls, 120);
    assert!(!cut.complete && cut.omitted_calls > 0);
    assert!(
        text.contains(&format!("{} further calls cut to fit", 120 - kept)),
        "{text}"
    );

    let missing = root.trace(&query(Some("goal"), Some("caller_x"), 8_192)?);
    let missing = missing.err().ok_or("nothing is called caller_x")?;
    assert!(missing.to_string().contains("trace to"), "{missing}");
    let refused = root.trace(&query(None, Some("Id"), 8_192)?);
    let refused = refused.err().ok_or("a type alias has no callers")?;
    assert!(refused.to_string().contains("se atlas refs"), "{refused}");
    live.stop(STOP_TIMEOUT)
}

/// Finding nothing means nothing only where the language's imports are
/// followed; elsewhere the question stays open and the answer incomplete.
#[test]
fn a_kind_of_file_whose_calls_are_not_followed_never_reads_as_unused() -> TestResult {
    let mut live = LiveRoot::start(
        "trace-cannot-tell",
        &[
            (
                "Store.cs",
                "class Store {\n    void Save() { Sync(); }\n    void Sync() { }\n}\n",
            ),
            ("deploy.sh", "ship() {\n    echo ship\n}\n"),
            ("deploy/limits.yaml", "limits:\n  depth: 4\n"),
            ("src/lonely.py", "def lonely():\n    return 1\n"),
        ],
    )?;
    let root = live.root()?;
    let _ = wait_current(root, SETTLE_TIMEOUT)?;
    let ask = |from: Option<&str>, to: Option<&str>| -> Outcome<(String, bool)> {
        let answer = root.trace(&query(from, to, 16_384)?)?;
        let text = render::trace(&answer, 8_192, Surface::Tool)?;
        Ok((text, found(answer)?.complete))
    };
    for (from, to) in [
        (None, Some("Save")),
        (None, Some("ship")),
        (Some("ship"), None),
        (None, Some("deploy/limits.yaml")),
        (Some("deploy/limits.yaml"), None),
        (Some("Sync"), Some("Save")),
    ] {
        let (text, complete) = ask(from, to)?;
        assert!(text.contains("cannot tell"), "{from:?} {to:?}: {text}");
        for none in ["no callers", "no calls", "no way", "left to follow"] {
            assert!(!text.contains(none), "{from:?} {to:?}: {text}");
        }
        assert!(!complete, "{from:?} {to:?}: {text}");
    }
    let (text, complete) = ask(None, Some("Sync"))?;
    assert!(text.contains("Store.Save"), "{text}");
    assert!(text.contains("more may exist"), "{text}");
    assert!(!complete, "{text}");
    let (text, complete) = ask(None, Some("lonely"))?;
    assert!(text.contains("no callers found"), "{text}");
    assert!(complete, "{text}");
    live.stop(STOP_TIMEOUT)
}

/// Whoever wrote the code wrote these names; an error shows their marks.
#[test]
fn an_error_never_repeats_a_mark_that_reorders_text() -> TestResult {
    let mut live = LiveRoot::start(
        "trace-marks",
        &[
            ("src/main.rs", "fn main() {}\nfn hello() {}\n"),
            ("a.toml", "[one]\n\"key\u{202e}gnp\" = 1\n"),
            ("w/hello\u{202e}.rs", "pub fn other() {}\n"),
        ],
    )?;
    let root = live.root()?;
    let _ = wait_current(root, SETTLE_TIMEOUT)?;
    for (from, to) in [
        (None, Some("a.toml:2")),
        (Some("main"), Some("a.toml:2")),
        (Some("main"), Some("w/hello.rs")),
        (Some("main"), Some("helo\u{202e}")),
        (None, Some("w/hello\u{202e}")),
    ] {
        let told = match root.trace(&query(from, to, 8_192)?) {
            Ok(answer) => render::trace(&answer, 8_192, Surface::Tool)?,
            Err(error) => error.to_string(),
        };
        assert!(!told.contains('\u{202e}'), "{from:?} {to:?}: {told:?}");
    }
    live.stop(STOP_TIMEOUT)
}
