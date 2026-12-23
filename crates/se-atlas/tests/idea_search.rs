//! Searching by description: definitions nobody named, ranked behind exact
//! matches, honest about being guesses, and the same whatever the page.
mod support;

use se_atlas::search::{Hit, HitField, Ideas, KindFilter, MatchKind, SearchRequest, search};
use std::time::Duration;
use support::{TestRepo, TestResult};

const FILES: &[(&str, &str)] = &[
    (
        "src/permission.rs",
        "/// Whether a deletion may go ahead without asking the user.\n\
         pub fn silently_permitted(change: &Change, policy: &Policy) -> bool {\n\
         \x20   policy.automatic && change.kind == Kind::Delete\n\
         }\n\n\
         pub fn ask_user(prompt: &str) -> Reply {\n\
         \x20   terminal::question(prompt)\n\
         }\n",
    ),
    (
        "src/session.rs",
        "pub struct Session;\n\n\
         impl Session {\n\
         \x20   /// Forget the session and leave a tombstone behind.\n\
         \x20   pub fn delete_session(&mut self) {\n\
         \x20       self.store.erase(self.id);\n\
         \x20   }\n\n\
         \x20   pub fn open(&self) -> File {\n\
         \x20       // the session file\n\
         \x20       File::open(self.path)\n\
         \x20   }\n\
         }\n",
    ),
    (
        "src/render.rs",
        "/// Shorten the answer of a child agent to fit one screen.\n\
         pub fn clip_reply(text: &str, limit: usize) -> &str {\n\
         \x20   text.get(..limit).unwrap_or(text)\n\
         }\n\n\
         pub fn banner() -> &'static str {\n\
         \x20   \"answer\"\n\
         }\n\n\
         pub fn sample_id() -> &'static str {\n\
         \x20   \"ses_1\"\n\
         }\n",
    ),
    (
        "tests/render_test.rs",
        "/// Shorten the answer of a child agent to fit one screen.\n\
         #[test]\n\
         fn child_agent_answer_is_truncated() {\n\
         \x20   assert_eq!(clip_reply(\"abc\", 2), \"ab\");\n\
         }\n",
    ),
    (
        "tools/report.py",
        "def fmt_amount(value):\n\
         \x20   \"\"\"Format a price with two decimals and its currency.\"\"\"\n\
         \x20   return f\"{value:.2f} USD\"\n",
    ),
];

fn request(query: &str) -> SearchRequest {
    let mut request = SearchRequest::new(query);
    // The suite may run on a crowded machine; the deadline has its own test.
    request.deadline = Duration::from_secs(60);
    request
}

fn find(repo: &TestRepo, request: &SearchRequest) -> Result<Vec<Hit>, Box<dyn std::error::Error>> {
    Ok(search(&repo.reader()?, &repo.root, request)?.hits)
}

fn place(hit: &Hit) -> (String, u32) {
    (hit.path.clone(), hit.line)
}

#[test]
fn a_description_finds_the_definition_nobody_named() -> TestResult {
    let repo = TestRepo::build("ideas-find", FILES)?;
    for (query, path, line) in [
        ("auto approve file removal", "src/permission.rs", 2),
        ("truncate child agent answer", "src/render.rs", 2),
        ("how do we format a money amount?", "tools/report.py", 1),
        ("remove session tombstone", "src/session.rs", 5),
        ("shortn the anwser of a child", "src/render.rs", 2),
    ] {
        let hits = find(&repo, &request(query))?;
        let first = hits.first().ok_or("no hits")?;
        assert_eq!(place(first), (path.to_owned(), line), "{query}: {hits:#?}");
        assert_eq!(first.match_kind, MatchKind::Idea, "{query}");
        assert_eq!(first.field, HitField::Symbol);
        assert_eq!(first.words.len(), first.terms_matched);
        assert!(first.terms_matched <= first.terms);
    }
    let hits = find(&repo, &request("auto approve file removal"))?;
    assert!(
        hits[0].words.contains(&"removal (deletion)".to_owned()),
        "a stand-in is shown beside the word it stands for: {:?}",
        hits[0].words
    );
    // `sesion` cut down to `ses` would find only the sample's `ses_1`.
    let mut slip = request("sesion");
    slip.ideas = Ideas::Only;
    let hits = find(&repo, &slip)?;
    assert!(
        hits.iter()
            .any(|hit| hit.path == "src/session.rs" && hit.words == ["sesion (session)"]),
        "{hits:#?}"
    );
    Ok(())
}

#[test]
fn an_exact_name_leads_and_modes_keep_guesses_apart() -> TestResult {
    let repo = TestRepo::build("ideas-exact", FILES)?;
    let hits = find(&repo, &request("delete session"))?;
    assert_eq!(place(&hits[0]), ("src/session.rs".to_owned(), 5));
    assert_ne!(hits[0].match_kind, MatchKind::Idea);
    let mut places: Vec<_> = hits.iter().map(place).collect();
    places.sort();
    let shown = places.len();
    places.dedup();
    assert_eq!(places.len(), shown, "one place is one hit: {hits:#?}");

    let guess = |hit: &Hit| hit.match_kind == MatchKind::Idea;
    let mut off = request("auto approve file removal");
    off.ideas = Ideas::Off;
    assert!(!find(&repo, &off)?.iter().any(guess));
    let mut only = request("removal");
    assert!(!find(&repo, &only)?.iter().any(guess), "one word is a name");
    only.ideas = Ideas::Only;
    let related = find(&repo, &only)?;
    assert!(!related.is_empty() && related.iter().all(guess));
    let mut lines = request("auto approve file removal");
    lines.kind = KindFilter::Text;
    assert!(!find(&repo, &lines)?.iter().any(guess));
    let quoted = find(&repo, &request("\"auto approve\" file removal"))?;
    assert!(
        quoted.is_empty(),
        "a quoted phrase must be there: {quoted:#?}"
    );
    Ok(())
}

#[test]
fn production_code_leads_unless_the_description_asks_for_tests() -> TestResult {
    let repo = TestRepo::build("ideas-tests", FILES)?;
    let first = |query: &str| -> Result<String, Box<dyn std::error::Error>> {
        let hits = find(&repo, &request(query))?;
        Ok(hits.first().ok_or("no hits")?.path.clone())
    };
    assert_eq!(first("shorten child agent answer")?, "src/render.rs");
    assert_eq!(
        first("test that a child agent answer is truncated")?,
        "tests/render_test.rs"
    );
    Ok(())
}

#[test]
fn a_fault_finds_the_code_that_deals_with_it() -> TestResult {
    let repair = "/// Close what the model left open and drop trailing commas.\n\
                  pub fn mend(arguments: &str) -> Result<Value> {\n\
                  \x20   parse(&balanced(arguments))\n\
                  }\n";
    let plain = "/// Parse the arguments of a tool call.\n\
                 pub fn read_arguments(call: &Call) -> Result<Value> {\n\
                 \x20   json::parse(&call.arguments)\n\
                 }\n\n\
                 pub fn show_arguments(call: &Call) -> String {\n\
                 \x20   call.arguments.to_string()\n\
                 }\n";
    let repo = TestRepo::build(
        "ideas-fault",
        &[
            ("src/call_repair/mend.rs", repair),
            ("src/tool_call.rs", plain),
            ("src/lib.rs", "pub mod call_repair;\npub mod tool_call;\n"),
        ],
    )?;
    let hits = find(&repo, &request("tool call arguments that are broken json"))?;
    let place = hits
        .iter()
        .position(|hit| hit.path == "src/call_repair/mend.rs" && hit.line == 2);
    assert!(place.is_some_and(|at| at < 3), "{hits:#?}");
    assert!(
        hits.iter()
            .any(|hit| hit.words.contains(&"broken (repair)".to_owned())),
        "the folder's name counts, and says for what: {hits:#?}"
    );
    Ok(())
}

#[test]
fn the_code_a_test_tests_stands_above_it() -> TestResult {
    let tests = "/// Stop a command from touching files outside the workspace.\n\
                 #[test]\n\
                 fn stops_command_touching_files_outside_workspace() {\n\
                 \x20   assert!(!allowed(\"rm\", \"/outside/workspace/files\"));\n\
                 }\n";
    let code = "/// Whether a command stays inside the workspace.\n\
                pub fn allowed(command: &str, path: &str) -> bool {\n\
                \x20   path.starts_with(WORKSPACE)\n\
                }\n";
    let other = "/// Stop a command.\n\
                 pub fn stop(command: &Command) {\n\
                 \x20   command.kill();\n\
                 }\n";
    let repo = TestRepo::build(
        "ideas-tested",
        &[
            (
                "src/safety/mod.rs",
                "pub mod rules;\n#[cfg(test)]\nmod tests;\n",
            ),
            ("src/safety/rules.rs", code),
            ("src/safety/tests.rs", tests),
            ("src/run.rs", other),
        ],
    )?;
    let query = "where do we stop a command from touching files outside the workspace";
    let hits = find(&repo, &request(query))?;
    let at = |path: &str| hits.iter().position(|hit| hit.path == path);
    let (code, test) = (at("src/safety/rules.rs"), at("src/safety/tests.rs"));
    assert!(code.is_some() && test.is_some(), "{hits:#?}");
    assert!(code < test, "{hits:#?}");
    let asked = find(
        &repo,
        &request("test that a command outside the workspace is stopped"),
    )?;
    assert_eq!(asked[0].path, "src/safety/tests.rs", "{asked:#?}");
    Ok(())
}

#[test]
fn pages_are_cut_from_one_list() -> TestResult {
    let repo = TestRepo::build("ideas-pages", FILES)?;
    // The second is a name, the third a path, both as written.
    for query in ["session file answer", "delete session", "render test"] {
        let mut request = request(query);
        let whole = find(&repo, &request)?;
        assert!(whole.len() > 3, "{whole:#?}");
        for limit in 1..whole.len() {
            request.limit = limit;
            let outcome = search(&repo.reader()?, &repo.root, &request)?;
            assert_eq!(outcome.hits, whole[..limit], "{query}");
            // While guesses are left, the word matches after them are not
            // looked for, and the count says it is a floor.
            let left = whole.len() - limit;
            if outcome.omitted_at_least {
                assert!((1..=left).contains(&outcome.omitted), "{}", outcome.omitted);
            } else {
                assert_eq!(outcome.omitted, left);
            }
        }
    }
    let paths = find(&repo, &request("render test"))?;
    assert_eq!(paths[0].path, "tests/render_test.rs", "{paths:#?}");
    assert_ne!(paths[0].match_kind, MatchKind::Idea);
    Ok(())
}

#[test]
fn a_moved_definition_is_never_described_by_other_code() -> TestResult {
    let repo = TestRepo::build("ideas-moved", FILES)?;
    let padding = "// spacing\n".repeat(30);
    repo.repo
        .write("src/render.rs", &format!("{padding}{}", FILES[2].1))?;
    let hits = find(&repo, &request("shorten child agent answer"))?;
    assert!(
        !hits
            .iter()
            .any(|hit| hit.match_kind == MatchKind::Idea && hit.path == "src/render.rs"),
        "{hits:#?}"
    );
    Ok(())
}

#[test]
fn big_and_data_files_never_cost_the_code_its_reading() -> TestResult {
    let mut files = FILES.to_vec();
    let words = "auto approve file removal without asking\n";
    // Larger than everything read for one description, and full of its words.
    let bindings = format!("// {words}").repeat(160_000);
    let data = format!("{{\"auto approve file removal\": \"{}\"}}\n", words.trim()).repeat(20_000);
    files.push(("src/bindings.rs", &bindings));
    files.push(("api/openapi.json", &data));
    let repo = TestRepo::build("ideas-big", &files)?;
    let mut request = request("auto approve deletion policy");
    request.ideas = Ideas::Only;
    let hits = find(&repo, &request)?;
    let first = hits.first().ok_or("the big files took the whole budget")?;
    assert_eq!(place(first), ("src/permission.rs".to_owned(), 2));
    assert!(hits.iter().all(|hit| hit.path != "api/openapi.json"));
    Ok(())
}

#[test]
fn a_definition_is_read_in_the_encoding_it_was_indexed_in() -> TestResult {
    let repo = TestRepo::build_bytes(
        "ideas-latin",
        &[(
            "src/order.c",
            b"/* Pr\xe9pare la facture d'un caf\xe9 */\nint bill(void) {\n  return 1;\n}\n",
        )],
    )?;
    let mut request = request("facture caf\u{e9}");
    request.ideas = Ideas::Only;
    let hits = find(&repo, &request)?;
    let first = hits.first().ok_or("no hits")?;
    assert_eq!(place(first), ("src/order.c".to_owned(), 2));
    assert_eq!(first.words, ["facture", "caf\u{e9}"]);
    Ok(())
}

#[test]
fn code_in_any_language_leads_and_pages_and_data_stay_out() -> TestResult {
    let words = "refund a customer after a failed delivery";
    let page = format!("<html><body><h1 id=\"refund\">{words}</h1></body></html>\n");
    let style = format!("/* {words} */\n.refund-customer {{ color: red; }}\n");
    let rows = format!("{words},1\n").repeat(50);
    let guide = format!("# Refund\n\nHow to {words}.\n");
    let files = [
        ("web/refund.html", page.as_str()),
        ("web/refund.css", &style),
        ("data/refund.csv", &rows),
        ("docs/guide.md", &guide),
        (
            "lib/orders.rb",
            "class Orders\n  # Pay the customer back when a delivery failed.\n\
             \x20 def reimburse(order)\n    order.payment.reverse\n  end\n\n\
             \x20 def ship(order)\n    carrier.send(order)\n  end\nend\n",
        ),
        (
            "src/mailer.lua",
            "-- Tell the warehouse that stock runs low.\n\
             local function warn_stock(item)\n  post(\"warehouse\", item)\nend\n",
        ),
        (
            "lib/audit.ex",
            "defmodule Audit do\n  # Keep a trace of who changed a price.\n\
             \x20 def record(user, price) do\n    Repo.insert(user, price)\n  end\nend\n",
        ),
        (
            "tools/shrink.zz",
            "// Make a picture smaller before it is uploaded.\n\
             func halve(image) {\n  return scale(image, 0.5)\n}\n\n\
             func upload(image) {\n  return send(image)\n}\n",
        ),
    ];
    let repo = TestRepo::build("ideas-languages", &files)?;
    for (query, path, line) in [
        (words, "lib/orders.rb", 3),
        ("notify warehouse of low stock", "src/mailer.lua", 2),
        ("log the person changing prices", "lib/audit.ex", 3),
        ("resize picture before upload", "tools/shrink.zz", 2),
    ] {
        let mut request = request(query);
        request.ideas = Ideas::Only;
        let hits = find(&repo, &request)?;
        let first = hits.first().ok_or(query)?;
        assert_eq!(place(first), (path.to_owned(), line), "{query}: {hits:#?}");
        let code = |hit: &Hit| !hit.path.starts_with("web/") && !hit.path.starts_with("d");
        assert!(hits.iter().all(code), "{query}: {hits:#?}");
    }
    let mut asked = request("guide to refund a customer");
    asked.ideas = Ideas::Only;
    let hits = find(&repo, &asked)?;
    assert!(
        hits.iter().any(|hit| hit.path == "docs/guide.md"),
        "{hits:#?}"
    );
    Ok(())
}

#[test]
fn a_spent_deadline_says_so() -> TestResult {
    let repo = TestRepo::build("ideas-deadline", FILES)?;
    let mut request = request("auto approve file removal");
    request.deadline = Duration::ZERO;
    let outcome = search(&repo.reader()?, &repo.root, &request)?;
    assert!(outcome.hits.iter().all(|h| h.match_kind != MatchKind::Idea));
    assert!(outcome.deadline_reached && outcome.omitted_at_least);
    Ok(())
}

#[test]
fn a_type_answers_for_its_members_and_a_macro_for_what_it_makes() -> TestResult {
    let repo = TestRepo::build(
        "ideas-members",
        &[
            (
                "src/ids.rs",
                "macro_rules! opaque_id {\n    ($name:ident) => { pub struct $name(String); };\n}\n\
                 macro_rules! show {\n    ($name:ident) => { impl Display for $name {} };\n}\n\
                 // Names one refund the customer asked for.\nopaque_id!(RefundTicket);\n\
                 // Prints one refund the customer asked for.\nshow!(RefundTicket);\n",
            ),
            (
                "src/refund.rs",
                "/// How a customer refund ends.\npub enum RefundOutcome {\n    \
                 /// The customer refund was rejected.\n    CustomerRefundRejected,\n}\n\
                 pub struct Refund {\n    /// Whether the customer refund was rejected.\n    \
                 pub customer_refund_rejected: bool,\n}\n",
            ),
        ],
    )?;
    let mut request = request("customer refund rejected");
    request.ideas = Ideas::Only;
    let hits = find(&repo, &request)?;
    let member = |hit: &&Hit| {
        hit.symbol_kind
            .is_some_and(se_atlas::index::extract::SymbolKind::is_member)
    };
    assert_eq!(hits.iter().find(member), None);
    let types: Vec<(String, u32)> = hits.iter().map(place).collect();
    assert!(
        types.contains(&("src/refund.rs".into(), 2)),
        "the enum answers for its value: {types:?}"
    );
    request.query = "refund ticket".into();
    let places: Vec<(String, u32)> = find(&repo, &request)?.iter().map(place).collect();
    assert!(places.contains(&("src/ids.rs".into(), 8)), "{places:?}");
    assert!(!places.contains(&("src/ids.rs".into(), 10)), "{places:?}");
    Ok(())
}
