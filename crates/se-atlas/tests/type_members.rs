//! Fields, enum values and macro-made types: every language's extractor
//! records them under their type, a name resolves to a declaration before a
//! member, and references tell a member's uses from words spelled like it.
mod support;

use se_atlas::index::extract::{SymbolKind, display_name, extract};
use se_atlas::query::{
    Answer, Resolved, SymbolRef, Target,
    impact::{CallerVia, impact_with_source},
    outline::{OutlineRequest, outline},
    refs::refs,
    resolve,
    target::namesakes,
};
use se_atlas::search::search;
use support::{TestRepo, TestResult, impact_request, refs_request, search_request};

/// Each symbol as `kind Parent.name:line`, in source order.
fn listed(path: &str, text: &str) -> Vec<String> {
    let found = extract(path, text.as_bytes(), false).symbols;
    found
        .iter()
        .map(|symbol| {
            let parent = symbol.parent.and_then(|at| found.get(at));
            let parent = parent.map_or(String::new(), |parent| format!("{}.", parent.name));
            format!(
                "{} {parent}{}:{}",
                symbol.kind.name(),
                symbol.name,
                symbol.line
            )
        })
        .collect()
}

#[track_caller]
fn holds(path: &str, text: &str, expected: &[&str]) {
    let found = listed(path, text);
    for want in expected {
        assert!(
            found.iter().any(|row| row == want),
            "{path} lacks `{want}`: {found:#?}"
        );
    }
}

#[test]
fn rust_types_hold_their_fields_and_values() {
    let text = "\
pub enum Effect {
    /// Let it through.
    #[serde(rename = \"allow\")]
    Allow,
    Deny { reason: String },
    Ask(Box<Effect>, u8) = 4,
    Last
}
pub struct Env<'a, T: Fn(u8) -> u8> {
    pub(crate) depth: u32,
    #[cfg(any(unix, windows))]
    map: std::collections::HashMap<String, Vec<(u8, T)>>,
    r#type: &'a str
}
pub struct Point { pub x: f32, pub y: f32 }
pub struct Pair(pub u8, String);
";
    assert_eq!(
        listed("src/lib.rs", text),
        [
            "enum Effect:1",
            "variant Effect.Allow:4",
            "variant Effect.Deny:5",
            "field Deny.reason:5",
            "variant Effect.Ask:6",
            "variant Effect.Last:7",
            "struct Env:9",
            "field Env.depth:10",
            "field Env.map:12",
            "field Env.type:13",
            "struct Point:15",
            "field Point.x:15",
            "field Point.y:15",
            "struct Pair:16",
        ]
    );
}

#[test]
fn rust_statements_and_literals_hold_no_members() {
    let text = "\
fn run() {
    let env = Env { depth: 1, map: other };
    match kind {
        Effect::Allow => 1,
        Other => 2,
    }
    vec![Local, Other];
    build!(Nested);
}
";
    assert_eq!(listed("src/run.rs", text), ["function run:1"]);
}

#[test]
fn script_types_objects_and_assignments_hold_their_members() {
    let text = "\
export enum Color { Red = 1, Green }
export interface Shape {
  readonly name: string;
  size?: { w: number };
  area(): number;
}
export type Opts = {
  verbose: boolean
} & { extra: string };
export class Store {
  private items: string[] = [];
  onClick = () => { this.items = [] };
  constructor(private readonly db: Db, plain: number) {}
}
export const config = { port: 80, start() {}, stop: () => {} };
export const User = Schema.Struct({ id: Schema.String });
export const { first, second: renamed } = make();
const one = 1, two = 2;
exports.load = function () {};
module.exports = { alpha: 1 };
namespace Inner { export const inside = 1; }
function run() { const local = { a: 1 }; }
";
    holds(
        "web/app.ts",
        text,
        &[
            "variant Color.Red:1",
            "variant Color.Green:1",
            "field Shape.name:3",
            "field Shape.size:4",
            "method Shape.area:5",
            "field Opts.verbose:8",
            "field Opts.extra:9",
            "field Store.items:11",
            "method Store.onClick:12",
            "field Store.db:13",
            "field config.port:15",
            "method config.start:15",
            "method config.stop:15",
            "field User.id:16",
            "const first:17",
            "const renamed:17",
            "const one:18",
            "const two:18",
            "function load:19",
            "const exports:20",
            "field exports.alpha:20",
            "const Inner.inside:21",
        ],
    );
    let found = listed("web/app.ts", text);
    for absent in ["local", ".a:", "plain", ".w:"] {
        assert!(
            !found.iter().any(|row| row.contains(absent)),
            "{absent}: {found:#?}"
        );
    }
}

#[test]
fn a_property_may_be_named_by_a_keyword() {
    let text = "\
export interface Config {
  readonly default: string;
  readonly export?: boolean;
  readonly readonly?: boolean;
  readonly enum: readonly string[];
}
";
    let expected = [
        "field Config.default:2",
        "field Config.export:3",
        "field Config.readonly:4",
        "field Config.enum:5",
    ];
    holds("web/config.ts", text, &expected);
}

/// `</b>}</i>` and `/>{x}</i>` are tags, not regular expressions: read as
/// one, its `}` was lost and the rest of the file fell inside the function.
#[test]
fn a_method_may_be_named_by_a_keyword() {
    holds(
        "store.ts",
        "\
class Store {
  delete(key: string) {
    if (key) { return 1 }
  }
  as<T>(name: string): this { return this }
  static async import(path: string) {
    for (const part of path) { drop(part) }
  }
  catch(run: () => void) { return this }
}
export const lib = {
  delete(key) { return key },
  in(list) { return list },
}
",
        &[
            "method Store.delete:2",
            "method Store.as:5",
            "method Store.import:6",
            "method Store.catch:9",
            "method lib.delete:12",
            "method lib.in:13",
        ],
    );
    let made = listed("a.ts", "class A {\n  static { if (x) { y() } }\n}\n");
    assert_eq!(made, ["class A:1"]);
}

#[test]
fn jsx_tags_do_not_swallow_the_braces_after_them() {
    let text = "\
export function List(props: Props) {
  return <i>{(row) => <b title={row.t}>{row.text}</b>}</i>;
}
export function Row(props: Props) {
  return <i><b a={1} />{(row) => <b c={row} />}</i>;
}
export type RowProps = { title: string };
export const clean = (text: string) => { return text.replace(/>}/g, ''); };
export function last() {}
";
    assert_eq!(
        listed("web/list.tsx", text),
        [
            "function List:1",
            "function Row:4",
            "type RowProps:7",
            "field RowProps.title:7",
            "function clean:8",
            "function last:9",
        ]
    );
}

#[test]
fn python_classes_hold_their_attributes_and_values() {
    let text = "\
class Color(str, enum.Enum):
    RED = \"red\"
    _ignore_ = []
    def label(self):
        self.cached = 1
        self.cached = 2
        local = 3
class Shade(Color):
    BLUE = 3
@dataclass
class User:
    id: int
    tags: list[str] = field(
        default_factory=list)
Point = namedtuple(\"Point\", \"x y\")
A, B = 1, 2
";
    assert_eq!(
        listed("app/models.py", text),
        [
            "class Color:1",
            "variant Color.RED:2",
            "field Color._ignore_:3",
            "method Color.label:4",
            "field Color.cached:5",
            "class Shade:8",
            "variant Shade.BLUE:9",
            "class User:11",
            "field User.id:12",
            "field User.tags:13",
            "class Point:15",
            "const A:16",
            "const B:16",
        ]
    );
}

#[test]
fn go_groups_and_structs_hold_every_name() {
    let text = "\
package a
const (
\tRed Color = iota
\tGreen
)
type (
\tPair struct { L, R int }
)
type Server struct {
\t*http.Server
\tAddr string `json:\"addr\"`
}
type Store interface {
\tGet(id string) error
}
func run() {
\tx := Server{Addr: \"a\"}
}
";
    assert_eq!(
        listed("a/a.go", text),
        [
            "const Red:3",
            "const Green:4",
            "struct Pair:7",
            "field Pair.L:7",
            "field Pair.R:7",
            "struct Server:9",
            "field Server.Server:10",
            "field Server.Addr:11",
            "interface Store:13",
            "method Store.Get:14",
            "function run:16",
        ]
    );
}

#[test]
fn c_family_types_hold_their_members_and_macros_their_names() {
    let c = "\
#ifndef NODE_H
#define NODE_H
#define MAX_LEN 10
typedef struct node { int value; struct node *next, *prev; int (*cb)(int); } node_t;
typedef enum { ON, OFF } state;
enum { ANON };
static int counter = 0;
struct fwd;
int add(int a, int b) { int local = 1; return a; }
";
    holds(
        "c/node.h",
        c,
        &[
            "macro MAX_LEN:3",
            "field node.value:4",
            "field node.next:4",
            "field node.prev:4",
            "field node.cb:4",
            "type node_t:4",
            "enum state:5",
            "variant state.OFF:5",
            "const ANON:6",
            "variable counter:7",
        ],
    );
    let found = listed("c/node.h", c);
    for absent in ["NODE_H", "local", "fwd"] {
        assert!(!found.iter().any(|row| row.contains(absent)), "{found:#?}");
    }
    let cpp = "\
namespace app {
class Widget {
public:
  int width_ = 0, height_{1};
  enum class Kind { Small, Large };
};
using Id = int;
constexpr int kLimit = 3;
}
extern \"C\" {
int api(int a);
}
";
    holds(
        "c/widget.cpp",
        cpp,
        &[
            "field Widget.width_:4",
            "field Widget.height_:4",
            "variant Kind.Large:5",
            "type app.Id:7",
            "const app.kLimit:8",
            "function api:11",
        ],
    );
    let java = "\
class A {
  private final Map<String, Integer> counts = new HashMap<>();
  enum Color { RED(\"r\"), GREEN; private final String code; }
  void run() { int local = 1; }
}
record Point(int x, int y) {}
";
    assert_eq!(
        listed("a/A.java", java),
        [
            "class A:1",
            "field A.counts:2",
            "enum A.Color:3",
            "variant Color.RED:3",
            "variant Color.GREEN:3",
            "field Color.code:3",
            "method A.run:4",
            "class Point:6",
            "field Point.x:6",
            "field Point.y:6",
        ]
    );
    let kotlin = "\
class User(val id: Int, plain: Int) {
    private var count = 0
}
enum class Color { RED, GREEN }
const val LIMIT = 3
";
    assert_eq!(
        listed("a/A.kt", kotlin),
        [
            "class User:1",
            "field User.id:1",
            "field User.count:2",
            "enum Color:4",
            "variant Color.RED:4",
            "variant Color.GREEN:4",
            "const LIMIT:5",
        ]
    );
}

#[test]
fn a_type_named_after_its_block_keeps_its_spelling() {
    let text = "typedef struct { int e; } ExtName;\nstatic struct { int e; } theConfig;\n";
    let found = extract("c/names.h", text.as_bytes(), false).symbols;
    let shown = |line: u32| {
        let named = found.iter().find(|symbol| symbol.line == line);
        named.map(|symbol| display_name(Some(&symbol.sig), &symbol.name.to_lowercase()))
    };
    assert_eq!(shown(1).as_deref(), Some("ExtName"));
    assert_eq!(shown(2).as_deref(), Some("theConfig"));
}

/// An attribute, an export macro or a function's return type is not the type
/// a header defines, and an unnamed block's fields belong to what holds it.
#[test]
fn c_type_headers_name_what_they_define() {
    let text = "\
class LLVM_ABI Module final : public Base { int depth; };
struct __attribute__((packed)) Header { int kind; } PACKED;
struct Node *make_node(void) { return 0; }
struct Node value_of(int a) { return x; }
static struct Node nodes[] = { { 1 } };
static SQLITE_WSD struct Global { int isInit; } global_state;
struct Expr {
  union { int iJoin; struct { int iAddr; } sub; } w;
  void (SQLITE_CDECL*log)(int);
  int (*step)(void *);
};
static struct { int port; } config = { 1 };
extern \"C\" { typedef struct { int e; } Ext; }
static __attribute__((noinline)) int slow(int a) { return a; }
int last;
";
    assert_eq!(
        listed("src/types.cpp", text),
        [
            "class Module:1",
            "field Module.depth:1",
            "struct Header:2",
            "field Header.kind:2",
            "function make_node:3",
            "function value_of:4",
            "variable nodes:5",
            "struct Global:6",
            "field Global.isInit:6",
            "variable global_state:6",
            "struct Expr:7",
            "field Expr.iJoin:8",
            "field Expr.iAddr:8",
            "field Expr.sub:8",
            "field Expr.w:8",
            "field Expr.log:9",
            "field Expr.step:10",
            "variable config:12",
            "field config.port:12",
            "struct Ext:13",
            "field Ext.e:13",
            "function slow:14",
            "variable last:15",
        ]
    );
}

#[test]
fn a_declaration_longer_than_the_header_limit_keeps_its_name() {
    let rows: String = (0..200).map(|n| format!("  call({n}),\n")).collect();
    let text = format!("export const table = build(\n{rows});\nexport const after = 1;\n");
    assert_eq!(
        listed("web/table.ts", &text),
        ["const table:1", "const after:203"]
    );
}

fn found(repo: &TestRepo, name: &str) -> Result<Vec<SymbolRef>, Box<dyn std::error::Error>> {
    match resolve(&repo.reader()?, &Target::Auto(name.into()))? {
        Resolved::Symbols { symbols, .. } => Ok(symbols),
        other => Err(format!("{name}: {other:?}").into()),
    }
}

/// `kind path:line` of each definition a name resolves to.
fn places(repo: &TestRepo, name: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(found(repo, name)?
        .iter()
        .map(|symbol| {
            let kind = symbol.kind.map_or("?", SymbolKind::name);
            format!("{kind} {}:{}", symbol.file.path, symbol.line)
        })
        .collect())
}

const IDS: &str = "\
macro_rules! opaque_id {
    ($(#[$doc:meta])* $name:ident, $prefix:literal) => {
        pub struct $name(String);
    };
}
macro_rules! show {
    ($name:ident) => { impl std::fmt::Display for $name {} };
}
macro_rules! counter {
    ($name:ident, $zero:expr) => { pub struct $name(u64); };
}
macro_rules! generation { ($name:ident) => { counter!($name, false); }; }
opaque_id! { SessionId, \"ses\" }
show!(SessionId);
generation!(Epoch);
";

#[test]
fn a_macro_call_declares_only_what_its_rules_do() -> TestResult {
    let mut repo = TestRepo::build(
        "macro-made",
        &[
            ("src/ids.rs", IDS),
            (
                "src/more.rs",
                "crate::opaque_id!(ToolCallId, \"call\");\nshow!(Lonely);\nunknown! { Guessed, 1 }\n",
            ),
            (
                "src/codes.rs",
                "macro_rules! codes { ($($name:ident => $text:literal),+) => { pub enum Code { $($name),+ } }; }\ncodes!(NotFound => \"nf\", Refused => \"no\");\n",
            ),
        ],
    )?;
    assert_eq!(places(&repo, "SessionId")?, ["struct src/ids.rs:13"]);
    assert_eq!(places(&repo, "ToolCallId")?, ["struct src/more.rs:1"]);
    assert_eq!(places(&repo, "Epoch")?, ["struct src/ids.rs:15"]);
    for name in ["Refused", "Code::Refused"] {
        assert_eq!(places(&repo, name)?, ["variant src/codes.rs:2"], "{name}");
    }
    assert!(found(&repo, "Lonely").is_err(), "show! declares nothing");
    // Nothing indexed says what `unknown!` does, so its name is worth a guess.
    assert_eq!(places(&repo, "Guessed")?, ["type src/more.rs:3"]);
    // Once the macro stops declaring it, no stale answer is left.
    repo.edit("src/ids.rs", &IDS.replace("pub struct $name(String);", ""))?;
    assert!(found(&repo, "ToolCallId").is_err());
    Ok(())
}

const GATE: &str = "\
pub struct Gate {
    pub removes_files: bool,
    depth: u32,
}
impl Gate {
    pub fn depth(&self) -> u32 {
        self.depth
    }
    fn is_open(&self) -> bool {
        let removes_files = true;
        removes_files && self.removes_files
    }
}
pub enum Effect {
    Allow,
    Deny,
}
fn allow() {}
";

#[test]
fn a_name_is_a_declaration_before_it_is_a_member() -> TestResult {
    let repo = TestRepo::build(
        "member-priority",
        &[
            ("src/gate.rs", GATE),
            (
                "src/other.rs",
                "pub struct Other {\n    pub removes_files: u8,\n    pub depth: u8,\n}\n",
            ),
        ],
    )?;
    // The getter comes first; its field and the other type's are told beside it.
    assert_eq!(places(&repo, "Gate::depth")?, ["method src/gate.rs:6"]);
    let also = namesakes(&repo.reader()?, &found(&repo, "Gate::depth")?)?;
    let also: Vec<(&str, u32)> = also
        .shown
        .iter()
        .map(|symbol| (symbol.file.path.as_str(), symbol.line))
        .collect();
    assert_eq!(also, [("src/gate.rs", 3), ("src/other.rs", 3)]);
    assert_eq!(
        places(&repo, "removes_files")?,
        ["field src/gate.rs:2", "field src/other.rs:2"]
    );
    for name in ["Gate.removes_files", "Gate::removes_files", "src/gate.rs:2"] {
        let [field] = found(&repo, name)?.try_into().map_err(|_| "one field")?;
        assert_eq!((field.line, field.kind), (2, Some(SymbolKind::Field)));
        assert_eq!(field.owner.map(|owner| owner.name), Some("Gate".to_owned()));
    }
    // An exact spelling beats a declaration in another case.
    assert_eq!(places(&repo, "Allow")?, ["variant src/gate.rs:15"]);
    assert_eq!(places(&repo, "allow")?, ["function src/gate.rs:18"]);
    Ok(())
}

#[test]
fn a_missing_member_suggests_its_own_types() -> TestResult {
    let repo = TestRepo::build(
        "member-suggestions",
        &[
            ("src/gate.rs", GATE),
            ("src/far.rs", "pub fn removes_filez() {}\n"),
        ],
    )?;
    let asked = Target::Auto("Gate.remove_files".into());
    let Resolved::NotFound { suggestions } = resolve(&repo.reader()?, &asked)? else {
        return Err("no such field".into());
    };
    assert_eq!(suggestions.first(), Some(&"Gate::removes_files".to_owned()));
    assert!(
        suggestions.iter().all(|name| name.starts_with("Gate::")),
        "{suggestions:?}"
    );
    Ok(())
}

/// A macro that makes an enum from a table of names and messages.
const CODES: &str = r#"
macro_rules! codes {
    ($($name:ident => $text:literal),*) => { pub enum Code { $($name),* } };
}
codes! { Deadline => "compute the deadline first", Other => "" }
"#;

/// One word of a description names many fields; listed as definitions they
/// would push the declarations it describes off the page.
#[test]
fn a_description_lists_declarations_and_a_name_lists_its_field() -> TestResult {
    let repo = TestRepo::build(
        "member-search",
        &[
            (
                "src/plan.rs",
                "pub struct Plan {\n    pub deadline: u64,\n}\n",
            ),
            (
                "src/clock.rs",
                "pub fn deadline(now: u64) -> u64 {\n    now\n}\n",
            ),
            ("src/codes.rs", CODES),
        ],
    )?;
    let kinds = |query: &str| -> Result<Vec<SymbolKind>, Box<dyn std::error::Error>> {
        let found = search(&repo.reader()?, &repo.root, &search_request(query))?;
        Ok(found
            .hits
            .iter()
            .filter_map(|hit| hit.symbol_kind)
            .collect())
    };
    let named = kinds("deadline")?;
    assert_eq!(named.first(), Some(&SymbolKind::Function), "{named:?}");
    for member in [SymbolKind::Field, SymbolKind::Variant] {
        assert!(named.contains(&member), "{named:?}");
    }
    // The type may answer for its field, after the function; the field never.
    let described = kinds("compute the deadline")?;
    assert_eq!(described.first(), Some(&SymbolKind::Function));
    assert!(
        !described.iter().any(|kind| kind.is_member()),
        "{described:?}"
    );
    Ok(())
}

/// `path:line` of every reference to `name`.
fn uses(repo: &TestRepo, name: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let request = refs_request(Target::Auto(name.into()));
    let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
        return Err(format!("{name} must resolve").into());
    };
    let mut out: Vec<String> = found
        .groups
        .iter()
        .flat_map(|group| {
            let path = &group.path;
            group
                .lines
                .iter()
                .map(move |at| format!("{path}:{}", at.line))
        })
        .collect();
    out.sort();
    Ok(out)
}

#[test]
fn references_to_a_member_skip_words_spelled_like_it() -> TestResult {
    let repo = TestRepo::build(
        "member-refs",
        &[
            ("src/lib.rs", "pub mod gate;\nmod user;\nmod apart;\n"),
            ("src/gate.rs", GATE),
            (
                "src/user.rs",
                "\
use crate::gate::{Effect, Gate};
fn build(removes_files: bool) -> Gate {
    Gate { removes_files, depth: 2 }
}
fn judge(effect: Effect, gate: &Gate) -> bool {
    let removes_files = gate.removes_files;
    matches!(effect, Effect::Allow) && removes_files
}
",
            ),
            (
                "src/apart.rs",
                "enum Mode {\n    Allow,\n}\nfn f(m: Mode) -> bool {\n    matches!(m, Mode::Allow)\n}\n",
            ),
        ],
    )?;
    assert_eq!(
        uses(&repo, "Gate.removes_files")?,
        ["src/gate.rs:11", "src/user.rs:3", "src/user.rs:6"]
    );
    assert_eq!(uses(&repo, "Effect::Allow")?, ["src/user.rs:7"]);
    let request = impact_request(Target::Auto("Effect::Allow".into()));
    let Answer::Found(impact) = impact_with_source(&repo.reader()?, Some(&repo.root), &request)?
    else {
        return Err("Effect::Allow must resolve".into());
    };
    let callers: Vec<&str> = impact
        .callers
        .items
        .iter()
        .filter(|caller| caller.depth == 1)
        .map(|caller| caller.path.as_str())
        .collect();
    assert_eq!(callers, ["src/user.rs"]);
    assert_eq!(impact.callers.items[0].via, CallerVia::Imports);
    Ok(())
}

#[test]
fn an_outline_names_members_beside_their_type() -> TestResult {
    let fields: String = (0..12).map(|n| format!("    f{n}: u8,\n")).collect();
    let text = format!("struct Wide {{\n{fields}}}\nenum Kind {{ A, B }}\nfn last() {{}}\n");
    let repo = TestRepo::build("member-outline", &[("src/wide.rs", &text)])?;
    let request = OutlineRequest::new(Target::Auto("src/wide.rs".into()));
    let Answer::Found(found) = outline(&repo.reader()?, &request)? else {
        return Err("the file must resolve".into());
    };
    let rows: Vec<(&str, usize, usize)> = found
        .entries
        .iter()
        .map(|entry| {
            let members = &entry.members;
            (entry.name.as_str(), members.names.len(), members.total)
        })
        .collect();
    assert_eq!(rows, [("Wide", 8, 12), ("Kind", 2, 2), ("last", 0, 0)]);
    Ok(())
}

#[test]
fn members_of_any_language_are_found_and_told_from_words_like_them() -> TestResult {
    let swift = "\
enum Mode {
    case open, shut
}
struct Gate {
    var depth: Int
    func widen() -> Int { return self.depth }
}
func pick(gate: Gate) -> Mode {
    let depth = gate.depth
    print(depth)
    return depth > 3 ? .open : Mode.shut
}
func make() -> Gate { return Gate(depth: 4) }
struct Pond {
    var depth: Int
}
";
    let php = "\
<?php
enum Suit {
    case Hearts;
    case Spades;
    public static function first(): self { return self::Hearts; }
}
class Order {
    public int $total = 0;
    function add(int $total) {
        $this->total += $total;
    }
}
function best(): Suit { return Suit::Hearts; }
function other() { return Card::Hearts; }
";
    let haskell = "\
module Shape where
data Shape = Circle Float | Square Float
area :: Shape -> Float
area (Circle r) = r * r
area (Square s) = s * s
";
    let repo = TestRepo::build(
        "listed-members",
        &[
            ("Sources/Gate.swift", swift),
            ("src/Order.php", php),
            (
                "Sources/Door.swift",
                "func shutAll() {\n    apply(.open)\n    let open = 1\n}\n",
            ),
            ("src/color.h", "enum { RED, BLUE };\n"),
            ("src/paint.c", "int pick(void) { return RED; }\n"),
            ("src/Shape.hs", haskell),
        ],
    )?;
    for (name, place) in [
        ("Mode.open", "variant Sources/Gate.swift:2"),
        ("Gate.depth", "field Sources/Gate.swift:5"),
        ("Suit::Hearts", "variant src/Order.php:3"),
        ("Order.total", "field src/Order.php:8"),
        ("Shape.Circle", "variant src/Shape.hs:2"),
    ] {
        assert_eq!(places(&repo, name)?, [place], "{name}");
    }
    let lines = |name: &str| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let found = uses(&repo, name)?;
        let line = |place: &String| place.rsplit(':').next().unwrap_or("").to_owned();
        Ok(found.iter().map(line).collect())
    };
    let open = uses(&repo, "Mode.open")?;
    assert_eq!(open, ["Sources/Door.swift:2", "Sources/Gate.swift:11"]);
    assert_eq!(uses(&repo, "RED")?, ["src/paint.c:1"]);
    assert_eq!(lines("Gate.depth")?, ["13", "6", "9"]);
    assert_eq!(lines("Suit::Hearts")?, ["13", "5"]);
    assert_eq!(lines("Order.total")?, ["10"]);
    assert_eq!(lines("Shape.Circle")?, ["4"]);
    Ok(())
}

#[test]
fn another_types_member_of_the_name_is_no_use_of_it() -> TestResult {
    let script = "\
export interface Env { depth: number }
export type Pond = {
    depth: number
};
export const fallback: Env = { depth: 1 };
export const read = (env: Env) => env.depth;
";
    let repo = TestRepo::build("member-homonyms", &[("src/env.ts", script)])?;
    assert_eq!(uses(&repo, "Env.depth")?, ["src/env.ts:5", "src/env.ts:6"]);
    Ok(())
}

#[test]
fn an_enum_of_any_size_keeps_every_value() {
    let values: String = (0..3000)
        .map(|n| format!("    CODE_{n} = {n};\n"))
        .collect();
    let text = format!("syntax = \"proto3\";\nenum Code {{\n{values}}}\nmessage After {{}}\n");
    let found = extract("api/code.proto", text.as_bytes(), false).symbols;
    let kinds = |kind| found.iter().filter(|symbol| symbol.kind == kind).count();
    assert_eq!(kinds(SymbolKind::Variant), 3000);
    assert!(found.iter().any(|symbol| symbol.name == "After"));
}

/// Every file of a package says the package's name, which is no use of a field
/// called like it.
#[test]
fn a_package_line_is_no_use_of_a_field_called_like_the_package() -> TestResult {
    let repo = TestRepo::build(
        "members-package",
        &[
            (
                "com/acme/notes/Model.kt",
                "package com.acme.notes\n\nclass Model {\n    val notes = 1\n}\n",
            ),
            (
                "com/acme/notes/ui/Screen.kt",
                "package com.acme.notes.ui\n\nimport com.acme.notes.Model\n\nfun show(m: Model) = m.notes\n",
            ),
            ("swift/Show.swift", "package let shown = Model().notes\n"),
            (
                "com/acme/notes/Plain.java",
                "package com.acme.notes;\n\nclass Plain { }\n",
            ),
        ],
    )?;
    let lines = uses(&repo, "com/acme/notes/Model.kt:4")?;
    assert_eq!(
        lines,
        ["com/acme/notes/ui/Screen.kt:5", "swift/Show.swift:1"]
    );
    Ok(())
}
