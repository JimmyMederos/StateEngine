//! Functional languages.
use super::{
    DASHES, HASH, LexSpec, Shape, Spec, SymbolKind::*, def, ends, feature::*, none, one,
    trait_of::*,
};

const BRACED_COMMENTS: LexSpec = LexSpec {
    blocks: &[("{-", "-}")],
    features: NESTED | CHAR | MULTILINE,
    ..DASHES
};
const ML_COMMENTS: LexSpec = LexSpec {
    blocks: &[("(*", "*)")],
    quotes: b"\"",
    raw: &[("{|", "|}")],
    features: NESTED | CHAR | MULTILINE,
    ..LexSpec::PLAIN
};
const PERCENT: LexSpec = LexSpec {
    line: &["%"],
    quotes: b"\"'",
    features: MULTILINE | DOLLAR_CHAR,
    ..LexSpec::PLAIN
};

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "haskell",
        ext: "hs lhs hsc hs-boot",
        run: "runhaskell runghc stack",
        lex: BRACED_COMMENTS,
        name_chars: "'",
        shape: Shape::Indent,
        forms: &[
            one("module @.", Module),
            def("data|newtype ~family|instance () => @A", Type),
            def("data|newtype ~family|instance @A", Type),
            def("class ... => @A", Interface),
            def("class @A", Interface),
            def("instance ... => @.", Impl),
            def("instance @.", Impl),
            def("type ~family|instance @A", Type),
            one("pattern @A", Function),
            one("foreign import ... @ ::", Function),
            none("import|deriving|infixl|infixr|infix"),
        ],
        imports: &["import ~safe ~qualified ~@\" @."],
        roots: "src lib app test tests library",
        traits: EQUATIONS | SUM_TYPES | BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "elm",
        ext: "elm",
        lex: LexSpec {
            features: NESTED | CHAR | TRIPLE,
            ..BRACED_COMMENTS
        },
        shape: Shape::Indent,
        forms: &[
            one("~port|effect module @.", Module),
            one("port @ :", Function),
            def("type alias @A", Struct),
            def("type @A", Type),
            none("import"),
        ],
        imports: &["import @."],
        roots: "src",
        traits: EQUATIONS | SUM_TYPES | BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "ocaml",
        ext: "ml mli mll mly eliom ocamlinit",
        run: "ocaml",
        lex: ML_COMMENTS,
        name_chars: "'",
        shape: Shape::Indent,
        forms: &[
            none("let open|()|_"),
            none("let ()"),
            def("let ~rec|nonrec @ =|:", Variable),
            def("let ~rec|nonrec|%... @", Function),
            def("and () @ =", Type),
            def("and ' @ @ =", Type),
            def("and @", Function),
            def("type ~nonrec () @", Type),
            def("type ~nonrec ~+ ' @ @", Type),
            def("type ~nonrec @", Type),
            def("module type @", Interface),
            def("module ~rec @", Module),
            def("class ~type ~virtual @", Class),
            def("method ~private|virtual @", Method),
            one("val ~mutable @", Function),
            one("external @", Function),
            one("exception @", Type),
        ],
        imports: &["open ~! @.", "include @."],
        roots: "src lib bin",
        traits: SUM_TYPES | BARE_CALLS | SHARES_FOLDER | NAMES_MODULES,
        ..Spec::NONE
    },
    Spec {
        tag: "fsharp",
        ext: "fs fsx fsi fsscript",
        run: "fsharpi",
        lex: LexSpec {
            line: &["//"],
            features: NESTED | CHAR | TRIPLE | MULTILINE,
            raw: &[],
            ..ML_COMMENTS
        },
        name_chars: "'",
        shape: Shape::Indent,
        mods: "static abstract override default private internal public",
        forms: &[
            none("let! |let ()|let _"),
            def(
                "let ~rec|inline|mutable|private|internal ~inline @ =|:",
                Variable,
            ),
            def(
                "let ~rec|inline|mutable|private|internal ~inline @",
                Function,
            ),
            def("and ~private|internal @", Type),
            def("type ~private|internal|public @ ~<> () ~as ~@_ =", Class),
            def("type ~private|internal|public @ ~<> = {", Struct),
            def("type ~private|internal|public @", Type),
            def("module ~rec|private|internal @. = ", Module),
            one("module ~rec @.", Module),
            one("namespace ~rec|global @.", Namespace),
            def("member ~val|inline|private|internal @.", Method),
            def("static member ~val|inline @.", Method),
            one("exception @", Type),
            one("abstract ~member @", Method),
        ],
        imports: &["open ~type @.", "#load @\""],
        roots: "src",
        traits: SUM_TYPES | BARE_CALLS | DECORATORS,
        family: "csharp",
        ..Spec::NONE
    },
    Spec {
        tag: "elixir",
        ext: "ex exs heex leex",
        names: "mix.lock",
        run: "elixir iex mix",
        lex: LexSpec {
            interpolation: "#{",
            features: HASH_AFTER_SPACE | TRIPLE | MULTILINE | SIGILS,
            ..HASH
        },
        name_chars: "?!",
        shape: ends("end", "rescue catch else after", "do"),
        forms: &[
            none(
                "\\@ doc|moduledoc|typedoc|spec|impl|behaviour|tag|moduletag|derive|enforce_keys|before_compile|after_compile|on_load|compile|dialyzer|deprecated|since|external_resource|describetag",
            ),
            def("defmodule @.", Module),
            def("defprotocol @.", Interface),
            def("defimpl @.", Impl),
            def(
                "def|defp|defguard|defguardp|defdelegate|defn|defnp @",
                Function,
            ),
            def("defmacro|defmacrop @", Macro),
            def("test @\"", Test),
            def("describe @\"", Test),
            def("property @\"", Test),
            one("schema @\" do", Table),
            one("field :@", Field),
            one("\\@ callback|macrocallback @", Function),
            one("\\@ type|typep|opaque @", Type),
            one("\\@ @", Const),
        ],
        imports: &["alias|import|use|require @.", "code.require_file ( @\""],
        roots: "lib test web apps",
        traits: MANY_CLAUSES | BARE_CALLS | NAMES_MODULES,
        ..Spec::NONE
    },
    Spec {
        tag: "erlang",
        ext: "erl hrl escript xrl yrl",
        names: "rebar.config",
        run: "escript",
        lex: PERCENT,
        name_chars: "@",
        shape: Shape::Dot,
        forms: &[
            one("- module ( @*", Module),
            def("- record ( @*", Struct),
            def("- define ( @", Macro),
            def("- type|opaque|nominal @", Type),
            def("- callback @", Function),
            none("-"),
        ],
        imports: &[
            "- include_lib|include ( @\"",
            "- import ( @",
            "- behaviour|behavior ( @",
        ],
        roots: "src include test",
        traits: CLAUSES | NAMES_MODULES,
        family: "elixir",
        ..Spec::NONE
    },
    Spec {
        tag: "prolog",
        ext: "pro prolog plt",
        run: "swipl gprolog",
        scopes: &[":"],
        lex: LexSpec {
            blocks: &[("/*", "*/")],
            ..PERCENT
        },
        shape: Shape::Dot,
        forms: &[one(":- module ( @*", Module), none(":-")],
        imports: &[":- use_module|ensure_loaded|consult|include ( ~library ~( @*"],
        traits: CLAUSES,
        ..Spec::NONE
    },
];
