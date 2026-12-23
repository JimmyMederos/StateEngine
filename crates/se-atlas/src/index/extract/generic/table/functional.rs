//! Functional languages, and those that prove things.
use super::{
    C_LIKE, DASHES, HASH, LexSpec, Shape, Spec, SymbolKind::*, def, ends, feature::*, none, one,
    trait_of::*, with,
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
        tag: "purescript",
        ext: "purs",
        lex: LexSpec {
            features: NESTED | CHAR | TRIPLE,
            ..BRACED_COMMENTS
        },
        name_chars: "'",
        shape: Shape::Indent,
        forms: &[
            one("module @.", Module),
            def("data|newtype @A", Type),
            def("class ... <= @A", Interface),
            def("class @A", Interface),
            def("instance @ ::|:", Impl),
            def("instance @A", Impl),
            def("type @A", Type),
            one("foreign import ~data @", Function),
            none("import|derive|infixl|infixr|infix"),
        ],
        imports: &["import @."],
        roots: "src test",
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
        tag: "idris",
        ext: "idr lidr agda",
        lex: BRACED_COMMENTS,
        name_chars: "'",
        shape: Shape::Indent,
        mods: "public export private partial total covering abstract",
        forms: &[
            one("module @.", Module),
            def("data|record|codata @", Type),
            def("interface|class @A", Interface),
            def("namespace @", Namespace),
            none("import|open"),
        ],
        imports: &["import ~public @.", "open import @."],
        roots: "src",
        traits: EQUATIONS | SUM_TYPES | BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "lean",
        ext: "lean",
        lex: LexSpec {
            line: &["--"],
            blocks: &[("/-", "-/")],
            features: NESTED | CHAR | MULTILINE,
            ..DASHES
        },
        name_chars: "'?!",
        shape: Shape::Indent,
        mods: "private protected noncomputable partial unsafe scoped local",
        forms: &[
            def("def|theorem|lemma|abbrev|axiom|opaque @.", Function),
            def("structure @.", Struct),
            def("class ~inductive @.", Interface),
            def("inductive @.", Type),
            one("@ : @_", Field),
            def("instance @. :", Impl),
            def("macro|syntax @", Macro),
            one("namespace|section @.", Namespace),
        ],
        imports: &["import @."],
        traits: DECORATORS | BARE_CALLS | SUM_TYPES,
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
        tag: "sml",
        ext: "sml fun",
        lex: LexSpec {
            raw: &[],
            features: NESTED | MULTILINE,
            ..ML_COMMENTS
        },
        name_chars: "'",
        shape: Shape::Indent,
        forms: &[
            def("fun ' @_ @", Function),
            def("fun @", Function),
            one("val ~rec @", Variable),
            def("datatype|type|eqtype ~() @", Type),
            def("structure @", Module),
            def("signature @", Interface),
            def("functor @", Module),
            one("exception @", Type),
        ],
        imports: &["open @.", "use @\""],
        traits: SUM_TYPES | BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "rescript",
        ext: "res resi re rei",
        lex: LexSpec {
            quotes: b"\"",
            features: CHAR | BACKTICK | MULTILINE | NESTED,
            ..C_LIKE
        },
        name_chars: "'",
        forms: &[
            none("let _|()"),
            def("let ~rec @ = ~async () =>", Function),
            def("let ~rec @ = ~async () :", Function),
            def("let ~rec @ = ~async @_ =>", Function),
            def("let ~rec @ = ~async (", Function),
            def("let ~rec @", Variable),
            def("and @", Type),
            def("type ~rec|nonrec @", Type),
            def("module type @", Interface),
            def("module ~rec @", Module),
            one("external @", Function),
            one("exception @", Type),
        ],
        imports: &["open ~! @.", "include @.", "@module ( @\""],
        roots: "src",
        traits: SUM_TYPES | DECORATORS | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "gleam",
        ext: "gleam",
        lex: LexSpec {
            quotes: b"\"",
            features: MULTILINE,
            ..C_LIKE
        },
        mods: "pub opaque",
        public: "pub",
        forms: &[
            def("fn @", Function),
            def("type @", Type),
            one("const @", Const),
        ],
        imports: &["import @."],
        roots: "src test",
        traits: SUM_TYPES | DECORATORS,
        family: "elixir",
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
    Spec {
        tag: "tlaplus",
        ext: "tla",
        lex: LexSpec {
            line: &["\\*"],
            blocks: &[("(*", "*)")],
            quotes: b"\"",
            features: NESTED,
            ..LexSpec::PLAIN
        },
        shape: Shape::Indent,
        forms: &[
            one("... module @", Module),
            def("@ ~() ==", Function),
            one("constant|constants @ ~,", Const),
            one("variable|variables @ ~,", Variable),
        ],
        imports: &["extends @ ~,", "... instance @"],
        traits: FOLDS_CASE,
        ..Spec::NONE
    },
    Spec {
        tag: "coq",
        ext: "coq",
        lex: ML_COMMENTS,
        name_chars: "'",
        shape: Shape::Dot,
        mods: "Local Global Program",
        forms: &[
            def(
                "Definition|Fixpoint|Function|CoFixpoint|Theorem|Lemma|Corollary|Proposition|Example|Fact|Remark @",
                Function,
            ),
            def("Inductive|CoInductive|Variant @", Type),
            def("Record|Structure @", Struct),
            def("Class @", Interface),
            def("Instance @", Impl),
            one("Module ~Type @", Module),
            one("Section @", Namespace),
            one("Ltac @", Macro),
            one("Axiom|Parameter|Hypothesis|Variable @", Const),
        ],
        imports: &[
            "Require ~Import|Export @.",
            "From ... Require ~Import|Export @.",
        ],
        traits: SUM_TYPES | BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "dhall",
        ext: "dhall",
        lex: LexSpec {
            features: NESTED,
            ..BRACED_COMMENTS
        },
        shape: Shape::Indent,
        forms: &[
            with("let @ = \\", Function, Shape::Line),
            with("let @", Variable, Shape::Line),
        ],
        imports: &["./"],
        traits: SUM_TYPES | BARE_CALLS,
        ..Spec::NONE
    },
];
