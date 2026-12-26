//! Build files, infrastructure and configuration that is code.
use super::{
    HASH, LexSpec, Shape, Spec, SymbolKind::*, def, ends, feature::*, none, one, trait_of::*, with,
};

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "terraform",
        ext: "tf tfvars hcl nomad tofu tftest",
        lex: LexSpec {
            line: &["#", "//"],
            blocks: &[("/*", "*/")],
            quotes: b"\"",
            interpolation: "${",
            features: HASH_AFTER_SPACE | HEREDOC,
            ..LexSpec::PLAIN
        },
        name_chars: "-",
        forms: &[
            def("resource|data|ephemeral @\" @\"", Struct),
            def("module @\"", Module),
            def("provider @\"", Module),
            def("variable @\"", Variable),
            def("output|check @\"", Const),
            def("run|job|group|task|source|build @\"", Section),
            def(
                "@=locals|terraform|moved|import|remote_state|inputs {",
                Namespace,
            ),
            one("@ =", Key),
        ],
        imports: &["source = @\"", "~config_path|path = @\""],
        index: "main",
        traits: SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "nix",
        ext: "nix",
        run: "nix nix-shell",
        lex: LexSpec {
            blocks: &[("/*", "*/")],
            quotes: b"\"",
            raw: &[("''", "''")],
            interpolation: "${",
            features: HASH_AFTER_SPACE | MULTILINE,
            ..HASH
        },
        name_chars: "-'",
        shape: Shape::Semicolon,
        forms: &[
            none("inherit|if|then|else|assert|with"),
            def("@. = @_ :", Function),
            def("@. = {} :|\\@", Function),
            def("@. =", Key),
        ],
        imports: &["./"],
        index: "default",
        traits: BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "starlark",
        ext: "bzl bazel star starlark sky bxl build",
        names: "build workspace build.bazel workspace.bazel module.bazel tiltfile buck targets",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | TRIPLE,
            ..HASH
        },
        shape: Shape::Indent,
        forms: &[def("def @ (", Function), one("@ =", Variable)],
        imports: &["load ( @\""],
        index: "build",
        traits: NAMED_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "cmake",
        ext: "cmake",
        names: "cmakelists.txt",
        lex: LexSpec {
            blocks: &[("#[[", "]]")],
            quotes: b"\"",
            features: HASH_AFTER_SPACE | MULTILINE | LONG_BRACKETS,
            ..HASH
        },
        name_chars: "-",
        shape: Shape::Line,
        scopes: &["::"],
        forms: &[
            with("function ( @", Function, ends("endfunction", "", "")),
            with("macro ( @", Macro, ends("endmacro", "", "")),
            one(
                "add_library|add_executable|add_custom_target|qt_add_executable|qt_add_library|cuda_add_library ( @",
                Target,
            ),
            one("add_test ( ~NAME @", Test),
            one(
                "set|option|find_package|find_library|find_path ( @",
                Variable,
            ),
            one("project ( @", Module),
        ],
        imports: &["include ( @/", "add_subdirectory ( @/"],
        roots: "cmake cmake/modules",
        index: "cmakelists",
        traits: FOLDS_CASE,
        ..Spec::NONE
    },
    Spec {
        tag: "just",
        ext: "just",
        names: "justfile .justfile",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | BACKTICK | TRIPLE | RAW_SINGLE,
            ..HASH
        },
        name_chars: "-",
        shape: Shape::Indent,
        mods: "export private",
        forms: &[
            none("set|if|else"),
            one("alias @ :=", Target),
            one("@ :=", Variable),
            def("~\\@ @ :", Target),
            def("~\\@ @ ... :", Target),
        ],
        imports: &["import|import? @\"", "mod|mod? ~@ @\"", "mod @"],
        traits: DECORATORS | BARE_CALLS,
        ..Spec::NONE
    },
];
