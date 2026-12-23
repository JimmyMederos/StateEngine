//! Build files, infrastructure and configuration that is code.
use super::{
    C_LIKE, HASH, LexSpec, Role, Shape, Spec, SymbolKind::*, def, ends, feature::*, none, one,
    trait_of::*, with,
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
        tag: "meson",
        names: "meson.build meson_options.txt meson.options",
        ext: "meson",
        lex: LexSpec {
            quotes: b"'",
            features: HASH_AFTER_SPACE | TRIPLE,
            ..HASH
        },
        shape: Shape::Line,
        forms: &[
            one(
                "~@ ~= executable|library|static_library|shared_library|both_libraries|shared_module|custom_target|run_target|jar ( @\"",
                Target,
            ),
            one("project|option ( @\"", Module),
            one("test|benchmark ( @\"", Test),
            one("@ =", Variable),
        ],
        imports: &["subdir ( @\""],
        index: "meson",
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
    Spec {
        tag: "puppet",
        ext: "epp",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | MULTILINE,
            interpolation: "${",
            ..HASH
        },
        forms: &[
            def("class|type ~:: @.", Class),
            def("define|function ~:: @.", Function),
            def("node @*", Module),
        ],
        imports: &["include|contain|require ~:: @."],
        ..Spec::NONE
    },
    Spec {
        tag: "bicep",
        ext: "bicep bicepparam",
        lex: LexSpec {
            quotes: b"'",
            interpolation: "",
            features: TRIPLE,
            ..C_LIKE
        },
        forms: &[
            def("resource @", Struct),
            def("module @", Module),
            one("param|var|output @", Variable),
            one("type @", Type),
            one("func @", Function),
        ],
        imports: &["module @ @\"", "import ... from @\"", "using @\""],
        traits: DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "rego",
        ext: "rego",
        lex: LexSpec {
            quotes: b"\"",
            features: HASH_AFTER_SPACE | BACKTICK,
            ..HASH
        },
        forms: &[
            one("package @.", Namespace),
            none("import|some|every|not|else"),
            def("default @", Function),
            def("@ () ... {|if|:=|=", Function),
            def("@ {|if|contains|:=|=", Function),
            def("@ [] {|if", Function),
        ],
        imports: &["import @."],
        traits: MANY_CLAUSES,
        ..Spec::NONE
    },
    Spec {
        tag: "jsonnet",
        ext: "jsonnet libsonnet",
        lex: LexSpec {
            line: &["//", "#"],
            raw: &[("|||", "|||")],
            features: MULTILINE,
            ..C_LIKE
        },
        shape: Shape::Line,
        forms: &[
            one("local @ (", Function),
            one("local @ = function", Function),
            one("local @ =", Variable),
            one("@ () :|::|:::", Function),
            one("@ ::|:|+:|::+:", Key),
        ],
        imports: &["... import|importstr @\""],
        roots: "lib vendor",
        ..Spec::NONE
    },
    Spec {
        tag: "cue",
        ext: "cue",
        lex: LexSpec {
            quotes: b"\"",
            features: TRIPLE,
            ..C_LIKE
        },
        name_chars: "#",
        forms: &[
            one("package @", Module),
            def("@^# :", Struct),
            def("@ :", Key),
        ],
        imports: &["import ~@ @\""],
        traits: SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "pkl",
        ext: "pkl",
        lex: LexSpec {
            quotes: b"\"",
            features: TRIPLE | NESTED,
            ..C_LIKE
        },
        mods: "open abstract local hidden external fixed const",
        forms: &[
            one("module @.", Module),
            def("class @", Class),
            def("function @", Function),
            one("typealias @", Type),
            def("@ :|=|{", Key),
        ],
        imports: &["import|import*|amends|extends @\""],
        ..Spec::NONE
    },
    Spec {
        tag: "kconfig",
        ext: "kconfig",
        names: "kconfig kbuild.config",
        lex: LexSpec {
            features: HASH_AFTER_SPACE,
            ..HASH
        },
        shape: Shape::Indent,
        forms: &[def("config|menuconfig @", Key), one("menu @\"", Section)],
        imports: &["source|rsource|osource @\""],
        role: Role::Data,
        ..Spec::NONE
    },
    Spec {
        tag: "autoconf",
        ext: "ac m4 am",
        lex: LexSpec {
            line: &["#"],
            start: &["dnl"],
            features: HASH_AFTER_SPACE,
            ..LexSpec::PLAIN
        },
        shape: Shape::Line,
        forms: &[
            one(
                "AC_DEFUN|AC_DEFUN_ONCE|AU_DEFUN|m4_define|define ( [ @",
                Macro,
            ),
            one("define ( ~` @", Macro),
            one("AC_ARG_ENABLE|AC_ARG_WITH ( [ @", Variable),
            one("@ ~+ =", Variable),
        ],
        imports: &["m4_include|sinclude ( [ @/", "include @/"],
        traits: SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "ninja",
        ext: "ninja",
        lex: LexSpec {
            features: HASH_AFTER_SPACE,
            ..LexSpec::HASH_LIKE
        },
        name_chars: "./-$",
        shape: Shape::Indent,
        forms: &[
            def("rule|pool @", Function),
            one("build @ :", Target),
            one("@ =", Variable),
        ],
        imports: &["include|subninja @/"],
        ..Spec::NONE
    },
    Spec {
        tag: "nsis",
        ext: "nsi nsh",
        lex: LexSpec {
            line: &[";", "#"],
            blocks: &[("/*", "*/")],
            features: HASH_AFTER_SPACE,
            ..HASH
        },
        name_chars: ".",
        shape: ends("functionend sectionend !macroend", "", ""),
        forms: &[
            def("function @", Function),
            with("!macro @", Macro, Shape::Until("!macroend")),
            one("!define ~/ifndef @", Const),
            one("var ~/global @", Variable),
        ],
        imports: &["!include @/"],
        traits: FOLDS_CASE,
        ..Spec::NONE
    },
];
