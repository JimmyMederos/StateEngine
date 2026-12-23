//! Hardware description, assembly and device description.
use super::{
    C_LIKE, DASHES, LexSpec, Role, Shape, Spec, SymbolKind::*, def, ends, feature::*, none, one,
    trait_of::*, with,
};

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "verilog",
        ext: "v vh sv svh svi verilog",
        lex: LexSpec {
            quotes: b"\"",
            ..C_LIKE
        },
        name_chars: "$",
        shape: ends("end", "", ""),
        mods: "virtual static automatic extern pure local protected export rand randc",
        scopes: &["::"],
        forms: &[
            none("end|endmodule|endfunction|endtask|endclass|typedef class"),
            def("module|macromodule ~automatic|static @", Module),
            def("interface ~class @", Interface),
            def("package @", Namespace),
            def("program ~automatic @", Module),
            def("class @", Class),
            def("primitive @", Module),
            def(
                "checker|covergroup|property|sequence|clocking|constraint @",
                Function,
            ),
            def("function ~automatic|static ... @ (|;", Function),
            def("task ~automatic|static @", Function),
            with("typedef enum ... {} @ ;", Enum, Shape::Line),
            with("typedef struct|union ... {} @ ;", Struct, Shape::Line),
            with("} @ ;", Type, Shape::Line),
            one("typedef ... @ ;", Type),
            one("parameter|localparam ... @ =", Const),
            one("`define @", Macro),
        ],
        imports: &["`include @\"", "import @1 ::"],
        roots: "rtl src hdl include",
        traits: TYPED_ENDS,
        ..Spec::NONE
    },
    Spec {
        tag: "vhdl",
        ext: "vhd vhdl vho vht",
        lex: LexSpec {
            features: CHAR | NO_ESCAPE,
            ..DASHES
        },
        shape: ends("end", "begin", "is"),
        mods: "pure impure shared",
        forms: &[
            none("end"),
            def("entity @", Module),
            def("architecture @ of", Impl),
            def("package ~body @", Namespace),
            def("function|procedure @", Function),
            def("configuration @", Module),
            with("component @", Interface, ends("end", "", "")),
            with("@ : ~postponed process", Function, ends("end", "begin", "")),
            with("type @ is record", Struct, ends("end", "", "record")),
            with("type @ is (", Enum, Shape::Semicolon),
            with("type|subtype @ is", Type, Shape::Semicolon),
            one("constant @", Const),
            one("signal @", Variable),
        ],
        imports: &["use @. ;"],
        roots: "src hdl rtl",
        traits: FOLDS_CASE | TYPED_ENDS,
        ..Spec::NONE
    },
    Spec {
        tag: "assembly",
        ext: "s asm nasm yasm masm a51 inc68 65s sx",
        lex: LexSpec {
            line: &["//", ";", "#"],
            start: &["@", "*"],
            blocks: &[("/*", "*/")],
            quotes: b"\"",
            features: HASH_AFTER_SPACE,
            ..LexSpec::PLAIN
        },
        name_chars: ".$@?",
        shape: Shape::Section,
        traits: LABELS | FOLDS_CASE | BARE_CALLS,
        imports: &["#include|%include|.include|include @\"", "#include @<"],
        ..Spec::NONE
    },
    Spec {
        tag: "devicetree",
        ext: "dts dtsi dtso overlay",
        lex: LexSpec {
            quotes: b"\"",
            ..C_LIKE
        },
        name_chars: "-,.+",
        forms: &[
            def("@ : ... {", Key),
            def("@ {", Section),
            def("@ \\@ ... {", Section),
            def("& @ {", Section),
            one("#define @", Macro),
        ],
        imports: &["#include|/include/ @\"", "#include @<"],
        role: Role::Data,
        ..Spec::NONE
    },
    Spec {
        tag: "linker-script",
        ext: "ld lds ldscript",
        lex: C_LIKE,
        name_chars: ".",
        forms: &[
            def("@=SECTIONS|MEMORY|PHDRS", Section),
            def("@ ~() :", Key),
            one("@ =", Variable),
        ],
        imports: &["INCLUDE @/"],
        ..Spec::NONE
    },
    Spec {
        tag: "tablegen",
        ext: "td",
        lex: LexSpec {
            quotes: b"\"",
            ..C_LIKE
        },
        forms: &[
            def("class|multiclass @", Class),
            def("def|defm @", Variable),
        ],
        imports: &["include @\""],
        ..Spec::NONE
    },
];
