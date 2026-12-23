//! Compiled, general-purpose languages.
use super::{
    C_LIKE, DASHES, HASH, LexSpec, Shape, Spec, SymbolKind::*, def, ends, feature::*, none, one,
    part, trait_of::*, with,
};

const ADA_END: Shape = ends("end", "begin private exception is", "is");
const PASCAL_END: Shape = ends(
    "end",
    "begin var const type label uses asm private public protected published strict case",
    "",
);

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "swift",
        ext: "swift swiftinterface",
        run: "swift",
        lex: LexSpec {
            quotes: b"\"",
            interpolation: "\\(",
            features: NESTED | TRIPLE,
            ..C_LIKE
        },
        mods: "public private fileprivate internal open package static class final override mutating nonmutating \
            required convenience lazy weak unowned dynamic optional indirect async nonisolated isolated prefix \
            postfix infix rethrows distributed consuming borrowing",
        forms: &[
            def("func @~", Function),
            def("class @.", Class),
            def("struct @.", Struct),
            def("enum @.", Enum),
            def("protocol @", Interface),
            def("extension @.", Impl),
            def("actor @", Class),
            def("macro @", Macro),
            one("typealias|associatedtype @", Type),
            def("@=init ~?|! ~<> (", Method),
            def("@=deinit|subscript ~<> {|(", Method),
            def("let @", Const),
            def("var @", Variable),
        ],
        imports: &["import ~class|struct|func|enum|protocol|var @."],
        traits: DECORATORS | ENUM_BODY | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "scala",
        ext: "scala sc sbt mill",
        run: "scala amm scala-cli",
        lex: LexSpec {
            quotes: b"\"",
            interpolation: "${",
            features: NESTED | TRIPLE | CHAR | BACKTICK,
            ..C_LIKE
        },
        mods: "public private protected override final implicit lazy sealed abstract inline transparent opaque infix \
            open case erased",
        forms: &[
            def("def @~", Function),
            def("class @", Class),
            def("trait @", Interface),
            def("package object @", Module),
            def("object @", Class),
            def("enum @", Enum),
            def("extension () def @", Function),
            def("given @ ~[] :|as", Const),
            one("package @.", Namespace),
            one("type @", Type),
            def("val @ :|=", Const),
            def("var @ :|=", Variable),
            def("test|it|property|scenario|feature ( @\"", Test),
        ],
        imports: &["import @."],
        roots: "src/main/scala src/test/scala src app",
        traits: DECORATORS | ENUM_BODY | SHARES_FOLDER,
        family: "java",
        ..Spec::NONE
    },
    Spec {
        tag: "dart",
        ext: "dart",
        run: "dart",
        lex: LexSpec {
            interpolation: "${",
            features: TRIPLE | NESTED,
            ..C_LIKE
        },
        mods: "abstract final const static external late base sealed interface mixin covariant factory augment",
        forms: &[
            def("class @", Class),
            def("mixin @", Class),
            def("extension type ~const @", Class),
            def("extension @ ~<> on", Impl),
            def("enum @", Enum),
            one("typedef @ ~<> =", Type),
            one("typedef ... @ (", Type),
            def("factory @. (", Method),
            def("@A . @ ( ... ) ~: {|;|:", Method),
            def("... get @ {|=>|async|;", Function),
            def("get @ {|=>|async|;", Function),
            def("set @ (", Function),
            def("@A ( ~this. ... ) ;|:|{", Method),
            one("const|final|var|late @ =", Const),
            one("const|final|late ... @ =", Const),
            one("final|late|static ... @ ;", Field),
        ],
        imports: &["import|export|part @\"", "part of @\""],
        roots: "lib lib/src",
        traits: TYPED_FUNCTIONS | ENUM_BODY | DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "objective-c",
        ext: "m mm",
        lex: C_LIKE,
        shape: Shape::Braces,
        mods: "static extern inline const NS_INLINE FOUNDATION_EXPORT UIKIT_EXTERN",
        forms: &[
            none("@interface|@protocol|@class ... ;"),
            none("#pragma"),
            with("@interface @", Class, Shape::Until("@end")),
            with("@implementation @", Impl, Shape::Until("@end")),
            with("@protocol @", Interface, Shape::Until("@end")),
            one("@property ... @ ;", Field),
            one("@property ... @ <eol>", Field),
            def(
                "typedef NS_ENUM|NS_OPTIONS|NS_CLOSED_ENUM|NS_ERROR_ENUM ( @. , @",
                Enum,
            ),
            def("typedef struct|union @", Struct),
            def("typedef enum @", Enum),
            def("struct @ {", Struct),
            def("enum @ {|:", Enum),
            one("#define @", Macro),
            one("typedef ... @ ;", Type),
            one("... const @ =|;", Const),
        ],
        imports: &["#import|#include @\"", "#import|#include @<", "@import @."],
        roots: "include src Sources",
        traits: SELECTOR_METHODS | TYPED_FUNCTIONS | ENUM_BODY,
        family: "cpp",
        ..Spec::NONE
    },
    Spec {
        tag: "d",
        ext: "d di",
        run: "rdmd dmd",
        lex: LexSpec {
            blocks: &[("/*", "*/"), ("/+", "+/")],
            quotes: b"\"",
            features: NESTED | BACKTICK | CHAR | MULTILINE,
            ..C_LIKE
        },
        mods: "public private protected package export static final abstract override pure nothrow const immutable \
            shared inout ref auto extern synchronized deprecated __gshared scope",
        forms: &[
            none("return"),
            one("module @.", Module),
            def("class @", Class),
            def("struct|union @", Struct),
            def("interface @", Interface),
            def("enum @ {|:", Enum),
            one("enum @ =", Const),
            one("enum @ @ =", Const),
            def("mixin template|template @", Macro),
            one("alias @ =", Type),
            one("alias @. @ ;", Type),
            def("@=unittest", Test),
            def("@ ( ... ) {", Function),
            one("@ =", Const),
        ],
        imports: &["import @.", "... import @. :"],
        roots: "source src",
        index: "package",
        traits: TYPED_FUNCTIONS | ENUM_BODY | DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "vala",
        ext: "vala vapi",
        lex: LexSpec {
            features: TRIPLE,
            ..C_LIKE
        },
        mods: "public private protected internal static abstract virtual override extern inline async const signal",
        forms: &[
            def("class @.", Class),
            def("struct @.", Struct),
            def("interface @.", Interface),
            def("enum|errordomain @.", Enum),
            def("namespace @.", Namespace),
            one("delegate ... @ (", Type),
        ],
        imports: &["using @."],
        traits: TYPED_FUNCTIONS | BARE_METHODS | ENUM_BODY | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "vlang",
        ext: "vsh vv",
        run: "v",
        lex: LexSpec {
            interpolation: "${",
            features: MULTILINE | BACKTICK,
            ..C_LIKE
        },
        mods: "pub mut __global",
        public: "pub",
        forms: &[
            one("module @", Module),
            def("fn () @", Method),
            def("fn @.", Function),
            def("struct|union @", Struct),
            def("interface @", Interface),
            def("enum @", Enum),
            one("type @", Type),
            one("const @", Const),
        ],
        imports: &["import @."],
        roots: "src",
        traits: ENUM_BODY | DECORATORS | SUM_TYPES | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "odin",
        ext: "odin",
        lex: LexSpec {
            features: NESTED | BACKTICK,
            ..C_LIKE
        },
        mods: "",
        forms: &[
            one("package @", Module),
            def("@ :: ~#force_inline|#force_no_inline proc", Function),
            def("@ :: struct|bit_field", Struct),
            def("@ :: union", Struct),
            def("@ :: enum", Enum),
            def("@ :: ~distinct bit_set|map|^", Type),
            one("@ :: distinct", Type),
            one("@ ::", Const),
            one("@ : ... : ", Const),
            one("@ :=", Variable),
            one("@ : ... ,", Field),
        ],
        imports: &["import ~@ @\"", "foreign import ~@ @\""],
        traits: ENUM_BODY | DECORATORS | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "nim",
        ext: "nim nims nimble",
        run: "nim nimr",
        lex: LexSpec {
            blocks: &[("#[", "]#")],
            quotes: b"\"",
            features: NESTED | TRIPLE | CHAR,
            ..HASH
        },
        shape: Shape::Indent,
        forms: &[
            def("proc|func|method|iterator|converter @*", Function),
            def("template|macro @*", Macro),
            def("~type @ ~* ~[] ~{} = ~ref|ptr object", Class),
            def("~type @ ~* ~[] ~{} = ~ref|ptr tuple", Struct),
            def("~type @ ~* ~{} = enum", Enum),
            def("~type @ ~* ~[] = concept", Interface),
            one("type @ ~* ~[] =", Type),
            one(
                "@ ~* ~[] = distinct|ref|ptr|proc|seq|array|Table|range|set",
                Type,
            ),
            one("const @ ~*", Const),
            one("let|var @ ~*", Variable),
            one("@ * =", Const),
            one("@ * :", Field),
            one("@A : @_", Field),
            def("suite|test @\" :", Test),
        ],
        imports: &["from @/ import", "import|include @/ ~,"],
        roots: "src",
        traits: BARE_CALLS | ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "ada",
        ext: "adb ads ada gpr",
        lex: LexSpec {
            features: CHAR | NO_ESCAPE,
            ..DASHES
        },
        shape: ADA_END,
        mods: "overriding private limited not abstract",
        forms: &[
            none("end"),
            def("package ~body @.", Module),
            def("project ~library|aggregate @.", Module),
            def("procedure|function|entry @\"", Function),
            def("procedure|function|entry @.", Function),
            def("task|protected ~type|body @", Class),
            with(
                "type @ ... is ... record",
                Struct,
                ends("end", "", "record"),
            ),
            with("type @ is ( ", Enum, Shape::Semicolon),
            with("type|subtype @", Type, Shape::Semicolon),
            one("@ : constant", Const),
            one("@ : exception", Type),
        ],
        imports: &["with @. ~,", "limited|private with @. ~,"],
        roots: "src",
        traits: FOLDS_CASE | TYPED_ENDS,
        ..Spec::NONE
    },
    Spec {
        tag: "pascal",
        ext: "pas dpr dpk lpr pp lfm",
        run: "instantfpc",
        lex: LexSpec {
            blocks: &[("{", "}"), ("(*", "*)")],
            quotes: b"'",
            features: NO_ESCAPE,
            ..C_LIKE
        },
        name_chars: "",
        shape: PASCAL_END,
        mods: "class strict private public protected published generic",
        forms: &[
            one("unit|program|library|package @.", Module),
            def(
                "procedure|function|constructor|destructor|operator @.",
                Function,
            ),
            none("@ = class of"),
            none("@ ~<> = class ;"),
            def("@ ~<> = ~packed class", Class),
            def("@ ~<> = ~packed record|object", Struct),
            def("@ ~<> = interface|dispinterface", Interface),
            with("@ = (", Enum, Shape::Semicolon),
            one("property @", Field),
            one("@ = ~^ @_", Type),
            one("const|resourcestring @ =|:", Const),
            one("@ =", Const),
        ],
        imports: &["uses @. ~,", "@. in @\""],
        roots: "src source",
        traits: FOLDS_CASE | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "fortran",
        ext: "f90 f95 f03 f08 f18 f for f77 ftn fpp pyf",
        lex: LexSpec {
            line: &["!"],
            start: &["|c", "|*"],
            quotes: b"\"'",
            features: NO_ESCAPE,
            ..LexSpec::PLAIN
        },
        shape: ends("end", "contains", ""),
        mods: "pure elemental recursive impure non_recursive",
        forms: &[
            none(
                "end|endif|enddo|endfunction|endsubroutine|endmodule|endprogram|endtype|endinterface|endselect",
            ),
            none("module procedure"),
            none("type|class (|is"),
            def("submodule () @", Module),
            def("module @ <eol>", Module),
            def("program @", Module),
            def("module subroutine @", Function),
            def("subroutine @", Function),
            def("function @", Function),
            def("... function @ (", Function),
            def("abstract interface", Interface),
            def("interface @", Interface),
            def("type , ... :: @", Struct),
            def("type ~:: @ <eol>", Struct),
            one("... parameter ~, ... :: @ =", Const),
        ],
        imports: &["use ~, ~intrinsic|non_intrinsic ~:: @", "~# include @\""],
        roots: "src",
        traits: FOLDS_CASE | TYPED_ENDS,
        ..Spec::NONE
    },
    Spec {
        tag: "cobol",
        ext: "cob cbl cpy cobol ccp",
        lex: LexSpec {
            line: &["*>"],
            start: &["7*", "7/", "|*"],
            quotes: b"\"'",
            features: NO_ESCAPE,
            ..LexSpec::PLAIN
        },
        name_chars: "-",
        shape: Shape::Line,
        forms: &[
            none(
                "exit|goback|continue|else|stop|end-if|end-perform|end-evaluate|end-read|end-call|end-exec|eject|skip1 ~run .",
            ),
            one("program-id|class-id|function-id . @", Module),
            part("@ section .", Section),
            part("@ . <eol>", Function),
            one("01|1|77|78|66 @", Variable),
            one("fd|sd @", Struct),
        ],
        imports: &["copy @*", "... call @\""],
        traits: FOLDS_CASE | BARE_CALLS | DIGIT_NAMES,
        ..Spec::NONE
    },
    Spec {
        tag: "vb",
        ext: "vb vbs bas frm vba cls",
        lex: LexSpec {
            line: &["'"],
            start: &["rem"],
            quotes: b"\"",
            features: NO_ESCAPE,
            ..LexSpec::PLAIN
        },
        shape: ends("end", "", ""),
        mods: "public private friend protected shared static overridable overrides mustoverride notoverridable \
            mustinherit notinheritable overloads shadows partial readonly writeonly default async iterator narrowing \
            widening global",
        forms: &[
            none("end|exit"),
            one(
                "declare ~ptrsafe|auto|ansi|unicode sub|function @",
                Function,
            ),
            one("delegate sub|function @", Type),
            one("attribute vb_name = @\"", Module),
            def("sub|function @", Function),
            one("property ~get|let|set @", Field),
            def("operator @~", Function),
            def("class @", Class),
            def("module @", Module),
            def("structure|type @", Struct),
            def("interface @", Interface),
            def("enum @", Enum),
            def("namespace @.", Namespace),
            one("event @", Function),
            one("const @", Const),
            one("dim|withevents @", Variable),
            one("@ ~() as", Variable),
        ],
        imports: &["imports @."],
        traits: FOLDS_CASE | TYPED_ENDS | SHARES_FOLDER | BARE_CALLS,
        family: "csharp",
        ..Spec::NONE
    },
    Spec {
        tag: "solidity",
        ext: "sol",
        lex: C_LIKE,
        mods: "abstract",
        forms: &[
            def("contract|library @", Class),
            def("interface @", Interface),
            def("function @", Function),
            def("modifier @", Function),
            def("@=constructor|receive|fallback (", Function),
            def("struct @", Struct),
            def("enum @", Enum),
            one("event|error @ (", Function),
            one("type @ is", Type),
            none("return|emit|require|revert|using|pragma|import|if|for|else"),
            one("mapping () ... @ =|;", Field),
            one(
                "@ ~[] ~[] public|private|internal|constant|immutable ... @ =|;",
                Field,
            ),
            one("@ ~[] @ ;", Field),
        ],
        imports: &["import @\"", "import ... from @\""],
        roots: "contracts src lib node_modules",
        traits: ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "move",
        ext: "move",
        lex: LexSpec {
            quotes: b"\"",
            ..C_LIKE
        },
        mods: "public entry native inline friend package",
        public: "public entry",
        forms: &[
            one("module @. ;", Module),
            def("module @.", Module),
            def("fun @", Function),
            def("spec fun @", Function),
            none("spec"),
            def("struct @", Struct),
            def("enum @", Enum),
            one("const @", Const),
            one("@ : @_", Field),
        ],
        imports: &["use @.", "friend @."],
        roots: "sources",
        traits: DECORATORS | ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "cairo",
        ext: "cairo sw",
        lex: LexSpec {
            quotes: b"\"'",
            ..C_LIKE
        },
        mods: "pub extern nopanic",
        public: "pub",
        forms: &[
            def("fn @", Function),
            def("struct @", Struct),
            def("enum @", Enum),
            def("trait|abi @", Interface),
            def("impl @", Impl),
            one("mod @ ;", Module),
            def("mod @", Module),
            def("contract @", Class),
            one("const @", Const),
            one("type @", Type),
            one("@ : @_", Field),
        ],
        imports: &["use @.", "mod @ ;"],
        roots: "src",
        traits: DECORATORS | ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "haxe",
        ext: "hx",
        lex: LexSpec {
            interpolation: "",
            features: MULTILINE,
            ..C_LIKE
        },
        mods: "public private static inline override extern final dynamic macro abstract overload",
        forms: &[
            def("class @", Class),
            def("interface @", Interface),
            def("abstract @ ~<> (", Type),
            def("enum ~abstract @", Enum),
            def("typedef @", Type),
            def("function @", Function),
            one("package @.", Namespace),
            one("var|final @", Variable),
        ],
        imports: &["import|using @."],
        roots: "src source",
        traits: DECORATORS | ENUM_BODY | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "apex",
        ext: "apex trigger apxc apxt",
        lex: LexSpec {
            quotes: b"'",
            ..C_LIKE
        },
        mods: "public private protected global static final virtual abstract override with without inherited sharing \
            transient testmethod webservice",
        forms: &[
            def("class @", Class),
            def("interface @", Interface),
            def("enum @", Enum),
            def("trigger @ on", Function),
            none("return|insert|update|delete|upsert|throw"),
            one("@. ~<> @ =|;", Field),
        ],
        traits: FOLDS_CASE
            | TYPED_FUNCTIONS
            | BARE_METHODS
            | DECORATORS
            | ENUM_BODY
            | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "abap",
        ext: "abap",
        lex: LexSpec {
            line: &["\""],
            start: &["|*"],
            quotes: b"'`",
            features: NO_ESCAPE,
            ..LexSpec::PLAIN
        },
        scopes: &["~", "/"],
        shape: ends(
            "endclass endmethod endform endfunction endinterface endmodule",
            "",
            "",
        ),
        forms: &[
            one("report|program @", Module),
            none("class @ definition ~public load|deferred"),
            def("class @ definition", Class),
            def("class @ implementation", Impl),
            def("interface @", Interface),
            def("method @", Function),
            def("form @", Function),
            def("function @*", Function),
            def("module @", Function),
            one("methods|class-methods ~: @", Function),
            one("data|class-data|constants|types ~: @", Variable),
        ],
        imports: &["include @"],
        traits: FOLDS_CASE | BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "mojo",
        ext: "mojo",
        run: "mojo",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | TRIPLE,
            ..HASH
        },
        shape: Shape::Indent,
        mods: "async static",
        forms: &[
            def("def|fn @", Function),
            def("struct @", Struct),
            def("class @", Class),
            def("trait @", Interface),
            one("alias @", Const),
            one("var @ :", Field),
            one("@A =", Const),
        ],
        imports: &["from @. import", "import @."],
        index: "__init__",
        traits: DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "actionscript",
        ext: "as",
        lex: C_LIKE,
        mods: "public private protected internal static final override dynamic native",
        forms: &[
            def("class @", Class),
            def("interface @", Interface),
            def("function ~get|set @", Function),
            def("package @.", Namespace),
            one("var @", Variable),
            one("const @", Const),
        ],
        imports: &["import @."],
        roots: "src",
        ..Spec::NONE
    },
    Spec {
        tag: "llvm-ir",
        ext: "ll",
        lex: LexSpec {
            line: &[";"],
            quotes: b"\"",
            ..LexSpec::PLAIN
        },
        name_chars: ".$",
        forms: &[
            def("define ... \\@ @", Function),
            one("declare ... \\@ @", Function),
            one("\\@ @ =", Variable),
            one("% ~struct.|class.|union. @ = type", Type),
        ],
        ..Spec::NONE
    },
];
