//! Scripting languages and shells.
use super::{
    HASH, LexSpec, Shape, Spec, SymbolKind::*, def, ends, feature::*, none, one, part, trait_of::*,
};

/// What a `.php` file resolves its imports by.
const PHP: Spec = Spec {
    roots: "src app lib includes",
    ..Spec::NONE
};
const RUBY_END: Shape = ends(
    "end",
    "rescue ensure else elsif when in then private protected public",
    "",
);

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "ruby",
        ext: "rb rbw rbi rake gemspec ru podspec jbuilder thor builder",
        names: "gemfile rakefile guardfile vagrantfile podfile fastfile brewfile capfile appfile dangerfile",
        run: "ruby jruby rake",
        lex: LexSpec {
            blocks: &[("^=begin", "^=end"), ("^__END__", "")],
            interpolation: "#{",
            features: HASH_AFTER_SPACE
                | MULTILINE
                | HEREDOC
                | PERCENT_QUOTES
                | REGEX
                | REGEX_AFTER_WORD,
            ..HASH
        },
        name_chars: "?!",
        shape: RUBY_END,
        mods: "private protected public private_class_method module_function memoize",
        forms: &[
            none("class <<"),
            def("def @~", Function),
            def("class @.", Class),
            def("module @.", Module),
            one(
                "attr_accessor|attr_reader|attr_writer|attribute :@ ~,",
                Field,
            ),
            one("alias_method|define_method ~( :@", Function),
            one("alias ~: @", Function),
            one("scope|has_many|has_one|belongs_to|delegate :@", Field),
            one("@A = Struct.new|Class.new|Data.define", Class),
            one("@A =", Const),
            def(
                "RSpec.describe|describe|context|feature|shared_examples|shared_context @*",
                Test,
            ),
            def("it|specify|scenario|test|should @\"", Test),
            def("task ~: @*", Target),
            def("namespace ~: @*", Namespace),
            def("factory :@", Function),
        ],
        imports: &[
            "require_relative|require|load @\"",
            "autoload :@ , @\"",
            "eval_gemfile @\"",
        ],
        roots: "lib app spec test",
        traits: BARE_CALLS | SHARES_FOLDER | NAMES_MODULES,
        ..Spec::NONE
    },
    Spec {
        tag: "crystal",
        ext: "cr ecr",
        run: "crystal",
        lex: LexSpec {
            quotes: b"\"",
            interpolation: "#{",
            features: HASH_AFTER_SPACE
                | MULTILINE
                | HEREDOC
                | PERCENT_QUOTES
                | REGEX
                | REGEX_AFTER_WORD
                | CHAR,
            ..HASH
        },
        name_chars: "?!",
        shape: RUBY_END,
        mods: "private protected abstract",
        forms: &[
            def("def @~", Function),
            def("class @.", Class),
            def("struct @.", Struct),
            def("module @.", Module),
            def("enum @.", Enum),
            def("macro @", Macro),
            def("lib @", Module),
            one("annotation @", Interface),
            one("fun @", Function),
            one("alias @.", Type),
            one("property|getter|setter|property?|getter? @", Field),
            one("@A =", Const),
            def("describe|context @*", Test),
            def("it @\"", Test),
        ],
        imports: &["require @\""],
        roots: "src spec",
        traits: BARE_CALLS | DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "php",
        ext: "php phtml php3 php4 php5 php7 phps inc",
        run: "php",
        inner: "php-code",
        traits: CARRIES | ROOT_PREFIX,
        family: "php",
        ..PHP
    },
    Spec {
        tag: "php-code",
        family: "php",
        lex: LexSpec {
            line: &["//", "#"],
            blocks: &[("/*", "*/")],
            interpolation: "{$",
            features: HASH_AFTER_SPACE | MULTILINE | HEREDOC,
            ..HASH
        },
        mods: "public private protected static final abstract readonly var",
        scopes: &["\\"],
        forms: &[
            def("function ~& @", Function),
            def("class @", Class),
            def("interface @", Interface),
            def("trait @", Interface),
            def("enum @", Enum),
            one("namespace @. ;|<eol>", Namespace),
            def("namespace @. {", Namespace),
            one("const @ =", Const),
            one("const @. @ =", Const),
            one("define ( @\"", Const),
            one("case @ =|;", Variant),
            one("$ @ =|;", Field),
            one("~? @. $ @ =|;", Field),
        ],
        imports: &[
            "use ~function|const @.",
            "require_once|require|include_once|include ... @\"",
        ],
        roots: PHP.roots,
        traits: DECORATORS | SHARES_FOLDER | ROOT_PREFIX | NAMES_MODULES,
        ..Spec::NONE
    },
    Spec {
        tag: "perl",
        ext: "pl pm t psgi perl plx al ph",
        names: "makefile.pl build.pl cpanfile",
        run: "perl",
        lex: LexSpec {
            blocks: &[("^=", "^=cut"), ("^__END__", ""), ("^__DATA__", "")],
            features: HASH_AFTER_SPACE
                | MULTILINE
                | HEREDOC
                | PERL_QUOTES
                | REGEX
                | REGEX_AFTER_WORD,
            ..HASH
        },
        mods: "my our",
        forms: &[
            def("sub @.", Function),
            def("package @. {", Module),
            one("package @.", Module),
            def("class|role @.", Class),
            def("method|has|fun @", Function),
            def("* @. = sub", Function),
            one("use constant @", Const),
            one("our $|% @", Variable),
            def("subtest @\"", Test),
        ],
        imports: &[
            "use|no parent|base|fields ... @\"",
            "use parent|base ... qw ( @/",
            "use @.",
            "require @\"",
            "require @.",
            "do @\"",
        ],
        roots: "lib t/lib",
        traits: BARE_CALLS | NAMES_MODULES,
        ..Spec::NONE
    },
    Spec {
        tag: "lua",
        ext: "lua luau rockspec nse wlua",
        run: "lua luajit lua5.1 lua5.3 lua5.4",
        lex: LexSpec {
            line: &["--"],
            quotes: b"\"'",
            features: LONG_BRACKETS,
            ..LexSpec::PLAIN
        },
        shape: ends("end", "", ""),
        mods: "local export",
        forms: &[
            none("function ("),
            def("function @.", Function),
            def("@. = function", Function),
            one("type @", Type),
            one("@ ~<> =", Variable),
            def("describe|context ( @\"", Test),
            def("it|test ( @\"", Test),
        ],
        imports: &["... require ~( @\"", "... dofile|loadfile ( @\""],
        roots: "lua src lib",
        index: "init",
        ..Spec::NONE
    },
    Spec {
        tag: "r",
        ext: "r rprofile",
        names: ".rprofile",
        run: "rscript",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | MULTILINE,
            ..HASH
        },
        name_chars: ".",
        scopes: &["::"],
        forms: &[
            def("@* <-|= function", Function),
            def("@* <-|= \\(", Function),
            def("@ <- R6Class|R6::R6Class|setRefClass", Class),
            def("setClass|setRefClass|R6Class ( @\"", Class),
            def("setGeneric|setMethod|setValidity ( @\"", Function),
            def("test_that|describe|it ( @\"", Test),
            one("@ <-", Variable),
        ],
        imports: &["... source ( @\"", "library|require|requireNamespace ( @*"],
        roots: "R",
        traits: SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "julia",
        ext: "jl",
        run: "julia",
        lex: LexSpec {
            blocks: &[("#=", "=#")],
            quotes: b"\"",
            interpolation: "$(",
            features: NESTED | TRIPLE | MULTILINE | CHAR | BACKTICK,
            ..HASH
        },
        name_chars: "!",
        shape: ends("end", "catch finally else elseif", ""),
        mods: "export public",
        forms: &[
            def("function @.", Function),
            def("macro @", Macro),
            def("mutable struct @", Struct),
            def("struct @", Struct),
            one("abstract type @", Interface),
            one("primitive type @", Type),
            def("module|baremodule @", Module),
            one("const @ =", Const),
            def("@testset @\"", Test),
            one("@. () =", Function),
            one("@. () :: @_ =", Function),
            one("@. () where ... =", Function),
            one("@ :: @_", Field),
        ],
        imports: &["include ( @\"", "using|import @. ~,"],
        roots: "src",
        traits: DECORATORS | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "groovy",
        ext: "groovy gvy gy gsh gradle",
        names: "jenkinsfile",
        run: "groovy",
        lex: LexSpec {
            line: &["//", "#!"],
            interpolation: "${",
            features: TRIPLE | MULTILINE,
            ..LexSpec::C_LIKE
        },
        mods: "public private protected static final abstract synchronized transient volatile",
        forms: &[
            def("class @", Class),
            def("interface|trait|@interface @", Interface),
            def("enum @", Enum),
            one("package @.", Namespace),
            def("def @\" (", Test),
            def("def @ (", Function),
            def("task @", Target),
            def("tasks.register|tasks.create|tasks.named ( @\"", Target),
            def("stage ( @\"", Stage),
            one("def @ =", Variable),
            def(
                "@=android|dependencies|plugins|repositories|buildscript|allprojects|subprojects|publishing|pipeline|ext|sourceSets|configurations {",
                Section,
            ),
        ],
        imports: &[
            "import ~static @.",
            "apply from: @\"",
            "include @\"",
            "... project ( @\"",
        ],
        roots: "src/main/groovy src/test/groovy src",
        traits: TYPED_FUNCTIONS | BARE_METHODS | ENUM_BODY | DECORATORS | SHARES_FOLDER,
        family: "java",
        ..Spec::NONE
    },
    Spec {
        tag: "coffeescript",
        ext: "coffee litcoffee cson",
        run: "coffee",
        lex: LexSpec {
            blocks: &[("###", "###")],
            interpolation: "#{",
            features: HASH_AFTER_SPACE | TRIPLE | MULTILINE | REGEX | REGEX_AFTER_WORD,
            ..HASH
        },
        shape: Shape::Indent,
        forms: &[
            def("class @.", Class),
            def("@. = ~() ->|=>", Function),
            def("@ : ~() ->|=>", Function),
            def("describe|it ~( @\"", Test),
            one("@A =", Const),
        ],
        imports: &["... require ~( @\"", "import ... @\""],
        index: "index",
        traits: BARE_CALLS,
        family: "typescript",
        ..Spec::NONE
    },
    Spec {
        tag: "powershell",
        ext: "ps1 psm1 psd1",
        run: "pwsh powershell",
        lex: LexSpec {
            blocks: &[("<#", "#>")],
            raw: &[("@\"", "\n\"@"), ("@'", "\n'@")],
            interpolation: "$(",
            features: HASH_AFTER_SPACE | MULTILINE | BACKTICK_ESCAPE,
            ..HASH
        },
        name_chars: "-",
        mods: "static hidden",
        forms: &[
            def("function|filter|workflow|configuration @.", Function),
            def("class @", Class),
            def("enum @", Enum),
            def("describe|context|it @\"", Test),
            def("[] @ ()", Method),
            one("[] $ @", Field),
            one("$ script:|global:|env: @ =", Variable),
        ],
        imports: &[
            ". @/",
            "import-module @/",
            "using module @/",
            "&|. ( join-path ... @\"",
        ],
        traits: FOLDS_CASE | BARE_CALLS | ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "batch",
        ext: "bat cmd nt",
        lex: LexSpec {
            start: &["rem", "@rem", "::"],
            quotes: b"\"",
            features: NO_ESCAPE,
            ..LexSpec::PLAIN
        },
        name_chars: "-.",
        shape: Shape::Line,
        forms: &[part(": @", Function), one("set ~/a|/p ~\" @ =", Variable)],
        imports: &["~@ call @/"],
        traits: FOLDS_CASE | BARE_CALLS | DIGIT_NAMES,
        ..Spec::NONE
    },
    Spec {
        tag: "fish",
        ext: "fish",
        run: "fish",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | MULTILINE,
            ..HASH
        },
        name_chars: "-",
        shape: ends("end", "case else", ""),
        forms: &[
            def("function @", Function),
            one("set -g|-gx|-xg|-x|-U|-Ux|-l ~-x @", Variable),
            one("alias|abbr ~-a ~-- @", Function),
        ],
        imports: &["source|. @/"],
        roots: "functions conf.d",
        traits: BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "nushell",
        ext: "nu",
        run: "nu",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | MULTILINE | RAW_SINGLE,
            ..HASH
        },
        name_chars: "-",
        mods: "export",
        public: "export",
        forms: &[
            def("def|def-env ~--env|--wrapped ~--env|--wrapped @*", Function),
            def("extern @*", Function),
            def("module @", Module),
            one("alias @*", Function),
            one("const @", Const),
            one("let @ =", Variable),
        ],
        imports: &["overlay use @/", "~export use|source|source-env @/"],
        index: "mod",
        traits: BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "tcl",
        ext: "tcl tk itcl exp tm",
        run: "tclsh wish expect",
        lex: LexSpec {
            line: &["#"],
            quotes: b"\"",
            features: HASH_AFTER_SPACE | MULTILINE,
            ..LexSpec::PLAIN
        },
        name_chars: "-",
        mods: "public private protected",
        forms: &[
            def("proc ~:: @.", Function),
            def("namespace eval ~:: @.", Namespace),
            def("oo::class create ~:: @.", Class),
            def("itcl::class|snit::type|snit::widget ~:: @.", Class),
            def("method|typemethod @", Method),
            def("test @", Test),
            one("variable @", Variable),
            one("set @", Variable),
        ],
        imports: &[
            "source @/",
            "source [ ... @/ ]",
            "package require ~-exact @.",
        ],
        traits: BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "vim",
        ext: "vim vimrc nvim",
        names: ".vimrc _vimrc .gvimrc .exrc",
        lex: LexSpec {
            line: &[],
            start: &["\"", "#"],
            quotes: b"\"'",
            features: RAW_SINGLE,
            ..LexSpec::PLAIN
        },
        scopes: &[":", "#"],
        shape: ends(
            "endfunction endfunc endf enddef endclass endinterface endenum",
            "",
            "",
        ),
        mods: "export abstract static silent! silent",
        forms: &[
            def(
                "function!|func!|fun!|fu!|function|func|fun|fu ~<SID> @",
                Function,
            ),
            def("def!|def @", Function),
            def("class @", Class),
            def("interface @", Interface),
            one("command! ... @A", Macro),
            one("command ... @A", Macro),
            none("augroup END"),
            one("augroup @", Namespace),
            one("let|const|final @ =", Variable),
        ],
        imports: &["source|so|runtime|runtime! @/", "import ~autoload @\""],
        roots: "autoload plugin",
        ..Spec::NONE
    },
    Spec {
        tag: "awk",
        ext: "awk gawk mawk",
        run: "awk gawk mawk nawk",
        lex: LexSpec {
            quotes: b"\"",
            features: HASH_AFTER_SPACE | REGEX | REGEX_AFTER_WORD,
            ..HASH
        },
        scopes: &["::"],
        forms: &[def("function|func @", Function)],
        imports: &["@include|@load @\""],
        ..Spec::NONE
    },
    Spec {
        tag: "gdscript",
        ext: "gd",
        lex: LexSpec {
            features: HASH_AFTER_SPACE | TRIPLE,
            ..HASH
        },
        shape: Shape::Indent,
        mods: "static",
        forms: &[
            def("func @", Function),
            def("class @", Class),
            one("class_name @", Class),
            def("enum @", Enum),
            one("signal @", Function),
            one("const @", Const),
            one("var @", Variable),
        ],
        imports: &["... preload|load ( @\"", "extends @\""],
        traits: DECORATORS | ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "raku",
        ext: "raku rakumod rakutest p6 pm6",
        run: "raku perl6",
        lex: LexSpec {
            blocks: &[("^=begin", "^=end")],
            features: HASH_AFTER_SPACE | MULTILINE,
            ..HASH
        },
        name_chars: "-",
        mods: "my our multi proto only unit",
        scopes: &["::"],
        forms: &[
            def("sub|method|submethod|token|rule|regex @", Function),
            def("class|grammar @.", Class),
            def("role @.", Interface),
            def("module|package @.", Module),
            def("enum @", Enum),
            one("has ... $|@|% ~.|! @", Field),
        ],
        imports: &["use|need|require @."],
        roots: "lib",
        traits: BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "matlab",
        ext: "matlab octave",
        run: "octave",
        lex: LexSpec {
            line: &["%", "#"],
            blocks: &[("%{", "%}")],
            quotes: b"\"'",
            features: TRANSPOSE | NO_ESCAPE,
            ..LexSpec::PLAIN
        },
        shape: ends("end endfunction", "", ""),
        forms: &[
            def("function ... = @.", Function),
            def("function @.", Function),
            def("classdef ~() @", Class),
        ],
        imports: &["import @."],
        traits: SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "applescript",
        ext: "applescript",
        lex: LexSpec {
            line: &["--", "#"],
            blocks: &[("(*", "*)")],
            quotes: b"\"",
            ..LexSpec::PLAIN
        },
        shape: ends("end", "", ""),
        forms: &[
            none("on error"),
            def("on|to @", Function),
            one("property @ :", Variable),
        ],
        ..Spec::NONE
    },
];
