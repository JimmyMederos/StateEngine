//! Styles, markup, settings, and files that carry other languages.
use super::{
    C_LIKE, Grammar, LexSpec, Role, Shape, Spec, SymbolKind::*, def, feature::*, none, one,
    trait_of::*,
};

const ANGLED: LexSpec = LexSpec {
    blocks: &[("<!--", "-->")],
    ..LexSpec::PLAIN
};

/// Component files: their script is TypeScript, and their markup calls it.
const COMPONENT: Spec = Spec {
    lex: ANGLED,
    like: Some(Grammar::TypeScript),
    family: "typescript",
    traits: CARRIES,
    ..Spec::NONE
};

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "css",
        ext: "css pcss postcss",
        lex: LexSpec {
            line: &[],
            ..C_LIKE
        },
        name_chars: "-",
        shape: Shape::Line,
        forms: &[one(
            "@keyframes|@-webkit-keyframes|@layer|@property|@counter-style|@container @",
            Key,
        )],
        imports: &["@import ~url ~( @\"", "@import url ( @/"],
        traits: SELECTORS,
        role: Role::Data,
        family: "css",
        ..Spec::NONE
    },
    Spec {
        tag: "scss",
        ext: "scss",
        lex: C_LIKE,
        name_chars: "-",
        shape: Shape::Braces,
        forms: &[
            def("@mixin @", Macro),
            def("@function @", Function),
            def("@keyframes @", Key),
            one("$ @ :", Variable),
        ],
        imports: &["@import|@use|@forward @\""],
        index: "index",
        traits: SELECTORS,
        role: Role::Data,
        family: "css",
        ..Spec::NONE
    },
    Spec {
        tag: "less",
        ext: "less",
        lex: C_LIKE,
        name_chars: "-",
        shape: Shape::Braces,
        forms: &[
            def("@keyframes @", Key),
            none("@media|@import|@supports|@font-face|@plugin|@charset"),
            one("\\@ @ :", Variable),
        ],
        imports: &["@import ~() @\""],
        traits: SELECTORS,
        role: Role::Data,
        family: "css",
        ..Spec::NONE
    },
    Spec {
        tag: "sass",
        ext: "sass styl stylus",
        lex: C_LIKE,
        name_chars: "-",
        shape: Shape::Indent,
        forms: &[
            def("@mixin|= @", Macro),
            def("@function @", Function),
            one("$ @ :|=", Variable),
            def(". @ <eol>", Class),
            def("# @ <eol>", Key),
        ],
        imports: &["@import|@use|@forward|@require @/"],
        index: "index",
        role: Role::Data,
        family: "css",
        ..Spec::NONE
    },
    Spec {
        tag: "html",
        ext: "html htm xhtml shtml",
        lex: ANGLED,
        imports: &["... <script ... src = @\"", "... <link ... href = @\""],
        like: Some(Grammar::JavaScript),
        traits: ELEMENTS | CARRIES,
        family: "typescript",
        ..Spec::NONE
    },
    Spec {
        tag: "vue",
        ext: "vue",
        ..COMPONENT
    },
    Spec {
        tag: "svelte",
        ext: "svelte",
        ..COMPONENT
    },
    Spec {
        tag: "astro",
        ext: "astro",
        ..COMPONENT
    },
    Spec {
        tag: "mdx",
        ext: "mdx",
        ..COMPONENT
    },
    Spec {
        tag: "ejs",
        ext: "ejs",
        imports: &["... include ( @\""],
        roots: "views",
        ..COMPONENT
    },
    Spec {
        tag: "notebook",
        ext: "ipynb",
        like: Some(Grammar::Python),
        traits: CARRIES,
        family: "python",
        ..Spec::NONE
    },
    Spec {
        tag: "erb",
        ext: "erb rhtml",
        inner: "ruby",
        traits: CARRIES,
        family: "ruby",
        ..Spec::NONE
    },
    Spec {
        tag: "jinja",
        ext: "jinja jinja2 j2 twig njk nunjucks liquid tera html.j2 djhtml",
        lex: LexSpec {
            blocks: &[("{#", "#}")],
            quotes: b"",
            ..LexSpec::PLAIN
        },
        name_chars: "-",
        shape: Shape::Line,
        forms: &[
            one("{% ~- macro @", Macro),
            one("{% ~- block @", Section),
            one("{% ~- set|assign @", Variable),
        ],
        imports: &["... {% ~- ~+ extends|include|import|from|embed|use|render ~( @\""],
        roots: "templates",
        ..Spec::NONE
    },
    Spec {
        tag: "handlebars",
        ext: "hbs handlebars mustache",
        lex: LexSpec {
            blocks: &[("{{!--", "--}}"), ("{{!", "}}")],
            ..LexSpec::PLAIN
        },
        name_chars: "-/",
        shape: Shape::Line,
        forms: &[one("{{#*inline @\"", Macro)],
        imports: &["... {{ > @/", "... {{> @/", "... {{#> @/"],
        roots: "partials templates",
        ..Spec::NONE
    },
    Spec {
        tag: "go-template",
        ext: "tmpl gotmpl gohtml tpl",
        lex: LexSpec {
            blocks: &[("{{/*", "*/}}"), ("{{- /*", "*/ -}}")],
            ..LexSpec::PLAIN
        },
        shape: Shape::Line,
        forms: &[
            one("{{ ~- define|block @\"", Macro),
            one("{{- define|block @\"", Macro),
        ],
        traits: BARE_CALLS,
        ..Spec::NONE
    },
    Spec {
        tag: "pug",
        ext: "pug jade haml slim",
        lex: LexSpec {
            line: &["//"],
            quotes: b"\"'",
            ..LexSpec::PLAIN
        },
        name_chars: "-",
        shape: Shape::Indent,
        forms: &[
            def("mixin @", Macro),
            def("block ~append|prepend @", Section),
        ],
        imports: &["extends|include @/"],
        ..Spec::NONE
    },
    Spec {
        tag: "xml",
        ext: "xml xsd xsl xslt wsdl pom csproj vbproj fsproj vcxproj props targets nuspec plist xaml axml \
            storyboard xib resx rng svgz glade ui qrc launch urdf sdf config",
        lex: ANGLED,
        traits: ELEMENTS,
        role: Role::Data,
        ..Spec::NONE
    },
    Spec {
        tag: "ini",
        ext: "ini properties cfg conf cnf prefs env service socket timer mount path target slice desktop inf reg \
            editorconfig gitconfig gitmodules npmrc flake8 pylintrc url theme pri prf prl qdocconf",
        names: ".env .editorconfig .gitconfig .gitmodules .npmrc .yarnrc .flake8 .pylintrc .coveragerc .hgrc config",
        lex: LexSpec {
            start: &["#", ";", "!"],
            ..LexSpec::PLAIN
        },
        role: Role::Data,
        ..Spec::NONE
    },
    Spec {
        tag: "latex",
        ext: "tex sty cls ltx dtx latex",
        lex: LexSpec {
            line: &["%"],
            features: ESCAPED_MARKER,
            ..LexSpec::PLAIN
        },
        imports: &[
            "... \\input|\\include|\\subfile|\\subfileinclude|\\usepackage|\\RequirePackage ~[] { @/",
        ],
        traits: TEX,
        role: Role::Data,
        ..Spec::NONE
    },
    // Code the general reader would misread: found by text alone.
    Spec {
        tag: "plain",
        ext: "ac m4 am nsi nsh kconfig spec asn1 asn tla ll pest peg pegjs g4 lark ebnf bnf abnf lalrpop",
        names: "kconfig",
        ..Spec::NONE
    },
    Spec {
        tag: "json5",
        ext: "json5 hjson cjson",
        like: Some(Grammar::Json),
        role: Role::Data,
        ..Spec::NONE
    },
];
