//! Languages written in parentheses.
use super::{LexSpec, Shape, Spec, SymbolKind::*, def, feature::*, trait_of::*};

const SEMICOLON: LexSpec = LexSpec {
    line: &[";"],
    blocks: &[("#|", "|#")],
    quotes: b"\"",
    features: NESTED | MULTILINE | LISP_CHAR,
    ..LexSpec::PLAIN
};

const LISP: Spec = Spec {
    lex: SEMICOLON,
    name_chars: "-+*/<>=!?&%$~^.",
    shape: Shape::Parens,
    traits: BARE_CALLS,
    ..Spec::NONE
};

/// `list:first` and `string/upper` are names in one piece.
const SCHEME: &str = "-+*/<>=!?&%$~^.:";

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "clojure",
        ext: "clj cljs cljc cljr edn bb",
        run: "clojure clj bb",
        lex: LexSpec {
            blocks: &[],
            ..SEMICOLON
        },
        name_chars: "-+*<>=!?&'%|",
        scopes: &["/", "."],
        forms: &[
            def("( ns ~^ @.", Module),
            def("( defmacro ~^ @", Macro),
            def(
                "( defn|defn-|defmulti|defmethod|definline|>defn ~^ @",
                Function,
            ),
            def("( defprotocol|definterface ~^ @", Interface),
            def("( defrecord|deftype ~^ @", Class),
            def("( deftest|deftest-|defspec ~^ @", Test),
            def("( def|defonce ~^ @", Variable),
            def("( s/def ~:: ~: @", Variable),
            def("( s/fdef ~^ @", Function),
        ],
        imports: &[
            "... [ @. :as|:refer|:refer-macros|:include-macros|:as-alias",
            "... :require|:use|:require-macros [ @.",
            "( require|use ' [ @.",
            "( load-file @\"",
            "<eol>",
        ],
        roots: "src test dev",
        ..LISP
    },
    Spec {
        tag: "common-lisp",
        ext: "lisp lsp cl asd",
        run: "sbcl clisp",
        scopes: &["::", ":"],
        forms: &[
            def("( defmacro|define-compiler-macro @", Macro),
            def("( defun|defgeneric|defmethod|defsetf @", Function),
            def("( defun|defgeneric|defmethod ( setf @", Function),
            def("( defclass|define-condition @", Class),
            def("( defstruct ~( @", Struct),
            def("( deftype @", Type),
            def(
                "( defvar|defparameter|defconstant|define-constant @",
                Variable,
            ),
            def(
                "( defpackage|define-package|uiop:define-package ~# ~: @*",
                Module,
            ),
            def("( defsystem|asdf:defsystem ~# ~: @*", Module),
            def("( deftest|def-test|test @", Test),
        ],
        imports: &["( load @\"", "( :file @\"", "... :use|:import-from ~# ~: @"],
        roots: "src",
        ..LISP
    },
    Spec {
        tag: "scheme",
        ext: "scm ss sld sls sps",
        run: "guile scheme chibi-scheme csi gosh",
        name_chars: SCHEME,
        forms: &[
            def(
                "( define|define*|define-public|define-inlinable ( @",
                Function,
            ),
            def(
                "( define-syntax|define-syntax-rule|define-macro|defmacro ~( @",
                Macro,
            ),
            def(
                "( define-record-type|define-class|define-structure ~( @",
                Class,
            ),
            def("( define-library|define-module|library ( @_ @_ @ )", Module),
            def("( define-library|define-module|library ( @_ @ )", Module),
            def("( define-library|define-module|library ( @", Module),
            def("( define-method|define-generic ~( @", Function),
            def("( define|define-public @ ( lambda|case-lambda", Function),
            def("( define|define-public|define-constant @", Variable),
        ],
        imports: &["( load|include @\"", "( use-modules|import ( @"],
        ..LISP
    },
    Spec {
        tag: "racket",
        ext: "rkt rktl rktd scrbl",
        run: "racket",
        name_chars: SCHEME,
        forms: &[
            def(
                "( define|define/contract|define/public|define/private|define/override|define-values ( @",
                Function,
            ),
            def(
                "( define-syntax|define-syntax-rule|define-syntaxes ~( @",
                Macro,
            ),
            def("( struct|define-struct @", Struct),
            def("( module|module+|module* @", Module),
            def(
                "( define|define/contract @ ( lambda|λ|case-lambda",
                Function,
            ),
            def("( define|define/contract|define-type @", Variable),
        ],
        imports: &["( require ~( ... @\"", "( include|load @\""],
        index: "main",
        family: "scheme",
        ..LISP
    },
    Spec {
        tag: "emacs-lisp",
        ext: "el emacs",
        names: ".emacs cask eask",
        run: "emacs",
        lex: LexSpec {
            blocks: &[],
            ..SEMICOLON
        },
        name_chars: "-+*/<>=!?&%$~^.:",
        forms: &[
            def("( defmacro|cl-defmacro|defmacro* @", Macro),
            def(
                "( defun|defsubst|cl-defun|cl-defsubst|cl-defgeneric|cl-defmethod|defun*|defadvice|define-advice @",
                Function,
            ),
            def(
                "( define-minor-mode|define-derived-mode|define-globalized-minor-mode|define-inline|transient-define-prefix @",
                Function,
            ),
            def("( defalias|fset ' @", Function),
            def("( cl-defstruct|defstruct ~( @", Struct),
            def("( defclass @", Class),
            def("( ert-deftest @", Test),
            def(
                "( defvar|defvar-local|defcustom|defconst|defface|defgroup @",
                Variable,
            ),
        ],
        imports: &["... ( require ' @", "( load|load-file @\""],
        roots: "lisp",
        ..LISP
    },
    Spec {
        tag: "fennel",
        ext: "fnl janet hy",
        run: "fennel janet hy",
        lex: LexSpec {
            line: &[";", "#"],
            blocks: &[],
            features: MULTILINE | HASH_AFTER_SPACE,
            ..SEMICOLON
        },
        name_chars: "-+*<>=!?&%$~^",
        scopes: &[".", ":", "/"],
        forms: &[
            def("( macro|defmacro|defmacro- @", Macro),
            def("( fn|lambda|defn|defn-|varfn @", Function),
            def("( defclass @", Class),
            def("( local|global|var|def|def-|setv @", Variable),
        ],
        imports: &["... ( require|import|include ~: @*"],
        index: "init",
        ..LISP
    },
];
