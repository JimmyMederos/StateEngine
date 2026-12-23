//! The languages themselves, one row each, grouped by where they are used.
//!
//! To add a language, add a row: its endings, how it writes comments and
//! strings, and its declaration and import patterns. `Spec::NONE` fills in
//! the rest.
mod build;
mod functional;
mod general;
mod hardware;
mod lisp;
mod markup;
mod schema;
mod scripting;
mod shader;

use super::{Role, Shape, Spec, def, none, one, part, trait_of, with};
use crate::index::extract::{
    Grammar, SymbolKind,
    lex::{LexSpec, feature},
};

/// Every row. The first one naming an extension owns it.
pub(super) fn all() -> impl Iterator<Item = &'static Spec> {
    [
        scripting::ROWS,
        general::ROWS,
        functional::ROWS,
        lisp::ROWS,
        shader::ROWS,
        hardware::ROWS,
        build::ROWS,
        schema::ROWS,
        markup::ROWS,
    ]
    .into_iter()
    .flatten()
}

const C_LIKE: LexSpec = LexSpec {
    features: 0,
    ..LexSpec::C_LIKE
};
const HASH: LexSpec = LexSpec::HASH_LIKE;
/// `--` comments and double-quoted strings.
const DASHES: LexSpec = LexSpec {
    line: &["--"],
    quotes: b"\"",
    ..LexSpec::PLAIN
};

const fn ends(close: &'static str, middle: &'static str, needs: &'static str) -> Shape {
    Shape::End {
        close,
        middle,
        needs,
    }
}
