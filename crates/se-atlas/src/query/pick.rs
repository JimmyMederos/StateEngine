//! What a target's text picks: the definitions a name stands for, and close
//! spellings when nothing bears it.
mod named;
mod suggest;

pub(super) use named::named_in_file;
pub(crate) use named::symbols_named;
pub use named::{Namesakes, namesakes};
pub(super) use suggest::{path_suggestions, symbol_suggestions};
