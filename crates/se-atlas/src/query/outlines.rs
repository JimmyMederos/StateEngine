//! Both texts of every changed file, outlined once. What became of the names
//! and which symbols the changed lines touch are both read from them.
use super::{
    names::Texts,
    threads::{FILE_READERS, in_order},
};
use crate::index::extract::{Extracted, extract, is_module_source};
use std::collections::HashMap;

/// By path. A file that is no source code, or lacks a version, is in neither.
#[derive(Default)]
pub struct Outlines<'a> {
    pub(super) base: HashMap<&'a str, Extracted>,
    pub(super) current: HashMap<&'a str, Extracted>,
}

impl<'a> Outlines<'a> {
    pub fn read(files: &[Texts<'a>]) -> Self {
        let code = files.iter().filter(|file| is_module_source(file.path));
        let texts: Vec<(&Texts<'a>, bool, &[u8])> = code
            .flat_map(|file| [(file, false, file.base), (file, true, file.current)])
            .filter_map(|(file, now, text)| Some((file, now, text?)))
            .collect();
        let outlined = in_order(&texts, FILE_READERS, 1, |(file, _, text)| {
            let mut outlined = extract(file.path, text, false);
            // Its words are the larger part and none of an outline.
            outlined.tokens = Vec::new();
            outlined
        });
        let mut out = Self::default();
        for ((file, now, _), outlined) in texts.iter().zip(outlined) {
            let side = if *now {
                &mut out.current
            } else {
                &mut out.base
            };
            side.extend(outlined.map(|outlined| (file.path, outlined)));
        }
        out
    }
}
