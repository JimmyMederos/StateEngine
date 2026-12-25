//! Both texts of every changed file, outlined once. What became of the names
//! and which symbols the changed lines touch are both read from them.
use super::{
    names::Texts,
    threads::{FILE_READERS, in_order},
};
use crate::index::extract::{Extracted, extract, flags, is_module_source};
use std::collections::HashMap;

/// By path. A file that is no source code, or lacks a version, is in neither.
#[derive(Default)]
pub struct Outlines<'a> {
    pub(super) base: HashMap<&'a str, Extracted>,
    pub(super) current: HashMap<&'a str, Extracted>,
}

/// Whether an outline names everything its text declares.
pub(super) fn whole(extracted: &Extracted) -> bool {
    let unreliable = flags::BINARY | flags::MINIFIED | flags::TRUNCATED | flags::EXTRACT_FAILED;
    extracted.flags & unreliable == 0
}

impl<'a> Outlines<'a> {
    /// Whether every source file among `files` has a whole outline of each
    /// version it has, so none could lose a name unseen.
    pub fn cover(&self, files: &[Texts<'_>]) -> bool {
        let held = |side: &HashMap<&str, Extracted>, path: &str, text: Option<&[u8]>| {
            // What is no text at all, such as an image, declares nothing.
            let known = |found: &Extracted| found.flags & flags::BINARY != 0 || whole(found);
            text.is_none() || side.get(path).is_some_and(known)
        };
        let mut code = files.iter().filter(|file| is_module_source(file.path));
        code.all(|file| {
            held(&self.base, file.path, file.base) && held(&self.current, file.path, file.current)
        })
    }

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
