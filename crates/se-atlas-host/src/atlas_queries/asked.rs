//! A read in the words its caller used, for an error that names it.
use se_core::ops::AtlasRead;
use se_types::code::{AtlasTarget, AtlasText as _, SymbolSelector};

/// Characters of one question an error repeats.
const SHOWN: usize = 80;

pub(super) fn asked(request: &AtlasRead) -> String {
    let (name, about) = match request {
        AtlasRead::Ask(input) => {
            let texts = input.query.as_slice().iter().map(|text| text.as_str());
            ("ask", texts.collect::<Vec<_>>().join(", "))
        }
        AtlasRead::Find(input) => ("find", input.query.as_str().to_owned()),
        AtlasRead::Inspect(input) => ("inspect", target(&input.target)),
        AtlasRead::Refs(input) => ("refs", target(&input.target)),
        AtlasRead::Impact(input) => {
            let changes = || format!("--diff {}", input.diff.as_deref().unwrap_or_default());
            ("impact", input.target.as_ref().map_or_else(changes, target))
        }
        AtlasRead::Changes(_) => ("changes", String::new()),
        AtlasRead::Outline(input) => ("outline", input.path.as_str().to_owned()),
        AtlasRead::Map(_) => ("map", String::new()),
        AtlasRead::Trace(input) => {
            let ends = [("from", &input.from), ("to", &input.to)];
            let ends = ends.into_iter().filter_map(|(word, end)| {
                let end = target(end.as_deref()?);
                Some(format!("{word} {end}"))
            });
            ("trace", ends.collect::<Vec<_>>().join(" "))
        }
        AtlasRead::Coverage(_) => ("coverage", String::new()),
    };
    shown(name, &about)
}

pub(super) fn shown(name: &str, about: &str) -> String {
    let mut text: String = about.chars().take(SHOWN).collect();
    if text.len() < about.len() {
        text.push('…');
    }
    format!("{name} {text}").trim_end().to_owned()
}

fn target(target: &AtlasTarget) -> String {
    match target {
        AtlasTarget::Symbol(SymbolSelector::Name { name, .. }) => name.as_str().to_owned(),
        AtlasTarget::Symbol(SymbolSelector::At { path, .. }) => path.as_str().to_owned(),
        AtlasTarget::Symbol(SymbolSelector::Id(_)) => "a symbol by id".to_owned(),
        AtlasTarget::File(path) => path.as_str().to_owned(),
        AtlasTarget::Auto(text) => text.as_str().to_owned(),
    }
}
