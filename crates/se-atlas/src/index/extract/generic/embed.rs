//! Files that carry other languages: component files, pages, templates and
//! notebooks.
//!
//! Each embedded part becomes a [`Layer`]: a copy of the file, byte for byte
//! as long, in which everything else is blank. The part's own rules then read
//! it as if it stood alone, and every offset and line number is the file's.
//! The markup around the parts is kept only where it uses code: component
//! tags, bound attributes and `{expressions}`.
use super::{Grammar, Spec, by_tag, first_word, sniff, special::attribute, trait_of};
use crate::index::extract::{
    MAX_MEMBERS, MAX_SYMBOLS, Symbol, SymbolKind, lex, markup,
    members::offset_in,
    outline::{self, Builder, Decl, skip_group},
};

/// One language's text inside a file of another.
pub(crate) struct Layer {
    pub grammar: Grammar,
    pub text: String,
    /// It may declare things; a template's expressions only use them.
    declares: bool,
}

type Span = (usize, usize);

/// Parts of the file by the language they are written in.
#[derive(Default)]
struct Parts {
    declaring: Vec<(Grammar, Span)>,
    using: Vec<Span>,
    /// Markup read as code: tags, attribute names, class and id values.
    kept: Vec<Span>,
}

/// The spec of a file that carries other languages.
fn carrier(grammar: Grammar) -> Option<&'static Spec> {
    match grammar {
        Grammar::Listed(spec) if spec.is(trait_of::CARRIES) => Some(spec),
        _ => None,
    }
}

/// Every embedded language of `text`, or nothing when it is a file of one.
pub(crate) fn layers(grammar: Grammar, text: &str) -> Vec<Layer> {
    let Some(spec) = carrier(grammar) else {
        return Vec::new();
    };
    if spec.tag == "notebook" {
        return notebook(text).into_iter().collect();
    }
    let parts = Parts::read(spec, grammar, text);
    let mut out: Vec<Layer> = Vec::new();
    for (inner, span) in parts.declaring {
        let at = out.iter().position(|layer| layer.grammar == inner);
        let at = at.unwrap_or_else(|| {
            out.push(Layer {
                grammar: inner,
                text: blanked(text),
                declares: true,
            });
            out.len() - 1
        });
        reveal(&mut out[at].text, text, span);
    }
    if !parts.using.is_empty() {
        let mut using = Layer {
            grammar: grammar.base(),
            text: blanked(text),
            declares: false,
        };
        for span in parts.using {
            reveal(&mut using.text, text, span);
        }
        out.push(using);
    }
    out
}

/// `text` with every character but line breaks replaced by blanks.
fn blanked(text: &str) -> String {
    let blank = |b: u8| if matches!(b, b'\n' | b'\r') { b } else { b' ' };
    let bytes = text.bytes().map(blank).collect();
    String::from_utf8(bytes).unwrap_or_default()
}

/// Copy `span` of `text` into its blanked copy.
fn reveal(into: &mut String, text: &str, span: Span) {
    if let Some(part) = text.get(span.0..span.1)
        && into.is_char_boundary(span.0)
        && into.is_char_boundary(span.1)
    {
        into.replace_range(span.0..span.1, part);
    }
}

/// The file with comments blank, and strings too when `strings` is set:
/// each layer masked by its own language, laid over the markup's code.
pub(crate) fn mask(grammar: Grammar, text: &str, strings: bool) -> Option<String> {
    let spec = carrier(grammar)?;
    let mut out = if spec.tag == "notebook" {
        blanked(text)
    } else {
        let mut out = blanked(text);
        for span in Parts::read(spec, grammar, text).kept {
            reveal(&mut out, text, span);
        }
        out
    }
    .into_bytes();
    for layer in layers(grammar, text) {
        let masked = if strings {
            lex::mask_for(layer.grammar, &layer.text)
        } else {
            lex::mask_comments_for(layer.grammar, &layer.text)
        };
        for (to, from) in out.iter_mut().zip(masked.bytes()) {
            if !from.is_ascii_whitespace() {
                *to = from;
            }
        }
    }
    Some(String::from_utf8(out).unwrap_or_else(|_| blanked(text)))
}

/// [`lex::mask_for`] with a comma on both sides of each expression of a
/// template: one goes on from neither the attribute before it nor the next.
pub(crate) fn mask_apart(grammar: Grammar, text: &str) -> String {
    let mut out = lex::mask_for(grammar, text).into_bytes();
    let spec = carrier(grammar).filter(|spec| spec.tag != "notebook");
    let parts = spec.map(|spec| Parts::read(spec, grammar, text));
    let Parts { using, kept, .. } = parts.unwrap_or_default();
    // Svelte's `use:action` names a function too.
    let directive = |(from, to): Span| {
        let (kind, _) = text.get(from..to)?.split_once(':')?;
        let named = matches!(kind, "use" | "transition" | "in" | "out" | "animate");
        named.then_some((from + kind.len() + 1, to))
    };
    let named = kept.into_iter().filter_map(directive);
    for (from, to) in using.into_iter().chain(named) {
        for at in [from.wrapping_sub(1), to] {
            if let Some(byte) = out.get_mut(at).filter(|byte| b" :".contains(byte)) {
                *byte = b',';
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| blanked(text))
}

/// The outline of a file that carries other languages.
pub(crate) fn outline(
    grammar: Grammar,
    path_stem: &str,
    text: &str,
) -> Option<(Vec<Symbol>, bool)> {
    let spec = carrier(grammar)?;
    let mut symbols: Vec<Symbol> = Vec::new();
    let mut truncated = false;
    let mut add = |mut found: Vec<Symbol>, cut: bool, under: Option<usize>| {
        let base = symbols.len();
        for symbol in &mut found {
            symbol.parent = symbol.parent.map(|parent| parent + base).or(under);
        }
        symbols.append(&mut found);
        truncated |= cut;
    };
    let named = matches!(spec.tag, "vue" | "svelte" | "astro").then(|| component(path_stem, text));
    // A style rule belongs to its component: a class `.count` is no rival
    // of the `count` its script imports.
    let styles = named.as_ref().filter(|one| !one.is_empty()).map(|_| 0);
    add(named.unwrap_or_default(), false, None);
    if spec.is(trait_of::ELEMENTS) {
        let masked = lex::mask_with(text, &spec.lex, true);
        let mut builder = Builder::new(text, &masked);
        super::outline(spec, text, &masked, &mut builder);
        add(builder.symbols, builder.truncated, None);
    }
    if spec.tag == "mdx" {
        let mut builder = Builder::new(text, text);
        markup::outline(Grammar::Markdown, text, text, &mut builder);
        add(builder.symbols, builder.truncated, None);
    }
    for layer in layers(grammar, text).iter().filter(|layer| layer.declares) {
        let masked = lex::mask_for(layer.grammar, &layer.text);
        let (found, cut) = outline::outline(layer.grammar, &layer.text, &masked);
        let css = layer
            .grammar
            .listed()
            .is_some_and(|spec| spec.family() == "css");
        add(found, cut, styles.filter(|_| css));
    }
    let most = MAX_SYMBOLS + MAX_MEMBERS;
    truncated |= symbols.len() > most;
    symbols.truncate(most);
    Some((symbols, truncated))
}

/// A component file declares one component, named by the file.
fn component(stem: &str, text: &str) -> Vec<Symbol> {
    let mut builder = Builder::new(text, text);
    let named = stem
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '-');
    let decl = Decl::new(stem, SymbolKind::Class, true).filter(|_| named);
    if let Some(mut decl) = decl {
        decl.default_export = true;
        decl.named_export = false;
        if let Some(index) = builder.open(decl, (0, 0), None) {
            builder.close(index, (0, text.trim_end().len()));
            builder.symbols[index].sig = format!("component {stem}");
        }
    }
    builder.symbols
}

impl Parts {
    fn read(spec: &Spec, grammar: Grammar, text: &str) -> Self {
        let mut parts = Self::default();
        let inner = grammar.base();
        match spec.tag {
            "php" => parts.islands(text, ("<?", "?>"), inner),
            "erb" => parts.islands(text, ("<%", "%>"), inner),
            "ejs" => parts.islands(text, ("<%", "%>"), inner),
            "mdx" => {
                let body = parts.module_lines(text);
                parts.markup(&body, spec.tag);
            }
            "astro" => {
                let from = parts.front_matter(text);
                parts.markup(&hidden(text, &[(0, from)]), spec.tag);
            }
            page => parts.markup(text, page),
        }
        parts
    }

    /// Code between `open` and `close`, `<%# comments %>` aside.
    fn islands(&mut self, text: &str, (open, close): (&str, &str), inner: Grammar) {
        let mut at = 0;
        while let Some(found) = text[at..].find(open).map(|found| at + found) {
            let mut from = found + open.len();
            let rest = &text[from..];
            if rest.starts_with("xml") {
                at = from;
                continue;
            }
            let lead = ["php", "=", "-", "_"]
                .iter()
                .find(|lead| rest.starts_with(**lead));
            from += lead.map_or(0, |lead| lead.len());
            let end = text[from..]
                .find(close)
                .map_or(text.len(), |end| from + end);
            if !text[from..end].starts_with(['#', '%']) || open == "<?" {
                self.declaring.push((inner, (from, end)));
            }
            at = (end + close.len()).min(text.len());
        }
    }

    /// The code fence that opens an Astro page; returns where markup starts.
    fn front_matter(&mut self, text: &str) -> usize {
        let lead = text.len() - text.trim_start().len();
        let Some(rest) = text[lead..].strip_prefix("---") else {
            return 0;
        };
        let from = lead + 3;
        let Some(end) = rest.find("\n---").map(|end| from + end + 1) else {
            return 0;
        };
        self.declaring.push((Grammar::TypeScript, (from, end)));
        end + 3
    }

    /// `import` and `export` statements of an MDX page, each up to a blank
    /// line; returns the text with them and its code samples hidden.
    fn module_lines(&mut self, text: &str) -> String {
        let mut hide = Vec::new();
        let (mut at, mut fence, mut module) = (0, false, false);
        for line in text.split_inclusive('\n') {
            let span = (at, at + line.len());
            at = span.1;
            let marks = line.trim_start();
            if marks.starts_with("```") || marks.starts_with("~~~") {
                fence = !fence;
                hide.push(span);
                continue;
            }
            if fence {
                hide.push(span);
                continue;
            }
            module = !line.trim().is_empty()
                && (module || line.starts_with("import ") || line.starts_with("export "));
            if module {
                self.declaring.push((Grammar::TypeScript, span));
                hide.push(span);
            }
        }
        hidden(text, &hide)
    }

    /// Scripts and styles, what `{{ }}` hold and, in a `page` of components
    /// written so, `{ }` too, and tags with the attributes that name or bind
    /// something.
    fn markup(&mut self, text: &str, page: &str) {
        let braces = page_has_braces(page);
        let mut at = 0;
        while let Some(from) = text[at..].find(['<', '{']).map(|found| at + found) {
            let rest = &text[from..];
            let tag = |c: char| c.is_ascii_alphabetic() || c == '/';
            at = if rest.starts_with("<!--") {
                from + rest.find("-->").map_or(rest.len(), |end| end + 3)
            } else if let Some(code) = rest.strip_prefix("{{") {
                let end = from + 2 + code.find("}}").unwrap_or(code.len());
                self.using.push((from + 2, end));
                (end + 2).min(text.len())
            } else if braces && rest.starts_with('{') {
                self.expression(text, from)
            } else if rest
                .strip_prefix('<')
                .is_some_and(|rest| rest.starts_with(tag))
            {
                self.tag(text, from + 1, page)
            } else {
                from + 1
            };
        }
    }

    /// The code in the braces at `at`; returns the offset after them.
    fn expression(&mut self, text: &str, at: usize) -> usize {
        let end = text.len() - skip_group(&text[at..], b'{', b'}').len();
        let mut code = &text[at + 1..end];
        // Svelte's `{#if x}`, `{:else if y}` and `{@html z}`.
        if let Some(rest) = code.strip_prefix(['#', ':', '@', '/']) {
            code = &rest[first_word(rest).len()..];
        }
        self.using.push((end - code.len(), end));
        end
    }

    /// The tag whose name or `/` stands at `from`; a script or a style takes
    /// its content with it. Returns the offset after what was read.
    fn tag(&mut self, text: &str, from: usize, page: &str) -> usize {
        let braces = page_has_braces(page);
        let end = tag_end(text.as_bytes(), from);
        let marks = if braces {
            &['"', '\'', '{'][..]
        } else {
            &['"', '\'']
        };
        let mut at = from;
        while let Some(open) = text[at..end].find(marks).map(|found| at + found) {
            self.names(text, (at, open));
            let name = text[at..open].trim_end_matches('=');
            let name = name.rsplit(char::is_whitespace).next().unwrap_or("");
            let quote = &text[open..=open];
            if quote == "{" {
                at = self.expression(text, open).min(end);
                continue;
            }
            let close = text[open + 1..end].find(quote);
            let close = close.map_or(end, |len| open + 1 + len);
            let binds = name.starts_with("x-")
                || name.starts_with('(')
                || !braces && name.starts_with("on")
                || page == "vue" && (name.starts_with([':', '@', '#']) || name.starts_with("v-"));
            if binds {
                self.using.push((open + 1, close));
            } else if matches!(name, "class" | "id" | "for") {
                self.kept.push((open + 1, close));
            } else if matches!(name, "src" | "href") {
                self.kept
                    .extend([(open, open + 1), (close, (close + 1).min(end))]);
            }
            at = (close + 1).min(end);
        }
        self.names(text, (at, end));
        let tag = &text[from..end];
        let name = first_word(tag).to_ascii_lowercase();
        if !matches!(name.as_str(), "script" | "style") || tag.ends_with("/>") {
            return end;
        }
        let content = find_ignoring_case(&text[end..], &format!("</{name}"));
        let content = content.map_or(text.len(), |len| end + len);
        let kind = attribute(tag, "lang").or_else(|| attribute(tag, "type"));
        if let Some(grammar) = embedded(&name, kind.unwrap_or("")) {
            self.declaring.push((grammar, (end, content)));
        }
        content
    }

    /// The names in `span` of a tag, without the values that have no quotes.
    fn names(&mut self, text: &str, (from, to): Span) {
        for word in text[from..to].split(|c: char| c.is_whitespace() || c == '>') {
            let name = word.trim_start_matches('/');
            let at = offset_in(text, name);
            let len = name.find(['=', '/']).unwrap_or(name.len());
            self.kept.push((at, at + len));
        }
    }
}

/// Whether `{ }` holds code anywhere in the markup of this kind of page.
fn page_has_braces(page: &str) -> bool {
    matches!(page, "svelte" | "astro" | "mdx")
}

/// Where the tag at `from` ends, past what its quotes and braces hold.
fn tag_end(bytes: &[u8], from: usize) -> usize {
    let (mut quote, mut depth) = (None, 0usize);
    for (at, byte) in bytes.iter().enumerate().skip(from) {
        match (quote, byte) {
            (Some(open), _) => quote = Some(open).filter(|open| *open != byte),
            (None, b'"' | b'\'') => quote = Some(byte),
            (None, b'{') => depth += 1,
            (None, b'}') => depth = depth.saturating_sub(1),
            (None, b'>') if depth == 0 => return at + 1,
            (None, b'<') if depth == 0 => return at,
            _ => {}
        }
    }
    bytes.len()
}

/// `text` with each of `spans` blank.
fn hidden(text: &str, spans: &[Span]) -> String {
    let mut out = text.as_bytes().to_vec();
    for &(from, to) in spans {
        for byte in out.get_mut(from..to).into_iter().flatten() {
            if !matches!(byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// What a script or a style is written in; data blocks are neither.
fn embedded(tag: &str, kind: &str) -> Option<Grammar> {
    if tag == "style" {
        let name = if kind.is_empty() || kind == "text/css" {
            "css"
        } else {
            kind
        };
        return by_tag(name).map(Grammar::Listed);
    }
    match kind {
        "ts" | "tsx" | "typescript" | "text/typescript" => Some(Grammar::TypeScript),
        ""
        | "module"
        | "text/javascript"
        | "application/javascript"
        | "text/babel"
        | "js"
        | "jsx"
        | "text/partytown" => Some(Grammar::JavaScript),
        "coffee" => by_tag("coffeescript").map(Grammar::Listed),
        _ => None,
    }
}

fn find_ignoring_case(text: &str, needle: &str) -> Option<usize> {
    text.as_bytes()
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// The code cells of a notebook. Each source line is a JSON string on a line
/// of its own; it is unescaped in place, so line numbers hold.
fn notebook(text: &str) -> Option<Layer> {
    let bytes = text.as_bytes();
    let mut out = blanked(text).into_bytes();
    let (mut at, mut code, mut source) = (0, false, false);
    let mut key: Option<&str> = None;
    let mut language: Option<Grammar> = None;
    let mut kernel: Option<Grammar> = None;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => {
                let end = string_end(bytes, at + 1);
                let value = text.get(at + 1..end).unwrap_or("");
                let after = end
                    + 1
                    + bytes[(end + 1).min(bytes.len())..]
                        .iter()
                        .take_while(|b| b.is_ascii_whitespace())
                        .count();
                if bytes.get(after) == Some(&b':') && !source {
                    key = Some(value);
                    at = after + 1;
                    continue;
                }
                match key {
                    Some("cell_type") => code = value == "code",
                    Some("source") if code => {
                        unescape(value, &mut out[at + 1..end.min(bytes.len())])
                    }
                    Some("language") if language.is_none() => language = sniff::named(value),
                    Some("name") if kernel.is_none() => kernel = sniff::named(value),
                    _ => {}
                }
                at = end + 1;
            }
            b'[' => {
                source = key == Some("source");
                at += 1;
            }
            b']' => {
                source = false;
                key = None;
                at += 1;
            }
            b',' if !source => {
                key = None;
                at += 1;
            }
            _ => at += 1,
        }
    }
    Some(Layer {
        grammar: language.or(kernel).unwrap_or(Grammar::Python),
        text: String::from_utf8(out).ok()?,
        declares: true,
    })
}

/// The offset of the quote ending the JSON string whose text starts at `at`.
fn string_end(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return at,
            _ => at += 1,
        }
    }
    bytes.len()
}

/// Write a JSON string's text into `room`, which is as long as its escaped
/// form, padding what the escapes took. Notebook commands are left out.
fn unescape(value: &str, room: &mut [u8]) {
    if value.trim_start().starts_with(['%', '!', '?']) {
        return;
    }
    let mut text = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            text.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 'r') | None => text.push(' '),
            Some('t') => text.push('\t'),
            Some('u') => {
                let code: String = chars.by_ref().take(4).collect();
                let code = u32::from_str_radix(&code, 16).ok();
                text.push(code.and_then(char::from_u32).unwrap_or(' '));
            }
            Some(other) => text.push(other),
        }
    }
    for (to, from) in room.iter_mut().zip(text.trim_end().bytes()) {
        *to = from;
    }
}
