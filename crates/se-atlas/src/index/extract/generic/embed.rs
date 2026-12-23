//! Files that carry other languages: component files, pages, templates and
//! notebooks.
//!
//! Each embedded part becomes a [`Layer`]: a copy of the file, byte for byte
//! as long, in which everything else is blank. The part's own rules then read
//! it as if it stood alone, and every offset and line number is the file's.
//! The markup around the parts is kept only where it uses code: component
//! tags, bound attributes and `{expressions}`.
use super::{Grammar, Spec, by_tag, sniff, trait_of};
use crate::index::extract::{
    MAX_MEMBERS, MAX_SYMBOLS, Symbol, SymbolKind, lex, markup,
    outline::{self, Builder, Decl},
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
                parts.markup(&body, Style::BRACES);
            }
            "astro" => {
                let from = parts.front_matter(text);
                parts.markup(&hidden(text, &[(0, from)]), Style::BRACES);
            }
            "svelte" => parts.markup(text, Style::BRACES),
            "vue" => parts.markup(text, Style::BOUND),
            _ => parts.markup(text, Style::PAGE),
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

    fn markup(&mut self, text: &str, style: Style) {
        Markup {
            text,
            style,
            parts: self,
        }
        .read();
    }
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

/// Where markup writes expressions.
#[derive(Clone, Copy)]
struct Style {
    /// `{expression}` anywhere.
    braces: bool,
    /// Attributes such as `:title`, `@click` and `v-if` hold code.
    bound: bool,
}

impl Style {
    const BRACES: Self = Self {
        braces: true,
        bound: false,
    };
    const BOUND: Self = Self {
        braces: false,
        bound: true,
    };
    const PAGE: Self = Self {
        braces: false,
        bound: false,
    };
}

struct Markup<'a> {
    text: &'a str,
    style: Style,
    parts: &'a mut Parts,
}

impl Markup<'_> {
    fn read(mut self) {
        let bytes = self.text.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let rest = &self.text[at..];
            at = if rest.starts_with("<!--") {
                at + rest.find("-->").map_or(rest.len(), |end| end + 3)
            } else if rest.starts_with("{{") {
                let end = rest.find("}}").map_or(rest.len(), |end| end + 2);
                self.parts
                    .using
                    .push((at + 2, (at + end).saturating_sub(2).max(at + 2)));
                at + end
            } else if bytes[at] == b'{' && self.style.braces {
                self.expression(at)
            } else if bytes[at] == b'<'
                && bytes
                    .get(at + 1)
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'/')
            {
                self.tag(at)
            } else {
                at + rest.chars().next().map_or(1, char::len_utf8)
            };
        }
    }

    /// The `{...}` at `at`; returns the offset after it.
    fn expression(&mut self, at: usize) -> usize {
        let bytes = self.text.as_bytes();
        let (mut depth, mut end) = (0usize, at);
        while end < bytes.len() {
            match bytes[end] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            end += 1;
        }
        // Svelte's `{#if x}`, `{:else if y}` and `{@html z}`.
        let mut from = at + 1;
        if bytes.get(from).is_some_and(|b| b"#:@/".contains(b)) {
            from += 1 + self.text[from + 1..]
                .bytes()
                .take_while(u8::is_ascii_alphabetic)
                .count();
        }
        self.parts.using.push((from.min(end), end));
        (end + 1).min(bytes.len())
    }

    /// The tag at `at` with its attributes; a script or a style takes its
    /// content with it. Returns the offset after what was read.
    fn tag(&mut self, at: usize) -> usize {
        let bytes = self.text.as_bytes();
        let from = at + 1 + usize::from(bytes.get(at + 1) == Some(&b'/'));
        let name = |b: &u8| b.is_ascii_alphanumeric() || b"-_.:".contains(b);
        let end = from + bytes[from..].iter().take_while(|b| name(b)).count();
        self.parts.kept.push((from, end));
        let tag = self.text[from..end].to_ascii_lowercase();
        let (close, kind) = self.attributes(end);
        if bytes.get(at + 1) == Some(&b'/') || !matches!(tag.as_str(), "script" | "style") {
            return close;
        }
        let rest = &self.text[close.min(self.text.len())..];
        let content = find_ignoring_case(rest, &format!("</{tag}"))
            .map_or(self.text.len(), |len| close + len);
        if self.text[..close].ends_with("/>") {
            return close;
        }
        if let Some(grammar) = embedded(&tag, &kind) {
            self.parts.declaring.push((grammar, (close, content)));
        }
        content
    }

    /// Read attributes from `at` to the tag's `>`; returns the offset after
    /// it and what `lang` or `type` said.
    fn attributes(&mut self, mut at: usize) -> (usize, String) {
        let bytes = self.text.as_bytes();
        let mut kind = String::new();
        while at < bytes.len() {
            match bytes[at] {
                b'>' => return (at + 1, kind),
                b'<' => return (at, kind),
                b'{' if self.style.braces => at = self.expression(at),
                b if b.is_ascii_whitespace() || b == b'/' => at += 1,
                _ => {
                    let stop = |b: &u8| b.is_ascii_whitespace() || b"=>/{\"'".contains(b);
                    let len = bytes[at..].iter().take_while(|b| !stop(b)).count().max(1);
                    let end = (at + len).min(bytes.len());
                    let Some(name) = self.text.get(at..end) else {
                        at = end;
                        continue;
                    };
                    self.parts.kept.push((at, end));
                    at = end;
                    if bytes.get(at) == Some(&b'=') {
                        let (after, value) = self.value(name, at + 1);
                        if matches!(name, "lang" | "type") {
                            kind.push_str(value);
                        }
                        at = after;
                    }
                }
            }
        }
        (at, kind)
    }

    /// The value at `at`, which is code when its attribute binds one.
    fn value(&mut self, name: &str, at: usize) -> (usize, &str) {
        let bytes = self.text.as_bytes();
        match bytes.get(at) {
            Some(b'{') if self.style.braces => (self.expression(at), ""),
            Some(quote @ (b'"' | b'\'')) => {
                let from = at + 1;
                let len = self.text[from..].find(char::from(*quote));
                let end = len.map_or(self.text.len(), |len| from + len);
                let bound = self.style.bound
                    && (name.starts_with([':', '@', '#']) || name.starts_with("v-"))
                    || name.starts_with("on") && !self.style.braces
                    || name.starts_with("x-")
                    || name.starts_with('(');
                if bound {
                    self.parts.using.push((from, end));
                } else if matches!(name, "class" | "id" | "for") {
                    self.parts.kept.push((from, end));
                } else if matches!(name, "src" | "href") {
                    self.parts.kept.push((at, from));
                    self.parts.kept.push((end, (end + 1).min(self.text.len())));
                }
                ((end + 1).min(self.text.len()), &self.text[from..end])
            }
            _ => {
                let stop = |b: &u8| b.is_ascii_whitespace() || *b == b'>';
                let len = bytes[at.min(bytes.len())..]
                    .iter()
                    .take_while(|b| !stop(b))
                    .count();
                (at + len, self.text.get(at..at + len).unwrap_or(""))
            }
        }
    }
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
