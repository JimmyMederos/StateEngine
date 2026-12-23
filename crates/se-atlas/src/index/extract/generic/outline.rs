//! The engine: every declaration a spec recognises, nested by the text each
//! one covers.
use super::{
    Shape, Spec,
    body::{self, Declared},
    flow, learn, listed, members, pattern,
    source::Source,
    special, trait_of,
};
use crate::index::extract::{
    MAX_SYMBOLS, SymbolKind,
    outline::{Builder, Decl},
};

/// One recognised declaration, before nesting.
#[derive(Clone, Debug)]
pub(super) struct Found {
    pub name: String,
    /// What qualifies the name where it is declared: `A.B` in `module A.B.C`.
    pub owner: Option<String>,
    pub kind: SymbolKind,
    pub exported: bool,
    pub start: usize,
    pub header: usize,
    pub end: usize,
    /// It counts only inside a type: `area() {` elsewhere calls `area`.
    pub member: bool,
    /// Set when the text runs to the next declaration of this rank or a
    /// lower one.
    pub rank: Option<u8>,
}

impl Found {
    pub fn new(name: &str, kind: SymbolKind, start: usize, header: usize, end: usize) -> Self {
        Self {
            name: name.to_owned(),
            owner: None,
            kind,
            exported: !name.starts_with('_'),
            start,
            header: header.max(start),
            end: end.max(header).max(start),
            member: false,
            rank: None,
        }
    }
}

pub(crate) fn outline(spec: &Spec, text: &str, masked: &str, builder: &mut Builder<'_>) {
    let source = Source::new(text, masked);
    let mut found = if spec.is(trait_of::LEARNED) {
        learn::recognise(spec, &source)
    } else {
        recognise(spec, &source)
    };
    special::add(spec, &source, &mut found);
    builder.truncated |= found.len() >= MAX_SYMBOLS;
    members::add(spec, &source, &mut found);
    found.sort_by_key(|one| (one.start, std::cmp::Reverse(one.end)));
    close_sections(&source, &mut found);
    emit(spec, found, builder);
}

fn recognise(spec: &Spec, source: &Source<'_>) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
    if spec.forms.is_empty() && !spec.is(trait_of::TYPED_FUNCTIONS) {
        return found;
    }
    for (index, line) in source.lines.iter().enumerate() {
        let argument = matches!(line.inside, b'(' | b'[') && spec.shape != Shape::Parens;
        if line.is_blank() || argument {
            continue;
        }
        if found.len() >= MAX_SYMBOLS {
            break;
        }
        statement(
            spec,
            source,
            Statement {
                line: index,
                start: line.body,
                end: line.end,
            },
            &mut found,
        );
    }
    found
}

/// The text of one statement, or as much of it as its first line holds.
#[derive(Clone, Copy)]
pub(super) struct Statement {
    /// The line it starts on.
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

fn statement(spec: &Spec, source: &Source<'_>, at: Statement, found: &mut Vec<Found>) {
    let lead = Lead::read(spec, source, at.start, at.end);
    match by_form(spec, source, at, &lead) {
        Verdict::Declares(mut one, more) => {
            // `and` carries on whatever the last declaration began.
            if source.word(lead.at()) == "and"
                && let Some(last) = found.iter().rev().find(|last| last.rank.is_none())
            {
                one.kind = last.kind;
            }
            let first = one.clone();
            let holds = is_type(one.kind) || is_container(one.kind);
            found.push(one);
            found.extend(more.into_iter().map(|name| Found {
                name: name.to_owned(),
                ..first.clone()
            }));
            if holds {
                inline(spec, source, at, &first, found);
            }
        }
        Verdict::DeclaresNothing => {}
        Verdict::Unknown => {
            if spec.is(trait_of::TYPED_FUNCTIONS) {
                let typed = flow::typed_function(spec, source, at, &lead)
                    .or_else(|| flow::typed_field(spec, source, at, &lead));
                found.extend(typed);
            }
        }
    }
}

/// What a body on its declaration's own line holds: `struct P { int x; }`.
fn inline(spec: &Spec, source: &Source<'_>, at: Statement, one: &Found, found: &mut Vec<Found>) {
    let body = one.header + 1;
    if source.byte(one.header) != b'{' || one.end > at.end || body >= one.end {
        return;
    }
    let mut start = body;
    let mut next = body;
    while next < one.end && found.len() < MAX_SYMBOLS {
        match source.byte(next) {
            b'(' | b'[' | b'{' => {
                next = source.close_of(next).map_or(one.end, |close| close);
            }
            b';' | b',' | b'}' => {
                let text = source.slice(start, next);
                let first = start + (text.len() - text.trim_start().len());
                if first < next {
                    let inner = Statement {
                        line: at.line,
                        start: first,
                        end: next + usize::from(source.byte(next) == b';'),
                    };
                    statement(spec, source, inner, found);
                }
                start = next + 1;
            }
            _ => {}
        }
        next += 1;
    }
}

/// Places a declaring word may stand on one line: a modifier in one language
/// is the declaring word of another form, as in `class func` and `class A`.
const MAX_STEPS: usize = 8;

/// What stands before a declaring word.
pub(super) struct Lead {
    steps: [usize; MAX_STEPS],
    count: usize,
    pub private: bool,
    pub public: bool,
    /// Any modifier or decorator was there.
    pub modified: bool,
}

const PRIVATE: &str = "private fileprivate local internal protected";
/// Declaring words that keep the name to its own file.
const PRIVATE_FORMS: &[&str] = &["defp ", "defmacrop ", "defguardp ", "@typep ", "(defn- "];

impl Lead {
    /// Where the text after every modifier starts.
    pub fn at(&self) -> usize {
        self.steps[self.count.saturating_sub(1)]
    }

    /// Skip decorators and modifier words from `at`.
    pub fn read(spec: &Spec, source: &Source<'_>, mut at: usize, limit: usize) -> Self {
        let head = source.slice(at, limit);
        let mut lead = Self {
            steps: [at; MAX_STEPS],
            count: 1,
            private: PRIVATE_FORMS.iter().any(|form| head.starts_with(form)),
            public: spec.public.is_empty(),
            modified: false,
        };
        while lead.count < MAX_STEPS {
            let next = if spec.is(trait_of::DECORATORS)
                && let Some(end) = decorator(source, at)
            {
                end
            } else {
                let word = source.word(at);
                let folded;
                let word = if spec.is(trait_of::FOLDS_CASE) {
                    folded = word.to_ascii_lowercase();
                    folded.as_str()
                } else {
                    word
                };
                if !listed(spec.mods, word) {
                    break;
                }
                lead.private |= listed(PRIVATE, word);
                lead.public |= listed(spec.public, word);
                let end = at + word.len();
                match source.byte(end) {
                    // `pub(crate)`, `private[this]`.
                    b'(' | b'[' => {
                        let next = source.close_of(end).map_or(limit, |close| close + 1);
                        // `open(path) {` is a function of that name.
                        if word != "extern" && source.byte(source.skip_blank(next)) == b'{' {
                            break;
                        }
                        next
                    }
                    _ => end,
                }
            };
            // `static` leads a declaration; `static = 1` is one.
            if next >= limit || !matches!(source.byte(next), b' ' | b'\t') {
                break;
            }
            at = source.skip_blank(next);
            lead.steps[lead.count] = at;
            lead.count += 1;
            lead.modified = true;
        }
        lead
    }
}

/// The end of `@name(...)`, `@[...]`, `#[...]` or `[[...]]` at `at`.
fn decorator(source: &Source<'_>, at: usize) -> Option<usize> {
    let group = |open: usize| source.close_of(open).map(|close| close + 1);
    match (source.byte(at), source.byte(at + 1)) {
        (b'@' | b'#', b'[') => group(at + 1),
        (b'[', b'[') => group(at),
        (b'@', _) => {
            let mut end = at + 1 + usize::from(source.byte(at + 1) == b':');
            loop {
                let word = source.word(end);
                if word.is_empty() || word == "interface" {
                    return None;
                }
                end += word.len();
                if source.byte(end) != b'.' {
                    break;
                }
                end += 1;
            }
            if source.byte(end) == b'(' {
                return group(end);
            }
            Some(end)
        }
        _ => None,
    }
}

enum Verdict<'t> {
    /// A declaration, and further names the same statement declares.
    Declares(Found, Vec<&'t str>),
    DeclaresNothing,
    Unknown,
}

fn by_form<'t>(spec: &Spec, source: &Source<'t>, of: Statement, lead: &Lead) -> Verdict<'t> {
    let line = &source.lines[of.line];
    for &at in lead.steps[..lead.count].iter().rev() {
        for form in spec.forms {
            // Recipes stand at the margin; what is under one is its script.
            let script = form.kind == SymbolKind::Target && spec.shape == Shape::Indent;
            if script && line.indent > 0 {
                continue;
            }
            let Some(found) = pattern::find(form.pattern, spec, source, at, of.end) else {
                continue;
            };
            if found.name == (0, 0) {
                return Verdict::DeclaresNothing;
            }
            let (from, to) = found.name;
            let quoted = source.slice(from, to).trim().is_empty();
            let name = if quoted {
                source.raw_slice(from, to).trim()
            } else {
                source.slice(from, to)
            };
            if name.is_empty() || flow::is_word(spec, form.pattern, name) {
                continue;
            }
            let declared = Declared {
                form,
                line: of.line,
                start: of.start,
                after: to + usize::from(quoted),
                name,
            };
            let extent = body::extent(spec, source, &declared);
            let mut one = Found::new(name, form.kind, of.start, extent.header, extent.end);
            one.owner = found
                .owner
                .map(|(from, to)| source.slice(from, to).to_owned());
            // Vim's `s:` keeps a name to its script.
            let script = spec.tag == "vim" && one.owner.as_deref() == Some("s");
            one.exported &= lead.public && !lead.private && !script;
            if form.shape == Some(Shape::Section) {
                one.rank = Some(section_rank(form.kind));
            }
            let more = if form.pattern.ends_with(LIST) {
                rest_of_list(spec, source, found.end, of.end)
            } else {
                Vec::new()
            };
            return Verdict::Declares(one, more);
        }
    }
    Verdict::Unknown
}

/// Whether the name at `at` of one line is being declared there. `raw` and
/// `code` are that line as written and masked.
pub(crate) fn declares(spec: &Spec, raw: &str, code: &str, at: usize) -> bool {
    let source = Source::new(raw, code);
    let Some(line) = source.lines.first() else {
        return false;
    };
    let lead = Lead::read(spec, &source, line.body, line.end);
    let by_form = lead.steps[..lead.count].iter().any(|&from| {
        spec.forms.iter().any(|form| {
            pattern::find(form.pattern, spec, &source, from, line.end)
                .is_some_and(|found| found.name.0 == at && found.name.1 > at)
        })
    });
    if by_form || special::leads(spec, &source, at) {
        return true;
    }
    let before = source.slice(line.body, at).trim_end();
    let word = before
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(before, |cut| {
            before[cut..].trim_start_matches(|c: char| !(c.is_alphanumeric() || c == '_'))
        });
    if spec.is(trait_of::LEARNED) {
        return learn::declaring(word);
    }
    // Not the first statement of its line: `interface A { function b(); }`.
    let leads = |form: &super::Form| form.pattern.split([' ', '|']).any(|token| token == word);
    if learn::declaring(word) && spec.forms.iter().any(leads) {
        return true;
    }
    // Another clause of a function: `| size_of (Item n) = n`.
    if spec.tag == "sml" && before == "|" {
        return true;
    }
    // `Type name(` with a body on a later line.
    let rest = source.slice(at, line.end);
    spec.is(trait_of::TYPED_FUNCTIONS)
        && !word.is_empty()
        && before.ends_with(word)
        && !flow::is_statement(word)
        && rest
            .trim_start_matches(|c| spec.name_char(c))
            .starts_with('(')
        && !before.contains(['(', '=', '.'])
}

/// Ends a pattern whose name may be followed by more, parted by commas.
const LIST: &str = "@ ~,";

pub(super) fn rest_of_list<'t>(
    spec: &Spec,
    source: &Source<'t>,
    mut at: usize,
    limit: usize,
) -> Vec<&'t str> {
    let mut names = Vec::new();
    loop {
        at = source.skip_blank(at);
        while matches!(source.byte(at), b':' | b',' | b' ' | b'$' | b'@' | b'%') {
            at += 1;
        }
        let Some(end) = pattern::name_end(spec, source, at, limit) else {
            return names;
        };
        names.push(source.slice(at, end));
        at = source.skip_blank(end);
        if source.byte(at) != b',' {
            return names;
        }
    }
}

fn section_rank(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Module | SymbolKind::Namespace => 0,
        SymbolKind::Section | SymbolKind::Table => 1,
        _ => 2,
    }
}

/// End every section where the next one of its rank or above starts.
fn close_sections(source: &Source<'_>, found: &mut [Found]) {
    let starts: Vec<(usize, u8)> = found
        .iter()
        .filter_map(|one| Some((one.start, one.rank?)))
        .collect();
    if starts.is_empty() {
        return;
    }
    // From the back, the nearest start seen for each rank and those above it.
    let mut next = [source.masked.len(); 256];
    let mut ends = Vec::with_capacity(starts.len());
    for (start, rank) in starts.iter().rev() {
        ends.push(next[usize::from(*rank)]);
        for slot in &mut next[usize::from(*rank)..] {
            *slot = *start;
        }
    }
    ends.reverse();
    let mut ends = ends.into_iter();
    for one in found.iter_mut().filter(|one| one.rank.is_some()) {
        let limit = ends.next().unwrap_or(one.end);
        let text = source.slice(one.header, limit.max(one.header));
        one.end = one.header + text.trim_end().len();
    }
}

/// Hand declarations to the builder outermost first, dropping what only
/// lives inside a function.
fn emit(spec: &Spec, found: Vec<Found>, builder: &mut Builder<'_>) {
    let mut open: Vec<(usize, SymbolKind, usize)> = Vec::new();
    // The last function opened and where it started, for its next clause.
    let mut clause: Option<(usize, usize)> = None;
    for mut one in found {
        while open.last().is_some_and(|(end, ..)| *end <= one.start) {
            open.pop();
        }
        let parent = open.last().copied();
        if let Some((end, ..)) = parent {
            one.end = one.end.min(end).max(one.header.min(end));
        }
        let holder = parent.map(|(_, kind, _)| kind);
        if !belongs(one.kind, holder) || one.member && !holder.is_some_and(is_type) {
            continue;
        }
        let mut up = parent.map(|(_, _, index)| index);
        let container = is_container(one.kind) || is_type(one.kind);
        let span = (one.start, one.end);
        if let Some(owner) = one.owner.take().filter(|_| container) {
            let kind = SymbolKind::Namespace;
            let outer = Decl::new(&owner, kind, one.exported)
                .and_then(|decl| builder.open(decl, (one.start, one.header), up));
            if let Some(index) = outer {
                builder.close(index, span);
                up = Some(index);
            }
        }
        let kind = match one.kind {
            SymbolKind::Function if holder.is_some_and(is_type) => SymbolKind::Method,
            SymbolKind::Variable if holder.is_some_and(is_type) => SymbolKind::Field,
            kind => kind,
        };
        if spec.is(trait_of::MANY_CLAUSES)
            && let Some((index, start)) = clause
            && builder
                .symbols
                .get(index)
                .is_some_and(|last| last.name == one.name && last.kind == kind && last.parent == up)
        {
            builder.close(index, (start, one.end));
            open.push((one.end, kind, index));
            continue;
        }
        let Some(decl) = Decl::new(&one.name, kind, one.exported) else {
            continue;
        };
        if let Some(index) = builder.open(decl, (one.start, one.header), up) {
            builder.close(index, span);
            if matches!(kind, SymbolKind::Function | SymbolKind::Macro) {
                clause = Some((index, one.start));
            }
            if one.end > one.header || container {
                open.push((one.end, kind, index));
            }
        }
    }
}

fn is_container(kind: SymbolKind) -> bool {
    matches!(kind, SymbolKind::Module | SymbolKind::Namespace)
}

pub(super) fn is_type(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Class
            | SymbolKind::Struct
            | SymbolKind::Interface
            | SymbolKind::Impl
            | SymbolKind::Enum
            | SymbolKind::Type
    )
}

/// Whether a declaration of `kind` directly inside `holder` is one others can
/// name: a local variable is not, nor is a field outside a type.
fn belongs(kind: SymbolKind, holder: Option<SymbolKind>) -> bool {
    let local = matches!(
        holder,
        Some(SymbolKind::Function | SymbolKind::Method | SymbolKind::Test | SymbolKind::Macro)
    );
    match kind {
        SymbolKind::Field | SymbolKind::Variant => {
            holder.is_some_and(|holder| is_type(holder) || holder == SymbolKind::Table)
        }
        SymbolKind::Const | SymbolKind::Variable | SymbolKind::Type => !local,
        SymbolKind::Key => !local && !holder.is_some_and(is_type),
        SymbolKind::Method => !local,
        _ => true,
    }
}
