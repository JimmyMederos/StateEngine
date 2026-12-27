//! v5 answers in the shared `se_types::code` wire: pointers, spans, kinds,
//! pages and cursors. Every page states why it stopped; an incomplete source
//! outranks a page limit, so a cursor never hides a gap.
pub(crate) mod find;
pub(crate) mod history;
pub(crate) mod nav;
pub(crate) mod outline;
pub(crate) mod records;
pub(crate) mod trace;

use se_atlas::index::extract::{LanguageTag, file_key};
pub(crate) use se_atlas::query::wire_kind as kind;
use se_types::code::AtlasText as _;
use se_types::{
    Cursor, Omission, OmissionReason, Page, Read, Result, SeError, Sequence, Source, StopReason,
    Window, WindowFields,
    code::{
        Answer, AtlasCursor, CodePointer, ContentHash, CoverageReason, FileId, IndexState,
        IndexSummary, Language, Position, QueryBudget, RelativePath, SearchScope,
        SnapshotFreshness, Span,
    },
};
use std::num::{NonZeroU32, NonZeroU64};

pub(crate) fn answer<T>(index: &IndexSummary, data: Read<T>) -> Answer<Read<T>> {
    Answer {
        index: index.clone(),
        snapshot_advanced: false,
        epoch_retired: false,
        data,
    }
}

pub(crate) fn unknown<T>(index: &IndexSummary, what: &str) -> Answer<Read<T>> {
    answer(index, Read::Unknown { what: what.into() })
}

pub(crate) fn present<T: serde::Serialize>(
    index: &IndexSummary,
    value: T,
    budget: QueryBudget,
) -> Result<Answer<Read<T>>> {
    checked(answer(index, Read::Present { value }), budget)
}

pub(crate) fn file_id(path: &str) -> FileId {
    FileId(file_key(path))
}

/// A one-or-more line span; byte offsets are not tracked by the v5 index.
pub(crate) fn span(line: u32, end_line: u32) -> Span {
    let line = line.max(1);
    Span {
        start: Position {
            line,
            byte_column: 0,
        },
        end: Position {
            line: end_line.max(line),
            byte_column: 0,
        },
        start_byte: 0,
        end_byte: 0,
    }
}

pub(crate) fn pointer(
    path: &str,
    lines: Option<(u32, u32)>,
    hash: Option<[u8; 32]>,
    freshness: SnapshotFreshness,
) -> Result<CodePointer> {
    Ok(CodePointer {
        file: file_id(path),
        path: RelativePath::new(path)?,
        span: lines.map(|(line, end)| span(line, end)),
        content_hash: hash.map(ContentHash),
        freshness,
    })
}

pub(crate) fn hash(blob: Option<Vec<u8>>) -> Option<[u8; 32]> {
    blob.and_then(|bytes| bytes.try_into().ok())
}

/// The closed wire language for an open v5 tag, when it has one.
pub(crate) fn language(tag: &str, path: &str) -> Option<Language> {
    let jsx = path.ends_with(".jsx");
    let tsx = path.ends_with(".tsx");
    match tag {
        "rust" => Some(Language::Rust),
        "python" => Some(Language::Python),
        "go" => Some(Language::Go),
        "javascript" if jsx => Some(Language::Jsx),
        "javascript" => Some(Language::JavaScript),
        "typescript" if tsx => Some(Language::Tsx),
        "typescript" => Some(Language::TypeScript),
        "text" => None,
        other => Language::parse(other).ok(),
    }
}

/// Refuse a language no file could be in: a misspelt name would otherwise
/// answer "no matches".
pub(crate) fn check_scope(scope: &SearchScope) -> Result<()> {
    scope.validate()?;
    let unread = |one: &Language| language_tags(std::slice::from_ref(one)).is_empty();
    if scope.languages.iter().any(unread) {
        return Err(SeError::invalid(
            "language",
            "a language Atlas reads, such as rust, ruby or cpp",
        )
        .advise("Name one of those, or leave it out to search every language."));
    }
    Ok(())
}

pub(crate) fn language_tags(languages: &[Language]) -> Vec<LanguageTag> {
    let mut tags: Vec<LanguageTag> = Vec::new();
    for language in languages {
        let name = match language {
            Language::JavaScript | Language::Jsx => "javascript",
            Language::TypeScript | Language::Tsx => "typescript",
            Language::Rust => "rust",
            Language::Python => "python",
            Language::Go => "go",
            Language::Named(name) => name.as_str(),
        };
        if let Some(tag) = LanguageTag::named(name)
            && !tags.contains(&tag)
        {
            tags.push(tag);
        }
    }
    tags
}

/// Bytes of a value's JSON as a terminal prints it, BiDi and invisible
/// characters escaped: the measure every byte budget uses, so an answer
/// fitted here never grows past its budget on the way to the screen.
pub(crate) fn size(value: &impl serde::Serialize) -> usize {
    struct Counted(usize);
    impl std::io::Write for Counted {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counted = Counted(0);
    match se_types::terminal::write_json(&mut counted, value) {
        Ok(()) => counted.0,
        Err(_) => usize::MAX,
    }
}

/// Opaque page cursors: a tag letter and a payload in the cursor alphabet.
pub(crate) mod cursor {
    use se_types::{
        Result, SeError,
        code::{AtlasCursor, AtlasText as _},
    };

    pub fn wrap(tag: char, payload: &str) -> Result<AtlasCursor> {
        let mut text = format!("{tag}{}", payload.replace('.', "_"));
        // Unpadded base64url lengths are never 1 mod 4.
        if text.len() % 4 == 1 {
            text.push('-');
        }
        AtlasCursor::new(text)
    }

    pub fn unwrap(tag: char, cursor: &AtlasCursor) -> Result<String> {
        cursor
            .as_str()
            .strip_prefix(tag)
            .map(|payload| payload.trim_end_matches('-').replace('_', "."))
            .ok_or_else(bad)
    }

    /// A cursor this query never returned, or one from another query.
    pub fn bad() -> SeError {
        SeError::invalid(
            "Atlas cursor",
            "a cursor this query returned; repeat the query without it",
        )
        .advise("Ask again without it; a cursor fits only the question that printed it.")
    }
}

/// One page and the window that accounts for it.
pub(crate) struct PageFacts<'a> {
    pub index: &'a IndexSummary,
    pub budget: QueryBudget,
    pub after: Option<&'a AtlasCursor>,
    pub next: Option<AtlasCursor>,
    pub examined: Examined,
    pub bytes: usize,
}

/// How much of its sources a page examined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Examined {
    All,
    /// The sources left something unexamined.
    Partly,
    /// The work deadline stopped the reading, leaving the rest unexamined.
    Deadline,
}

impl Examined {
    pub fn of(partial: bool, deadline: bool) -> Self {
        if deadline {
            Self::Deadline
        } else if partial {
            Self::Partly
        } else {
            Self::All
        }
    }
}

/// Whether a build is still filling the index, so that no answer read from
/// the index alone is the whole answer.
pub(crate) fn building(index: &IndexSummary) -> bool {
    matches!(
        index.state,
        IndexState::Opening | IndexState::ColdIndexing { .. }
    )
}

/// A page read from the index alone.
pub(crate) fn page<T>(items: Vec<T>, mut facts: PageFacts<'_>) -> Result<Page<T>> {
    if building(facts.index) && facts.examined == Examined::All {
        facts.examined = Examined::Partly;
    }
    page_of(items, facts, None)
}

/// A page of a source that looks past the index itself, or knows how many
/// items are `left` after the page.
pub(crate) fn page_of<T>(
    items: Vec<T>,
    facts: PageFacts<'_>,
    left: Option<u64>,
) -> Result<Page<T>> {
    let PageFacts {
        index,
        budget,
        after,
        next,
        examined,
        bytes,
    } = facts;
    let omission = if examined != Examined::All {
        Omission::Unknown {
            reason: OmissionReason::SourceIncomplete,
        }
    } else if next.is_some() {
        let reason = OmissionReason::Limit;
        match left.and_then(NonZeroU64::new) {
            Some(count) => Omission::Known { count, reason },
            None => Omission::Unknown { reason },
        }
    } else {
        Omission::None
    };
    let wire = |cursor: &AtlasCursor| Cursor::new(cursor.as_str());
    let limit = u32::from(budget.max_results).max(items.len() as u32);
    let window = Window::new(WindowFields {
        source: Source::Atlas {
            project: index.project.clone(),
            root: index.root.clone(),
            epoch: index.epoch.clone(),
        },
        from: Sequence::ZERO,
        to: Sequence::new(index.generation.map_or(1, |g| g.0.max(1)))?,
        start_cursor: after.map(wire).transpose()?,
        end_cursor: next.as_ref().map(wire).transpose()?,
        returned: items.len() as u64,
        limit: NonZeroU32::new(limit.max(1))
            .ok_or_else(|| SeError::invalid("Atlas page", "a positive limit"))?,
        bytes: bytes.min(budget.max_bytes as usize) as u64,
        max_bytes: NonZeroU32::new(budget.max_bytes)
            .ok_or_else(|| SeError::invalid("Atlas page", "a positive byte limit"))?,
        omitted_before: Omission::None,
        omitted_after: omission,
        unreadable: 0,
        stop_reason: if examined == Examined::Deadline {
            StopReason::Deadline
        } else if next.is_some() {
            StopReason::ItemLimit
        } else if examined == Examined::Partly {
            StopReason::Unsupported
        } else {
            StopReason::Exhausted
        },
    })?;
    Page::new(items, window, next.as_ref().map(wire).transpose()?)
}

/// Refuse an answer past its byte budget instead of truncating it silently.
pub(crate) fn checked<T: serde::Serialize>(value: T, budget: QueryBudget) -> Result<T> {
    let bytes = size(&value);
    if bytes > budget.max_bytes as usize {
        return Err(records::over_budget(bytes, budget.max_bytes));
    }
    Ok(value)
}

/// Shared cursor, item-limit, and byte-budget accumulator for wire pages.
pub(crate) struct PageBuilder<T, K = ()> {
    pub(crate) items: Vec<T>,
    pub(crate) bytes: usize,
    budget: QueryBudget,
    pub(crate) last: Option<K>,
    pub(crate) truncated: bool,
}

impl<T, K> PageBuilder<T, K> {
    pub(crate) fn new(bytes: usize, budget: QueryBudget) -> Self {
        Self {
            items: Vec::new(),
            bytes,
            budget,
            last: None,
            truncated: false,
        }
    }

    /// Start a page sized with `facts`' envelope before any item is listed.
    /// Pass the widest cursor the page may carry; each listed item then costs
    /// its own bytes plus one separator.
    pub(crate) fn start(facts: PageFacts<'_>) -> Result<Self>
    where
        T: serde::Serialize,
    {
        let (index, budget) = (facts.index, facts.budget);
        let value = page(Vec::<T>::new(), facts)?;
        Ok(Self::new(
            size(&answer(index, Read::Present { value })),
            budget,
        ))
    }

    pub(crate) fn is_full(&self) -> bool {
        self.items.len() >= usize::from(self.budget.max_results)
    }

    pub(crate) fn try_push(&mut self, item: T, key: K) -> Result<bool>
    where
        T: serde::Serialize,
    {
        let cost = size(&item) + 1;
        self.try_push_cost(item, cost, key)
    }

    pub(crate) fn try_push_cost(&mut self, item: T, cost: usize, key: K) -> Result<bool> {
        let next = self.bytes.saturating_add(cost);
        let max_bytes = self.budget.max_bytes as usize;
        if self.items.is_empty() && next > max_bytes {
            return Err(records::over_budget(next, self.budget.max_bytes));
        }
        if self.is_full() || next > max_bytes {
            self.truncated = true;
            return Ok(false);
        }
        self.bytes = next;
        self.items.push(item);
        self.last = Some(key);
        Ok(true)
    }

    pub(crate) fn finish(
        self,
        index: &IndexSummary,
        facts: PageFacts<'_>,
    ) -> Result<Answer<Read<Page<T>>>>
    where
        T: serde::Serialize,
    {
        present(index, page(self.items, facts)?, self.budget)
    }
}

pub(crate) fn note_reasons(index: &mut IndexSummary, reasons: &[(bool, CoverageReason)]) -> bool {
    let mut any = false;
    for &(met, reason) in reasons {
        if met {
            index.note(reason);
            any = true;
        }
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_builder_enforces_limits_and_cursor() -> Result<()> {
        let dur = std::time::Duration::from_secs(1);
        let mut pb = PageBuilder::new(
            10,
            QueryBudget {
                max_results: 2,
                max_bytes: 20,
                work: dur,
            },
        );
        assert!(
            pb.try_push("aa", 1usize)?
                && pb.try_push("bb", 2usize)?
                && !pb.try_push("cc", 3usize)?
        );
        assert!(pb.truncated && pb.last == Some(2) && pb.items == vec!["aa", "bb"]);

        let tight = QueryBudget {
            max_results: 5,
            max_bytes: 16,
            work: dur,
        };
        let mut pb2 = PageBuilder::new(10, tight);
        assert!(pb2.try_push("a", 10usize)? && !pb2.try_push("long_item", 20usize)?);
        assert!(pb2.truncated && pb2.last == Some(10) && pb2.items.len() == 1);
        assert!(
            PageBuilder::<&str, usize>::new(10, tight)
                .try_push("too_large_for_first", 1)
                .is_err()
        );
        Ok(())
    }
}
