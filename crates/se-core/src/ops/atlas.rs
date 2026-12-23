//! Bounded query inputs shared by the CLI, MCP and native host read port.
mod trace;
use super::{AtlasCoverage, inputs::Validate};
use schemars::JsonSchema;
use se_types::{Page, Read, Result, SeError, code::*};
use serde::{Deserialize, Serialize};
mod ask;
mod outcome;
mod reading;
pub use ask::*;
pub(crate) use outcome::*;
pub use reading::{Reading, calls, path_like, questions, read, typed, unscoped};
pub use trace::{AtlasCallers, AtlasCalls, AtlasTrace, AtlasTraceOutput};
fn bytes() -> u32 {
    16384
}
fn all() -> SearchKind {
    SearchKind::All
}
fn depth() -> u8 {
    2
}
fn yes() -> bool {
    true
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasOptions {
    /// Worktree ID, when the project has several.
    #[serde(default)]
    pub root: Option<RootId>,
    #[serde(default)]
    pub cursor: Option<AtlasCursor>,
    /// Page size, when the default is too small.
    /// Defaults: find 20 (8 for guesses from a description), refs/impact/changes
    /// 50, outline 300. Inspect applies it as every section's cap (defaults
    /// 100, 20, 20, 10).
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default = "bytes")]
    pub byte_budget: u32,
    #[serde(default)]
    pub format: AtlasFormat,
    #[serde(default)]
    pub explain: bool,
    /// Fail (exit 2) when the answer is incomplete or stale, even with hits.
    #[serde(default)]
    pub require_complete: bool,
}
/// What to do about an option outside its range.
const LEAVE_OUT: &str = "Give a value in that range, or leave it out for the default.";
/// What to do about a cursor nothing continues from.
const NO_CURSOR: &str = "Ask again without the cursor; for more, raise the limit or byte budget.";
impl AtlasOptions {
    /// `(default, max)` is the family's page size, one of the `ATLAS_*_PAGE` pairs.
    pub fn budget(&self, (default, max): (u16, u16)) -> Result<QueryBudget> {
        let limit = self.limit.unwrap_or(default);
        if !(1..=max).contains(&limit) {
            return Err(SeError::invalid("Atlas limit", &format!("1..{max}")).advise(LEAVE_OUT));
        }
        if !(1024..=ATLAS_MAX_BYTES).contains(&self.byte_budget) {
            return Err(SeError::invalid(
                "Atlas byte_budget",
                "1024..262144 UTF-8 bytes including the envelope",
            )
            .advise(LEAVE_OUT));
        }
        // The reader measures Answer<Read<T>>; reserve the family's envelope.
        se_types::code::Validate.query_budget(limit, self.byte_budget - 192)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasFind {
    pub query: QueryText,
    #[serde(default = "all")]
    pub kind: SearchKind,
    #[serde(default)]
    pub paths: Vec<RelativePath>,
    #[serde(default)]
    pub languages: Vec<Language>,
    #[serde(default)]
    pub mode: Option<SearchMode>,
    /// Reserved: hits keep their ranked order whichever value is given.
    #[serde(default)]
    pub order: SearchOrder,
    #[serde(default)]
    pub full: bool,
    /// Match a case-sensitive regular expression in live source; use (?i) to ignore case.
    #[serde(default)]
    pub regex: bool,
    #[serde(flatten)]
    pub options: AtlasOptions,
}
impl AtlasFind {
    pub fn query(&self) -> Result<FindQuery> {
        Ok(FindQuery {
            query: self.query.clone(),
            kind: self.kind,
            scope: scope(&self.paths, &self.languages)?,
            mode: self.mode,
            order: self.order,
            full: self.full,
            regex: self.regex,
            next: self.options.cursor.clone(),
            guesses: self.options.limit.is_none().then_some(ATLAS_GUESS_PAGE),
            budget: {
                let mut budget = self.options.budget(ATLAS_FIND_PAGE)?;
                if self.options.format == AtlasFormat::Compact
                    && matches!(
                        self.kind,
                        SearchKind::All | SearchKind::Code | SearchKind::Text
                    )
                {
                    // Compact source hits need room for typed pointer metadata;
                    // the reader separately fits the exact rendered byte budget.
                    budget.max_bytes = budget.max_bytes.saturating_mul(4).min(ATLAS_MAX_BYTES);
                }
                budget
            },
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasRefs {
    pub target: AtlasTarget,
    #[serde(default)]
    pub kinds: Vec<ReferenceKind>,
    #[serde(default = "yes")]
    pub include_name_only: bool,
    #[serde(flatten)]
    pub options: AtlasOptions,
}
impl AtlasRefs {
    pub fn query(&self) -> Result<RefsQuery> {
        if !matches!(
            self.target,
            AtlasTarget::Symbol(_) | AtlasTarget::File(_) | AtlasTarget::Auto(_)
        ) || self.kinds.len() > 5
        {
            return Err(SeError::invalid(
                "Atlas refs target",
                "a symbol, file or positional target and at most five reference kinds",
            )
            .advise("Name one target; leave the kinds out for all of them."));
        }
        target(&self.target)?;
        Ok(RefsQuery {
            target: self.target.clone(),
            kinds: self.kinds.clone(),
            include_name_only: self.include_name_only,
            next: self.options.cursor.clone(),
            budget: self.options.budget(ATLAS_LIST_PAGE)?,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasImpact {
    /// A symbol, file or position; omitted when `diff` names the changes.
    #[serde(default)]
    pub target: Option<AtlasTarget>,
    /// Combine the impact of every path the working tree changed against
    /// this revision (staged, unstaged and untracked), e.g. HEAD or main;
    /// `true` means HEAD and `false` is the same as leaving it out.
    #[serde(default, deserialize_with = "diff_flag")]
    #[schemars(schema_with = "diff_schema")]
    pub diff: Option<String>,
    #[serde(default = "depth")]
    pub depth: u8,
    #[serde(default)]
    pub include_name_only: bool,
    #[serde(flatten)]
    pub options: AtlasOptions,
}
/// How a caller names a diff base: `true` for HEAD, or a revision.
fn diff_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "description": "true (or a base revision such as main) for the working tree's changes; false or absent for a target",
        "anyOf": [{"type": "boolean"}, {"type": "string"}, {"type": "null"}],
        "default": null
    })
}
/// `diff` as a revision, `true` (HEAD) or `false` (no diff), so an agent can
/// ask for its working-tree impact without spelling a base.
fn diff_flag<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Spelling {
        Flag(bool),
        Base(String),
    }
    Ok(match Option::<Spelling>::deserialize(deserializer)? {
        None | Some(Spelling::Flag(false)) => None,
        Some(Spelling::Flag(true)) => Some("HEAD".to_owned()),
        Some(Spelling::Base(base)) => Some(base),
    })
}
/// Changed paths one diff impact reads at most.
pub const IMPACT_DIFF_PATHS: usize = 32;
/// What one impact call reads: one target, or every path a diff changed.
pub enum ImpactPlan {
    Target(ImpactQuery),
    Diff(DiffImpact),
}
/// The per-path query of a diff impact. The call's budget bounds the combined
/// answer, never one path's walk: rows cut there could not be told apart from
/// room to spare.
pub struct DiffImpact {
    pub base: String,
    depth: u8,
    include_name_only: bool,
    pub budget: QueryBudget,
}
/// `budget` with room for a whole walk, for an answer its reader fits later.
pub fn walk(budget: QueryBudget) -> QueryBudget {
    QueryBudget {
        max_bytes: ATLAS_MAX_BYTES,
        ..budget
    }
}
impl DiffImpact {
    pub fn query(&self, target: AtlasTarget) -> ImpactQuery {
        ImpactQuery {
            target,
            depth: self.depth,
            include_name_only: self.include_name_only,
            next: None,
            budget: walk(self.budget),
        }
    }
}
impl AtlasImpact {
    pub fn plan(&self) -> Result<ImpactPlan> {
        if !(1..=3).contains(&self.depth) {
            return Err(SeError::invalid("Atlas impact depth", "1..3").advise(LEAVE_OUT));
        }
        let budget = self.options.budget(ATLAS_LIST_PAGE)?;
        match (&self.target, &self.diff) {
            (Some(target), None) => {
                self::target(target)?;
                unpaged("impact", &self.options)?;
                Ok(ImpactPlan::Target(ImpactQuery {
                    target: target.clone(),
                    depth: self.depth,
                    include_name_only: self.include_name_only,
                    next: None,
                    budget,
                }))
            }
            (None, Some(base)) if self.options.cursor.is_none() => {
                Ok(ImpactPlan::Diff(DiffImpact {
                    base: diff_base(base)?,
                    depth: self.depth,
                    include_name_only: self.include_name_only,
                    budget,
                }))
            }
            (None, Some(_)) => Err(SeError::invalid(
                "Atlas impact diff with a cursor",
                "one diff answer without a cursor",
            )
            .advise("Ask again without the cursor; for less, use depth 1.")),
            (Some(_), Some(_)) => Err(SeError::invalid(
                "Atlas impact target together with diff",
                "either a target or a diff base for the changed files, not both",
            )
            .advise("Ask about the target, or about the diff, one at a time.")),
            (None, None) => Err(SeError::invalid(
                "Atlas impact target",
                "a symbol name, file path or path and line, or a diff base for the changed files",
            )
            .advise("Name what is about to change, or pass a diff base such as HEAD.")),
        }
    }
}
impl Validate for AtlasImpact {
    fn validate(&self) -> Result<()> {
        self.plan().map(|_| ())
    }
}
/// A revision spelling: a branch, tag, commit or `HEAD~2`-style ancestor.
/// No ranges, paths, options or reflog selectors. Only an omitted base means
/// HEAD; an empty one is refused rather than guessed.
fn diff_base(base: &str) -> Result<String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "._/~^-".contains(c);
    if base.is_empty()
        || base.len() > 200
        || base.starts_with(['-', '/'])
        || base.contains("..")
        || !base.chars().all(allowed)
    {
        return Err(SeError::invalid(
            "Atlas impact diff base",
            "a non-empty branch, tag, commit or HEAD~N, up to 200 characters, without ranges or paths; pass HEAD for the current commit",
        ));
    }
    Ok(base.to_owned())
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasChanges {
    pub since: ChangeBaseline,
    #[serde(default)]
    pub paths: Vec<RelativePath>,
    #[serde(default)]
    pub languages: Vec<Language>,
    #[serde(flatten)]
    pub options: AtlasOptions,
}
impl AtlasChanges {
    pub fn query(&self) -> Result<ChangesQuery> {
        Ok(ChangesQuery {
            since: self.since.clone(),
            scope: scope(&self.paths, &self.languages)?,
            next: self.options.cursor.clone(),
            budget: self.options.budget(ATLAS_LIST_PAGE)?,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasOutline {
    /// A file, the end of its path, or a name it declares.
    pub path: QueryText,
    #[serde(flatten)]
    pub options: AtlasOptions,
}
impl AtlasOutline {
    pub fn query(&self) -> Result<OutlineQuery> {
        unpaged("outline", &self.options)?;
        Ok(OutlineQuery {
            path: RelativePath::new(self.path.as_str())?,
            next: None,
            budget: self.options.budget(ATLAS_OUTLINE_PAGE)?,
        })
    }
}
/// Each Atlas input is valid exactly when it builds its bounded query.
macro_rules! validate_by_query {
    ($($op:ty),+) => {$(
        impl Validate for $op {
            fn validate(&self) -> Result<()> {
                self.query().map(|_| ())
            }
        }
    )+};
}
validate_by_query!(AtlasFind, AtlasRefs, AtlasChanges);
impl Validate for AtlasOutline {
    /// The path is read against the index, which knows what it ends or names.
    fn validate(&self) -> Result<()> {
        unpaged("outline", &self.options)?;
        self.options.budget(ATLAS_OUTLINE_PAGE).map(|_| ())
    }
}
fn scope(paths: &[RelativePath], languages: &[Language]) -> Result<SearchScope> {
    if paths.len() > 32 || languages.len() > 32 {
        return Err(SeError::invalid(
            "Atlas scope",
            "at most 32 registered relative paths and languages",
        ));
    }
    Ok(SearchScope {
        paths: paths.to_vec(),
        languages: languages.to_vec(),
    })
}
/// Outline and impact answer one bounded page and never hand out a cursor,
/// so a cursor given to them is refused rather than silently ignored.
fn unpaged(family: &str, options: &AtlasOptions) -> Result<()> {
    match options.cursor {
        None => Ok(()),
        Some(_) => Err(SeError::invalid(
            &format!("Atlas {family} cursor"),
            &format!(
                "no cursor: {family} answers one page; only refs, changes and find continue from a more: cursor"
            ),
        )
        .advise(NO_CURSOR)),
    }
}
fn target(target: &AtlasTarget) -> Result<()> {
    if let AtlasTarget::Symbol(selector) = target {
        se_types::code::Validate.selector(selector.clone())?;
    }
    Ok(())
}
// Inspect: one pre-edit call over the target's definition and the outline,
// refs, impact and changes answers for it, each keeping its own coverage and
// cursor. `section` answers one of them alone, so its cursor continues it.
/// How far back inspect lists observed edits to the target's file.
pub const INSPECT_RECENT_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Smallest whole budget: every section keeps at least the per-family minimum.
pub const INSPECT_MIN_BYTES: u32 = 8192;
/// Most bytes the definition block takes from a whole answer.
const DEFINITION_MAX: usize = 4096;
/// Shares of the sections' byte budget, in sixteenths, and default page sizes.
const OUTLINE: (u32, u16) = (4, 60);
const REFS: (u32, u16) = (4, 20);
const IMPACT: (u32, u16) = (5, 20);
const CHANGES: (u32, u16) = (3, 10);

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasInspect {
    pub target: AtlasTarget,
    /// Answer only this section, e.g. to continue it from its `more:` cursor.
    #[serde(default)]
    pub section: Option<InspectSection>,
    /// Show the first lines of the one definition a symbol target names.
    #[serde(default = "yes")]
    pub include_body: bool,
    #[serde(flatten)]
    pub options: AtlasOptions,
}

/// The bounded queries one inspect runs, each built for a page size so a
/// compact answer can shrink a section until it fits its share. Outline and
/// changes need the target's defining file, which only the index can name.
pub struct InspectQueries {
    target: AtlasTarget,
    /// The one section asked for and its cursor; `None` answers all four.
    only: Option<(InspectSection, Option<AtlasCursor>)>,
    /// Outline, refs, impact and changes, in output order.
    budgets: [QueryBudget; 4],
}

impl InspectQueries {
    /// Each section's requested page size, in output order.
    pub fn limits(&self) -> [u16; 4] {
        self.budgets.map(|budget| budget.max_results)
    }
    /// Whether this answer carries `section`.
    pub fn answers(&self, section: InspectSection) -> bool {
        self.only.as_ref().is_none_or(|(only, _)| *only == section)
    }
    /// The one section asked for, if any.
    pub fn only(&self) -> Option<InspectSection> {
        self.only.as_ref().map(|(section, _)| *section)
    }
    fn budget(&self, section: InspectSection, limit: u16) -> QueryBudget {
        QueryBudget {
            max_results: limit,
            ..self.budgets[section as usize]
        }
    }
    fn next(&self, section: InspectSection) -> Option<AtlasCursor> {
        match &self.only {
            Some((only, next)) if *only == section => next.clone(),
            _ => None,
        }
    }
    pub fn outline(&self, path: RelativePath, limit: u16) -> OutlineQuery {
        OutlineQuery {
            path,
            next: self.next(InspectSection::Outline),
            budget: self.budget(InspectSection::Outline, limit),
        }
    }
    pub fn refs(&self, limit: u16) -> RefsQuery {
        RefsQuery {
            target: self.target.clone(),
            kinds: Vec::new(),
            include_name_only: true,
            next: self.next(InspectSection::Refs),
            budget: self.budget(InspectSection::Refs, limit),
        }
    }
    pub fn impact(&self, limit: u16) -> ImpactQuery {
        ImpactQuery {
            target: self.target.clone(),
            depth: 2,
            include_name_only: false,
            next: self.next(InspectSection::Impact),
            budget: self.budget(InspectSection::Impact, limit),
        }
    }
    pub fn changes(&self, path: RelativePath, limit: u16) -> ChangesQuery {
        ChangesQuery {
            since: ChangeBaseline::RelativeMillis(INSPECT_RECENT_MS),
            scope: SearchScope {
                paths: vec![path],
                languages: Vec::new(),
            },
            next: self.next(InspectSection::Changes),
            budget: self.budget(InspectSection::Changes, limit),
        }
    }
}

impl AtlasInspect {
    pub fn query(&self) -> Result<InspectQueries> {
        match (&self.options.cursor, self.section) {
            (None, _) | (Some(_), Some(InspectSection::Refs | InspectSection::Changes)) => {}
            (Some(_), None) => {
                return Err(SeError::invalid(
                    "Atlas inspect cursor",
                    "a pageable section with its cursor: refs or changes, as the more: line names it",
                )
                .advise("Name the section the more: line printed the cursor for."));
            }
            (Some(_), Some(section @ (InspectSection::Outline | InspectSection::Impact))) => {
                return Err(SeError::invalid(
                    "Atlas inspect cursor",
                    &format!(
                        "no cursor for the {} section, which answers one page; only refs and changes continue from a cursor",
                        section.name()
                    ),
                )
                .advise(NO_CURSOR));
            }
        }
        if !(INSPECT_MIN_BYTES..=ATLAS_MAX_BYTES).contains(&self.options.byte_budget) {
            return Err(SeError::invalid(
                "Atlas inspect byte_budget",
                "8192..262144 UTF-8 bytes, shared by its definition and four sections",
            )
            .advise(LEAVE_OUT));
        }
        if let AtlasTarget::Symbol(selector) = &self.target {
            se_types::code::Validate.selector(selector.clone())?;
        }
        let compact = self.options.format == AtlasFormat::Compact;
        // A whole answer keeps room for the definition; one section has it all.
        let sections = match self.section {
            Some(_) => self.options.byte_budget,
            None => {
                let budget = self.options.byte_budget as usize;
                (budget - Self::definition_room(budget)) as u32
            }
        };
        let section = |(share, limit): (u32, u16), max: (u16, u16)| -> Result<QueryBudget> {
            let mut budget = AtlasOptions {
                byte_budget: if self.section.is_some() {
                    sections
                } else {
                    sections / 16 * share
                },
                limit: Some(self.options.limit.unwrap_or(limit).min(max.1)),
                ..self.options.clone()
            }
            .budget(max)?;
            if compact {
                // Typed JSON is several times its compact rendering; the
                // compact share is fitted separately, as find does.
                budget.max_bytes = budget.max_bytes.saturating_mul(4).min(ATLAS_MAX_BYTES);
            }
            Ok(budget)
        };
        Ok(InspectQueries {
            target: self.target.clone(),
            only: self
                .section
                .map(|section| (section, self.options.cursor.clone())),
            budgets: [
                section(OUTLINE, ATLAS_OUTLINE_PAGE)?,
                section(REFS, ATLAS_LIST_PAGE)?,
                section(IMPACT, ATLAS_LIST_PAGE)?,
                section(CHANGES, ATLAS_LIST_PAGE)?,
            ],
        })
    }
    /// The bytes a whole answer's definition block may take from `max`.
    pub fn definition_room(max: usize) -> usize {
        (max / 4).min(DEFINITION_MAX)
    }
    /// The smallest text budget any surface renders a compact answer into,
    /// or `None` for JSON, which the query budget bounds.
    pub fn compact_max(&self) -> Option<usize> {
        (self.options.format == AtlasFormat::Compact)
            .then(|| self.options.byte_budget.saturating_sub(256) as usize)
    }
}

impl Validate for AtlasInspect {
    fn validate(&self) -> Result<()> {
        self.query().map(|_| ())
    }
}

/// Each section is the matching single-family answer, absent only when the
/// call asked for another `section`. Outline and changes are `Unknown`,
/// with the reason, when the target has no single defining file.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasInspectOutput {
    /// The one definition a symbol target names, with its signature and
    /// first lines, or the definitions to choose between.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus: Option<InspectFocus>,
    /// Declarations and linked records of the defining file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outline: Option<Answer<Read<Outline>>>,
    /// Callers and other references, including labelled name-only candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refs: Option<Answer<Read<Page<ReferenceHit>>>>,
    /// Dependents up to two hops, possible covering tests and linked records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<Answer<Read<Impact>>>,
    /// Edits Atlas observed to the defining file in the last seven days, with
    /// the captured agent when one is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<Answer<Read<Page<CodeChange>>>>,
}

impl AtlasInspectOutput {
    /// How many sections this answer carries.
    pub fn sections(&self) -> usize {
        let present = [
            self.outline.is_some(),
            self.refs.is_some(),
            self.impact.is_some(),
            self.changes.is_some(),
        ];
        present.into_iter().filter(|present| *present).count()
    }
    /// Every section's coverage summary, for notes that apply to all of them.
    pub fn indexes_mut(&mut self) -> impl Iterator<Item = &mut IndexSummary> {
        let outline = self.outline.as_mut().map(|a| &mut a.index);
        let refs = self.refs.as_mut().map(|a| &mut a.index);
        let impact = self.impact.as_mut().map(|a| &mut a.index);
        let changes = self.changes.as_mut().map(|a| &mut a.index);
        [outline, refs, impact, changes].into_iter().flatten()
    }
}

/// A repository digest: its largest areas and most-imported files.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasMap {
    #[serde(flatten)]
    pub options: AtlasOptions,
}

impl Validate for AtlasMap {
    fn validate(&self) -> Result<()> {
        if self.options.cursor.is_some() || self.options.limit.is_some() {
            return Err(SeError::invalid(
                "Atlas map paging",
                "no cursor or limit; the map is one bounded digest",
            ));
        }
        self.options.budget(ATLAS_LIST_PAGE).map(|_| ())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasMapOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<RepoMap>>,
}
#[derive(Clone, Debug)]
pub enum AtlasRead {
    Ask(AtlasAsk),
    Find(AtlasFind),
    Inspect(AtlasInspect),
    Refs(AtlasRefs),
    Impact(AtlasImpact),
    Changes(AtlasChanges),
    Outline(AtlasOutline),
    Map(AtlasMap),
    Trace(AtlasTrace),
    Coverage(AtlasCoverage),
}
impl AtlasRead {
    pub fn options(&self) -> &AtlasOptions {
        match self {
            Self::Ask(v) => &v.options,
            Self::Find(v) => &v.options,
            Self::Inspect(v) => &v.options,
            Self::Refs(v) => &v.options,
            Self::Impact(v) => &v.options,
            Self::Changes(v) => &v.options,
            Self::Outline(v) => &v.options,
            Self::Map(v) => &v.options,
            Self::Trace(v) => &v.options,
            Self::Coverage(v) => &v.options,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasFindOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<SearchResults>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasRefsOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Page<ReferenceHit>>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasImpactOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Impact>>,
    /// The changed paths a `diff` impact combines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffScope>,
    /// Files Git history changed with the target or the diff, apart from the
    /// verified answer. Absent when the target has no single place in history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub co_changed: Option<CoChanged>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasChangesOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Page<CodeChange>>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasOutlineOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Outline>>,
}

impl super::AnyOp {
    pub fn atlas_options(&self) -> Option<AtlasOptions> {
        match self {
            Self::AtlasAsk(v) => Some(v.options.clone()),
            Self::AtlasFind(v) => Some(v.options.clone()),
            Self::AtlasInspect(v) => Some(v.options.clone()),
            Self::AtlasRefs(v) => Some(v.options.clone()),
            Self::AtlasImpact(v) => Some(v.options.clone()),
            Self::AtlasChanges(v) => Some(v.options.clone()),
            Self::AtlasOutline(v) => Some(v.options.clone()),
            Self::AtlasMap(v) => Some(v.options.clone()),
            Self::AtlasTrace(v) => Some(v.options.clone()),
            Self::AtlasCallers(v) => Some(v.options.clone()),
            Self::AtlasCalls(v) => Some(v.options.clone()),
            Self::AtlasCoverage(v) => Some(v.options.clone()),
            Self::RemoteAtlas(v) => Some(AtlasOptions::from(v.request.query.options())),
            _ => None,
        }
    }
}
impl super::AnyOutput {
    /// Atlas exits: any real hit is 0 in every index state, and an empty answer
    /// is 0 only when complete. `require_complete` makes any gap 2, even with
    /// hits. Pagination is never a gap: a page or byte limit leaves a cursor,
    /// not missing results; but a page that guesses fill was made before the
    /// words themselves were looked for, and is one. Loose fallback guesses are
    /// never real hits.
    pub fn atlas_exit(&self, require_complete: bool) -> Option<u8> {
        Some(match self {
            Self::AtlasAsk(v) => ask::ask_exit(&v.value, require_complete),
            Self::AtlasFind(v) => exit(&v.value.answer, require_complete, find_facts),
            Self::AtlasRefs(v) => exit(&v.value.answer, require_complete, page_facts),
            Self::AtlasChanges(v) => exit(&v.value.answer, require_complete, page_facts),
            Self::AtlasImpact(v) => impact_exit(&v.value, require_complete),
            Self::AtlasOutline(v) => exit(&v.value.answer, require_complete, outline_facts),
            Self::AtlasMap(v) => exit(&v.value.answer, require_complete, map_facts),
            Self::AtlasTrace(v) => exit(&v.value.answer, require_complete, trace::facts),
            Self::AtlasCoverage(v) => exit(&v.value.answer, require_complete, |found| {
                (
                    usize::try_from(found.indexed).unwrap_or(usize::MAX),
                    !found.full,
                )
            }),
            Self::AtlasInspect(v) => inspect_exit(&v.value, require_complete),
            Self::RemoteAtlas(v) => super::remote::remote_atlas_exit(&v.value, require_complete),
            _ => return None,
        })
    }
}
