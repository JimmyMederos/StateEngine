//! Ask: each question goes to the query that fits what it looks like, and a
//! name or text the index does not have is searched for in the same call.
use super::target::{LISTED, Meant, auto, meant, relative, spellings};
use crate::{
    atlas_runtime::read_port::AtlasOwnerPort,
    service::{RecordCheck, Root, wire::size},
};
use se_atlas::{
    errors::AtlasResult,
    index::{custody::IndexSourceRoot, store::Reader},
    query::Resolved,
    search::{QueryMode, SearchRequest},
};
use se_core::ops::{
    AskAnswer, AskReply, AtlasAsk, AtlasAskOutput, AtlasFind, AtlasFindOutput, AtlasInspect,
    AtlasOptions, AtlasTrace, AtlasTraceOutput, FileList, LiveLine, LiveScan, ReadAs, Reading,
    calls, read, typed, unscoped,
};
use se_types::{Detail, ProjectId, Read, SeError, code::*, details};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// How long one call works on its questions; the rest are left to ask again.
const ASK_WORK: Duration = Duration::from_secs(4);
/// How long a call waits for an index that is still starting.
const READY_WAIT: Duration = Duration::from_secs(1);
const READY_POLL: Duration = Duration::from_millis(50);
/// How long each question of an unread index scans the files.
const SCAN_WORK: Duration = Duration::from_secs(1);
/// Lines a live scan answers with at most, unless the call says otherwise.
const SCAN_LINES: u16 = 20;
/// Rows a description or an unknown name answers with, unless the call says
/// otherwise: past the first few they are guesses.
const GUESS_ROWS: u16 = 10;

/// Give an index that is still starting a moment to become readable. It holds
/// no store read, and an index that is ready, disabled or failed costs none.
pub async fn settle(owner: &AtlasOwnerPort, project: &ProjectId, root: Option<&RootId>) {
    let until = Instant::now() + READY_WAIT;
    while starting(owner, project, root) && Instant::now() < until {
        tokio::time::sleep(READY_POLL).await;
    }
}

/// Whether the index of this project is still being built for the first time.
pub fn starting(owner: &AtlasOwnerPort, project: &ProjectId, root: Option<&RootId>) -> bool {
    owner.is_available()
        && match owner.status(project, root) {
            Ok(Read::Present { value }) => building(&value),
            // The host has not reached this project's registration yet.
            Ok(Read::Unknown { .. }) => true,
            Ok(Read::Absent { .. } | Read::Unreadable { .. }) | Err(_) => false,
        }
}

fn building(index: &IndexSummary) -> bool {
    matches!(
        index.state,
        IndexState::Opening | IndexState::ColdIndexing { .. }
    )
}

/// One answer per question, in order.
fn each(
    input: &AtlasAsk,
    mut answer: impl FnMut(&QueryText, &Reading) -> (ReadAs, AskReply),
) -> AtlasAskOutput {
    let answers = input.readings().map(|(question, reading)| {
        let (read_as, reply) = answer(question, &reading);
        AskAnswer {
            question: question.clone(),
            read_as,
            missing: None,
            reply,
        }
    });
    AtlasAskOutput {
        answers: answers.collect(),
    }
}

/// What a question is called before, or without, asking the index.
fn looks(reading: &Reading) -> ReadAs {
    match reading {
        Reading::Target(target) if placed(target) => ReadAs::Line,
        Reading::Target(target) if target.contains('/') && !scoped(target) => ReadAs::File,
        Reading::Target(_) => ReadAs::Name,
        Reading::Text(_) => ReadAs::Text,
        Reading::Regex(_) => ReadAs::Regex,
        Reading::Words(_) => ReadAs::Description,
    }
}

/// `path:line`.
fn placed(target: &str) -> bool {
    target
        .rsplit_once(':')
        .is_some_and(|(_, line)| line.parse::<u32>().is_ok())
}

/// `shop/pay`: more likely a name in its namespace than a path.
fn scoped(target: &str) -> bool {
    target.split('/').count() == 2 && !target.contains('.')
}

fn refused(reading: &Reading, error: SeError) -> (ReadAs, AskReply) {
    (looks(reading), AskReply::Refused(Box::new(error.body)))
}

/// The same reply for every question, for an index that cannot be read.
pub(super) fn unread(input: &AtlasAsk, reply: impl Fn() -> AskReply) -> AtlasAskOutput {
    each(input, |_, reading| (looks(reading), reply()))
}

pub(super) fn ask(
    engine: &Root,
    input: &AtlasAsk,
    records: &dyn RecordCheck,
    viewer: &AtlasPrincipal,
) -> AtlasAskOutput {
    let mut asked = Asked {
        engine,
        records,
        viewer,
        section: input.section,
        options: input.share(),
        homes: Vec::new(),
    };
    asked.homes = asked.names_in_files(input);
    let until = Instant::now() + ASK_WORK;
    let mut output = each(input, |question, reading| {
        let reading = &asked.as_typed(question, reading);
        let answered = if Instant::now() < until {
            // One question that fails leaves the others their answers.
            let named = super::asked::shown("ask", question.as_str());
            engine.contained(&named, || match asked.follow(question) {
                Ok(Some(found)) => Ok(found),
                Ok(None) => asked
                    .answer(reading)
                    .map(|found| asked.or_live(reading, found)),
                Err(error) => Err(error),
            })
        } else {
            Err(SeError::new(Detail::DeadlineExceeded(
                details::DeadlineExceeded {
                    op: "Atlas question".into(),
                    deadline_ms: u64::try_from(ASK_WORK.as_millis()).unwrap_or(u64::MAX),
                },
            )))
        };
        answered.unwrap_or_else(|error| refused(reading, error))
    });
    for answer in &mut output.answers {
        match answer.read_as {
            ReadAs::UnknownName | ReadAs::UnknownPath | ReadAs::UnknownScope => {}
            // `where is save used in main.rs` never said main.rs defines it.
            ReadAs::Elsewhere if answer.question.as_str().trim().contains(' ') => {
                answer.read_as = ReadAs::Name;
                continue;
            }
            _ => continue,
        }
        if let Reading::Target(target) = read(answer.question.as_str())
            && let Ok(Meant::Unknown(unknown)) = meant(engine, &target, 1)
        {
            if unknown.path && answer.read_as == ReadAs::UnknownName {
                answer.read_as = ReadAs::UnknownPath;
            }
            answer.missing = Some(unknown.missing);
        }
    }
    if input.options.format == AtlasFormat::Json {
        fit(&mut output, input.options.byte_budget);
    }
    output
}

/// A JSON answer to several questions gives up its largest replies until the
/// rest fit; each says so in its place. One question alone is refused whole
/// by the caller's own budget check.
fn fit(output: &mut AtlasAskOutput, budget: u32) {
    let room = (budget as usize).saturating_sub(256);
    while output.answers.len() > 1 && size(&*output) > room {
        let largest = output
            .answers
            .iter_mut()
            .filter(|answer| !matches!(answer.reply, AskReply::Refused(_)))
            .max_by_key(|answer| size(&answer.reply));
        let Some(answer) = largest else {
            return;
        };
        let error = crate::service::wire::records::over_budget(size(&answer.reply), budget);
        answer.reply = AskReply::Refused(Box::new(error.body));
    }
}

/// What every question of one call is answered from.
struct Asked<'a> {
    engine: &'a Root,
    records: &'a dyn RecordCheck,
    viewer: &'a AtlasPrincipal,
    section: Option<InspectSection>,
    options: AtlasOptions,
    /// Names asked together with the file that declares them.
    homes: Vec<(String, String)>,
}

impl Asked<'_> {
    fn answer(&self, reading: &Reading) -> AtlasResult<(ReadAs, AskReply)> {
        match reading {
            Reading::Target(target) => self.target(target),
            _ if self.section.is_some() => Err(SeError::invalid(
                "Atlas section",
                "only one name, path or path:line has sections; this reads as something to search for",
            )
            .advise("Leave the section out, or ask about one name or path.")),
            Reading::Text(text) => self.text(text),
            Reading::Regex(pattern) => match self.find(pattern, None, true) {
                Ok(found) => Ok((ReadAs::Regex, found.into_reply())),
                // It only looked like a pattern: find it as it is written.
                Err(_) => self.text(pattern),
            },
            Reading::Words(words) => {
                let found = self.find(words, None, false)?;
                Ok((ReadAs::Description, found.into_reply()))
            }
        }
    }

    /// `found`, or lines read live when an index still being built found
    /// nothing: its silence says nothing about the files.
    fn or_live(&self, reading: &Reading, found: (ReadAs, AskReply)) -> (ReadAs, AskReply) {
        let AskReply::Find(empty) = &found.1 else {
            return found;
        };
        if empty.found() || !building(&empty.answer.index) {
            return found;
        }
        let limit = self.options.limit;
        source(self.engine)
            .and_then(|source| scan_one(&source, reading, limit, &empty.answer.index))
            .map_or(found, |lines| {
                (looks(reading), AskReply::Scan(Box::new(lines)))
            })
    }

    /// The section asked for, else the one a cursor continues, by the kind
    /// its first letter names; a search cursor continues no section.
    fn section(&self) -> Option<Option<InspectSection>> {
        if self.section.is_some() {
            return Some(self.section);
        }
        let cursor = self.options.cursor.as_ref()?;
        Some(match cursor.as_str().chars().next() {
            Some('f') => None,
            Some('r') => Some(InspectSection::Refs),
            _ => Some(InspectSection::Changes),
        })
    }

    /// `NAME FILE` is one question when the file declares the name: which of
    /// its namesakes is meant.
    fn names_in_files(&self, input: &AtlasAsk) -> Vec<(String, String)> {
        let targets: Vec<String> = input
            .readings()
            .filter_map(
                |(question, reading)| match self.as_typed(question, &reading) {
                    Reading::Target(target) => Some(relative(self.engine, &target)),
                    Reading::Text(_) | Reading::Regex(_) | Reading::Words(_) => None,
                },
            )
            .collect();
        if targets.len() < 2 {
            return Vec::new();
        }
        let (files, names): (Vec<&String>, Vec<&String>) = targets.iter().partition(|target| {
            !placed(target) && matches!(self.resolved(target), Some(Resolved::File(_)))
        });
        let home = |name: &str| {
            let mut files = files.iter();
            files.find(|file| self.declared(&format!("{file}::{name}")))
        };
        names
            .into_iter()
            .filter_map(|name| Some((name.clone(), (*home(name)?).clone())))
            .collect()
    }

    /// The spelling the index knows the name by: as typed, or with `::` for
    /// the `/` that Clojure parts a namespace with; else as it was read.
    fn as_typed(&self, question: &QueryText, reading: &Reading) -> Reading {
        let known = typed(question.as_str()).and_then(|name| self.known(name, reading));
        known.map_or_else(|| reading.clone(), Reading::Target)
    }

    /// The spelling of `name` that the index has definitions for, unless what
    /// it was read as is a file.
    fn known(&self, name: &str, reading: &Reading) -> Option<String> {
        let tidied = match reading {
            Reading::Target(target) => Some(target.as_str()),
            Reading::Text(_) | Reading::Regex(_) | Reading::Words(_) => None,
        };
        for spelling in spellings(self.engine, name, tidied) {
            match self.resolved(&spelling) {
                Some(Resolved::Symbols { .. }) => return Some(spelling),
                Some(Resolved::File(_)) => return None,
                Some(Resolved::NotFound { .. } | Resolved::Refused { .. }) | None => {}
            }
        }
        None
    }

    /// Who calls a name, what one calls, or how one reaches another, when the
    /// index knows every name the question gives. A name nothing calls is
    /// described instead, which shows what else uses it.
    fn follow(&self, question: &QueryText) -> AtlasResult<Option<(ReadAs, AskReply)>> {
        if self.section.is_some() || self.options.cursor.is_some() {
            return Ok(None);
        }
        let Some(asked) = calls(question.as_str()) else {
            return Ok(None);
        };
        let end = |name: &String| match meant(self.engine, name, 1) {
            Ok(Meant::Known {
                target,
                found: Resolved::Symbols { .. },
            }) => Some(target),
            _ => None,
        };
        let (from, to) = (asked.from.as_ref().map(end), asked.to.as_ref().map(end));
        if from == Some(None) || to == Some(None) {
            return Ok(None);
        }
        let (from, to) = (from.flatten(), to.flatten());
        let read_as = match (&from, &to) {
            (Some(_), Some(_)) => ReadAs::CallPath,
            (Some(_), None) => ReadAs::Calls,
            (None, _) => ReadAs::Callers,
        };
        let trace = AtlasTrace {
            from: from.as_deref().map(auto).transpose()?.map(Box::new),
            to: to.as_deref().map(auto).transpose()?.map(Box::new),
            depth: None,
            options: self.options.clone(),
        };
        let traced = self.engine.trace(&trace.query()?);
        let found = traced.map(|answer| AtlasTraceOutput { answer });
        // Nothing calls a struct either.
        let called = found.as_ref().is_ok_and(AtlasTraceOutput::found);
        if let Some(name) = to.filter(|_| read_as == ReadAs::Callers && !called) {
            return self.found(name).map(Some);
        }
        let reply = match found {
            Ok(found) => AskReply::Trace(Box::new(found)),
            Err(error) => AskReply::Refused(Box::new(error.body)),
        };
        Ok(Some((read_as, reply)))
    }

    fn resolved(&self, target: &str) -> Option<Resolved> {
        self.engine.resolve(&auto(target).ok()?).ok()
    }

    fn declared(&self, target: &str) -> bool {
        matches!(self.resolved(target), Some(Resolved::Symbols { .. }))
    }

    fn target(&self, target: &str) -> AtlasResult<(ReadAs, AskReply)> {
        let target = relative(self.engine, target);
        if self.homes.iter().any(|(_, file)| *file == target) {
            let files = FileList {
                index: self.engine.summary()?,
                paths: vec![RelativePath::new(target)?],
                complete: true,
            };
            return Ok((ReadAs::DefinesName, AskReply::Files(Box::new(files))));
        }
        let target = match self.homes.iter().find(|(name, _)| *name == target) {
            Some((name, file)) => format!("{file}::{name}"),
            None => target,
        };
        self.found(target)
    }

    fn found(&self, target: String) -> AtlasResult<(ReadAs, AskReply)> {
        let continued = self.section();
        if continued != Some(None) {
            let section = continued.flatten();
            let most = self
                .options
                .limit
                .map_or(LISTED, |limit| limit.max(1).into());
            match meant(self.engine, &target, most)? {
                Meant::Known { target, found } => {
                    let read_as = match found {
                        _ if placed(&target) => ReadAs::Line,
                        Resolved::File(_) => ReadAs::File,
                        Resolved::Symbols { .. }
                        | Resolved::Refused { .. }
                        | Resolved::NotFound { .. } => ReadAs::Name,
                    };
                    return Ok((read_as, self.inspect(&target, section)?));
                }
                // The one line a private file gets says so.
                Meant::Private(target) => {
                    return Ok((ReadAs::File, self.inspect(&target, section)?));
                }
                Meant::Files { paths, more } => {
                    return Ok((ReadAs::Files, self.files(paths, more)?));
                }
                Meant::Folder { paths, more } => {
                    return Ok((ReadAs::Folder, self.files(paths, more)?));
                }
                // Not in the file it was said to be in: wherever it is.
                Meant::Elsewhere { name, .. } => {
                    return Ok((ReadAs::Elsewhere, self.found(name)?.1));
                }
                Meant::Unknown(_) => {}
            }
        }
        let read_as = if building(&self.engine.summary()?) {
            ReadAs::Name
        } else {
            ReadAs::UnknownName
        };
        let found = self.find(&target, None, false);
        // A cursor belongs to whichever of the two searches gave it.
        let missed = match &found {
            Ok(found) => !found.found(),
            Err(_) => self.options.cursor.is_some(),
        };
        if let Some(name) = unscoped(&target).filter(|_| missed && read_as == ReadAs::UnknownName)
            && let Ok(near) = self.find(name, None, false)
            && near.found()
        {
            return Ok((ReadAs::UnknownScope, near.into_reply()));
        }
        Ok((read_as, found?.into_reply()))
    }

    fn files(&self, paths: Vec<String>, more: bool) -> AtlasResult<AskReply> {
        let paths = paths.into_iter().map(RelativePath::new);
        Ok(AskReply::Files(Box::new(FileList {
            index: self.engine.summary()?,
            paths: paths.collect::<se_types::Result<_>>()?,
            complete: !more,
        })))
    }

    fn inspect(&self, target: &str, section: Option<InspectSection>) -> AtlasResult<AskReply> {
        let input = AtlasInspect {
            target: auto(target)?,
            section,
            include_body: true,
            options: self.options.clone(),
        };
        super::inspect::inspect(self.engine, &input, self.records, self.viewer)
            .map(|found| AskReply::Inspect(Box::new(found)))
    }

    /// `text` exactly as written, else its words.
    fn text(&self, text: &str) -> AtlasResult<(ReadAs, AskReply)> {
        let exact = self.find(text, Some(SearchMode::Phrase), false)?;
        if exact.found() || building(&exact.answer.index) {
            return Ok((ReadAs::Text, exact.into_reply()));
        }
        let words: String = text
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if words.is_empty() {
            return Ok((ReadAs::Text, exact.into_reply()));
        }
        let loose = self.find(&words, None, false)?;
        if loose.found() {
            return Ok((ReadAs::MissingText, loose.into_reply()));
        }
        Ok((ReadAs::Text, exact.into_reply()))
    }

    fn find(
        &self,
        text: &str,
        mode: Option<SearchMode>,
        regex: bool,
    ) -> AtlasResult<AtlasFindOutput> {
        self.run(&self.search(text, mode, regex)?)
    }

    fn search(&self, text: &str, mode: Option<SearchMode>, regex: bool) -> AtlasResult<AtlasFind> {
        let guess = mode.is_none() && !regex;
        let limit = self.options.limit.or(guess.then_some(GUESS_ROWS));
        Ok(AtlasFind {
            query: QueryText::new(text)?,
            kind: SearchKind::All,
            paths: Vec::new(),
            languages: Vec::new(),
            mode,
            order: SearchOrder::Relevance,
            full: false,
            regex,
            options: AtlasOptions {
                limit,
                ..self.options.clone()
            },
        })
    }

    fn run(&self, input: &AtlasFind) -> AtlasResult<AtlasFindOutput> {
        let mut query = input.query()?;
        // The rows cap above is not a page size the caller asked for.
        query.guesses = self.options.limit.is_none().then_some(ATLAS_GUESS_PAGE);
        Ok(AtlasFindOutput {
            answer: self.engine.find(&query, self.records)?,
        })
    }
}

/// Answer from the files themselves while the index has no store to read.
pub(super) fn scan(engine: &Root, input: &AtlasAsk, index: &IndexSummary) -> AtlasAskOutput {
    let source = match source(engine) {
        Ok(source) => source,
        Err(error) => {
            let body = Box::new(error.body);
            return unread(input, || AskReply::Refused(body.clone()));
        }
    };
    each(input, |_, reading| {
        scan_one(&source, reading, input.options.limit, index)
            .map(|found| (looks(reading), AskReply::Scan(Box::new(found))))
            .unwrap_or_else(|error| refused(reading, error))
    })
}

/// The project folder, which an index that is only starting may not hold yet.
fn source(engine: &Root) -> AtlasResult<Arc<IndexSourceRoot>> {
    if let Some(source) = engine.shared.source() {
        return Ok(source);
    }
    IndexSourceRoot::open(&engine.spec().source)
        .map(Arc::new)
        .map_err(|error| crate::service::index_error(&error.into()))
}

fn scan_one(
    source: &IndexSourceRoot,
    reading: &Reading,
    limit: Option<u16>,
    index: &IndexSummary,
) -> AtlasResult<LiveScan> {
    let mut request = SearchRequest::new(match reading {
        Reading::Text(text) if !text.contains('"') => format!("\"{text}\""),
        Reading::Target(text)
        | Reading::Text(text)
        | Reading::Regex(text)
        | Reading::Words(text) => text.clone(),
    });
    if matches!(reading, Reading::Regex(_)) {
        request.mode = QueryMode::Regex;
    }
    request.limit = usize::from(limit.unwrap_or(SCAN_LINES));
    request.deadline = SCAN_WORK;
    let outcome = Reader::empty()
        .and_then(|empty| se_atlas::search::search(&empty, source, &request))
        .map_err(|error| crate::service::index_error(&error))?;
    let lines = outcome.hits.iter().filter_map(|hit| {
        Some(LiveLine {
            path: RelativePath::new(hit.path.clone()).ok()?,
            line: hit.line,
            text: hit.text.clone(),
        })
    });
    Ok(LiveScan {
        index: index.clone(),
        lines: lines.collect(),
        complete: !outcome.stopped_early() && outcome.omitted == 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state a host reports before its first index has a store to read.
    fn opening() -> AtlasResult<IndexSummary> {
        Ok(IndexSummary {
            project: "prj_01890000-0000-7000-8000-000000000001".parse()?,
            root: "aroot_01890000-0000-7000-8000-000000000002".parse()?,
            memory: None,
            worktree: None,
            epoch: None,
            generation: None,
            state: IndexState::Opening,
            coverage: Default::default(),
        })
    }

    #[test]
    fn every_kind_of_question_is_answered_from_the_files_before_an_index_exists()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("atlas-ask-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join("store.rs"),
            "fn open_store() {}\n// retry after a timeout\nfn close_store() {}\n",
        )?;
        std::fs::write(dir.join(".env"), "kept_private=1\n")?;
        let source = IndexSourceRoot::open(&dir)?;
        let index = opening()?;
        let lines = |reading: Reading| -> AtlasResult<Vec<u32>> {
            let found = scan_one(&source, &reading, None, &index)?;
            assert!(found.complete, "{reading:?}");
            Ok(found.lines.iter().map(|line| line.line).collect())
        };
        assert_eq!(lines(Reading::Target("open_store".into()))?, [1]);
        assert_eq!(lines(Reading::Text("retry after a timeout".into()))?, [2]);
        assert_eq!(lines(Reading::Regex("(open|close)_store".into()))?, [1, 3]);
        assert_eq!(lines(Reading::Words("retry timeout".into()))?, [2]);
        assert!(lines(Reading::Target("zz_nothing".into()))?.is_empty());
        assert!(lines(Reading::Target("kept_private".into()))?.is_empty());
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// Protects: a name is only said to be nowhere once every file was read.
    #[test]
    fn a_name_missing_from_an_unfinished_index_is_not_said_to_be_nowhere()
    -> Result<(), Box<dyn std::error::Error>> {
        let said = |state: IndexState| -> Result<String, Box<dyn std::error::Error>> {
            let mut index = opening()?;
            index.state = state;
            index.coverage.discovery_complete = true;
            let data = Read::Unknown {
                what: "nothing".into(),
            };
            let answer = AskAnswer {
                question: QueryText::new("save")?,
                read_as: ReadAs::UnknownName,
                missing: Some(se_core::ops::Missing {
                    name: "save".into(),
                    file: None,
                    close: vec!["safe".into()],
                }),
                reply: AskReply::Find(Box::new(AtlasFindOutput {
                    answer: crate::service::wire::answer(&index, data),
                })),
            };
            let output = AtlasAskOutput {
                answers: vec![answer],
            };
            let shown = crate::atlas_queries::compact(
                &output.into(),
                16384,
                false,
                crate::atlas_queries::Surface::Cli,
            )?;
            Ok(shown.unwrap_or_default())
        };
        let current = said(IndexState::Current)?;
        let heading = "[no definition of `save` here; close names: safe; ";
        assert!(current.starts_with(heading), "{current}");
        let opening = said(IndexState::Opening)?;
        let heading = "[no definition of `save` in what is indexed so far; ";
        assert!(opening.starts_with(heading), "{opening}");
        Ok(())
    }
}
