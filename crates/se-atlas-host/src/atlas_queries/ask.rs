//! Ask: each question goes to the query that fits what it looks like, and a
//! name or text the index does not have is searched for in the same call.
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
/// Files listed at most when several end in the path asked for.
const FILES: u16 = 20;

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

/// `shop.core/pay` as `shop.core::pay`.
fn in_namespace(target: &str) -> Option<String> {
    let (scope, name) = target.split_once('/')?;
    let plain = !scope.is_empty() && !name.is_empty() && !name.contains(['/', '.', ':']);
    plain.then(|| format!("{scope}::{name}"))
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
                "a question that is one name, path or path:line",
            )),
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
                    Reading::Target(target) => Some(self.relative(&target)),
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

    fn known(&self, name: &str, reading: &Reading) -> Option<String> {
        let tidied = match reading {
            Reading::Target(target) => Some(target.as_str()),
            Reading::Text(_) | Reading::Regex(_) | Reading::Words(_) => None,
        };
        let spellings = [
            (tidied != Some(name)).then(|| name.to_owned()),
            in_namespace(name),
            tidied.and_then(in_namespace),
        ];
        let path = tidied.filter(|target| target.contains('/'));
        let file = path.is_some_and(|path| matches!(self.resolved(path), Some(Resolved::File(_))));
        let mut known = spellings.into_iter().flatten().filter(|_| !file);
        known.find(|spelling| self.declared(spelling))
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
        let end = |name: &String| {
            let reading = read(name);
            let known = self.known(name, &reading);
            known.or_else(|| match reading {
                Reading::Target(target) if self.declared(&target) => Some(target),
                _ => None,
            })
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
        let target = self.relative(target);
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
            let line = placed(&target);
            match self.engine.resolve(&auto(&target)?)? {
                Resolved::File(_) if line => {
                    return Ok((ReadAs::Line, self.inspect(&target, section)?));
                }
                Resolved::File(_) => return Ok((ReadAs::File, self.inspect(&target, section)?)),
                Resolved::Symbols { .. } => {
                    let read_as = if line { ReadAs::Line } else { ReadAs::Name };
                    return Ok((read_as, self.inspect(&target, section)?));
                }
                Resolved::Refused { path } => {
                    return Err(SeError::invalid(
                        "Atlas file",
                        &format!(
                            "one Atlas may read; {path} looks private and is never read or indexed, so open it yourself if you need it"
                        ),
                    ));
                }
                Resolved::NotFound { .. } => {}
            }
            if let Some(found) = self.files_ending(&target, section)? {
                return Ok(found);
            }
            // Not in the file it was said to be in: wherever it is.
            if let Some((file, name)) = target.split_once("::")
                && file.contains(['/', '.'])
            {
                return self.found(name.to_owned());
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

    /// `text` without the project folder in front, when it is an absolute
    /// path inside it.
    fn relative(&self, text: &str) -> String {
        std::path::Path::new(text)
            .strip_prefix(&self.engine.spec().source)
            .ok()
            .and_then(std::path::Path::to_str)
            .filter(|rest| !rest.is_empty())
            .unwrap_or(text)
            .to_owned()
    }

    /// The one file whose path ends in `target`, or the several that do.
    fn files_ending(
        &self,
        target: &str,
        section: Option<InspectSection>,
    ) -> AtlasResult<Option<(ReadAs, AskReply)>> {
        let (path, line) = match target.split_once(':') {
            Some((path, line)) => (path, Some(line)),
            None => (target, None),
        };
        if !path.contains(['/', '.']) {
            return Ok(None);
        }
        let limit = self.options.limit.unwrap_or(FILES).max(1);
        let (paths, more) = self.engine.paths_ending(path, limit.into())?;
        // `path::name` is the name in the one such file that declares it.
        if let Some(name) = line.filter(|line| line.starts_with(':')) {
            let named = paths.iter().map(|path| format!("{path}:{name}"));
            let named: Vec<String> = named.filter(|named| self.declared(named)).collect();
            return match named.as_slice() {
                [one] => Ok(Some((ReadAs::Name, self.inspect(one, section)?))),
                _ => Ok(None),
            };
        }
        if let ([one], false) = (paths.as_slice(), more) {
            let (read_as, whole) = match line {
                Some(line) => (ReadAs::Line, format!("{one}:{line}")),
                None => (ReadAs::File, one.clone()),
            };
            return Ok(Some((read_as, self.inspect(&whole, section)?)));
        }
        let paths = paths
            .into_iter()
            .map(RelativePath::new)
            .collect::<se_types::Result<Vec<_>>>()?;
        if paths.is_empty() {
            return Ok(None);
        }
        let files = FileList {
            index: self.engine.summary()?,
            paths,
            complete: !more,
        };
        Ok(Some((ReadAs::Files, AskReply::Files(Box::new(files)))))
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
        Ok(AtlasFindOutput {
            answer: self.engine.find(&input.query()?, self.records)?,
        })
    }
}

fn auto(target: &str) -> AtlasResult<AtlasTarget> {
    QueryText::new(target).map(AtlasTarget::Auto)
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
}
