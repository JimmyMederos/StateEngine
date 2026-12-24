//! Ask: one call for any question about the code. Each question is read for
//! what it looks like and answered in the form that fits, and several share
//! one byte budget. A question that fails never hides the others.
use super::{
    AtlasFindOutput, AtlasImpact, AtlasInspectOutput, AtlasOptions, AtlasTraceOutput,
    INSPECT_MIN_BYTES, inspect_exit,
    reading::{self, Reading},
};
use crate::ops::{AnyOp, inputs::Validate};
use schemars::JsonSchema;
use se_types::{Result, SeError, code::*};
use serde::{Deserialize, Serialize};

/// Questions one call answers at most.
pub const ASK_QUESTIONS: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasAsk {
    /// A name, path, path:line, "exact text", regex or a few words describing the code; an array asks several at once.
    pub query: Questions,
    /// One part of a name's or path's answer alone, as its hints spell it; with cursor, continue it.
    #[serde(default)]
    pub section: Option<InspectSection>,
    #[serde(flatten)]
    pub options: AtlasOptions,
}

/// One question, or up to [`ASK_QUESTIONS`] of them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Questions(Vec<QueryText>);

impl Questions {
    /// Each text is one question, except that one made only of names asks
    /// about each of them.
    pub fn new(texts: Vec<String>) -> Result<Self> {
        let texts = match texts.as_slice() {
            [one] => reading::split_names(one),
            _ => texts,
        };
        if texts.is_empty() || texts.len() > ASK_QUESTIONS {
            return Err(
                SeError::invalid("Atlas questions", "1 to 8 questions in one call")
                    .advise("Ask the rest in another call."),
            );
        }
        Ok(Self(
            texts
                .into_iter()
                .map(QueryText::new)
                .collect::<Result<_>>()?,
        ))
    }

    pub fn as_slice(&self) -> &[QueryText] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Questions {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Spelling {
            One(String),
            Several(Vec<String>),
        }
        let texts = match Spelling::deserialize(input)? {
            // Some clients send an array as its JSON text.
            Spelling::One(text) if text.starts_with("[\"") => {
                serde_json::from_str(&text).unwrap_or_else(|_| vec![text])
            }
            Spelling::One(text) => vec![text],
            Spelling::Several(texts) => texts,
        };
        Self::new(texts).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Questions {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Questions".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"anyOf": [
            {"type": "string"},
            {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": ASK_QUESTIONS},
        ]})
    }
}

/// The base of `impact --diff` or `impact --diff BASE`, with or without the
/// `se atlas` a shell needs before it.
fn diff(question: &str) -> Option<&str> {
    let command = question.trim_start_matches("se atlas ");
    match command.split_whitespace().collect::<Vec<_>>()[..] {
        ["impact", "--diff"] => Some("HEAD"),
        ["impact", "--diff", base] => Some(base),
        _ => None,
    }
}

impl AtlasAsk {
    /// What a tool call runs: an agent without a shell asks for the report on
    /// its edits by the words of the command, and gets that command's.
    pub(in crate::ops) fn routed(self) -> Result<AnyOp> {
        let texts = self.query.as_slice();
        let Some(base) = texts.iter().find_map(|text| diff(text.as_str())) else {
            return Ok(AnyOp::AtlasAsk(self));
        };
        if texts.len() > 1 || self.section.is_some() {
            return Err(SeError::invalid(
                "Atlas questions",
                "impact --diff alone, without a section",
            )
            .advise("Ask the rest in another call."));
        }
        let impact = AtlasImpact {
            target: None,
            diff: Some(base.to_owned()),
            depth: super::depth(),
            include_name_only: false,
            options: self.options,
        };
        impact.validate()?;
        Ok(AnyOp::AtlasImpact(impact))
    }

    /// Whether any of the questions is about calls.
    pub fn follows_calls(&self) -> bool {
        let mut questions = self.query.as_slice().iter();
        questions.any(|question| reading::calls(question.as_str()).is_some())
    }

    /// Each question as it reads, in order.
    pub fn readings(&self) -> impl Iterator<Item = (&QueryText, Reading)> {
        self.query
            .as_slice()
            .iter()
            .map(|question| (question, reading::read(question.as_str())))
    }

    /// The options one question is answered with: an even share of what the
    /// headings leave of the byte budget, but never less than a whole answer
    /// needs. The answers are cut to the budget together, where a short one
    /// leaves room for a long one. JSON cannot be cut, so there each may use
    /// it all, and the whole answer is refused when it does not fit.
    pub fn share(&self) -> AtlasOptions {
        const HEADING_BYTES: u32 = 512;
        let count = u32::try_from(self.query.as_slice().len())
            .unwrap_or(1)
            .max(1);
        let share = match self.options.format {
            AtlasFormat::Compact => self.options.byte_budget / count,
            AtlasFormat::Json => self.options.byte_budget,
        }
        .saturating_sub(HEADING_BYTES);
        AtlasOptions {
            byte_budget: share.max(INSPECT_MIN_BYTES),
            require_complete: false,
            ..self.options.clone()
        }
    }
}

impl Validate for AtlasAsk {
    fn validate(&self) -> Result<()> {
        if self.options.cursor.is_some() && self.query.as_slice().len() > 1 {
            return Err(SeError::invalid(
                "Atlas cursor with several questions",
                "the one question whose more: line printed the cursor",
            )
            .advise("Ask that question alone with its cursor."));
        }
        if !(INSPECT_MIN_BYTES..=ATLAS_MAX_BYTES).contains(&self.options.byte_budget) {
            return Err(SeError::invalid(
                "Atlas byte_budget",
                "8192..262144 UTF-8 bytes, shared by every question",
            )
            .advise(super::LEAVE_OUT));
        }
        self.options.budget(ATLAS_OUTLINE_PAGE).map(|_| ())
    }
}

/// One answer per question, in the order asked.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasAskOutput {
    pub answers: Vec<AskAnswer>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AskAnswer {
    pub question: QueryText,
    pub read_as: ReadAs,
    /// The name or path the index does not have, when it was searched for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Missing>,
    pub reply: AskReply,
}

/// A name or path nothing in the index has.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Missing {
    pub name: String,
    /// The one file it was looked for in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The nearest spellings the index does have.
    pub close: Vec<String>,
}

/// What a question was taken for once the index was asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReadAs {
    File,
    Line,
    Name,
    Text,
    Regex,
    Description,
    /// Part of a path that several files share.
    Files,
    /// A folder, answered with the files in it.
    Folder,
    /// The file that declares a name asked in the same call, so the name was
    /// looked up in it; the file itself is not described.
    DefinesName,
    /// A name the file given with it does not declare, but another one does.
    Elsewhere,
    /// It looks like a name the index does not have, so it was searched for
    /// instead.
    UnknownName,
    /// It looks like a path the index does not have, so it was searched for
    /// instead.
    UnknownPath,
    /// A name nothing declares or mentions in the scope it was given, so its
    /// last part was searched for.
    UnknownScope,
    /// The quoted text is nowhere, so its words were searched for instead.
    MissingText,
    /// Who calls the name asked about.
    Callers,
    /// What the name asked about calls.
    Calls,
    /// How one name reaches another through calls.
    CallPath,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskReply {
    Inspect(Box<AtlasInspectOutput>),
    Find(Box<AtlasFindOutput>),
    /// The files whose paths end in the question.
    Files(Box<FileList>),
    /// Calls followed from one name, to one, or between two.
    Trace(Box<AtlasTraceOutput>),
    /// Why this one question has no answer.
    Refused(Box<se_types::ErrorBody>),
}

/// Files to choose from.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FileList {
    pub index: IndexSummary,
    pub paths: Vec<RelativePath>,
    /// No other indexed path ends this way.
    pub complete: bool,
}

impl AskReply {
    /// The index summaries this reply was read under, if it was read at all.
    pub fn indexes_mut(&mut self) -> Vec<&mut IndexSummary> {
        match self {
            Self::Inspect(v) => v.indexes_mut().collect(),
            Self::Find(v) => vec![&mut v.answer.index],
            Self::Files(v) => vec![&mut v.index],
            Self::Trace(v) => vec![&mut v.answer.index],
            Self::Refused(_) => Vec::new(),
        }
    }

    fn exit(&self, required: bool) -> u8 {
        match self {
            Self::Inspect(v) => inspect_exit(v, required),
            Self::Find(v) => super::exit(&v.answer, required, super::find_facts),
            Self::Files(v) => {
                u8::from(required && !(v.complete && v.index.negative_complete())) * 2
            }
            Self::Trace(v) => super::exit(&v.answer, required, super::trace::facts),
            Self::Refused(error) => error.class().exit_code(),
        }
    }
}

/// One answered question is enough for success; `required` needs them all.
pub(super) fn ask_exit(output: &AtlasAskOutput, required: bool) -> u8 {
    let codes = output.answers.iter().map(|a| a.reply.exit(required));
    if required {
        codes.max().unwrap_or(0)
    } else {
        codes.min().unwrap_or(0)
    }
}

impl AtlasInspectOutput {
    /// The index state its sections were read under.
    pub fn index(&self) -> Option<&IndexSummary> {
        let outline = self.outline.as_ref().map(|a| &a.index);
        let refs = self.refs.as_ref().map(|a| &a.index);
        let impact = self.impact.as_ref().map(|a| &a.index);
        let changes = self.changes.as_ref().map(|a| &a.index);
        outline.or(refs).or(impact).or(changes)
    }
}

impl AtlasFindOutput {
    pub fn into_reply(self) -> AskReply {
        AskReply::Find(Box::new(self))
    }

    /// Whether the search found anything beyond loose guesses.
    pub fn found(&self) -> bool {
        matches!(&self.answer.data, se_types::Read::Present { value } if super::find_facts(value).0 > 0)
    }
    /// Whether a finished search found no row at all, not even a loose guess.
    pub fn nothing(&self) -> bool {
        matches!(&self.answer.data, se_types::Read::Present { value }
            if value.page.items().is_empty() && !super::find_facts(value).1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::decode_tool;
    use serde_json::json;

    fn asked(arguments: serde_json::Value) -> Result<Vec<String>> {
        let AnyOp::AtlasAsk(input) = decode_tool("stateengine_atlas", arguments)? else {
            return Err(SeError::invalid("test", "a question"));
        };
        let texts = input.query.as_slice().iter();
        Ok(texts.map(|text| text.as_str().to_owned()).collect())
    }

    #[test]
    fn one_call_takes_a_question_or_an_array_of_them() -> Result<()> {
        for (arguments, wanted) in [
            (json!({"query":"parse_config"}), &["parse_config"][..]),
            (
                json!({"query":["a_b","src/c.rs:4"]}),
                &["a_b", "src/c.rs:4"],
            ),
            (json!({"query":"[\"a_b\",\"c_d\"]"}), &["a_b", "c_d"]),
            (json!({"query":"[\"a_b\""}), &["[\"a_b\""]),
            (
                json!({"query":"open_file, close_file"}),
                &["open_file,", "close_file"],
            ),
        ] {
            assert_eq!(asked(arguments.clone())?, wanted, "{arguments}");
        }
        for refused in [
            json!({"query":[]}),
            json!({"query":vec!["a_b"; ASK_QUESTIONS + 1]}),
            json!({"target":"a_b"}),
            json!({"query":["impact --diff","a_b"]}),
            json!({"query":"impact --diff","section":"refs"}),
            json!({"query":"impact --diff HEAD..main"}),
            json!({"query":["a_b","c_d"],"cursor":"r1_0"}),
        ] {
            assert!(asked(refused.clone()).is_err(), "{refused}");
        }
        Ok(())
    }

    #[test]
    fn a_tool_that_is_gone_names_the_one_to_call() -> Result<()> {
        for old in [
            "find", "inspect", "refs", "impact", "changes", "map", "outline",
        ] {
            let name = format!("stateengine_atlas_{old}");
            let Err(refused) = decode_tool(&name, json!({"query":"a_b"})) else {
                return Err(SeError::invalid("test", "a refusal"));
            };
            let said = refused.to_string();
            assert!(
                said.contains("`stateengine_atlas` with a `query`"),
                "{said}"
            );
            assert!(
                crate::ops::mcp_tools()?
                    .iter()
                    .all(|tool| tool.name != name)
            );
        }
        Ok(())
    }

    #[test]
    fn the_words_of_the_diff_command_ask_for_its_report() -> Result<()> {
        for (query, base) in [
            ("impact --diff", "HEAD"),
            ("se atlas impact --diff", "HEAD"),
            ("impact --diff main", "main"),
        ] {
            let input = json!({"query":query,"byte_budget":9000});
            let AnyOp::AtlasImpact(input) = decode_tool("stateengine_atlas", input)? else {
                return Err(SeError::invalid("test", "an impact report"));
            };
            assert_eq!(input.diff.as_deref(), Some(base), "{query}");
            assert_eq!(input.options.byte_budget, 9000);
        }
        // A thing of that name, and words about it, are still questions.
        for query in ["diff", "impact", "impact of a diff"] {
            assert_eq!(asked(json!({"query":query}))?, [query]);
        }
        Ok(())
    }
}
