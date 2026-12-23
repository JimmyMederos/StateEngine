//! Following calls: who reaches a function, what it reaches, and how one
//! function reaches another. The three spellings share one read.
use super::{AtlasOptions, target};
use crate::ops::inputs::Validate;
use schemars::JsonSchema;
use se_types::{Read, Result, SeError, code::*};
use serde::{Deserialize, Serialize};

/// Calls one trace lists by default and at most.
const TRACE_PAGE: (u16, u16) = (200, 500);
/// Calls followed from one end at most.
const MOST_DEPTH: u8 = 8;

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasTrace {
    /// Where the calls start: a function, Type::method, type, path or path:line. Alone, lists what it calls.
    // Every end has a plain spelling, so only that is advertised; the tagged
    // forms the other commands take are read here too.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub from: Option<Box<AtlasTarget>>,
    /// Where they end, in the same spellings. Alone, lists who calls it.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub to: Option<Box<AtlasTarget>>,
    /// Calls followed from one end alone, 1 to 8; default 2.
    #[serde(default)]
    pub depth: Option<u8>,
    #[serde(flatten)]
    pub options: AtlasOptions,
}

/// Who calls a function, and who calls them.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasCallers {
    pub target: AtlasTarget,
    #[serde(default)]
    pub depth: Option<u8>,
    #[serde(flatten)]
    pub options: AtlasOptions,
}

/// What a function calls, and what those call.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasCalls {
    pub target: AtlasTarget,
    #[serde(default)]
    pub depth: Option<u8>,
    #[serde(flatten)]
    pub options: AtlasOptions,
}

impl From<AtlasCallers> for AtlasTrace {
    fn from(input: AtlasCallers) -> Self {
        Self {
            from: None,
            to: Some(Box::new(input.target)),
            depth: input.depth,
            options: input.options,
        }
    }
}

impl From<AtlasCalls> for AtlasTrace {
    fn from(input: AtlasCalls) -> Self {
        Self {
            from: Some(Box::new(input.target)),
            to: None,
            depth: input.depth,
            options: input.options,
        }
    }
}

impl AtlasTrace {
    pub fn query(&self) -> Result<TraceQuery> {
        if self.options.cursor.is_some() {
            return Err(SeError::invalid(
                "Atlas trace paging",
                "no cursor; a trace is one answer, widened by its byte budget",
            )
            .advise(super::NO_CURSOR));
        }
        if self.from.is_none() && self.to.is_none() {
            return Err(SeError::invalid(
                "Atlas trace ends",
                "from, to or both: a function, Type::method, path or path:line",
            )
            .advise("Give `from` for what it calls, `to` for who calls it, or both."));
        }
        for end in self.from.iter().chain(&self.to) {
            target(end)?;
        }
        if self
            .depth
            .is_some_and(|depth| !(1..=MOST_DEPTH).contains(&depth))
        {
            return Err(SeError::invalid("Atlas trace depth", "1..8"));
        }
        Ok(TraceQuery {
            from: self.from.as_deref().cloned(),
            to: self.to.as_deref().cloned(),
            depth: self.depth.unwrap_or(0),
            budget: self.options.budget(TRACE_PAGE)?,
        })
    }
}

impl Validate for AtlasTrace {
    fn validate(&self) -> Result<()> {
        self.query().map(|_| ())
    }
}

impl Validate for AtlasCallers {
    fn validate(&self) -> Result<()> {
        AtlasTrace::from(self.clone()).validate()
    }
}

impl Validate for AtlasCalls {
    fn validate(&self) -> Result<()> {
        AtlasTrace::from(self.clone()).validate()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasTraceOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Trace>>,
}

impl AtlasTraceOutput {
    /// Whether any call was found.
    pub fn found(&self) -> bool {
        matches!(&self.answer.data, Read::Present { value } if facts(value).0 > 0)
    }
}

/// Calls found, and whether some may be missing. A search for a way that
/// found none counts nothing, whatever else it lists.
pub(super) fn facts(trace: &Trace) -> (usize, bool) {
    let hits = match trace.ways {
        Some(TraceWays::None(_)) => 0,
        _ => trace.calls.len(),
    };
    (hits, !trace.complete)
}
