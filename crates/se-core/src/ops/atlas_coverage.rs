//! The operation that checks an index against the project it stands for.
use super::{AtlasOptions, inputs::Validate};
use schemars::JsonSchema;
use se_types::{Read, Result, SeError, code::*};
use serde::{Deserialize, Serialize};

/// Whether every file is indexed, and which are not, with the reason.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtlasCoverage {
    #[serde(flatten)]
    pub options: AtlasOptions,
}

impl Validate for AtlasCoverage {
    fn validate(&self) -> Result<()> {
        if self.options.cursor.is_some() || self.options.limit.is_some() {
            return Err(SeError::invalid(
                "Atlas coverage paging",
                "no cursor or limit; raise the budget to list more names",
            ));
        }
        self.options.budget(ATLAS_LIST_PAGE).map(|_| ())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasCoverageOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<RepoCoverage>>,
}
