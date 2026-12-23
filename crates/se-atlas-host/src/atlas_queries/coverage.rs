//! `se atlas coverage`: every file the index does not hold in full, by name.
use crate::service::{
    Root,
    wire::{answer, size},
};
use se_atlas::{errors::AtlasResult, query::coverage::MAX_NAMES};
use se_types::{Read, code::*};
use std::time::{Duration, Instant};

/// How long the folder may take to count. The walk waits on the disk alone,
/// and the answer says when it was cut short.
const COUNT: Duration = Duration::from_secs(10);

/// The answer within `budget` bytes with its envelope: names are left out
/// evenly, and those of files that are no gap first.
pub(super) fn coverage(engine: &Root, budget: u32) -> AtlasResult<Answer<Read<RepoCoverage>>> {
    let index = engine.summary()?;
    let Some(found) = engine.repo_coverage(Instant::now() + COUNT)? else {
        let what = "the project folder is not open yet; retry shortly";
        return Ok(answer(&index, Read::Unknown { what: what.into() }));
    };
    let mut found = answer(&index, Read::Present { value: found });
    let max = budget.saturating_sub(192) as usize;
    let mut keep = MAX_NAMES;
    while size(&found) > max && keep > 0 {
        keep /= 2;
        if let Read::Present { value } = &mut found.data {
            value.keep_names(keep, keep / 8);
        }
    }
    Ok(found)
}
