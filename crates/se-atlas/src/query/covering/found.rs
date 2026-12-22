//! The covering tests found for one target: the order they are listed and
//! kept in, and the paths they are shown by.
use crate::index::{Result, extract::covers::CoverHow, store::ReadSnapshot};
use crate::query::{
    impact::{CoveringTest, WalkedCallers, only_origin},
    target::FileRef,
};
use std::collections::{BTreeSet, HashMap, HashSet};

pub(super) struct FoundTest {
    pub(super) tier: u8,
    pub(super) hop_len: usize,
    pub(super) misses_name: bool,
    pub(super) how_rank: i64,
    pub(super) via_helper: bool,
    pub(super) path: String,
    pub(super) id: i64,
    pub(super) how: Option<CoverHow>,
    pub(super) chain: Vec<i64>,
}

/// What the found tests are judged and labelled by.
pub(super) struct Listing<'a> {
    pub(super) snapshot: &'a ReadSnapshot<'a>,
    pub(super) walked: &'a WalkedCallers,
    /// Tests whose code names the target, or what calls it, unverified.
    pub(super) naming: &'a HashSet<i64>,
    pub(super) defining: &'a [FileRef],
    /// The defining files each verified test reaches.
    pub(super) origins: HashMap<i64, BTreeSet<i64>>,
}

impl Listing<'_> {
    /// Tests verified to name the target come first, then tests whose
    /// code names it unverified, then tests that reach it through a caller, so
    /// the cap never drops a direct test for a distant one.
    fn class(&self, test: &FoundTest) -> u8 {
        let verified = !matches!(test.how, None | Some(CoverHow::Name));
        let direct = match test.how {
            Some(CoverHow::Inline) => true,
            Some(CoverHow::SamePackage) => test.hop_len == 1 && !test.misses_name,
            Some(CoverHow::Import | CoverHow::Name) | None => self.walked.named.contains(&test.id),
        };
        match (verified, direct) {
            (true, true) => 0,
            (false, _) if self.naming.contains(&test.id) => 1,
            (true, false) => 2,
            (false, _) if test.how.is_some() => 3,
            (false, _) => 4,
        }
    }

    pub(super) fn resolve(self, found: Vec<FoundTest>) -> Result<Vec<(i64, CoveringTest)>> {
        let mut found: Vec<(u8, FoundTest)> = found
            .into_iter()
            .map(|test| (self.class(&test), test))
            .collect();
        found.sort_by(|(a_class, a), (b_class, b)| {
            a_class.cmp(b_class).then_with(|| {
                (
                    a.tier,
                    a.hop_len,
                    a.misses_name,
                    a.how_rank,
                    a.via_helper,
                    &a.path,
                    a.id,
                )
                    .cmp(&(
                        b.tier,
                        b.hop_len,
                        b.misses_name,
                        b.how_rank,
                        b.via_helper,
                        &b.path,
                        b.id,
                    ))
            })
        });
        let mut path_cache: HashMap<i64, String> = HashMap::new();
        let mut path_of = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path FROM files WHERE id=?1")?;
        let mut out = Vec::with_capacity(found.len());
        for (class, test) in found {
            let mut chain = Vec::with_capacity(test.chain.len());
            for file in test.chain {
                let path = match path_cache.get(&file) {
                    Some(path) => path.clone(),
                    None => {
                        let path: String = path_of.query_row([file], |r| r.get(0))?;
                        path_cache.insert(file, path.clone());
                        path
                    }
                };
                chain.push(path);
            }
            out.push((
                test.id,
                CoveringTest {
                    path: test.path,
                    how: test.how,
                    names_target: class <= 1,
                    via_helper: test.via_helper,
                    chain,
                    definition: only_origin(&self.origins, test.id, self.defining),
                },
            ));
        }
        Ok(out)
    }
}

pub(crate) fn cover_how(code: i64) -> Option<CoverHow> {
    [
        CoverHow::Import,
        CoverHow::Inline,
        CoverHow::Name,
        CoverHow::SamePackage,
    ]
    .into_iter()
    .find(|how| *how as i64 == code)
}

pub(super) fn rank_of(how: Option<CoverHow>) -> i64 {
    match how {
        Some(CoverHow::Import) => 1,
        Some(CoverHow::Inline) => 2,
        Some(CoverHow::SamePackage) => 3,
        Some(CoverHow::Name) => 4,
        None => 99,
    }
}
