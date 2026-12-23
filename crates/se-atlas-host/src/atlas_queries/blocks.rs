//! The `impl` blocks and extensions of a type, listed under it rather than as
//! definitions of their own.
use crate::service::Root;
use se_atlas::query::{SymbolRef, blocks::Home};
use se_types::code::*;

/// Blocks listed under one type; the rest are counted.
const MAX_BLOCKS: usize = 12;
/// Longest header carried for one block, in bytes.
const SIG_BYTES: usize = 160;

/// Where each of `symbols` belongs. Not knowing leaves each one its own.
pub(super) fn homes_of(engine: &Root, symbols: &[SymbolRef], capped: bool) -> Vec<Home> {
    if symbols.len() > 1
        && let Ok(homes) = engine.block_homes(symbols, capped)
    {
        return homes;
    }
    vec![Home::Own; symbols.len()]
}

/// The blocks of the type at `at`, its own file's first, and how many more it
/// has than are listed.
pub(super) fn blocks_of(at: usize, symbols: &[SymbolRef], homes: &[Home]) -> (Vec<TypeBlock>, u32) {
    let home = symbols.get(at).map(|symbol| symbol.file.id);
    let mut blocks: Vec<&SymbolRef> = symbols
        .iter()
        .zip(homes)
        .filter(|(_, home)| **home == Home::Of(at))
        .map(|(symbol, _)| symbol)
        .collect();
    // Within a file they stand in order already.
    blocks.sort_by_key(|block| Some(block.file.id) != home);
    let total = blocks.len();
    let listed: Vec<TypeBlock> = blocks
        .into_iter()
        .take(MAX_BLOCKS)
        .filter_map(|block| {
            let first = block.line.max(1);
            Some(TypeBlock {
                path: RelativePath::new(block.file.path.clone()).ok()?,
                lines: (first, block.end_line.max(first)),
                sig: block.sig.as_deref().map(|sig| {
                    let end = sig.floor_char_boundary(SIG_BYTES);
                    sig.get(..end).unwrap_or(sig).to_owned()
                }),
            })
        })
        .collect();
    let more = total.saturating_sub(listed.len());
    (listed, u32::try_from(more).unwrap_or(u32::MAX))
}

/// Why a block has no type to stand under, or nothing for a declaration.
pub(super) fn apart(home: Home) -> Option<BlockApart> {
    match home {
        Home::Own | Home::Of(_) => None,
        Home::Elsewhere => Some(BlockApart::DeclaredElsewhere),
        Home::Unclear => Some(BlockApart::Unclear),
    }
}
