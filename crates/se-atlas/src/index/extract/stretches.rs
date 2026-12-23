//! A hash of any stretch of one file, blanks aside, without reading it again
//! for each. Declarations nest, and one that never closes runs to the end of
//! its file, so hashing every body on its own costs the square of the length.
use std::cell::OnceCell;

/// Bytes between two kept states; a stretch reads fewer than this at each end.
const STEP: usize = 64;
/// Sums are kept below this prime: a sum that merely wraps gives some short,
/// regular texts the same hash.
const PRIME: u64 = (1 << 61) - 1;
const FACTOR: u64 = 0x1e37_79b9_7f4a_7c15 % PRIME;

/// The hash of everything before one place.
#[derive(Clone, Copy, Default)]
struct State {
    sum: u64,
    /// Bytes counted, a run of blanks as one.
    count: u64,
    /// Blanks were passed that count once more text follows.
    gap: bool,
}

impl State {
    fn add(&mut self, byte: u8) {
        self.sum = plus(times(self.sum, FACTOR), u64::from(byte) + 1);
        self.count += 1;
    }

    fn pass(&mut self, byte: u8) {
        if byte.is_ascii_whitespace() {
            self.gap = self.count > 0;
            return;
        }
        if std::mem::take(&mut self.gap) {
            self.add(b' ');
        }
        self.add(byte);
    }
}

pub(super) struct Stretches<'t> {
    bytes: &'t [u8],
    states: OnceCell<Vec<State>>,
}

impl<'t> Stretches<'t> {
    pub(super) fn new(text: &'t str) -> Self {
        Self {
            bytes: text.as_bytes(),
            states: OnceCell::new(),
        }
    }

    fn before(&self, at: usize) -> State {
        let states = self.states.get_or_init(|| {
            let mut state = State::default();
            let mut states = Vec::with_capacity(self.bytes.len() / STEP + 1);
            for chunk in self.bytes.chunks(STEP) {
                states.push(state);
                chunk.iter().for_each(|byte| state.pass(*byte));
            }
            states.push(state);
            states
        });
        let mut state = states.get(at / STEP).copied().unwrap_or_default();
        let rest = self.bytes.get(at - at % STEP..at).unwrap_or_default();
        rest.iter().for_each(|byte| state.pass(*byte));
        state
    }

    /// Two stretches that differ only in how they are laid out hash the same.
    pub(super) fn hash(&self, start: usize, end: usize) -> i64 {
        let text = self.bytes.get(start..end).unwrap_or_default();
        let Some(lead) = text.iter().position(|byte| !byte.is_ascii_whitespace()) else {
            return 0;
        };
        let (mut from, to) = (self.before(start + lead), self.before(end));
        if from.gap {
            from.add(b' ');
        }
        let count = to.count.saturating_sub(from.count);
        let sum = plus(to.sum, PRIME - times(from.sum, power(FACTOR, count)));
        mixed(sum ^ count.wrapping_mul(0x9e37_79b9_7f4a_7c15)).cast_signed()
    }
}

fn plus(a: u64, b: u64) -> u64 {
    let sum = a + b;
    if sum >= PRIME { sum - PRIME } else { sum }
}

fn times(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    let low = (product & u128::from(PRIME)) as u64;
    plus(low, (product >> 61) as u64)
}

fn power(mut base: u64, mut exponent: u64) -> u64 {
    let mut out = 1u64;
    while exponent > 0 {
        if exponent & 1 == 1 {
            out = times(out, base);
        }
        base = times(base, base);
        exponent >>= 1;
    }
    out
}

/// Every bit of the sum moves about half of the result's.
fn mixed(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(text: &str) -> i64 {
        Stretches::new(text).hash(0, text.len())
    }

    #[test]
    fn a_stretch_hashes_as_its_text_alone_whatever_stands_around_it() {
        let body = "fn go( x: u32 )  {\n\t\tlet y = x\u{301}é;\n\n    y }";
        let plain = "fn go( x: u32 ) { let y = x\u{301}é; y }";
        assert_eq!(hash(body), hash(plain));
        assert_ne!(hash(body), hash(&plain.replace("y }", "z }")));
        assert_ne!(hash("a b"), hash("ab"));
        assert_eq!(hash(" \n"), 0);
        for before in ["", "x", "x ", "\n\n", &"word and more ".repeat(40)] {
            for after in ["", "y", " y", "\n"] {
                let text = format!("{before}{body}{after}");
                let found = Stretches::new(&text).hash(before.len(), before.len() + body.len());
                assert_eq!(found, hash(body), "{before:?} {after:?}");
            }
        }
    }
}
