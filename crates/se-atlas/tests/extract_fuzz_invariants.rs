//! Deterministic fuzz-style invariants for the Atlas extractor. A seeded
//! generator builds language-flavored token soup, deep nesting, lines around
//! the 4 KiB minified bound, invalid UTF-8 and random bytes, then mutates them
//! (truncation mid-character, insertion, deletion, duplication, byte flips).
//! Every input must extract without a contained panic, with line ranges,
//! parent links, signatures and tokens that respect the published contract,
//! and the same bytes must always extract the same way.
use se_atlas::index::extract::{
    LanguageTag, MAX_SYMBOLS, char_prefix, display_name, extract, find_word, flags,
    imports::MAX_IMPORTS,
    tokens::{boundary, compact, is_gram_token, split_parts, trigrams},
};
use std::collections::HashSet;

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// SplitMix64: a fixed seed replays the exact same inputs on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// One path per extension and special name the extractor routes on.
const PATHS: &[&str] = &[
    "src/lib.rs",
    "web/app.ts",
    "web/view.tsx",
    "web/main.js",
    "web/mod.mjs",
    "py/tool.py",
    "py/stub.pyi",
    "tests/test_tool.py",
    "go/main.go",
    "go/main_test.go",
    "pkg/api.pb.go",
    "c/x.c",
    "c/x.h",
    "cpp/x.cpp",
    "java/A.java",
    "cs/A.cs",
    "kt/A.kt",
    "zig/a.zig",
    "sh/run.sh",
    "docs/README.md",
    "cfg/a.toml",
    "cfg/a.yaml",
    "cfg/a.json",
    "db/a.sql",
    "Makefile",
    "Dockerfile",
    "notes.txt",
    "no_extension",
    "Cargo.lock",
];

/// The samples of `language_samples.rs`: one real file per listed language.
const SAMPLES: &[&str] = &[
    include_str!("languages/scripting.txt"),
    include_str!("languages/general.txt"),
    include_str!("languages/functional.txt"),
    include_str!("languages/hardware.txt"),
    include_str!("languages/data.txt"),
    include_str!("languages/embedded.txt"),
    include_str!("languages/unlisted.txt"),
    include_str!("languages/scoped.txt"),
];

/// Language-flavored fragments, delimiters, line endings, multibyte text,
/// BiDi and homoglyph characters, and invalid UTF-8 sequences.
const FRAGMENTS: &[&[u8]] = &[
    b"fn main() {",
    b"pub(crate) fn f<'a, T: Tr>(x: &'a T) -> impl Fn() {",
    b"impl<T> Trait for Ty<T> where T: Clone {",
    b"pub struct S { a: u8 }",
    b"enum E { A, B(u8) }",
    b"mod tests {",
    b"#[cfg(test)]",
    b"#[test]",
    b"use a::{b, c::{d, e}};",
    b"macro_rules! m { () => {} }",
    b"r#\"raw",
    b"\"#",
    b"r##\"",
    b"b'x'",
    b"'a'",
    b"'",
    b"\"",
    b"\\",
    b"\\\"",
    b"/*",
    b"*/",
    b"//",
    b"/// doc",
    b"#",
    b"export default class A extends B {",
    b"export function f() {",
    b"const x = `a${b}c`;",
    b"`",
    b"${",
    b"import x, { y } from './y';",
    b"require('./z')",
    b"import('./w')",
    b"interface I { m(): void }",
    b"=> {",
    b"def f(self, *a, **k):",
    b"class C(Base):",
    b"async def g():",
    b"'''",
    b"\"\"\"",
    b"from . import x",
    b"import os.path as p",
    b"@decorator",
    b"func (r *Recv) M() error {",
    b"type T struct {",
    b"package main",
    b"import (\n\"fmt\"\n)",
    b"#include <stdio.h>",
    b"#include \"x.h\"",
    b"#define X(a) {",
    b"#if 0",
    b"#endif",
    b"namespace N {",
    b"template<typename T> class V {",
    b"public static void main(String[] a) {",
    b"enum E { A, B(u8) = 2, C { x: u8 }",
    b"struct S<'a> { pub(crate) r#type: Vec<(u8, T)>, ",
    b"macro_rules! make { ($($n:ident),*) => { $(pub struct $n;)* } }",
    b"make!(A, B);",
    b"make! {",
    b"typedef struct {",
    b"struct __attribute__((packed)) API P final : B {",
    b"void (WINAPI *cb)(int), *(*d)(",
    b"union {",
    b"} name, *other = ",
    b"const (\n\tA = iota\n\tB, C\n",
    b"X, Y int",
    b"interface I { readonly default?: { a: 1 } | ",
    b"const { a, b: c = 1, ...d } = ",
    b"export const T = Schema.Struct({ id: ",
    b"module.exports = {",
    b"x: int = field(default=1)",
    b"self.y, z = 1, 2",
    b"A = B = 1",
    b"record R(int a, List<X> b) {",
    b"enum K(val v: Int) { A(1), B(2); val w = 1",
    b"fun f() = 1",
    b"pub fn z() void {",
    b"function sh() {",
    b"# Heading",
    b"## Sub",
    b"```rust",
    b"```",
    b"[section]",
    b"[[array]]",
    b"key = \"v\"",
    b"key: value",
    b"- item",
    b"{\"k\": [1, {\"n\": null}]}",
    b"CREATE TABLE t (",
    b"target: dep",
    b"FROM image AS b",
    b"{",
    b"}",
    b"(",
    b")",
    b"[",
    b"]",
    b"<",
    b">",
    b";",
    b",",
    b":",
    b"::",
    b"\n",
    b"\r\n",
    b"\r",
    b"\t",
    b"    ",
    b" ",
    b"\xc3\xa9",
    b"\xe6\x97\xa5\xe6\x9c\xac",
    b"\xf0\x9f\x98\x80",
    b"\xe2\x80\xae",
    b"\xef\xbb\xbf",
    b"\xd1\x95rc",
    b"\xc4\xb0stanbul",
    b"\x80",
    b"\xc3",
    b"\xe6\x97",
    b"\xf0\x9f\x98",
    b"\xff\xfe",
    b"\xed\xa0\x80",
    b"ident_name",
    b"CamelCaseHTTPName",
    b"x9y",
    b"0xDEADBEEFcafebabe1234",
    b"$dollar",
    b"@generated",
    b"DO NOT EDIT",
];

/// Openers for deep nesting; each grammar sees every one of them.
const OPENERS: &[&[u8]] = &[
    b"{",
    b"fn a() {",
    b"class A {",
    b"(",
    b"[",
    b"`${",
    b"/*",
    b"mod m {",
    b"func f() {",
];

/// Multibyte characters placed so a 4 KiB boundary can fall inside one.
const WIDE: &[&str] = &["a", "\u{e9}", "\u{65e5}", "\u{1f600}"];

fn soup(rng: &mut Rng, max_fragments: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.below(max_fragments) + 1 {
        out.extend_from_slice(rng.pick(FRAGMENTS));
        if rng.chance(3) {
            out.push(b' ');
        }
        if rng.chance(5) {
            out.push(b'\n');
        }
    }
    out
}

fn nested(rng: &mut Rng) -> Vec<u8> {
    let opener = *rng.pick(OPENERS);
    let depth = rng.below(600) + 1;
    let mut out = Vec::new();
    for level in 0..depth {
        out.extend_from_slice(opener);
        if rng.chance(4) {
            out.push(b'\n');
            out.extend(std::iter::repeat_n(b' ', level % 64));
        }
    }
    let closer: &[u8] = match opener.last() {
        Some(b'(') => b")",
        Some(b'[') => b"]",
        Some(b'*') => b"*/",
        _ => b"}",
    };
    for _ in 0..rng.below(depth + 2) {
        out.extend_from_slice(closer);
    }
    out
}

fn long_line(rng: &mut Rng) -> Vec<u8> {
    let target = *rng.pick(&[4095usize, 4096, 4097, 4098, 9000]);
    let wide = rng.pick(WIDE);
    let mut out = soup(rng, 8);
    out.push(b'\n');
    let start = out.len();
    while out.len() - start < target {
        out.extend_from_slice(wide.as_bytes());
    }
    out.push(b'\n');
    out.extend(soup(rng, 8));
    out
}

fn random_bytes(rng: &mut Rng) -> Vec<u8> {
    let nul_free = !rng.chance(4);
    (0..rng.below(2048))
        .map(|_| {
            let byte = rng.next().to_le_bytes()[0];
            if nul_free && byte == 0 { b'\n' } else { byte }
        })
        .collect()
}

fn many_declarations(rng: &mut Rng) -> Vec<u8> {
    let template = *rng.pick(&[
        &b"fn f() {}\n"[..],
        b"def f():\n  pass\n",
        b"function f() {}\n",
        b"func F() {}\n",
        b"# H\n",
        b"class K {}\n",
    ]);
    template.repeat(rng.below(800) + 1)
}

fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    for _ in 0..rng.below(4) {
        let at = rng.below(bytes.len() + 1);
        match rng.below(5) {
            0 => bytes.truncate(at),
            1 => {
                let fragment = rng.pick(FRAGMENTS);
                bytes.splice(at..at, fragment.iter().copied());
            }
            2 => {
                let end = (at + rng.below(64)).min(bytes.len());
                bytes.drain(at..end);
            }
            3 => {
                let end = (at + rng.below(256)).min(bytes.len());
                let copy = bytes[at..end].to_vec();
                bytes.splice(at..at, copy);
            }
            _ => {
                if let Some(byte) = bytes.get_mut(at) {
                    *byte ^= 1 << rng.below(8);
                }
            }
        }
    }
}

fn generate(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = match rng.below(6) {
        0 | 1 => soup(rng, 200),
        2 => nested(rng),
        3 => long_line(rng),
        4 => random_bytes(rng),
        _ => many_declarations(rng),
    };
    mutate(rng, &mut bytes);
    if rng.chance(10) {
        bytes.splice(0..0, *b"\xef\xbb\xbf");
    }
    bytes
}

/// The extractor's published contract for one file, checked field by field.
/// Returns how many symbols and imports it found, so a run can prove it
/// exercised the outline and import rules rather than only the text path.
fn check(path: &str, bytes: &[u8], prefix_only: bool) -> Result<(usize, usize), String> {
    let out = extract(path, bytes, prefix_only);
    let fail = |what: String| Err(format!("{path} ({} bytes): {what}", bytes.len()));
    if out.flags & flags::EXTRACT_FAILED != 0 {
        return fail("a rule panicked; extraction was contained".into());
    }
    let max_line = bytes.iter().filter(|byte| **byte == b'\n').count() + 1;
    if out.symbols.len() > MAX_SYMBOLS {
        return fail(format!("{} symbols over the cap", out.symbols.len()));
    }
    let mut keys = HashSet::new();
    for (index, symbol) in out.symbols.iter().enumerate() {
        let end_line = usize::try_from(symbol.end_line).unwrap_or(usize::MAX);
        if symbol.line == 0 || symbol.line > symbol.end_line || end_line > max_line {
            return fail(format!(
                "symbol {index} spans lines {}..={} of {max_line}",
                symbol.line, symbol.end_line
            ));
        }
        if symbol.name.is_empty() || symbol.sig.len() > 120 || symbol.sig.contains('\n') {
            return fail(format!(
                "symbol {index} name/sig out of contract: {symbol:?}"
            ));
        }
        if symbol
            .parent
            .is_some_and(|parent| parent == index || parent >= out.symbols.len())
        {
            return fail(format!("symbol {index} has parent {:?}", symbol.parent));
        }
        if !keys.insert(symbol.key) {
            return fail(format!("symbol {index} repeats another symbol's key"));
        }
    }
    let context = |what: String| format!("{path} ({} bytes): {what}", bytes.len());
    check_parent_chains(&out.symbols).map_err(context)?;
    check_tokens(&out.tokens, bytes.len() + path.len() + out.symbols.len()).map_err(context)?;
    if out.imports.len() > MAX_IMPORTS || out.imports.iter().any(|spec| spec.spelling.is_empty()) {
        return fail(format!("{} imports out of contract", out.imports.len()));
    }
    let again = extract(path, bytes, prefix_only);
    if format!("{out:?}") != format!("{again:?}") {
        return fail("the same bytes extracted differently".into());
    }
    Ok((out.symbols.len(), out.imports.len()))
}

fn check_parent_chains(symbols: &[se_atlas::index::extract::Symbol]) -> Result<(), String> {
    for start in 0..symbols.len() {
        let mut cursor = symbols[start].parent;
        let mut steps = 0;
        while let Some(parent) = cursor {
            steps += 1;
            if steps > symbols.len() {
                return Err(format!("symbol {start} has a parent cycle"));
            }
            cursor = symbols.get(parent).and_then(|symbol| symbol.parent);
        }
    }
    Ok(())
}

fn check_tokens(tokens: &[(String, u32)], input_bytes: usize) -> Result<(), String> {
    if tokens.len() > 4 * input_bytes + 1 {
        return Err(format!("{} tokens from {input_bytes} bytes", tokens.len()));
    }
    for pair in tokens.windows(2) {
        if pair[0].0 >= pair[1].0 {
            return Err(format!("tokens unsorted or repeated: {pair:?}"));
        }
    }
    match tokens
        .iter()
        .find(|(token, tf)| token.is_empty() || *tf == 0 || *token != token.to_lowercase())
    {
        Some(bad) => Err(format!("token out of contract: {bad:?}")),
        None => Ok(()),
    }
}

/// Every listed language against damaged copies of its own sample and
/// against the shared soup, so each row's rules meet broken input.
#[test]
fn damaged_samples_of_every_language_extract_within_contract() -> Check {
    let mut rng = Rng(0x5EED_A71A_5000_0002);
    for group in SAMPLES {
        for sample in group
            .split("@@ ")
            .filter(|part| part.contains('.') || part.contains('/'))
        {
            let Some((path, text)) = sample.split_once('\n') else {
                continue;
            };
            if path.starts_with("calls ") {
                continue;
            }
            for _ in 0..4 {
                let mut bytes = text.repeat(rng.below(3) + 1).into_bytes();
                mutate(&mut rng, &mut bytes);
                mutate(&mut rng, &mut bytes);
                check(path, &bytes, false)?;
            }
            check(path, &generate(&mut rng), false)?;
        }
    }
    Ok(())
}

#[test]
fn generated_and_mutated_sources_extract_within_contract() -> Check {
    let mut rng = Rng(0x5EED_A71A_5000_0001);
    let (mut symbols, mut imports) = (0, 0);
    for case in 0..240 {
        let path = PATHS[case % PATHS.len()];
        let bytes = generate(&mut rng);
        let prefix_only = rng.chance(8);
        let (found, imported) =
            check(path, &bytes, prefix_only).map_err(|why| format!("case {case}: {why}"))?;
        symbols += found;
        imports += imported;
    }
    assert!(
        symbols > 1000 && imports > 20,
        "{symbols} symbols, {imports} imports"
    );
    Ok(())
}

#[test]
fn hostile_seeds_extract_within_contract_in_every_grammar() -> Check {
    let mut seeds: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"\xef\xbb\xbf".to_vec(),
        b"\n\n\n".to_vec(),
        b"\r\r\r{".to_vec(),
        b"fn".to_vec(),
        b"fn \xc3".to_vec(),
        b"/*".repeat(512),
        b"`${".repeat(512),
        b"\"\"\"".repeat(99),
        b"{".repeat(4096),
        b"}".repeat(4096),
        b"a\0b".to_vec(),
    ];
    for wide in WIDE {
        let mut line = wide.repeat(4096 / wide.len() + 1).into_bytes();
        line.truncate(4097);
        seeds.push(line);
    }
    for (index, seed) in seeds.iter().enumerate() {
        for path in PATHS {
            check(path, seed, false).map_err(|why| format!("seed {index}: {why}"))?;
        }
    }
    Ok(())
}

fn random_text(rng: &mut Rng) -> String {
    String::from_utf8_lossy(&soup(rng, 12)).into_owned()
}

#[test]
fn word_and_prefix_helpers_return_char_boundaries() -> Check {
    let mut rng = Rng(0x5EED_A71A_5000_0002);
    for case in 0..2000 {
        let text = random_text(&mut rng);
        let word = String::from_utf8_lossy(rng.pick(FRAGMENTS)).into_owned();
        if let Some(at) = find_word(&text, &word)
            && !(text.is_char_boundary(at) && text[at..].starts_with(word.as_str()))
        {
            return Err(format!("case {case}: find_word({text:?}, {word:?}) = {at}").into());
        }
        let limit = rng.below(text.len() + 4);
        let prefix = char_prefix(&text, limit);
        if prefix.len() > limit
            || !text.starts_with(prefix)
            || text.len().min(limit) - prefix.len() > 3
        {
            return Err(format!("case {case}: char_prefix({text:?}, {limit}) = {prefix:?}").into());
        }
        let lower = word.to_ascii_lowercase();
        let shown = display_name(Some(&text), &lower);
        if !shown.eq_ignore_ascii_case(&lower) {
            return Err(
                format!("case {case}: display_name({text:?}, {lower:?}) = {shown:?}").into(),
            );
        }
    }
    Ok(())
}

#[test]
fn token_helpers_slice_their_input_and_stay_bounded() -> Check {
    let mut rng = Rng(0x5EED_A71A_5000_0003);
    for case in 0..2000 {
        let token = random_text(&mut rng);
        let range = token.as_ptr() as usize..token.as_ptr() as usize + token.len();
        for part in split_parts(&token) {
            let start = part.as_ptr() as usize;
            if part.is_empty() || !range.contains(&start) || start + part.len() > range.end {
                return Err(
                    format!("case {case}: part {part:?} is not a slice of {token:?}").into(),
                );
            }
        }
        let squeezed = compact(&token);
        if squeezed.len() > token.len() || squeezed.contains(['-', '_', '.', ':']) {
            return Err(format!("case {case}: compact({token:?}) = {squeezed:?}").into());
        }
        if is_gram_token(&token) && trigrams(&token).count() != token.len() - 2 {
            return Err(format!("case {case}: trigram count of {token:?}").into());
        }
        let mut chars = token.chars();
        if let (Some(previous), Some(current)) = (chars.next(), chars.next()) {
            let _split = boundary(previous, current, chars.next());
        }
    }
    Ok(())
}

#[test]
fn language_tags_accept_exactly_the_documented_alphabet() -> Check {
    let mut rng = Rng(0x5EED_A71A_5000_0004);
    let alphabet = b"aZ09+#-_ .\x80/\\:";
    for case in 0..4000 {
        let len = rng.below(36);
        let raw: Vec<u8> = (0..len).map(|_| *rng.pick(alphabet)).collect();
        let tag = String::from_utf8_lossy(&raw).into_owned();
        let valid = (1..=32).contains(&tag.len())
            && tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+#-_".contains(&byte));
        match LanguageTag::new(&tag) {
            Some(parsed) if valid && parsed.as_str() == tag.to_ascii_lowercase() => {}
            None if !valid => {}
            other => {
                return Err(format!("case {case}: LanguageTag::new({tag:?}) = {other:?}").into());
            }
        }
    }
    for path in PATHS {
        let detected = LanguageTag::detect(path);
        if LanguageTag::new(detected.as_str()).as_ref() != Some(&detected) {
            return Err(format!("{path} detected as an invalid tag {detected}").into());
        }
    }
    Ok(())
}
