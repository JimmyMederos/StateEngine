//! Lexical scope tracking for `ref_lines`: multiline parameter lists, Rust
//! `impl`/`trait` `Self` scopes, and multiline dot-member receivers.
use crate::index::extract::{Grammar, declared::norm_segment, js_ts};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ParamScope {
    Block,
    UntilLine(u32),
}

pub(super) type ParamSiteMap = HashMap<usize, (ParamScope, i32)>;

pub(super) struct FileContext {
    pub dynamic_sites: HashMap<String, HashSet<usize>>,
    pub param_sites: ParamSiteMap,
    pub py_param_ranges: Vec<(usize, usize)>,
}

pub(super) fn build_file_context(
    grammar: Grammar,
    raw: &str,
    masked: &str,
    is_file: bool,
    need_dynamic: bool,
) -> FileContext {
    let mut dynamic_sites: HashMap<String, HashSet<usize>> = HashMap::new();
    if need_dynamic && matches!(grammar, Grammar::JavaScript | Grammar::TypeScript) {
        for call in js_ts::js_dynamic_calls(raw, masked) {
            if let Some(offset) = call.default_offset {
                dynamic_sites
                    .entry(call.spelling.to_owned())
                    .or_default()
                    .insert(offset);
            }
        }
    }
    let (param_sites, py_param_ranges) = if is_file {
        (HashMap::new(), Vec::new())
    } else {
        collect_param_sites(grammar, masked)
    };
    FileContext {
        dynamic_sites,
        param_sites,
        py_param_ranges,
    }
}

pub(super) fn single_arrow_param(
    code: &str,
    start: usize,
    before: &str,
    after: &str,
    grammar: Grammar,
    line: u32,
) -> Option<(ParamScope, i32)> {
    let is_js = matches!(grammar, Grammar::JavaScript | Grammar::TypeScript);
    if is_js && after.starts_with("=>") && !before.ends_with(['.', ':']) {
        let scope = if code[start..].contains('{') {
            ParamScope::Block
        } else {
            ParamScope::UntilLine(line)
        };
        return Some((scope, 0));
    }
    None
}

fn collect_param_sites(grammar: Grammar, masked: &str) -> (ParamSiteMap, Vec<(usize, usize)>) {
    let mut sites = HashMap::new();
    let mut py_ranges = Vec::new();
    let mut opens = Vec::new();
    for (pos, b) in masked.bytes().enumerate() {
        match b {
            b'(' => opens.push(pos),
            b')' => {
                let Some(open) = opens.pop() else {
                    continue;
                };
                let Some(scope) = classify_param_parens(masked, open, pos, grammar) else {
                    continue;
                };
                let header_indent = line_indent_at(masked, open);
                if grammar == Grammar::Python {
                    py_ranges.push((open, pos));
                }
                record_param_idents(masked, open + 1, pos, scope, header_indent, &mut sites);
            }
            _ => {}
        }
    }
    (sites, py_ranges)
}

fn is_decl_fn_keyword(grammar: Grammar, word: &str) -> bool {
    match grammar {
        Grammar::Rust => word == "fn",
        Grammar::Python => word == "def",
        Grammar::Go => word == "func",
        Grammar::JavaScript | Grammar::TypeScript => word == "function",
        _ => false,
    }
}

fn classify_param_parens(
    masked: &str,
    open: usize,
    close: usize,
    grammar: Grammar,
) -> Option<ParamScope> {
    let header = masked[..open].trim_end();
    let head_word = prev_ident(header);
    let before_head = header[..header.len() - head_word.len()].trim_end();
    let fn_kw = prev_ident(before_head);
    if is_decl_fn_keyword(grammar, head_word) || is_decl_fn_keyword(grammar, fn_kw) {
        return Some(ParamScope::Block);
    }
    if !matches!(grammar, Grammar::JavaScript | Grammar::TypeScript) {
        return None;
    }
    let tail = &masked[close + 1..];
    let arrow_rel = find_arrow_after_params(tail)?;
    let after_arrow_start = close + 1 + arrow_rel + 2;
    let after_arrow = &masked[after_arrow_start..];
    let ws = after_arrow.len() - after_arrow.trim_start().len();
    let body_start = after_arrow_start + ws;
    if masked[body_start..].starts_with('{') {
        Some(ParamScope::Block)
    } else {
        Some(ParamScope::UntilLine(line_number_at(masked, body_start)))
    }
}

fn find_arrow_after_params(tail: &str) -> Option<usize> {
    let trimmed = tail.trim_start();
    let offset = tail.len() - trimmed.len();
    if trimmed.starts_with("=>") {
        return Some(offset);
    }
    if !trimmed.starts_with(':') {
        return None;
    }
    let bytes = tail.as_bytes();
    let mut i = offset + 1;
    let (mut parens, mut angles, mut brackets) = (0i32, 0i32, 0i32);
    while i < bytes.len() {
        match bytes[i] {
            b'(' => parens += 1,
            b')' => parens = (parens - 1).max(0),
            b'<' => angles += 1,
            b'>' => angles = (angles - 1).max(0),
            b'[' => brackets += 1,
            b']' => brackets = (brackets - 1).max(0),
            b'=' if parens == 0
                && angles == 0
                && brackets == 0
                && bytes.get(i + 1) == Some(&b'>') =>
            {
                return Some(i);
            }
            b';' | b'{' | b'\n' if parens == 0 && angles == 0 && brackets == 0 => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

fn record_param_idents(
    masked: &str,
    start: usize,
    end: usize,
    scope: ParamScope,
    header_indent: i32,
    sites: &mut ParamSiteMap,
) {
    let mut seg_start = start;
    let (mut parens, mut brackets, mut braces) = (0i32, 0i32, 0i32);
    for (rel, &b) in masked.as_bytes()[start..end].iter().enumerate() {
        let pos = start + rel;
        match b {
            b'(' => parens += 1,
            b')' => parens = (parens - 1).max(0),
            b'[' => brackets += 1,
            b']' => brackets = (brackets - 1).max(0),
            b'{' => braces += 1,
            b'}' => braces = (braces - 1).max(0),
            b',' if parens == 0 && brackets == 0 && braces == 0 => {
                if let Some(ident_pos) = param_ident_in_segment(masked, seg_start, pos) {
                    sites.insert(ident_pos, (scope, header_indent));
                }
                seg_start = pos + 1;
            }
            _ => {}
        }
    }
    if let Some(ident_pos) = param_ident_in_segment(masked, seg_start, end) {
        sites.insert(ident_pos, (scope, header_indent));
    }
}

fn param_ident_in_segment(masked: &str, seg_start: usize, seg_end: usize) -> Option<usize> {
    let seg = &masked[seg_start..seg_end];
    let mut cur = seg_start + (seg.len() - seg.trim_start().len());
    if masked[cur..seg_end].starts_with("...") {
        cur += 3;
        let rem = &masked[cur..seg_end];
        cur += rem.len() - rem.trim_start().len();
    } else if let Some(after_mut) = masked[cur..seg_end].strip_prefix("mut")
        && after_mut.chars().next().is_some_and(char::is_whitespace)
    {
        cur += 3 + (after_mut.len() - after_mut.trim_start().len());
    }
    let slice = &masked[cur..seg_end];
    let is_id = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let first = slice.chars().next()?;
    if !is_id(first) || first.is_ascii_digit() {
        return None;
    }
    let ident_len = slice
        .char_indices()
        .find(|(_, c)| !is_id(*c))
        .map_or(slice.len(), |(i, _)| i);
    let rest = slice[ident_len..].trim_start();
    let valid_tail = rest.is_empty()
        || (rest.starts_with('=') && !rest.starts_with("==") && !rest.starts_with("=>"))
        || rest.starts_with('?')
        || (rest.starts_with(':') && !rest.starts_with("::"));
    valid_tail.then_some(cur)
}

fn line_indent_at(text: &str, offset: usize) -> i32 {
    let line_start = text[..offset].rfind('\n').map_or(0, |i| i + 1);
    text[line_start..offset]
        .bytes()
        .take_while(u8::is_ascii_whitespace)
        .count() as i32
}

fn line_number_at(text: &str, offset: usize) -> u32 {
    let newlines = text[..offset].bytes().filter(|&b| b == b'\n').count();
    u32::try_from(newlines + 1).unwrap_or(u32::MAX)
}

#[derive(Clone, Default)]
pub(super) struct ImplTracker {
    stack: Vec<(i32, Vec<String>)>,
    pending: Option<String>,
}

impl ImplTracker {
    pub(super) fn advance_line(&mut self, code: &str, line_start_depth: i32) {
        let mut depth = line_start_depth;
        self.advance_slice(code, &mut depth);
        if let Some(buf) = &mut self.pending {
            buf.push(' ');
        }
    }

    pub(super) fn self_matches_at(
        &self,
        code: &str,
        pos: usize,
        line_start_depth: i32,
        expected: &HashSet<String>,
    ) -> bool {
        let mut tmp = self.clone();
        let mut depth = line_start_depth;
        tmp.advance_slice(&code[..pos], &mut depth);
        tmp.stack
            .last()
            .is_some_and(|(_, scopes)| scopes.iter().any(|s| expected.contains(s)))
    }

    fn advance_slice(&mut self, slice: &str, depth: &mut i32) {
        let bytes = slice.as_bytes();
        let mut i = 0usize;
        let mut last_sig: Option<u8> = None;
        let mut last_word: Option<&str> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(buf) = &mut self.pending {
                match b {
                    b'{' => {
                        *depth += 1;
                        let scopes = parse_rust_self_scopes(buf);
                        self.stack.push((*depth, scopes));
                        self.pending = None;
                        last_sig = Some(b'{');
                        last_word = None;
                    }
                    b';' => {
                        self.pending = None;
                        last_sig = Some(b';');
                        last_word = None;
                    }
                    _ => buf.push(b as char),
                }
                i += 1;
                continue;
            }
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &slice[start..i];
                let impl_boundary = matches!(last_sig, None | Some(b'{' | b'}' | b';' | b']'))
                    || last_word == Some("unsafe");
                let trait_boundary = impl_boundary
                    || last_sig == Some(b')')
                    || matches!(last_word, Some("pub" | "auto"));
                if (word == "impl" && impl_boundary) || (word == "trait" && trait_boundary) {
                    self.pending = Some(word.to_owned());
                }
                last_word = Some(word);
                last_sig = Some(bytes[i - 1]);
                continue;
            }
            match b {
                b'{' => *depth += 1,
                b'}' => {
                    *depth = (*depth - 1).max(0);
                    self.stack.retain(|(d, _)| *d <= *depth);
                }
                _ => {}
            }
            last_sig = Some(b);
            last_word = None;
            i += 1;
        }
    }
}

fn parse_rust_self_scopes(header: &str) -> Vec<String> {
    let trimmed = header.trim();
    if let Some(rest) = trimmed.strip_prefix("trait") {
        let name = rust_head_type_ident(rest.trim_start());
        return if !name.is_empty() {
            vec![norm_segment(name)]
        } else {
            Vec::new()
        };
    }
    let Some(rest) = trimmed.strip_prefix("impl") else {
        return Vec::new();
    };
    let rest = skip_leading_generics(rest.trim_start()).trim_start();
    let before_where = match find_top_level_kw(rest, "where") {
        Some(at) => &rest[..at],
        None => rest,
    };
    let mut out = Vec::new();
    if let Some(for_at) = find_top_level_kw(before_where, "for") {
        let trait_name = rust_head_type_ident(&before_where[..for_at]);
        let self_name = rust_head_type_ident(&before_where[for_at + 3..]);
        if !trait_name.is_empty() {
            out.push(norm_segment(trait_name));
        }
        if !self_name.is_empty() {
            let norm = norm_segment(self_name);
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    } else {
        let self_name = rust_head_type_ident(before_where);
        if !self_name.is_empty() {
            out.push(norm_segment(self_name));
        }
    }
    out
}

fn skip_leading_generics(text: &str) -> &str {
    if !text.starts_with('<') {
        return text;
    }
    let mut depth = 0i32;
    for (i, b) in text.bytes().enumerate() {
        match b {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return &text[i + 1..];
                }
            }
            _ => {}
        }
    }
    text
}

fn find_top_level_kw(text: &str, keyword: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let kw_bytes = keyword.as_bytes();
    let (mut angles, mut parens, mut brackets) = (0i32, 0i32, 0i32);
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angles += 1,
            b'>' => angles = (angles - 1).max(0),
            b'(' => parens += 1,
            b')' => parens = (parens - 1).max(0),
            b'[' => brackets += 1,
            b']' => brackets = (brackets - 1).max(0),
            _ if angles == 0
                && parens == 0
                && brackets == 0
                && bytes[i..].starts_with(kw_bytes) =>
            {
                let before_ok =
                    i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                let after = bytes.get(i + kw_bytes.len()).copied();
                let after_ok = after.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                if before_ok && after_ok {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn rust_head_type_ident(part: &str) -> &str {
    let head = part
        .split(['<', '(', '['])
        .next()
        .unwrap_or(part)
        .trim_end();
    prev_ident(head)
}

pub(super) fn prev_ident(text: &str) -> &str {
    let id = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let at = text
        .char_indices()
        .rev()
        .find(|(_, c)| !id(*c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    &text[at..]
}

#[derive(Default)]
pub(super) struct LineTail {
    pub dot_receiver: Option<String>,
    pub end_ident: Option<String>,
}

impl LineTail {
    pub(super) fn update(&mut self, code: &str) {
        let trimmed = code.trim_end();
        if trimmed.is_empty() {
            return;
        }
        if let Some(after_dot) = trimmed.strip_suffix('.').filter(|p| !p.ends_with('.')) {
            let prefix = after_dot.trim_end();
            let prefix = prefix.strip_suffix('?').unwrap_or(prefix).trim_end();
            let recv = if prefix.is_empty() {
                self.end_ident.as_deref().unwrap_or("")
            } else {
                prev_ident(prefix)
            };
            self.dot_receiver = Some(recv.to_owned());
            self.end_ident = None;
        } else {
            self.dot_receiver = None;
            let prefix = trimmed.strip_suffix('?').unwrap_or(trimmed).trim_end();
            let ident = prev_ident(prefix);
            self.end_ident = (!ident.is_empty()).then(|| ident.to_owned());
        }
    }
}

pub(super) fn dot_receiver_before<'a>(before: &'a str, tail: &'a LineTail) -> Option<&'a str> {
    if let Some(after_dot) = before.strip_suffix('.').filter(|p| !p.ends_with('.')) {
        let prefix = after_dot.trim_end();
        let prefix = prefix.strip_suffix('?').unwrap_or(prefix).trim_end();
        Some(if prefix.is_empty() {
            tail.end_ident.as_deref().unwrap_or("")
        } else {
            prev_ident(prefix)
        })
    } else if before.is_empty() {
        tail.dot_receiver.as_deref()
    } else {
        None
    }
}
