//! What each mention of a name does, in a language described by a row of
//! `generic::table` or guessed from its text.
//!
//! The rules follow from what the row says: which characters a name may
//! hold, whether case matters, how it imports, how it declares, and whether
//! a call needs parentheses.
use super::{
    ref_lines::{LineEnv, RefScanSpec, TargetProfile, matches_member_filter, pick},
    ref_scope::prev_ident,
};
use crate::index::extract::{
    declared::norm_segment,
    generic::{self, Spec, spelling, trait_of},
};
use se_types::code::ReferenceKind as K;

/// Between a receiver and its member, longest first.
const MEMBERS: &[&str] = &["::", "->", "?.", "&.", ".", "\\", "#"];
/// Words that call what follows them, whatever else the language does.
const CALLING: &str =
    "call perform gosub bl blx blr jal jalr jmp b callq invoke do run exec source begin_macro";
/// Words after a bare name that belong to the statement, not to the call.
const FOLLOWING: &str =
    "if unless while until and or then do else end in is as of when for with from not mod rem div";

pub(super) fn line_use(
    spec: &'static Spec,
    raw: &str,
    code: &str,
    name: &str,
    env: &LineEnv<'_>,
    scan: &RefScanSpec<'_>,
) -> Option<K> {
    let exact = env.case_exact && !spec.is(trait_of::FOLDS_CASE);
    let mut best = None;
    let mut imports = None;
    for (start, end) in mentions(spec, code, name, exact) {
        let (before, after) = (code[..start].trim_end(), code[end..].trim_start());
        if !matches_member_filter(env, before, start) {
            continue;
        }
        let expected = scan.expected_qualifiers;
        if spec.tag == "vim"
            && !expected.is_empty()
            && !spelling::same_scope(&code[..start], expected.iter())
        {
            continue;
        }
        let imports = *imports.get_or_insert_with(|| generic::imports::is_import(spec, raw, code));
        if imports {
            best = pick(best, K::Import);
            continue;
        }
        if generic::declares(spec, raw, code, start) {
            continue;
        }
        let mention = Mention {
            spec,
            before,
            after,
            glued: before.len() == start,
            spaced: after.len() < code.len() - end,
        };
        if let Some(kind) = mention.kind(env, scan) {
            best = pick(best, kind);
        }
    }
    best
}

/// Each place `code` holds `name` whole, by the language's own idea of what
/// a name may hold: `total` is not in `sub-total` where `-` is a letter.
pub(super) fn mentions(spec: &Spec, code: &str, name: &str, exact: bool) -> Vec<(usize, usize)> {
    let (lower_code, lower_name);
    let (text, needle) = if exact {
        (code, name)
    } else {
        lower_code = code.to_ascii_lowercase();
        lower_name = name.to_ascii_lowercase();
        (lower_code.as_str(), lower_name.as_str())
    };
    if needle.is_empty() {
        return Vec::new();
    }
    let part = |c: char| spec.name_char(c);
    let mut found = Vec::new();
    for (start, _) in text.match_indices(needle) {
        let end = start + needle.len();
        // A separator the language counts as part of a name still parts a
        // namespace from its member, as in `s:save` or `ns::save`.
        let left = !text[..start]
            .chars()
            .next_back()
            .is_some_and(|c| part(c) && !matches!(c, ':' | '#' | '/' | '\\'));
        let mut rest = text[end..].chars();
        let right = match rest.next() {
            Some(c @ (':' | '.' | '/' | '?' | '!')) if part(c) => {
                !rest.next().is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !matches!(c, '?' | '!')
            }
            Some(c) => !part(c),
            None => true,
        };
        if left && right {
            found.push((start, end));
        }
    }
    found
}

struct Mention<'a> {
    spec: &'static Spec,
    before: &'a str,
    after: &'a str,
    /// Nothing stands between the name and the text before it.
    glued: bool,
    /// A blank follows the name.
    spaced: bool,
}

/// Whether a receiver is the enclosing type itself.
fn own(receiver: &str) -> bool {
    let words = ["self", "static", "parent", "super", "this", "__MODULE__"];
    words.contains(&receiver.trim_start_matches('$'))
}

impl Mention<'_> {
    fn kind(&self, env: &LineEnv<'_>, scan: &RefScanSpec<'_>) -> Option<K> {
        let callable = matches!(scan.profile, TargetProfile::Callable(_));
        if self.glued && self.before.ends_with('$') && callable {
            return None;
        }
        // `@total` is a variable of the instance or an attribute.
        let variable = matches!(
            self.spec.tag,
            "ruby" | "crystal" | "elixir" | "coffeescript"
        );
        if self.glued && self.before.ends_with('@') && callable && variable {
            return None;
        }
        let receiver = self.receiver();
        // A method called on something of unknown type may be another's.
        let method = scan.profile == TargetProfile::Callable(false) || self.spec.tag == "lua";
        if let Some(receiver) = receiver
            && (self.foreign(receiver, env, scan)
                || method && !env.name_only && !own(receiver) && !self.expects(receiver, scan))
        {
            return None;
        }
        if self.called(receiver.is_some()) {
            return Some(K::Call);
        }
        match scan.profile {
            TargetProfile::Callable(_) => {
                let compared = ["==", "=~", "=>"]
                    .iter()
                    .any(|sign| self.after.starts_with(sign));
                let assigned = self.after.starts_with(['=', ':']) && !compared;
                let read = !env.name_only || receiver.is_some_and(|word| self.expects(word, scan));
                (!assigned && read).then_some(K::ValueUse)
            }
            TargetProfile::Type => Some(K::TypeUse),
            TargetProfile::Value | TargetProfile::File | TargetProfile::Member(_) => {
                Some(K::ValueUse)
            }
        }
    }

    /// The word a member is taken from; empty when an expression gives it.
    fn receiver(&self) -> Option<&str> {
        if !self.glued {
            return None;
        }
        let method = matches!(
            self.spec.tag,
            "lua" | "moonscript" | "erlang" | "terra" | "squirrel"
        );
        let member = MEMBERS
            .iter()
            .find_map(|sign| self.before.strip_suffix(sign))
            .or_else(|| self.before.strip_suffix(':').filter(|_| method))?;
        (!member.ends_with('.')).then(|| prev_ident(member.trim_end()))
    }

    /// Whether the receiver names another module or type than the one that
    /// holds the target. A file that imports the target may rename it.
    fn foreign(&self, receiver: &str, env: &LineEnv<'_>, scan: &RefScanSpec<'_>) -> bool {
        let named = self.before.ends_with("::")
            || receiver.starts_with(|c: char| c.is_uppercase())
            || self.spec.tag == "erlang";
        let expected = &scan.expected_qualifiers;
        named
            && !(receiver.is_empty() || own(receiver))
            && !expected.is_empty()
            && !expected.contains(&norm_segment(receiver))
            && (env.name_only || self.before.ends_with("::"))
    }

    fn expects(&self, receiver: &str, scan: &RefScanSpec<'_>) -> bool {
        scan.expected_qualifiers.contains(&norm_segment(receiver))
    }

    fn called(&self, member: bool) -> bool {
        let after = self.after;
        let generic = after.starts_with('<') && after.contains(">(");
        let ending = after.strip_prefix(['!', '?']).unwrap_or(after);
        if after.starts_with('(') || generic || ending.starts_with('(') && !self.spaced {
            // In a Lisp `name (other)` passes `name` along.
            return !self.spec.is(trait_of::BARE_CALLS) || !self.spaced || self.commands(member);
        }
        // `[painter draw:x]` and `[painter draw]`.
        if self.spec.is(trait_of::SELECTOR_METHODS) {
            let sent = self.before.ends_with([']', ')']) || !self.glued && !self.before.is_empty();
            return after.starts_with([':', ']'])
                && sent
                && !self.before.ends_with(['@', ',', '=']);
        }
        // A recipe runs the ones listed after its colon.
        if self.spec.tag == "just" && self.before.contains(':') {
            return true;
        }
        // `call :label`.
        let before = self.before.strip_suffix(':').unwrap_or(self.before);
        let word = prev_ident(before.trim_end()).to_ascii_lowercase();
        generic::listed(CALLING, &word)
            || self.spec.is(trait_of::BARE_CALLS) && self.commands(member)
    }

    /// Whether the name stands where a language without call parentheses
    /// runs a command, or is followed by what reads as its first argument.
    fn commands(&self, member: bool) -> bool {
        let lisp = self.spec.shape == generic::Shape::Parens;
        if lisp {
            // `(M.open x)` and `(shop::pay x)` call by a longer name.
            let part = |c: char| self.spec.name_char(c) || ".:/".contains(c);
            return self.glued && self.before.trim_end_matches(part).ends_with('(');
        }
        let word = prev_ident(self.before);
        let opens = self.before.is_empty()
            // A quote or a bracket opens interpolated code too.
            || self.before.ends_with(['(', '|', ';', '{', '&', '$', '"', '`'])
            || ["<-", "->", "=>", "<|"].iter().any(|sign| self.before.ends_with(sign))
            || generic::listed("do then else and or not if unless while until return in begin try when print say puts echo", word);
        let ends = |sign: &str| self.after.starts_with(sign);
        // An unlisted language may write `measure-disk` as one name.
        if self.spec.is(trait_of::LEARNED) && !self.spaced && ends("-") {
            return false;
        }
        if ["=", ":", ",", "."].iter().any(|sign| ends(sign)) && !ends("==") {
            return member && ends(".") && !ends("..");
        }
        if opens || member {
            return true;
        }
        let first = self.after.chars().next().unwrap_or(' ');
        let argument = first.is_alphanumeric() || "_\"'[$@:\\{(".contains(first);
        self.spaced
            && argument
            && !generic::listed(FOLLOWING, generic::first_word(self.after))
            && (self.before.ends_with(['=', ',', '[', ':']) || !word.is_empty() && self.applies())
    }

    /// In languages of the ML kind `f x (g y)` applies wherever it stands.
    fn applies(&self) -> bool {
        self.spec.is(trait_of::SUM_TYPES | trait_of::EQUATIONS)
    }
}
