//! Which words of a command line are credentials given to `-u` or `--user`.
//! Most programs mean something else by that flag: unbuffered, upstream,
//! unique, or a plain user name. It counts only for a program that reads
//! `name:password` there, and only when the value has that form.
use super::MARK;
use std::{borrow::Cow, ops::Range};

/// Command strings inside command strings that are still read.
const MAX_NESTING: usize = 8;
/// Short curl switches without a value, which may stand before `u` in one word.
const CURL_SWITCHES: &str = "#012346BGIJLMNORSVZafgijklnpqsv";

const LONG_FLAGS: [&str; 2] = ["--user", "--proxy-user"];

/// What stands around a word of a written list or object, as in
/// `["curl", "-u", ...]` and `{"-u": ...}`.
const AROUND: [char; 6] = ['[', ']', '{', '}', ',', ':'];

/// What parts name and password for most programs.
const COLON: &[char] = &[':'];

/// The programs a command named so far, as the one that decides how its flags
/// are read. A later one cannot take that back: it may be a mere argument.
#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
enum Program {
    #[default]
    Other,
    /// Only its `login` takes credentials.
    Container,
    /// Joins short switches into one word.
    Curl,
}

/// Who named the program whose flags are read.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum ProgramState {
    /// Nobody, so a flag may belong to one that takes a password.
    #[default]
    Unnamed,
    /// The command around this quoted text.
    Outer,
    /// The text at hand.
    Named,
}

/// One simple command, as far as it was read.
#[derive(Clone, Default)]
pub(crate) struct Invocation {
    program: Program,
    /// What parts name and password for the program; empty when it takes neither.
    separators: &'static [char],
    state: ProgramState,
    /// The last word was the flag, so the next one is its value.
    awaiting: bool,
}

/// Whether `name` is the flag alone, as a field that holds its value is named.
pub(super) fn is_flag(name: &str) -> bool {
    matches!(name, "-u" | "-U")
        || LONG_FLAGS
            .iter()
            .any(|flag| name.eq_ignore_ascii_case(flag))
}

impl Invocation {
    /// The state after `command`, for arguments that are kept apart from it.
    pub(crate) fn after(command: &str) -> Self {
        let mut run = Self::default();
        scan(command, Origin::From(0), &mut run, 0, &mut Vec::new());
        run
    }

    /// The state in which the text of one quoted word starts. It may go on with
    /// the arguments, as in `docker run "--user=0:0"`, or be a command of its
    /// own, as in `sh -c '$CURL -u a:b'`.
    pub(crate) fn quoted(&self) -> Self {
        let state = match self.state {
            ProgramState::Unnamed => ProgramState::Unnamed,
            ProgramState::Outer | ProgramState::Named => ProgramState::Outer,
        };
        Self {
            state,
            awaiting: false,
            ..*self
        }
    }

    /// Read one whole word without its quotes. The word is a credential from
    /// the returned byte on.
    pub(crate) fn read(&mut self, word: &str) -> Option<usize> {
        // Without a program the flag may belong to one that takes a password.
        let separators = match self.separators {
            [] if self.state == ProgramState::Unnamed => COLON,
            known => known,
        };
        if std::mem::take(&mut self.awaiting) && word.contains(separators) {
            return Some(0);
        }
        let opened = word.trim_start_matches(AROUND);
        let bare = opened.trim_end_matches(AROUND);
        if let Some(at) = self.flag_end(bare) {
            self.awaiting = at == bare.len();
            // What closes the word may be the end of a value: `NAME:` is a
            // name with an empty password.
            let value = opened.get(at..).unwrap_or_default();
            let secret = !self.awaiting && value.contains(separators);
            return secret.then_some(word.len() - opened.len() + at);
        }
        if bare.starts_with('$') {
            // `$CURL` and `$(which curl)` may be any program, so quoted text
            // that starts with one is no longer read as the outer command.
            if self.state == ProgramState::Outer {
                self.state = ProgramState::Unnamed;
            }
        } else if !word.ends_with(':') && !bare.starts_with('-') && !is_assignment(bare) {
            self.name(bare);
        }
        None
    }

    /// Where the value starts when `word` is the flag, alone or with its value.
    fn flag_end(&self, word: &str) -> Option<usize> {
        for flag in LONG_FLAGS {
            let parts = word.split_at_checked(flag.len());
            match parts.filter(|(name, _)| name.eq_ignore_ascii_case(flag)) {
                Some((_, "")) => return Some(flag.len()),
                Some((_, rest)) if rest.starts_with('=') => return Some(flag.len() + 1),
                Some(_) | None => {}
            }
        }
        let letters = word.strip_prefix('-')?;
        let at = letters.find(['u', 'U'])?;
        let before = letters.get(..at)?;
        let alone = at + 1 == letters.len();
        let joined = self.program == Program::Curl && before.chars().all(is_curl_switch);
        let ours = before.is_empty() || joined;
        // `-user: x` can be a removed line of a patch, so a value inside the
        // word counts only for a program known to take one.
        (ours && (alone || !self.separators.is_empty())).then_some(at + 2)
    }

    /// A program named anywhere before the flag counts, which covers `sudo`,
    /// `env`, `xargs`, `ssh HOST` and every other way to start it.
    fn name(&mut self, word: &str) {
        let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
        let base = base.to_ascii_lowercase();
        let (program, separators) = match base.strip_suffix(".exe").unwrap_or(&base) {
            "curl" => (Program::Curl, COLON),
            "docker" | "podman" | "nerdctl" => (Program::Container, self.separators),
            "login" if self.program == Program::Container => (Program::Container, COLON),
            "lftp" => (Program::Other, [':', ','].as_slice()),
            "smbclient" | "rpcclient" => (Program::Other, [':', '%'].as_slice()),
            "wget" | "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "mariadb-dump"
            | "mariadb-admin" | "psql" | "ftp" | "sftp" | "ncftp" | "ncftpget" | "ncftpput"
            | "aria2c" | "htpasswd" | "http" | "https" | "httpie" | "xh" | "xhs" | "hurl"
            | "mongo" | "mongosh" | "mongodump" | "mongorestore" | "svn" | "gh" => {
                (Program::Other, COLON)
            }
            _ => (Program::Other, self.separators),
        };
        self.program = self.program.max(program);
        self.separators = separators;
        self.state = ProgramState::Named;
    }
}

fn is_curl_switch(letter: char) -> bool {
    CURL_SWITCHES.contains(letter)
}

/// `NAME=value` before a program sets its environment.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// `text` with those credentials replaced, read as the next words of `run`.
pub(super) fn scrub<'a>(text: &'a str, run: &Invocation) -> Cow<'a, str> {
    let mut found = Vec::new();
    scan(text, Origin::From(0), &mut run.clone(), 0, &mut found);
    if found.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut shown = 0;
    for secret in found {
        out.push_str(text.get(shown..secret.start).unwrap_or_default());
        out.push_str(MARK);
        shown = secret.end;
    }
    out.push_str(text.get(shown..).unwrap_or_default());
    Cow::Owned(out)
}

/// Where the bytes of a nested command string stand in the whole text.
#[derive(Clone, Copy)]
enum Origin<'a> {
    From(usize),
    /// One entry per byte and one for the end, for text that lost its escapes.
    Each(&'a [usize]),
}

impl Origin<'_> {
    fn of(self, at: usize) -> usize {
        match self {
            Self::From(base) => base + at,
            Self::Each(map) => map.get(at).or(map.last()).copied().unwrap_or_default(),
        }
    }

    fn from(self, at: usize) -> Self {
        match self {
            Self::From(base) => Self::From(base + at),
            Self::Each(map) => Self::Each(map.get(at..).unwrap_or_default()),
        }
    }
}

/// Collect the credentials in `text`, read as shell words. All that ends a
/// word is ASCII, so every range lies on character boundaries.
fn scan(
    text: &str,
    origin: Origin<'_>,
    run: &mut Invocation,
    depth: usize,
    found: &mut Vec<Range<usize>>,
) {
    let bytes = text.as_bytes();
    let mut lexer = Lexer::default();
    // The commands that an open parenthesis interrupts.
    let mut outer = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if let Some(next) = continued_line(bytes, at) {
            at = next;
            continue;
        }
        match byte {
            b'\n' => *run = Invocation::default(),
            b'|' | b'&' | b';' if !separates(bytes, at) => run.awaiting = false,
            b'|' | b'&' | b';' => *run = Invocation::default(),
            b'(' => {
                run.awaiting = false;
                outer.push(std::mem::take(run));
            }
            b')' => *run = outer.pop().unwrap_or_default(),
            b'<' | b'>' => {}
            _ if byte.is_ascii_whitespace() => {}
            b'#' => {
                // Quotes in a comment open nothing on the next line.
                let end = find(bytes, at, |byte| byte == b'\n').unwrap_or(bytes.len());
                let comment = text.get(at + 1..end).unwrap_or_default();
                if depth < MAX_NESTING {
                    let mut own = Invocation::default();
                    scan(comment, origin.from(at + 1), &mut own, depth + 1, found);
                }
                at = end;
                continue;
            }
            _ => {
                let end = lexer.word_end(bytes, at).max(at + 1);
                let raw = text.get(at..end).unwrap_or_default();
                let bare = raw.replace(['"', '\''], "");
                match run.read(&bare) {
                    Some(value) => {
                        // A flag quoted together with its value goes with it.
                        let flag = bare.get(..value).unwrap_or_default();
                        let value = if raw.starts_with(flag) { value } else { 0 };
                        found.push(origin.of(at + value)..origin.of(end));
                    }
                    None if depth < MAX_NESTING => {
                        lexer.scan_parts(text, at..end, origin, run, depth + 1, found);
                    }
                    None => {}
                }
                at = end;
                continue;
            }
        }
        at += 1;
    }
}

/// Whether the `|`, `&` or `;` at `at` ends a command. `2>&1`, `&>` and `>|`
/// redirect, and a lone `&` as in `?a=1&b=2` may belong to one argument.
fn separates(bytes: &[u8], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|at| bytes.get(at));
    let after = bytes.get(at + 1);
    let apart = |byte: Option<&u8>| byte.is_none_or(u8::is_ascii_whitespace);
    match bytes.get(at) {
        Some(b'|') => before != Some(&b'>'),
        Some(b'&') if before == Some(&b'&') || after == Some(&b'&') => true,
        Some(b'&') if matches!(before, Some(b'<' | b'>')) || after == Some(&b'>') => false,
        Some(b'&') => apart(before) || apart(after),
        _ => true,
    }
}

fn find(bytes: &[u8], from: usize, wanted: impl Fn(u8) -> bool) -> Option<usize> {
    let rest = bytes.get(from..)?;
    rest.iter()
        .position(|byte| wanted(*byte))
        .map(|at| from + at)
}

/// The start of the next line when the one at `at` goes on there, as `\`, `^`
/// and a backtick say in the common shells.
fn continued_line(bytes: &[u8], at: usize) -> Option<usize> {
    if !matches!(bytes.get(at), Some(b'\\' | b'^' | b'`')) {
        return None;
    }
    match (bytes.get(at + 1), bytes.get(at + 2)) {
        (Some(b'\n'), _) => Some(at + 2),
        (Some(b'\r'), Some(b'\n')) => Some(at + 3),
        _ => None,
    }
}

/// A quoted or substituted part of a word, which may hold a command itself.
struct Part {
    /// With what opens and closes it.
    whole: Range<usize>,
    inner: Range<usize>,
    close: u8,
}

/// What a backslash escapes in double quotes, and outside of any.
const IN_QUOTES: &[char] = &['"', '\\', '$', '`'];
const OUTSIDE: &[char] = &['\'', '"', '\\', '$', '`'];

/// Text that lost its quotes and escapes, each byte with its place before.
struct Plain<'a> {
    origin: Origin<'a>,
    text: String,
    map: Vec<usize>,
}

impl<'a> Plain<'a> {
    fn new(origin: Origin<'a>) -> Self {
        Self {
            origin,
            text: String::new(),
            map: Vec::new(),
        }
    }

    fn copy(&mut self, text: &str, piece: Range<usize>, escaped: &[char]) {
        let start = piece.start;
        let mut chars = text
            .get(piece)
            .unwrap_or_default()
            .char_indices()
            .peekable();
        while let Some((at, mut char)) = chars.next() {
            if char == '\\'
                && let Some(next) = chars.next_if(|(_, next)| escaped.contains(next))
            {
                // It stands where its backslash does.
                (_, char) = next;
            }
            self.text.push(char);
            let origin = self.origin;
            let places = (0..char.len_utf8()).map(|byte| origin.of(start + at + byte));
            self.map.extend(places);
        }
    }

    fn scan(
        mut self,
        end: usize,
        run: &mut Invocation,
        depth: usize,
        found: &mut Vec<Range<usize>>,
    ) {
        self.map.push(self.origin.of(end));
        scan(&self.text, Origin::Each(&self.map), run, depth, found);
    }
}

#[derive(Default)]
struct Lexer {
    parts: Vec<Part>,
    /// A `$(` without its end was met; no later one is searched for again.
    unclosed: bool,
}

impl Lexer {
    /// Where the word at `start` ends. A quote that never closes is an
    /// ordinary character, so it cannot take the rest of the text with it.
    fn word_end(&mut self, bytes: &[u8], start: usize) -> usize {
        self.parts.clear();
        let mut at = start;
        while let Some(&byte) = bytes.get(at) {
            if byte.is_ascii_whitespace()
                || b"|&;()<>".contains(&byte)
                || continued_line(bytes, at).is_some()
                || at > start && between_quotes(bytes, at)
            {
                return at;
            }
            let (from, close) = match byte {
                b'\\' => {
                    at += 2;
                    continue;
                }
                b'\'' | b'"' | b'`' => (at + 1, byte),
                b'$' if bytes.get(at + 1) == Some(&b'(') => (at + 2, b')'),
                _ => {
                    at += 1;
                    continue;
                }
            };
            let Some(end) = self.part_end(bytes, from, close) else {
                at += 1;
                continue;
            };
            self.parts.push(Part {
                whole: at..end + 1,
                inner: from..end,
                close,
            });
            at = end + 1;
        }
        bytes.len()
    }

    fn part_end(&mut self, bytes: &[u8], from: usize, close: u8) -> Option<usize> {
        let next = match close {
            b'\'' => return find(bytes, from, |byte| byte == close),
            b')' => None,
            _ => Some(unescaped(bytes, from, close)?),
        };
        if self.unclosed {
            return next;
        }
        let nested = closing(bytes, from, close);
        self.unclosed = nested.is_none();
        nested.or(next)
    }

    /// Read the parts of `word` as commands of their own; only a quoted one may
    /// go on with the arguments of `run`. Quotes that touch make one text, as in
    /// `'curl -u '\''name:password'\'`.
    fn scan_parts(
        &self,
        text: &str,
        word: Range<usize>,
        origin: Origin<'_>,
        run: &Invocation,
        depth: usize,
        found: &mut Vec<Range<usize>>,
    ) {
        let is_quote = |part: &Part| matches!(part.close, b'\'' | b'"');
        if !self.parts.iter().any(is_quote) {
            for part in &self.parts {
                let mut plain = Plain::new(origin);
                let escaped = if part.close == b'`' { IN_QUOTES } else { &[] };
                plain.copy(text, part.inner.clone(), escaped);
                plain.scan(part.inner.end, &mut Invocation::default(), depth, found);
            }
            return;
        }
        let mut plain = Plain::new(origin);
        let (mut at, mut end) = (word.start, word.end);
        for part in &self.parts {
            plain.copy(text, at..part.whole.start, OUTSIDE);
            match part.close {
                b'\'' => plain.copy(text, part.inner.clone(), &[]),
                b'"' => plain.copy(text, part.inner.clone(), IN_QUOTES),
                _ => plain.copy(text, part.whole.clone(), &[]),
            }
            at = part.whole.end;
            if at == word.end && is_quote(part) {
                end = part.inner.end;
            }
        }
        plain.copy(text, at..word.end, OUTSIDE);
        plain.scan(end, &mut run.quoted(), depth, found);
    }
}

/// The comma of a written list such as `"-u","name:password"`.
fn between_quotes(bytes: &[u8], at: usize) -> bool {
    let quote = |at: Option<usize>| at.and_then(|at| bytes.get(at)) == Some(&b'"');
    bytes.get(at) == Some(&b',') && quote(at.checked_sub(1)) && quote(at.checked_add(1))
}

fn unescaped(bytes: &[u8], from: usize, quote: u8) -> Option<usize> {
    let mut at = from;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\\' => at += 2,
            _ if byte == quote => return Some(at),
            _ => at += 1,
        }
    }
    None
}

/// Where the part that `close` ends stops when it is open at `from`. A `$(`
/// may stand in double quotes and hold its own, as in `"$(curl -u "a:b")"`.
fn closing(bytes: &[u8], from: usize, close: u8) -> Option<usize> {
    let mut open = vec![close];
    let mut at = from;
    while let (Some(&byte), Some(&close)) = (bytes.get(at), open.last()) {
        match byte {
            b'\\' => at += 1,
            _ if byte == close => {
                open.pop();
                if open.is_empty() {
                    return Some(at);
                }
            }
            b'$' if bytes.get(at + 1) == Some(&b'(') => {
                open.push(b')');
                at += 1;
            }
            b'(' if close == b')' => open.push(b')'),
            b'"' | b'`' if close == b')' => open.push(byte),
            b'\'' if close == b')' => {
                at = find(bytes, at + 1, |next| next == b'\'').unwrap_or(at);
            }
            _ => {}
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Invocation, scrub};

    fn shown(text: &str) -> String {
        scrub(text, &Invocation::default()).into_owned()
    }

    #[test]
    fn the_flag_keeps_its_value_where_no_password_belongs() {
        for text in [
            "python -u report.py",
            "python3 -u tests/a.py::test_b",
            "git push -u origin main:main",
            "sort -u file | uniq -u",
            "tar -u -f a:b.tar",
            "diff -u a:b c",
            "rsync -u host:src dst",
            "docker run -u 1000:1000 image",
            "docker run --user=0:0 image",
            "podman exec --user root:root c sh",
            "docker run \"--user=0:0\" image",
            "docker run --user=\"0:0\" image",
            "docker run --user=\"$(id -u):$(id -g)\" image",
            "[\"docker\", \"run\", \"--user=0:0\", \"image\"]",
            "[\"podman\", \"exec\", \"--user=root:root\", \"c\", \"sh\"]",
            "{\"command\": \"docker run\", \"args\": [\"--user=0:0\", \"image\"]}",
            "sudo -u alice ls",
            "curl -u alice https://h:80/",
            "curl https://h/a -U alice",
            "curl x; python -u a:b",
            "curl x\npython -u a:b",
            "curl x && docker run -u 1:1 i",
            "curl x;python -u a:b",
            "curl x|python -u a:b",
            "curl x||python -u a:b",
            "curl x&&docker run -u 1000:1000 img",
            "(curl x)&&python -u a:b",
            "curl x $(python -u a:b)",
            "curl x \"$(python -u a:b)\"",
            "- user: a\n-user: b\n-url: https://h",
            "don't -u",
        ] {
            assert_eq!(shown(text), text);
        }
    }

    #[test]
    fn credentials_go_in_every_way_a_shell_can_write_them() {
        for (text, kept) in [
            ("curl -u a:PW x", "curl -u § x"),
            ("curl -ua:PW x", "curl -u§ x"),
            ("curl -sSu a:PW x", "curl -sSu § x"),
            ("curl -sua:PW x", "curl -su§ x"),
            ("curl --user=a:PW x", "curl --user=§ x"),
            ("curl --user='a:P W' x", "curl --user=§ x"),
            ("curl '--user' 'a:P W' x", "curl '--user' § x"),
            ("curl \"--user=a:P W\" x", "curl § x"),
            ("curl -U a:PW -u b:PW x", "curl -U § -u § x"),
            ("curl --proxy-user a:PW x", "curl --proxy-user § x"),
            ("curl --User=a:PW x", "curl --User=§ x"),
            ("curl --user=PW: x", "curl --user=§ x"),
            ("curl -uPW: x", "curl -u§ x"),
            ("curl -u PW: x", "curl -u § x"),
            ("[\"curl\", \"-uPW:\", \"x\"]", "[\"curl\", § \"x\"]"),
            ("{\"-u\": \"a:PW\"}", "{\"-u\": §"),
            ("{\"--user\": \"PW:\"}", "{\"--user\": §"),
            ("curl -u a:'P W'PW x", "curl -u § x"),
            ("curl -u a:P\\ W x", "curl -u § x"),
            ("curl -u \"$U:$(pass show PW)\" x", "curl -u § x"),
            ("curl -u $(id):PW x", "curl -u § x"),
            ("curl -u `id`:PW x", "curl -u § x"),
            ("curl -u ${U}:PW x", "curl -u § x"),
            ("curl \\\n  -u a:PW \\\n  x", "curl \\\n  -u § \\\n  x"),
            ("/usr/bin/curl -u a:PW x", "/usr/bin/curl -u § x"),
            ("C:\\w\\curl.exe -u a:PW x", "C:\\w\\curl.exe -u § x"),
            (
                "\"C:\\w w\\CURL.EXE\" -u a:PW",
                "\"C:\\w w\\CURL.EXE\" -u §",
            ),
            (
                "A=1 sudo -u root env B=2 curl -u a:PW",
                "A=1 sudo -u root env B=2 curl -u §",
            ),
            ("ls|curl -u a:PW x;ls", "ls|curl -u § x;ls"),
            (
                "curl https://h/?a=1&b=c -u a:PW",
                "curl https://h/?a=1&b=c -u §",
            ),
            ("curl -u a:PW>out", "curl -u §>out"),
            ("sh -c 'curl -u a:PW x'", "sh -c 'curl -u § x'"),
            ("sh -c \"curl -u \\\"a:P W\\\" x\"", "sh -c \"curl -u § x\""),
            (
                "ssh h \"sh -c 'curl -u a:PW x'\"",
                "ssh h \"sh -c 'curl -u § x'\"",
            ),
            ("echo $(curl -u a:PW x)", "echo $(curl -u § x)"),
            ("echo $(curl -u 'a)b:PW' x)", "echo $(curl -u § x)"),
            ("echo $(curl -u \"a)b:PW\" x)", "echo $(curl -u § x)"),
            ("echo $(curl -u a\\)b:PW x)", "echo $(curl -u § x)"),
            (
                "X=\"$(curl -u \"a:P W\" x | jq \".id\")\"",
                "X=\"$(curl -u § x | jq \".id\")\"",
            ),
            ("curl -u \"a:$(cat \"x y\")PW\" x", "curl -u § x"),
            (
                "bash -c 'curl -u '\\''a:P W'\\'' x'",
                "bash -c 'curl -u '§ x'",
            ),
            ("bash -c 'curl -u '\"a:PW\"", "bash -c 'curl -u '\"§\""),
            ("$CURL -u a:PW x", "$CURL -u § x"),
            ("$(which curl) -u a:PW x", "$(which curl) -u § x"),
            ("bash -c '$CURL -u a:PW x'", "bash -c '$CURL -u § x'"),
            ("echo $($CURL -u a:PW x)", "echo $($CURL -u § x)"),
            (
                "docker exec c sh -c '$CURL -u a:PW x'",
                "docker exec c sh -c '$CURL -u § x'",
            ),
            (
                "ssh h curl \"https://h -u a:PW\"",
                "ssh h curl \"https://h -u §\"",
            ),
            (
                "ssh h docker \"login -u a:PW h\"",
                "ssh h docker \"login -u § h\"",
            ),
            ("curl x 2>&1 -u a:PW", "curl x 2>&1 -u §"),
            ("curl x &>out -u a:PW", "curl x &>out -u §"),
            ("curl x >|out -u a:PW", "curl x >|out -u §"),
            ("curl -K <(cat f) x -u a:PW", "curl -K <(cat f) x -u §"),
            ("# don't\ncurl -u a:PW x", "# don't\ncurl -u § x"),
            ("# curl -u a:PW", "# curl -u §"),
            ("docker login -u a:PW h", "docker login -u § h"),
            ("lftp -u a,PW h", "lftp -u § h"),
            ("smbclient -U a%PW //h/s", "smbclient -U § //h/s"),
            ("mysql -u a:PW", "mysql -u §"),
            ("-u \"a:P W\" keep", "-u § keep"),
            ("{\"args\": [\"-u\", \"a:PW\"]}", "{\"args\": [\"-u\", §"),
            (
                "[\"curl\",\"-u\",\"a:PW\",\"x\"]",
                "[\"curl\",\"-u\"§,\"x\"]",
            ),
        ] {
            assert_eq!(shown(text), kept.replace('§', "[REDACTED]"), "{text}");
        }
    }

    #[test]
    fn a_credential_never_takes_a_following_command_with_it() {
        for text in [
            "# curl -u 'a:b\nrm -rf /\n#'",
            "curl -u a:b\\\"c ; rm -rf / \\\"",
            "curl -u a:b\"c ; rm -rf /",
            "curl -u a:b; rm -rf /",
            "curl -u a:b`c ; rm -rf /",
            "curl -u a:$(b ; rm -rf /",
        ] {
            assert!(shown(text).contains("rm -rf /"), "{text}: {}", shown(text));
        }
    }

    #[test]
    fn hostile_text_is_read_in_bounded_steps() {
        for piece in [
            "$(",
            "\"'`",
            "\\\"",
            "(\"-u ",
            "'\u{e9}\\",
            "-u \u{1f600}:",
            "$('\\\"",
            "\"$(",
            "\"x\"$(",
            "\"$(\"x\")\"",
            "'x'\\''",
        ] {
            let text = piece.repeat(20_000);
            assert!(shown(&text).len() <= text.len() * 8);
        }
    }
}
