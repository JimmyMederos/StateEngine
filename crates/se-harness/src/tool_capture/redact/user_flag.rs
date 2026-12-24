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

/// What parts name and password for most programs.
const COLON: &[char] = &[':'];

/// The programs a command named so far, as the one that decides how its flags
/// are read. A later one cannot take that back: it may be a mere argument.
#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
enum Program {
    #[default]
    Unnamed,
    Other,
    /// Only its `login` takes credentials.
    Container,
    /// Joins short switches into one word.
    Curl,
}

/// One simple command, as far as it was read.
#[derive(Clone, Default)]
pub(crate) struct Invocation {
    program: Program,
    /// What parts name and password for the program; empty when it takes neither.
    separators: &'static [char],
    /// The last word was the flag, so the next one is its value.
    awaiting: bool,
}

impl Invocation {
    /// The state after `command`, for arguments that are kept apart from it.
    pub(crate) fn after(command: &str) -> Self {
        let mut run = Self::default();
        scan(command, Origin::From(0), &mut run, 0, &mut Vec::new());
        run
    }

    /// Read one whole word without its quotes. The word is a credential from
    /// the returned byte on.
    pub(crate) fn read(&mut self, word: &str) -> Option<usize> {
        // Without a program the flag may belong to one that takes a password.
        let separators = match self.program {
            Program::Unnamed => COLON,
            Program::Other | Program::Container | Program::Curl => self.separators,
        };
        if std::mem::take(&mut self.awaiting) && word.contains(separators) {
            return Some(0);
        }
        // Words of a list written out, as in `["curl", "-u", ...]`.
        let key = word.ends_with(':');
        let word = word.trim_matches(['[', ']', '{', '}', ',', ':']);
        if let Some(at) = self.flag_end(word) {
            let value = word.get(at..).unwrap_or_default();
            self.awaiting = value.is_empty();
            return value.contains(separators).then_some(at);
        }
        if !key && !word.starts_with('-') && !is_assignment(word) {
            self.name(word);
        }
        None
    }

    /// Where the value starts when `word` is the flag, alone or with its value.
    fn flag_end(&self, word: &str) -> Option<usize> {
        for flag in ["--user", "--proxy-user"] {
            match word.strip_prefix(flag) {
                Some("") => return Some(flag.len()),
                Some(rest) if rest.starts_with('=') => return Some(flag.len() + 1),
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
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if let Some(next) = continued_line(bytes, at) {
            at = next;
            continue;
        }
        match byte {
            b'\n' => *run = Invocation::default(),
            b'|' | b'&' | b';' | b'(' | b')' => {
                run.awaiting = false;
                // Between two words as in `?a=1&b=2` it may belong to one argument.
                let apart = |at: Option<usize>| {
                    at.and_then(|at| bytes.get(at))
                        .is_none_or(u8::is_ascii_whitespace)
                };
                if apart(at.checked_sub(1)) || apart(at.checked_add(1)) {
                    *run = Invocation::default();
                }
            }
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
                        for part in &lexer.parts {
                            part.scan(text, origin, run, depth + 1, found);
                        }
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
    inner: Range<usize>,
    /// A backslash inside escapes the next character.
    escapes: bool,
}

impl Part {
    fn scan(
        &self,
        text: &str,
        origin: Origin<'_>,
        run: &Invocation,
        depth: usize,
        found: &mut Vec<Range<usize>>,
    ) {
        let inner = text.get(self.inner.clone()).unwrap_or_default();
        let origin = origin.from(self.inner.start);
        let mut run = Invocation {
            awaiting: false,
            ..run.clone()
        };
        if !self.escapes || !inner.contains('\\') {
            return scan(inner, origin, &mut run, depth, found);
        }
        let (mut plain, mut map) = (String::with_capacity(inner.len()), Vec::new());
        let mut chars = inner.char_indices().peekable();
        while let Some((at, mut char)) = chars.next() {
            if char == '\\'
                && let Some(escaped) =
                    chars.next_if(|(_, next)| matches!(next, '"' | '\\' | '$' | '`'))
            {
                // It stands where its backslash does.
                (_, char) = escaped;
            }
            plain.push(char);
            map.extend((0..char.len_utf8()).map(|byte| origin.of(at + byte)));
        }
        map.push(origin.of(inner.len()));
        scan(&plain, Origin::Each(&map), &mut run, depth, found);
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
                b'\'' => (at + 1, find(bytes, at + 1, |next| next == b'\'')),
                b'"' | b'`' => (at + 1, unescaped(bytes, at + 1, byte)),
                b'$' if bytes.get(at + 1) == Some(&b'(') && !self.unclosed => {
                    let close = closing_paren(bytes, at + 2);
                    self.unclosed = close.is_none();
                    (at + 2, close)
                }
                _ => (at, None),
            };
            let Some(close) = close else {
                at += 1;
                continue;
            };
            self.parts.push(Part {
                inner: from..close,
                escapes: matches!(byte, b'"' | b'`'),
            });
            at = close + 1;
        }
        bytes.len()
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

fn closing_paren(bytes: &[u8], from: usize) -> Option<usize> {
    let mut open = 1usize;
    for (at, byte) in bytes.iter().enumerate().skip(from) {
        match byte {
            b'(' => open += 1,
            b')' if open == 1 => return Some(at),
            b')' => open -= 1,
            _ => {}
        }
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
            "sudo -u alice ls",
            "curl -u alice https://h:80/",
            "curl https://h/a -U alice",
            "curl x; python -u a:b",
            "curl x\npython -u a:b",
            "curl x && docker run -u 1:1 i",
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
        for piece in ["$(", "\"'`", "\\\"", "(\"-u ", "'\u{e9}\\", "-u \u{1f600}:"] {
            let text = piece.repeat(20_000);
            assert!(shown(&text).len() <= text.len() * 8);
        }
    }
}
