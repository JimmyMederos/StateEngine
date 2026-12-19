//! Read the search pattern from one `rg` or `grep` command, or the file of one
//! plain read, without running a shell. The command may follow `cd DIR &&` (or
//! `;`) steps and feed `|` filters, which never change what it searches or
//! reads. Anything that could substitute, redirect or run more commands after
//! it, and any option not known to keep a plain case-sensitive search, is not
//! classified: an unsure reading stays silent.
use std::path::{Component, Path, PathBuf};

/// The pattern of a plain `rg` or `grep` search, or the file of a plain
/// `cat`, `head`, `tail`, `nl` or `sed -n` print, after any leading `cd`.
pub(super) enum Command {
    Search(String),
    Read(PathBuf),
}

struct Word {
    text: String,
    /// Unquoted glob, brace or leading tilde expansion syntax appeared in this word.
    expanded: bool,
}

fn stays_within_cwd(target: &str) -> bool {
    if target.is_empty() || target.starts_with(['-', '~']) || target.contains('\\') {
        return false;
    }
    let path = Path::new(target);
    !path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::CurDir | Component::Normal(_)))
}

pub(super) fn command(text: &str) -> Option<Command> {
    let commands = commands(text)?;
    // `cd DIR` followed by `&&` or `;` moves where subsequent commands land.
    let moves = |(words, joint): &(Vec<Word>, Option<Joint>)| {
        *joint == Some(Joint::Then)
            && matches!(&words[..], [cd, _] if !cd.expanded && cd.text == "cd")
    };
    let start = commands.iter().take_while(|c| moves(c)).count();
    let (leading, rest) = commands.split_at(start);
    let mut directory = PathBuf::new();
    for (words, _) in leading {
        let target = words.get(1)?;
        if target.expanded || !stays_within_cwd(&target.text) {
            return None;
        }
        directory.push(&target.text);
    }
    // Only `|` filters may follow; another step could run anything.
    let ((primary, _), filters) = rest.split_first()?;
    let (_, piped) = rest.split_last()?;
    if piped.iter().any(|(_, joint)| *joint != Some(Joint::Pipe))
        || filters.iter().any(|(words, _)| words.is_empty())
    {
        return None;
    }
    let (program, arguments) = primary.split_first()?;
    if program.expanded {
        return None;
    }
    let path = match program.text.as_str() {
        "rg" => return pattern(arguments, Program::Ripgrep).map(Command::Search),
        "grep" => return pattern(arguments, Program::Grep).map(Command::Search),
        "cat" => file(arguments, "n", "")?,
        "head" | "tail" => file(arguments, "", "nc")?,
        "nl" => file(arguments, "p", "bdfhilnsvw")?,
        "sed" => match arguments {
            [quiet, script, path]
                if !quiet.expanded
                    && quiet.text == "-n"
                    && !script.expanded
                    && printing(&script.text) =>
            {
                path
            }
            _ => return None,
        },
        _ => return None,
    };
    (!path.expanded && !path.text.is_empty() && !path.text.starts_with('-'))
        .then(|| Command::Read(directory.join(&path.text)))
}

/// What joins a command to the next one.
#[derive(Clone, Copy, PartialEq)]
enum Joint {
    /// `&&` or `;`: the next command runs after this one.
    Then,
    Pipe,
}

/// Split shell words with plain single and double quotes into commands
/// joined by `&&`, `;` or `|`, each with the joint after it. Other operators,
/// substitutions, escapes and unterminated quotes refuse the whole line.
fn commands(text: &str) -> Option<Vec<(Vec<Word>, Option<Joint>)>> {
    if text.len() > 1024 {
        return None;
    }
    let (mut commands, mut words) = (Vec::new(), Vec::new());
    let (mut word, mut started, mut expanded) = (String::new(), false, false);
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let joint = match character {
            ' ' | '\t' => None,
            ';' => Some(Joint::Then),
            '&' if characters.next_if_eq(&'&').is_some() => Some(Joint::Then),
            '|' if !matches!(characters.peek(), Some('|' | '&')) => Some(Joint::Pipe),
            '\'' | '"' => {
                started = true;
                loop {
                    let next = characters.next()?;
                    if next == character {
                        break;
                    }
                    if character == '"' && matches!(next, '$' | '`' | '\\') {
                        return None;
                    }
                    word.push(next);
                }
                continue;
            }
            '|' | '&' | '>' | '<' | '$' | '`' | '\\' | '(' | ')' | '\n' | '\r' => {
                return None;
            }
            other => {
                if matches!(other, '*' | '?' | '[' | ']' | '{' | '}') || (!started && other == '~')
                {
                    expanded = true;
                }
                started = true;
                word.push(other);
                continue;
            }
        };
        if std::mem::take(&mut started) {
            words.push(Word {
                text: std::mem::take(&mut word),
                expanded: std::mem::take(&mut expanded),
            });
        }
        if joint.is_some() {
            commands.push((std::mem::take(&mut words), joint));
        }
    }
    if started {
        words.push(Word {
            text: word,
            expanded,
        });
    }
    commands.push((words, None));
    let total: usize = commands.iter().map(|(words, _)| words.len() + 1).sum();
    (total <= 48).then_some(commands)
}

/// The one file operand of a plain read: `flags` take no value, `values`
/// take one (attached or next), and a bare `-N` is a line count. Any other
/// option, or any other count of operands, refuses.
fn file<'a>(arguments: &'a [Word], flags: &str, values: &str) -> Option<&'a Word> {
    let (mut operands, mut options_end) = (Vec::new(), false);
    let mut arguments = arguments.iter();
    while let Some(word) = arguments.next() {
        let argument = word.text.as_str();
        if options_end || argument == "-" || !argument.starts_with('-') {
            operands.push(word);
        } else if argument == "--" {
            options_end = true;
        } else if let Some(long) = argument.strip_prefix("--") {
            // `--lines=N` and `--bytes=N`, the long spellings of `-n` and `-c`.
            let (name, _) = long.split_once('=')?;
            if !(values.contains('n') && matches!(name, "lines" | "bytes")) {
                return None;
            }
        } else if let Some(options) = argument.strip_prefix('-') {
            if options.bytes().all(|b| b.is_ascii_digit()) {
                if !values.contains('n') {
                    return None;
                }
                continue;
            }
            for (index, option) in options.char_indices() {
                if values.contains(option) {
                    // A value is attached, or it is the next argument.
                    let attached = options.get(index + option.len_utf8()..);
                    if attached.is_none_or(str::is_empty) {
                        arguments.next()?;
                    }
                    break;
                }
                if !flags.contains(option) {
                    return None;
                }
            }
        }
    }
    match operands[..] {
        [path] if path.text != "-" => Some(path),
        _ => None,
    }
}

/// A `sed -n` script that only prints a line range: `N`, `N,M` or `N,$`
/// followed by `p`.
fn printing(script: &str) -> bool {
    let Some(range) = script.strip_suffix('p') else {
        return false;
    };
    let line = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    match range.split_once(',') {
        Some((from, to)) => line(from) && (to == "$" || line(to)),
        None => line(range),
    }
}

#[derive(Clone, Copy)]
enum Program {
    Ripgrep,
    Grep,
}

/// How a known option affects reading the pattern. Every option missing from
/// these lists, including ones that list files, count or invert matches, ignore
/// case or read patterns from a file, leaves the command unclassified.
#[derive(Clone, Copy, PartialEq)]
enum Arity {
    Flag,
    Value,
}

impl Program {
    fn short(self, option: char) -> Option<Arity> {
        let (flags, values) = match self {
            Self::Ripgrep => ("nNwxFHsuoLaU", "ABCEMTegjmrt"),
            Self::Grep => ("nHhwxFGEPrRsaoI", "ABCDdem"),
        };
        if flags.contains(option) {
            Some(Arity::Flag)
        } else {
            values.contains(option).then_some(Arity::Value)
        }
    }

    fn long(self, name: &str) -> Option<Arity> {
        const FLAGS: &[&str] = &[
            "line-number",
            "with-filename",
            "no-filename",
            "word-regexp",
            "line-regexp",
            "fixed-strings",
            "only-matching",
            "no-messages",
            "text",
        ];
        const VALUES: &[&str] = &[
            "after-context",
            "before-context",
            "context",
            "max-count",
            "regexp",
        ];
        const RIPGREP_FLAGS: &[&str] = &[
            "no-line-number",
            "case-sensitive",
            "hidden",
            "no-ignore",
            "follow",
            "multiline",
            "pcre2",
            "heading",
            "no-heading",
            "column",
            "no-column",
            "vimgrep",
            "trim",
            "unrestricted",
            "search-zip",
            "no-config",
        ];
        const RIPGREP_VALUES: &[&str] = &[
            "glob",
            "type",
            "type-not",
            "threads",
            "max-columns",
            "max-depth",
            "max-filesize",
            "encoding",
            "engine",
            "sort",
            "sortr",
            "color",
        ];
        const GREP_FLAGS: &[&str] = &[
            "extended-regexp",
            "basic-regexp",
            "perl-regexp",
            "recursive",
            "dereference-recursive",
            "color",
            "colour",
        ];
        const GREP_VALUES: &[&str] = &["include", "exclude", "exclude-dir"];
        let (flags, values) = match self {
            Self::Ripgrep => (RIPGREP_FLAGS, RIPGREP_VALUES),
            Self::Grep => (GREP_FLAGS, GREP_VALUES),
        };
        if FLAGS.contains(&name) || flags.contains(&name) {
            Some(Arity::Flag)
        } else {
            (VALUES.contains(&name) || values.contains(&name)).then_some(Arity::Value)
        }
    }
}

/// The one pattern a search names: the first operand, or its single `-e`.
/// Later operands are paths. Any option this reader does not know refuses.
fn pattern(arguments: &[Word], program: Program) -> Option<String> {
    let (mut explicit, mut operands, mut options_end) = (None, Vec::new(), false);
    let mut arguments = arguments.iter();
    while let Some(word) = arguments.next() {
        let argument = word.text.as_str();
        if options_end || argument == "-" || !argument.starts_with('-') {
            operands.push(word);
        } else if argument == "--" {
            options_end = true;
        } else if let Some(long) = argument.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (long, None),
            };
            match program.long(name)? {
                // grep's `--color=WHEN` is the one flag with an optional value.
                Arity::Flag if attached.is_some() && !name.starts_with("colo") => return None,
                Arity::Flag => {}
                Arity::Value => {
                    let value = match attached {
                        Some(value) => value,
                        None => arguments.next()?.text.clone(),
                    };
                    if name == "regexp" && explicit.replace(value).is_some() {
                        return None;
                    }
                }
            }
        } else {
            let options: Vec<char> = argument[1..].chars().collect();
            for (index, option) in options.iter().enumerate() {
                if program.short(*option)? == Arity::Value {
                    let rest: String = options[index + 1..].iter().collect();
                    let value = if rest.is_empty() {
                        arguments.next()?.text.clone()
                    } else {
                        rest
                    };
                    if *option == 'e' && explicit.replace(value).is_some() {
                        return None;
                    }
                    break;
                }
            }
        }
    }
    let path_operands = if explicit.is_some() {
        &operands[..]
    } else if operands.len() > 1 {
        &operands[1..]
    } else {
        &[]
    };
    if path_operands
        .iter()
        .any(|path| !stays_within_cwd(&path.text))
    {
        return None;
    }
    explicit.or_else(|| operands.into_iter().next().map(|w| w.text.clone()))
}
