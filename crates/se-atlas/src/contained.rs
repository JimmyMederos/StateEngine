//! A panic while Atlas answers one question ends that answer and nothing
//! else. The caller learns which question failed, the file being read and
//! the place in the program, and stderr gets the same line once.
use crate::{errors::AtlasResult, index::custody};
use se_types::{Detail, SeError, details::SourceUnreadable, terminal::line};
use std::{
    cell::RefCell,
    io::Write as _,
    panic::{self, AssertUnwindSafe},
    sync::Once,
};

/// What this thread contains now.
enum Watch {
    Nothing,
    /// A read, and where it panicked.
    Read(Option<String>),
}

thread_local! {
    static WATCH: RefCell<Watch> = const { RefCell::new(Watch::Nothing) };
}

/// Answer `question` with `read`. Should it panic, the answer is an error,
/// and `after` puts right what the read may have left behind.
pub fn contained<T>(
    question: &str,
    read: impl FnOnce() -> AtlasResult<T>,
    after: impl FnOnce(&SeError),
) -> AtlasResult<T> {
    note_places();
    custody::forget_opened();
    let outer = WATCH.replace(Watch::Read(None));
    let result = panic::catch_unwind(AssertUnwindSafe(read));
    let place = match WATCH.replace(outer) {
        Watch::Read(place) => place,
        Watch::Nothing => None,
    };
    result.unwrap_or_else(|_| {
        let file = custody::last_opened();
        let error = failure(question, file.as_deref(), place.as_deref());
        let _ = writeln!(std::io::stderr(), "{}", error.body.message());
        after(&error);
        Err(error)
    })
}

/// The panic's own message can quote source text, so it is left out.
fn failure(question: &str, file: Option<&str>, place: Option<&str>) -> SeError {
    let question = line(question);
    let doing = match file {
        Some(file) => format!("while reading {}", line(file)),
        None => "while working it out".to_owned(),
    };
    let place = place.unwrap_or("an unknown place");
    SeError::new(Detail::SourceUnreadable(SourceUnreadable {
        subject: format!("the Atlas answer to {question}"),
        reason: format!("Atlas failed {doing} ({place}); other questions still work"),
        next_step: "Ask in another way or open the file itself, and report this error.".into(),
    }))
}

/// A place in the program, without the folder a library was built in.
fn shown(place: &panic::Location<'_>) -> String {
    let file = place.file();
    let whole = std::path::Path::new(file).is_relative();
    let parts: Vec<&str> = file.split(['/', '\\']).collect();
    let kept = if whole {
        parts.len()
    } else {
        parts.len().min(4)
    };
    let file = parts.get(parts.len() - kept..).unwrap_or_default();
    format!("{}:{}", file.join("/"), place.line())
}

/// Have panics inside a contained read noted rather than printed; every other
/// one goes on to whoever printed it before.
fn note_places() {
    static NOTED: Once = Once::new();
    NOTED.call_once(|| {
        let before = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let noted = WATCH.try_with(|watch| match watch.try_borrow_mut().as_deref_mut() {
                Ok(Watch::Read(place)) => {
                    *place = info.location().map(shown);
                    true
                }
                Ok(Watch::Nothing) | Err(_) => false,
            });
            if !noted.unwrap_or(false) {
                before(info);
            }
        }));
    });
}
