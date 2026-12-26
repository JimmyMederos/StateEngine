//! A panic while one question is answered is that question's error alone.
mod support;

use se_atlas::{contained::contained, errors::AtlasResult};
use support::{TestRepo, TestResult};

#[test]
fn a_panic_names_the_question_the_file_and_the_place() -> TestResult {
    let repo = TestRepo::build("contained", &[("odd.rb", "secret\n")])?;
    let mut healed = false;
    let found: AtlasResult<()> = contained(
        "refs odd.rb",
        || {
            let read = repo
                .root
                .begin_reads()
                .and_then(|mut reads| reads.read("odd.rb"));
            assert!(read.is_err(), "secret");
            Ok(())
        },
        |_| healed = true,
    );
    let error = found.err().ok_or("the panic was lost")?.to_string();
    for part in [
        "refs odd.rb",
        "while reading odd.rb",
        "contained_panic.rs:",
        "other questions still work",
    ] {
        assert!(error.contains(part), "{part}: {error}");
    }
    // A panic's message can quote the source it stopped at.
    assert!(!error.contains("secret"), "{error}");
    assert!(healed);
    // The next question knows nothing of it, nor does the one around it.
    let outer = contained(
        "outer",
        || {
            let inner: AtlasResult<()> = contained("inner", || panic!("inner"), |_| ());
            Ok(inner.err().map(|error| error.to_string()))
        },
        |_| (),
    )?;
    let inner = outer.ok_or("the inner panic was lost")?;
    assert!(inner.contains("while working it out"), "{inner}");
    Ok(())
}
