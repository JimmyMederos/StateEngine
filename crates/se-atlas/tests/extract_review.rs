//! Source that loses a declaration, and source that takes the extractor time
//! growing with the square of its length.
use se_atlas::index::extract::extract;
use std::time::{Duration, Instant};

fn names(path: &str, text: &str) -> Vec<String> {
    let found = extract(path, text.as_bytes(), false).symbols;
    found.into_iter().map(|symbol| symbol.name).collect()
}

/// Code written without semicolons, as many React projects are.
#[test]
fn a_function_after_a_one_line_component_is_declared() {
    let mut lost = Vec::new();
    for component in [
        "const App = () => <Other />",
        "const App = () => <Other onClick={go} />",
        "const App = () => <Other onClick={() => go()} />",
        "const App = () => <div onClick={go}>text</div>",
    ] {
        let text = format!("{component}\nfunction after() {{ return 1 }}\n");
        if !names("web/app.tsx", &text)
            .iter()
            .any(|name| name == "after")
        {
            lost.push(component);
        }
    }
    assert!(
        lost.is_empty(),
        "`after` is lost below:\n{}",
        lost.join("\n")
    );
}

/// A quarter of a megabyte. Ordinary code of this size takes about 0.1 s.
const SIZE: usize = 256 << 10;
const PATIENCE: Duration = Duration::from_secs(2);

fn in_time(path: &str, unit: &str) {
    let short = "x\n".repeat(60);
    let text = format!("{short}{}", unit.repeat(SIZE / unit.len()));
    let start = Instant::now();
    let _ = extract(path, text.as_bytes(), false);
    let took = start.elapsed();
    assert!(
        took < PATIENCE,
        "{path} of {SIZE} bytes of {unit:?}: {took:?}"
    );
}

#[test]
fn ruby_appends_that_look_like_heredocs_take_time_in_step_with_length() {
    in_time("a.rb", "  list <<ITEM\n");
}

#[test]
fn a_typescript_line_of_unclosed_regex_classes_takes_time_in_step_with_length() {
    in_time("a.ts", "=/[");
}

#[test]
fn typescript_lines_of_open_angles_take_time_in_step_with_length() {
    in_time("a.ts", &format!("{}\n", "<".repeat(60)));
}

#[test]
fn assignments_in_a_nix_file_without_semicolons_take_time_in_step_with_length() {
    in_time("a.nix", "a = b\n");
}
