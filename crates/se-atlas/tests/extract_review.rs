//! Source that loses a declaration.
use se_atlas::index::extract::extract;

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
