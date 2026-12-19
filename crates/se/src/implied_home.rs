//! Human output drops a `--home` naming the home this environment selects anyway:
//! the platform default with `SE_HOME` unset. JSON and literal argv keep every word.
use se_core::ops::AgentCommand;
use std::path::Path;

/// Printed spellings of `home`, longest first; none when `--home` is needed.
pub(crate) fn forms(home: &Path) -> Vec<String> {
    let implied = std::env::var_os("SE_HOME").is_none()
        && crate::bootstrap::default_home().is_ok_and(|default| default == home);
    let raw = AgentCommand::home_argument(home).filter(|raw| implied && !raw.is_empty());
    let mut forms: Vec<String> = raw
        .into_iter()
        .flat_map(|raw| {
            [
                AgentCommand::quoted_word(raw),
                Some(format!("\"{raw}\"")),
                Some(raw.into()),
            ]
        })
        .flatten()
        .collect();
    forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
    forms.dedup();
    forms
}

/// Rewrites `se --home FORM` to `se` where both ends sit on a word boundary.
pub(crate) fn elide(text: &str, forms: &[String]) -> String {
    let mut text = format!("\n{text}\n");
    for form in forms {
        for before in ['\n', ' ', '`', '('] {
            for after in ['\n', ' ', '`', ')', '.', ','] {
                let command = format!("{before}se --home {form}{after}");
                text = text.replace(&command, &format!("{before}se{after}"));
            }
        }
    }
    text.get(1..text.len() - 1).unwrap_or_default().to_owned()
}

/// Final plain bytes with implied homes dropped; other bytes pass through unchanged.
pub(crate) fn rewrite(bytes: Vec<u8>, forms: &[String]) -> Vec<u8> {
    match String::from_utf8(bytes) {
        Ok(text) if !forms.is_empty() => elide(&text, forms).into_bytes(),
        Ok(text) => text.into_bytes(),
        Err(error) => error.into_bytes(),
    }
}

#[cfg(test)]
#[test]
fn only_the_implied_home_in_a_whole_word_is_dropped() {
    let forms = vec!["'/u/s'".to_owned(), "/u/s".to_owned()];
    let printed =
        "Run se --home '/u/s' init --repo '/r'\nNext: `se --home /u/s status`.\nse --home /u/s";
    let expected = "Run se init --repo '/r'\nNext: `se status`.\nse";
    assert_eq!(elide(printed, &forms), expected);
    for kept in [
        "se --home /u/s2 up",
        "se --home /u/s/x up",
        "rse --home /u/s up",
        "use --home DIR",
    ] {
        assert_eq!(elide(kept, &forms), kept);
    }
    assert_eq!(elide("se --home /u/s up", &[]), "se --home /u/s up");
}
