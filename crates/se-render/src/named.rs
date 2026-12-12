//! Rendered next-command hints read better with friendly names. An ID is
//! replaced by a name only when the name is plain and unambiguous for that
//! scope. JSON output always keeps the exact IDs.
use se_core::ops::{AgentCommand, outputs::StatusOutput};
use se_types::Read;
use std::collections::BTreeMap;

pub(crate) struct Names(BTreeMap<String, String>);

impl Names {
    pub(crate) fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut names = BTreeMap::new();
        for (id, name) in pairs {
            if plain(&name) {
                names.insert(id, name);
            }
        }
        Self(names)
    }

    pub(crate) fn of(value: &StatusOutput) -> Self {
        let mut names = BTreeMap::new();
        if let Some(page) = value
            .agents
            .as_ref()
            .filter(|page| page.window().complete())
        {
            let rows = page.items();
            for row in rows {
                let unique = rows.iter().filter(|other| other.name == row.name).count() == 1;
                if unique && plain(&row.name) {
                    names.insert(row.id.to_string(), row.name.clone());
                }
            }
        }
        if let Read::Present { value: project } = &value.project
            && plain(&project.name)
        {
            let unique_project = match &value.projects {
                None => true,
                Some(page) if page.window().complete() => {
                    page.items()
                        .iter()
                        .filter(|other| other.name == project.name)
                        .count()
                        <= 1
                }
                Some(_) => false,
            };
            if unique_project {
                names.insert(project.id.to_string(), project.name.clone());
            }
        }
        Self(names)
    }

    /// The same argv with known IDs replaced, quoted for the same shell as the original.
    pub(crate) fn command(&self, argv: &[String], original: &str, cmd: bool) -> String {
        let renamed: Vec<String> = argv
            .iter()
            .map(|word| self.0.get(word).unwrap_or(word).clone())
            .collect();
        if renamed == argv {
            return original.to_owned();
        }
        let command = AgentCommand::from_argv(renamed);
        let command = if cmd {
            command.and_then(|command| command.for_cmd())
        } else {
            command
        };
        command.map_or_else(|| original.to_owned(), |command| command.command)
    }

    /// Replace known exact ID tokens inside a pre-rendered command string.
    pub(crate) fn rewrite_text(&self, command: &str) -> String {
        let mut out = command.to_owned();
        for (id, name) in &self.0 {
            out = out.replace(id, name);
        }
        out
    }
}

pub(crate) fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with("ag_")
        && !name.starts_with("prj_")
        && !name.starts_with("ses_")
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
