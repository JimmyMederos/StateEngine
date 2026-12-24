//! Call traces and coverage from a paired machine: same answers, same byte
//! limits and escaping, and no name of a file Atlas is kept from reading.
use super::{default_opts, support};
use se_host::{atlas_queries, remote::*};
use se_types::{
    ProjectId, Read,
    code::{AtlasTarget, CoverageGap, QueryText},
};
use std::path::Path;
use support::{Check, require};

/// A private file and an ignored one, whose names are nobody else's to know.
pub(super) fn write_kept_out(dir: &Path) -> Check {
    std::fs::create_dir_all(dir.join("client-notes"))?;
    std::fs::write(dir.join(".gitignore"), "client-notes/\n")?;
    std::fs::write(dir.join("client-notes/acme.txt"), "notes\n")?;
    std::fs::write(dir.join(".env"), "KEY=1\n")?;
    Ok(())
}

pub(super) fn trace(
    project: &ProjectId,
    from: Option<&str>,
    to: Option<&str>,
    byte_budget: u32,
) -> se_types::Result<RemoteAtlas> {
    let end = |name: Option<&str>| {
        name.map(|name| QueryText::new(name).map(AtlasTarget::Auto))
            .transpose()
    };
    Ok(RemoteAtlas {
        project: project.clone(),
        query: RemoteAtlasQuery::Trace {
            from: end(from)?,
            to: end(to)?,
            depth: None,
            options: RemoteAtlasOptions {
                byte_budget,
                ..default_opts()
            },
        },
    })
}

pub(super) fn coverage(project: &ProjectId) -> RemoteAtlas {
    RemoteAtlas {
        project: project.clone(),
        query: RemoteAtlasQuery::Coverage {
            options: default_opts(),
        },
    }
}

async fn compact(
    client: &dyn RemoteClient,
    request: RemoteAtlas,
) -> Result<String, Box<dyn std::error::Error>> {
    let budget = request.query.options().byte_budget as usize;
    let kind = request.query.kind();
    let found = client
        .atlas(RemoteCallContext::human_device(), request)
        .await?;
    require(found.body.kind() == kind, format!("answered {kind}"))?;
    let wire = serde_json::to_vec(&found)?.len();
    require(
        wire < remote_atlas_wire_cap() as usize,
        format!("{kind} took {wire} bytes on the wire"),
    )?;
    let text = atlas_queries::compact(
        &found.body.into(),
        budget,
        false,
        atlas_queries::Surface::Cli,
    )?
    .ok_or("expected compact text")?;
    require(
        text.len() <= budget,
        format!("{kind} text of {} bytes over {budget}", text.len()),
    )?;
    Ok(text)
}

pub(super) async fn exercise(client: &dyn RemoteClient, project: &ProjectId) -> Check {
    let greet = Some("greet_remote_atlas");
    let run = Some("run_greeting");
    for (from, to, wanted) in [
        (None, greet, "run_greeting"),
        (run, None, "greet_remote_atlas"),
        (run, greet, "src/caller.rs:3"),
    ] {
        let text = compact(client, trace(project, from, to, 16_384)?).await?;
        require(
            text.contains(wanted),
            format!("trace {from:?} {to:?} without {wanted}: {text}"),
        )?;
    }

    // Sixty callers do not fit two KiB: the answer is cut, and says so.
    let cut = compact(client, trace(project, None, Some("make_hub_error"), 2_048)?).await?;
    require(
        cut.contains("invoke_service_handler_") && cut.contains("further calls cut to fit"),
        format!("a cut trace must say so: {cut}"),
    )?;

    let hostile = compact(client, trace(project, None, Some("ansi_sentinel"), 16_384)?).await?;
    require(
        hostile.contains("ansi_caller")
            && !hostile.contains('\x1b')
            && !hostile.contains('\u{202e}'),
        format!("ANSI/BiDi leaked: {hostile:?}"),
    )?;
    exercise_coverage(client, project).await
}

async fn exercise_coverage(client: &dyn RemoteClient, project: &ProjectId) -> Check {
    let reply = client
        .atlas(RemoteCallContext::human_device(), coverage(project))
        .await?;
    let sent = serde_json::to_string(&reply)?;
    let RemoteAtlasBody::Coverage(found) = &reply.body else {
        return require(false, "coverage kind");
    };
    let Read::Present { value } = &found.answer.data else {
        return require(false, format!("coverage was not counted: {sent}"));
    };
    let hidden = |why: CoverageGap| {
        let group = value.groups.iter().find(|group| group.why == why);
        group.map(|group| (group.names.len(), group.more))
    };
    require(
        value.indexed > 100
            && hidden(CoverageGap::Private) == Some((0, 1))
            && hidden(CoverageGap::GitIgnored) == Some((0, 1)),
        format!("private and ignored files are counted: {sent}"),
    )?;
    for name in [".env", "client-notes", "acme"] {
        require(!sent.contains(name), format!("{name} was named: {sent}"))?;
    }
    let text = compact(client, coverage(project)).await?;
    require(
        text.contains("private, never opened · 1 file\n[1 not named]")
            && text.contains("ignored by Git · 1, nothing more to index\n[1 not named]"),
        format!("the names must be said to be missing: {text}"),
    )
}
