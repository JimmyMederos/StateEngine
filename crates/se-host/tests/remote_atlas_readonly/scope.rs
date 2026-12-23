//! Proof of narrow project scope, watch-only refusal, coordination-home
//! isolation, and grant revocation for read-only remote Atlas queries: a map,
//! a call trace and a coverage count each.
use super::{
    Seeded,
    calls_and_coverage::{coverage, trace},
    default_opts, machine_session, support,
};
use se_host::remote::{
    auth::{Security, VerifiedLocalOwner},
    session::RevokeGrant,
    *,
};
use se_remote::client::ClientConnector;
use se_types::{Code, IdempotencyKey, ProjectId};
use support::{Check, require};

fn map_req(project: &ProjectId) -> RemoteAtlas {
    RemoteAtlas {
        project: project.clone(),
        query: RemoteAtlasQuery::Map {
            options: default_opts(),
        },
    }
}

/// Each is refused for want of authority, never as a question the host is
/// too old for.
async fn refused(client: &dyn RemoteClient, project: &ProjectId, why: &str) -> Check {
    let callers = trace(project, None, Some("greet_remote_atlas"), 16_384)?;
    for request in [map_req(project), callers, coverage(project)] {
        let kind = request.query.kind();
        let error = client
            .atlas(RemoteCallContext::human_device(), request)
            .await
            .err()
            .ok_or(format!("{kind}: {why}"))?;
        require(
            error.code() != Code::RuntimeIncompatible,
            format!("{kind}: {why}: {error}"),
        )?;
    }
    Ok(())
}

pub(super) async fn verify_narrow_scope(
    connector: &ClientConnector,
    route: &RemoteRoute,
    seeded: &Seeded,
) -> Check {
    let narrow = connector
        .connect(
            route.clone(),
            machine_session(&seeded.grant_narrow)?,
            seeded.narrow_secret.clone(),
        )
        .await?;
    require(
        narrow
            .atlas(RemoteCallContext::human_device(), map_req(&seeded.prj_a))
            .await?
            .body
            .kind()
            == RemoteAtlasKind::Map,
        "narrow prj_a",
    )?;
    refused(&*narrow, &seeded.prj_b, "narrow prj_b refused").await?;
    let mut forged = machine_session(&seeded.grant_narrow)?;
    forged.scope.targets.clear();
    let forged_client = connector
        .connect(route.clone(), forged, seeded.narrow_secret.clone())
        .await?;
    refused(&*forged_client, &seeded.prj_b, "dest narrow prj_b refused").await?;
    let _ = narrow.close().await;
    let _ = forged_client.close().await;
    Ok(())
}

pub(super) async fn verify_watch_chief_and_revoke(
    connector: &ClientConnector,
    route: &RemoteRoute,
    security: &Security,
    owner: VerifiedLocalOwner,
    seeded: &Seeded,
    wild_client: &dyn RemoteClient,
) -> Check {
    let watch = connector
        .connect(
            route.clone(),
            machine_session(&seeded.grant_watch)?,
            seeded.watch_secret.clone(),
        )
        .await?;
    refused(&*watch, &seeded.prj_a, "watch-only refused").await?;
    let mut forged = machine_session(&seeded.grant_watch)?;
    forged.scope.verbs.push(RemoteVerb::List);
    let forged_watch = connector
        .connect(route.clone(), forged, seeded.watch_secret.clone())
        .await?;
    refused(&*forged_watch, &seeded.prj_a, "dest watch-only refused").await?;
    refused(wild_client, &seeded.prj_chief, "chief home refused").await?;
    security
        .revoke(
            owner,
            RevokeGrant {
                grant: seeded.grant_wild.grant.clone(),
                expected_revision: seeded.grant_wild.authority_revision,
                key: IdempotencyKey::new("revoke-wild-atlas")?,
            },
        )
        .await?;
    refused(wild_client, &seeded.prj_a, "revoked grant refused").await?;
    let _ = watch.close().await;
    let _ = forged_watch.close().await;
    Ok(())
}
