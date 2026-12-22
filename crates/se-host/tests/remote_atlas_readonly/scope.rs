//! Proof of narrow project scope, watch-only refusal, coordination-home
//! isolation, and grant revocation for read-only remote Atlas queries.
use super::{Seeded, default_opts, machine_session, support};
use se_host::remote::{
    auth::{Security, VerifiedLocalOwner},
    session::RevokeGrant,
    *,
};
use se_remote::client::ClientConnector;
use se_types::{IdempotencyKey, ProjectId};
use support::{Check, require};

fn map_req(project: &ProjectId) -> RemoteAtlas {
    RemoteAtlas {
        project: project.clone(),
        query: RemoteAtlasQuery::Map {
            options: default_opts(),
        },
    }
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
    require(
        narrow
            .atlas(RemoteCallContext::human_device(), map_req(&seeded.prj_b))
            .await
            .is_err(),
        "narrow prj_b refused",
    )?;
    let mut forged = machine_session(&seeded.grant_narrow)?;
    forged.scope.targets.clear();
    let forged_client = connector
        .connect(route.clone(), forged, seeded.narrow_secret.clone())
        .await?;
    require(
        forged_client
            .atlas(RemoteCallContext::human_device(), map_req(&seeded.prj_b))
            .await
            .is_err(),
        "dest narrow prj_b refused",
    )?;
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
    require(
        watch
            .atlas(RemoteCallContext::human_device(), map_req(&seeded.prj_a))
            .await
            .is_err(),
        "watch-only refused",
    )?;
    let mut forged = machine_session(&seeded.grant_watch)?;
    forged.scope.verbs.push(RemoteVerb::List);
    let forged_watch = connector
        .connect(route.clone(), forged, seeded.watch_secret.clone())
        .await?;
    require(
        forged_watch
            .atlas(RemoteCallContext::human_device(), map_req(&seeded.prj_a))
            .await
            .is_err(),
        "dest watch-only refused",
    )?;
    require(
        wild_client
            .atlas(
                RemoteCallContext::human_device(),
                map_req(&seeded.prj_chief),
            )
            .await
            .is_err(),
        "chief home refused",
    )?;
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
    require(
        wild_client
            .atlas(RemoteCallContext::human_device(), map_req(&seeded.prj_a))
            .await
            .is_err(),
        "revoked grant refused",
    )?;
    let _ = watch.close().await;
    let _ = forged_watch.close().await;
    Ok(())
}
