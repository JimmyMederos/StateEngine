//! Author check: the source machine refuses `remote.launch` from a temporary
//! worker before the request leaves it, while a saved agent and the Owner pass.
//! A real store snapshot supplies the caller's registration.
#![cfg(any(target_os = "linux", windows))]
use se_core::{commit::Cx, remote::admit_source_launch};
use se_store::*;
use se_types::Detail;
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

#[test]
fn a_temporary_worker_is_refused_remote_launch_at_the_source() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let worker = agent()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("temporary-worker")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(worker.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: Some(Actor::Agent(f.a.clone())),
                name: "Helper".into(),
                role: String::new(),
                ephemeral: Some(EphemeralSpec {
                    one_shot: false,
                    ttl_seconds: 3600,
                }),
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    type Admitted = Result<se_types::Result<()>, Box<dyn std::error::Error>>;
    let admit = |direct: &SqliteDirect, scope: ReadScope| -> Admitted {
        let mut read = direct.snapshot(scope.clone())?;
        Ok(admit_source_launch(&mut Cx {
            read: &mut read,
            admission: &scope.admission,
        }))
    };
    let refused = admit(&direct, f.self_scope(&worker))?
        .err()
        .ok_or("a temporary worker was admitted to remote.launch")?;
    assert!(
        matches!(refused.body.detail(), Detail::StateConflict(_)),
        "unexpected refusal: {}",
        refused.body.message()
    );
    admit(&direct, f.self_scope(&f.a))??;
    admit(&direct, f.scoped(Visibility::Owner))??;
    Ok(())
}
