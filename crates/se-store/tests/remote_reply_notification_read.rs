//! Reviewer check: a reply addressed to a remote principal reads back like any
//! other mail. Its notification is not applicable because the reply leaves
//! through the remote outbox, and that must never fail the reader.
use se_store::remote::*;
use se_store::*;
use se_types::{SessionId, remote::*};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/capture_fixture.rs"]
#[allow(dead_code, reason = "only typed session helpers are used")]
mod capture;

fn revision_of(n: u64) -> Result<Revision, Box<dyn std::error::Error>> {
    Ok(Revision {
        value: std::num::NonZeroU64::new(n).ok_or("zero revision")?,
    })
}

fn now() -> Result<i64, Box<dyn std::error::Error>> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}

fn grant(f: &Fixture) -> Result<GrantRecord, Box<dyn std::error::Error>> {
    let at = now()?;
    Ok(GrantRecord {
        grant: RemoteGrantId::from_parts(1_700_000_000_000 + serial(), [40; 10])?,
        principal: RemotePrincipalId::from_parts(1_700_000_000_000 + serial(), [41; 10])?,
        device: RemoteDeviceId::from_parts(1_700_000_000_000 + serial(), [42; 10])?,
        credential_sha256: CredentialDigest([43; 32]),
        host: RemoteHostId(se_types::Sha256::from_bytes([22; 32])),
        store: f.store.clone(),
        subject: RemoteSubject::Machine {
            host: RemoteHostId(se_types::Sha256::from_bytes([28; 32])),
        },
        scope: RemoteScope {
            targets: [&f.a, &f.b]
                .iter()
                .map(|agent| RemoteTarget {
                    project: f.project.clone(),
                    agent: (*agent).clone(),
                })
                .collect(),
            verbs: vec![RemoteVerb::Send],
        },
        issued_at_us: at,
        last_use_at_us: at,
        expires_at_us: at + GRANT_INACTIVITY_US,
        authority_revision: revision_of(1)?,
        lease_revision: revision_of(1)?,
        state: GrantState::Active,
    })
}

/// The source's own inbound message plus its attribution, exactly as a
/// granted remote send records one.
fn inbound(
    f: &Fixture,
    d: &mut SqliteDirect,
    lease: &Lease,
    g: &GrantRecord,
    session: &SessionId,
) -> Result<se_types::MessageId, Box<dyn std::error::Error>> {
    let message = message()?;
    let record = MessageAttribution {
        message: message.clone(),
        principal: g.principal.clone(),
        grant: g.grant.clone(),
        authority_revision: g.authority_revision,
        target: RemoteTarget {
            project: f.project.clone(),
            agent: f.a.clone(),
        },
        expected_session: Some(session.clone()),
        attribution: RemoteAttribution {
            host: g.host,
            store: f.store.clone(),
            principal: g.principal.clone(),
            grant: g.grant.clone(),
            device: g.device.clone(),
            authority_revision: 1,
            source: Some(RemoteSourceSession {
                host: RemoteHostId(se_types::Sha256::from_bytes([28; 32])),
                project: f.project.clone(),
                agent: f.b.clone(),
                session: session.clone(),
                generation: se_types::Generation::new(1)?,
                parent: None,
            }),
        },
    };
    let admission = Admission {
        scope: Scope::Project(f.project.clone()),
        actor: Actor::Remote(g.principal.clone()),
        session: None,
        generation: 1,
    };
    let mut batch = f.batch(
        admission,
        Some(request("inbound")?),
        vec![
            EventBody::MessageSent {
                quiet: false,
                message: message.clone(),
                recipient: Actor::Agent(f.a.clone()),
                kind: "note".into(),
                body: InputText::Inline("hello from the source".into()),
                refs: vec![],
                reply_to: None,
            },
            EventBody::RemoteMessageAttributed { record },
        ],
    )?;
    batch.expected_incarnation = 1;
    d.append(batch, lease)?;
    Ok(message)
}

/// Protects: mail answered to a remote principal is readable, because its
/// notification is not applicable rather than inconsistent.
#[test]
fn a_reply_to_a_remote_principal_reads_back() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let g = grant(&f)?;
    d.append(
        f.batch(
            f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            Some(request("connect")?),
            vec![EventBody::RemoteSecurity {
                transition: SecurityTransition::Connect {
                    grant: Box::new(g.clone()),
                },
            }],
        )?,
        &*lease,
    )?;
    // The source addresses a live local session, which the grant must name.
    let session = capture::session()?;
    d.append(
        f.batch(
            f.owner_project(),
            Some(request("session")?),
            vec![
                capture::prepared(&f, &session, &f.a),
                capture::activated(&session)?,
            ],
        )?,
        &*lease,
    )?;
    let original = inbound(&f, &mut d, &lease, &g, &session)?;

    // The replying agent answers that principal under its own session.
    let mut admission = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone()));
    admission.session = Some(session.clone());
    let reply = message()?;
    let mut batch = f.batch(
        admission,
        Some(request("reply")?),
        vec![EventBody::MessageSent {
            quiet: false,
            message: reply.clone(),
            recipient: Actor::Remote(g.principal.clone()),
            kind: "note".into(),
            body: InputText::Inline("and back to you".into()),
            refs: vec![],
            reply_to: Some(original),
        }],
    )?;
    for event in &mut batch.events {
        event.header.session = Some(session.clone());
    }
    d.append(batch, &*lease)?;

    let mut owner = d.snapshot(f.scoped(Visibility::Owner))?;
    let row = present(owner.message(reply.clone())?)?;
    assert!(
        matches!(row.notifications.as_slice(), [one] if one.recipient
        == Actor::Remote(g.principal.clone()))
    );
    assert_eq!(row.notifications[0].state, "not-applicable");
    let page = owner.messages(query(None, false), budget(10, 65536, None)?)?;
    assert!(
        page.items().iter().any(|listed| listed.message == reply),
        "the reply is missing from the Owner's mail list"
    );
    owner.close()?;
    d.close()?;
    Ok(())
}
