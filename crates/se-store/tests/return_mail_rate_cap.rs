//! Return mail relayed from a peer enters through the host door, which the
//! per-pair direct cap otherwise exempts. A whole return page is judged
//! against that cap before it applies, so a looping peer agent cannot bury
//! its source agent, and a refused page leaves nothing behind.
use se_store::remote::*;
use se_store::*;
use se_types::{IdempotencyKey, SessionId, remote::*};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/capture_fixture.rs"]
#[allow(dead_code, reason = "only typed session helpers are used")]
mod capture;

type Boxed<T> = Result<T, Box<dyn std::error::Error>>;

fn now() -> Boxed<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}

/// One source agent's retained contact with one peer agent.
struct Route {
    source: RemoteAgentAddress,
    peer: RemoteHostId,
    target: RemoteTarget,
    principal: RemotePrincipalId,
    grant: RemoteGrantId,
    original: se_types::MessageId,
}

fn host_door(batch: &mut AtomicBatch, session: Option<&SessionId>) -> Boxed<()> {
    let at = now()?;
    for event in &mut batch.events {
        event.header.door = Door::Host;
        event.header.session = session.cloned();
        event.header.occurred_at_us = at;
    }
    Ok(())
}

/// Record the pending and the confirmed contact exactly as the source courier
/// does after its agent's remote send commits.
fn contact(f: &Fixture, d: &mut SqliteDirect, lease: &Lease) -> Boxed<Route> {
    let session = capture::session()?;
    d.append(
        f.batch(
            f.owner_project(),
            Some(request("session")?),
            vec![
                capture::prepared(f, &session, &f.a),
                capture::activated(&session)?,
            ],
        )?,
        lease,
    )?;
    let route = Route {
        source: RemoteAgentAddress {
            host: RemoteHostId(se_types::Sha256::from_bytes([31; 32])),
            project: f.project.clone(),
            agent: f.a.clone(),
        },
        peer: RemoteHostId(se_types::Sha256::from_bytes([32; 32])),
        target: RemoteTarget {
            project: se_types::ProjectId::from_parts(1_700_000_000_000 + serial(), [33; 10])?,
            agent: agent()?,
        },
        principal: RemotePrincipalId::from_parts(1_700_000_000_000 + serial(), [34; 10])?,
        grant: RemoteGrantId::from_parts(1_700_000_000_000 + serial(), [35; 10])?,
        original: message()?,
    };
    let pending = PendingContact {
        source: route.source.clone(),
        peer: route.peer,
        target: route.target.clone(),
        alias: "peer".into(),
        request_key: IdempotencyKey::new("remote-send-original")?,
        original_grant: route.grant.clone(),
        local_reply: None,
    };
    let record = MailContact {
        source: pending.source.clone(),
        peer: pending.peer,
        target: pending.target.clone(),
        original: route.original.clone(),
        principal: route.principal.clone(),
        alias: pending.alias.clone(),
        request_key: pending.request_key.clone(),
        original_grant: pending.original_grant.clone(),
        local_reply: None,
    };
    let mut admission = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone()));
    admission.session = Some(session.clone());
    for (key, change) in [
        ("pending", MailboxChange::Pending { record: pending }),
        ("contact", MailboxChange::Contact { record }),
    ] {
        let mut batch = f.batch(
            admission.clone(),
            Some(request(key)?),
            vec![EventBody::RemoteMailboxRecorded { change }],
        )?;
        host_door(&mut batch, Some(&session))?;
        d.append(batch, lease)?;
    }
    Ok(route)
}

/// One atomic return page of `count` messages, as the courier commits it.
fn page(f: &Fixture, route: &Route, count: usize, key: &str) -> Boxed<AtomicBatch> {
    let mut bodies = Vec::new();
    for _ in 0..count {
        let id = message()?;
        bodies.push(EventBody::MessageSent {
            message: id.clone(),
            recipient: Actor::Agent(f.a.clone()),
            body: InputText::Inline("loop reply".into()),
            kind: "note".into(),
            refs: vec![],
            reply_to: None,
            quiet: false,
        });
        bodies.push(EventBody::RemoteMailboxRecorded {
            change: MailboxChange::Received {
                record: ReturnAttribution {
                    message: id,
                    peer_message: message()?,
                    original: route.original.clone(),
                    source: route.source.clone(),
                    sender: RemoteAgentAddress {
                        host: route.peer,
                        project: route.target.project.clone(),
                        agent: route.target.agent.clone(),
                    },
                    principal: route.principal.clone(),
                },
            },
        });
    }
    bodies.push(EventBody::RemoteMailboxRecorded {
        change: MailboxChange::Checkpoint {
            source: route.source.clone(),
            peer: route.peer,
            target: route.target.clone(),
            grant: route.grant.clone(),
            cursor: se_types::Cursor::new(format!("cursor-{key}"))?,
        },
    });
    let mut batch = f.batch(
        f.admission(
            Scope::Project(f.project.clone()),
            Actor::Remote(route.principal.clone()),
        ),
        Some(request(key)?),
        bodies,
    )?;
    host_door(&mut batch, None)?;
    Ok(batch)
}

fn received(f: &Fixture, d: &mut SqliteDirect) -> Boxed<usize> {
    let mut owner = d.snapshot(f.scoped(Visibility::Owner))?;
    let listed = owner
        .messages(
            query(Some(Actor::Agent(f.a.clone())), false),
            budget(100, 1 << 20, None)?,
        )?
        .items()
        .len();
    owner.close()?;
    Ok(listed)
}

/// Protects: a page that fills the pair's window commits, and the next page
/// from the same peer is refused by name with nothing applied.
#[test]
fn a_return_page_past_the_pair_limit_is_refused_whole() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let route = contact(&f, &mut d, &lease)?;
    let full = usize::try_from(DIRECT_MESSAGE_LIMIT)?;
    d.append(page(&f, &route, full, "first")?, &*lease)?;
    assert_eq!(received(&f, &mut d)?, full);

    let refused = d
        .append(page(&f, &route, 1, "second")?, &*lease)
        .err()
        .ok_or("a return page past the pair limit committed")?;
    assert_eq!(refused.code, StoreErrorCode::MessageRateOverCap);
    assert_eq!(received(&f, &mut d)?, full, "a refused page applied mail");
    d.close()?;
    Ok(())
}

/// Protects: a single page can never carry more than the pair admits, so the
/// courier's page size is what keeps an admissible page from waiting forever.
#[test]
fn one_page_larger_than_the_limit_is_refused() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let route = contact(&f, &mut d, &lease)?;
    let over = usize::try_from(DIRECT_MESSAGE_LIMIT)? + 1;
    let refused = d
        .append(page(&f, &route, over, "flood")?, &*lease)
        .err()
        .ok_or("an oversized return page committed")?;
    assert_eq!(refused.code, StoreErrorCode::MessageRateOverCap);
    assert_eq!(received(&f, &mut d)?, 0);
    d.close()?;
    Ok(())
}

/// Protects: an immediate idempotent replay of a previously committed full
/// return-mail page returns `CommitState::Replayed` instead of failing with
/// `MessageRateOverCap`.
#[test]
fn replaying_a_full_return_page_returns_replayed_instead_of_rate_over_cap() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let route = contact(&f, &mut d, &lease)?;
    let full = usize::try_from(DIRECT_MESSAGE_LIMIT)?;
    let first_commit = d.append(page(&f, &route, full, "first")?, &*lease)?;
    assert_eq!(first_commit.state, CommitState::Committed);

    let replayed = d.append(page(&f, &route, full, "first")?, &*lease)?;
    assert_eq!(replayed.state, CommitState::Replayed);
    assert_eq!(received(&f, &mut d)?, full);
    d.close()?;
    Ok(())
}
