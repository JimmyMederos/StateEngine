//! Reviewer judge: one message by ID never reveals another principal's private
//! mail, and replacing a direct message advances the replaced message's own
//! revision instead of rewinding it to the new message's first revision.
use se_store::*;
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn sent(f: &Fixture, store: &mut SqliteDirect, lease: &Lease) -> Fallible<CommitReceipt> {
    let id = message()?;
    let key = format!("message-point-{}", serial());
    Ok(store.append(
        f.send(
            Actor::Human(f.owner.clone()),
            Actor::Agent(f.a.clone()),
            id,
            "private direct mail for Sable only",
            &key,
        )?,
        lease,
    )?)
}

fn message_id(
    f: &Fixture,
    store: &SqliteDirect,
    event: &se_types::EventId,
) -> Fallible<se_types::MessageId> {
    let mut owner = store.snapshot(f.scoped(Visibility::Owner))?;
    let found = present(owner.event(event.clone())?)?;
    owner.close()?;
    match found.body {
        EventBody::MessageSent { message, .. } => Ok(message),
        _ => Err("fixture send is not a direct message".into()),
    }
}

/// Protects: a self-scoped reader gets one refusal for another agent's private
/// message and for an ID that names no message, so a lookup never confirms
/// that the private message exists.
#[test]
fn foreign_private_message_refuses_exactly_like_a_missing_one() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let receipt = sent(&f, &mut store, &lease)?;
    let id = message_id(&f, &store, &receipt.primary_event)?;
    let mut juniper = store.snapshot(f.self_scope(&f.b))?;
    let foreign = juniper
        .message(id.clone())
        .err()
        .ok_or("another agent's private message was answered")?;
    let missing = juniper
        .message(message()?)
        .err()
        .ok_or("a missing message was answered as absent, unlike a private one")?;
    assert_eq!(foreign.code, StoreErrorCode::ScopeMismatch);
    assert_eq!(
        (foreign.code, &foreign.cause),
        (missing.code, &missing.cause)
    );
    juniper.close()?;
    let mut sable = store.snapshot(f.self_scope(&f.a))?;
    assert_eq!(
        present(sable.message(id)?)?.recipient,
        Actor::Agent(f.a.clone())
    );
    sable.close()?;
    store.close()?;
    Ok(())
}

/// Protects: a header-carried replacement of a read direct message moves the
/// replaced message one revision past its read revision.
#[test]
fn replacing_a_read_direct_message_advances_its_revision() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let original = sent(&f, &mut store, &lease)?;
    let old = message_id(&f, &store, &original.primary_event)?;
    store.append(
        f.batch(
            f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone())),
            Some(request("message-point-read")?),
            vec![EventBody::MessageRead {
                message: old.clone(),
                recipient: Actor::Agent(f.a.clone()),
            }],
        )?,
        &*lease,
    )?;
    let read_revision = {
        let mut owner = store.snapshot(f.scoped(Visibility::Owner))?;
        let revision = present(owner.message(old.clone())?)?.revision.value.get();
        owner.close()?;
        revision
    };
    assert!(read_revision >= 2, "a read advances the message head");
    let replacement = message()?;
    let mut batch = f.send(
        Actor::Human(f.owner.clone()),
        Actor::Agent(f.a.clone()),
        replacement.clone(),
        "corrected direct mail for Sable only",
        "message-point-replacement",
    )?;
    batch.events[0].header.supersedes = Some(original.primary_event.clone());
    store.append(batch, &*lease)?;
    let mut owner = store.snapshot(f.scoped(Visibility::Owner))?;
    let replaced = present(owner.message(old)?)?;
    assert_eq!(replaced.superseded_by, Some(replacement));
    assert_eq!(
        replaced.revision.value.get(),
        read_revision + 1,
        "the replaced message rewound to its replacement's revision"
    );
    owner.close()?;
    store.close()?;
    Ok(())
}
