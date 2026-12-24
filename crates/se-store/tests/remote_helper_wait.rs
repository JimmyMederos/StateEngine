//! An agent that starts a helper on a paired machine waits for one notice of
//! how it ended. The wait outlives restarts, ends only with that notice, and
//! goes away with its agent.
use se_store::remote::*;
use se_store::*;
use se_types::{Read, SessionId, remote::*};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/capture_fixture.rs"]
#[allow(dead_code, reason = "only typed session helpers are used")]
mod capture;

type Boxed<T> = Result<T, Box<dyn std::error::Error>>;

struct World {
    f: Fixture,
    d: SqliteDirect,
    lease: std::sync::Arc<Lease>,
    session: SessionId,
}

impl World {
    fn new() -> Boxed<Self> {
        let f = Fixture::new()?;
        let (d, lease) = f.direct()?;
        let session = capture::session()?;
        let mut world = Self {
            f,
            d,
            lease,
            session: session.clone(),
        };
        let sender = world.f.a.clone();
        world.owner(vec![
            capture::prepared(&world.f, &session, &sender),
            capture::activated(&session)?,
        ])?;
        Ok(world)
    }
    fn commit(
        &mut self,
        door: Door,
        admission: Admission,
        key: Option<String>,
        bodies: Vec<EventBody<InputText>>,
    ) -> Boxed<CommitReceipt> {
        let session = admission.session.clone();
        let request = key.map(|key| request(&key)).transpose()?;
        let mut batch = self.f.batch(admission, request, bodies)?;
        for event in &mut batch.events {
            event.header.door = door;
            event.header.session = session.clone();
        }
        Ok(self.d.append(batch, &*self.lease)?)
    }
    fn owner(&mut self, bodies: Vec<EventBody<InputText>>) -> Boxed<CommitReceipt> {
        let admission = self.f.owner_project();
        self.commit(
            Door::Host,
            admission,
            Some(format!("owner-{}", serial())),
            bodies,
        )
    }
    fn started(&mut self, helper: &RemoteHelper, key: &str) -> Boxed<CommitReceipt> {
        let mut admission = self.f.admission(
            Scope::Project(self.f.project.clone()),
            Actor::Agent(helper.source.agent.clone()),
        );
        admission.session = Some(self.session.clone());
        let change = MailboxChange::HelperStarted {
            record: helper.clone(),
        };
        self.commit(
            Door::Host,
            admission,
            Some(key.into()),
            vec![EventBody::RemoteMailboxRecorded { change }],
        )
    }
    fn waiting(&self) -> Boxed<Vec<RemoteHelper>> {
        let reader = present(SqliteFactory::open_reader(&self.f.options)?)?;
        let phase = reader.read_phase()?;
        let source = self.source();
        let (page, more) = phase.remote_helper_page(&source, 0, 20)?;
        assert!(!more);
        assert_eq!(phase.has_remote_mail_for(&source)?, !page.is_empty());
        assert_eq!(phase.has_remote_mail_contacts()?, !page.is_empty());
        phase.close()?;
        Ok(page.into_iter().map(|(helper, _)| helper).collect())
    }
    fn source(&self) -> RemoteAgentAddress {
        RemoteAgentAddress {
            host: RemoteHostId(se_types::Sha256::from_bytes([31; 32])),
            project: self.f.project.clone(),
            agent: self.f.a.clone(),
        }
    }
    fn helper(&self) -> Boxed<RemoteHelper> {
        Ok(RemoteHelper {
            source: self.source(),
            peer: RemoteHostId(se_types::Sha256::from_bytes([32; 32])),
            target: RemoteTarget {
                project: se_types::ProjectId::from_parts(1_700_000_000_000 + serial(), [33; 10])?,
                agent: agent()?,
            },
            session: capture::session()?,
            name: "tmp-helper-1".into(),
            alias: "box".into(),
            expires_at_us: 1_700_000_000_000_000,
        })
    }
}

fn notice(to: &se_types::AgentId) -> Boxed<EventBody<InputText>> {
    Ok(EventBody::MessageSent {
        message: message()?,
        recipient: Actor::Agent(to.clone()),
        body: InputText::Inline("[StateEngine automated notice] it finished".into()),
        kind: "done".into(),
        refs: vec![],
        reply_to: None,
        quiet: false,
    })
}

fn over(helper: &RemoteHelper) -> EventBody<InputText> {
    EventBody::RemoteMailboxRecorded {
        change: MailboxChange::HelperEnded {
            helper: helper.id(),
        },
    }
}

/// Protects: retries of either write change nothing, and a wait never ends
/// without its notice, nor twice.
#[test]
fn a_wait_ends_once_and_only_with_the_notice_to_its_sender() -> Check {
    let mut w = World::new()?;
    let (one, two) = (w.helper()?, w.helper()?);
    w.started(&one, "start-1")?;
    let again = w.started(&one, "start-1")?;
    assert!(matches!(again.state, CommitState::Replayed));
    w.started(&two, "start-2")?;
    let ids = |helpers: Vec<RemoteHelper>| -> Vec<_> {
        helpers.into_iter().map(|helper| helper.session).collect()
    };
    assert_eq!(
        ids(w.waiting()?),
        [one.session.clone(), two.session.clone()]
    );

    let (sender, other) = (w.f.a.clone(), w.f.b.clone());
    for wrong in [
        vec![over(&one)],
        vec![notice(&other)?, over(&one)],
        vec![over(&one), notice(&sender)?],
        vec![notice(&sender)?, over(&one), over(&two)],
    ] {
        assert!(w.owner(wrong).is_err());
    }
    let agent = w.f.admission(
        Scope::Project(w.f.project.clone()),
        Actor::Agent(sender.clone()),
    );
    assert!(
        w.commit(
            Door::Host,
            agent,
            Some("own".into()),
            vec![notice(&sender)?, over(&one)]
        )
        .is_err(),
        "an agent cannot end its own wait"
    );
    let owner = w.f.owner_project();
    assert!(
        w.commit(
            Door::Cli,
            owner.clone(),
            Some("cli".into()),
            vec![notice(&sender)?, over(&one)]
        )
        .is_err(),
        "only the host ends a wait"
    );
    assert_eq!(w.waiting()?.len(), 2);

    let end = |w: &mut World| {
        let bodies = vec![notice(&sender)?, over(&one)];
        w.commit(Door::Host, owner.clone(), Some("end-1".into()), bodies)
    };
    end(&mut w)?;
    assert!(matches!(end(&mut w)?.state, CommitState::Replayed));
    assert!(
        w.owner(vec![notice(&sender)?, over(&one)]).is_err(),
        "a settled wait takes no second notice"
    );
    assert_eq!(ids(w.waiting()?), std::slice::from_ref(&two.session));
    // The original start replays from its receipt; it does not wait again.
    w.started(&one, "start-1")?;
    assert_eq!(ids(w.waiting()?), [two.session]);
    w.d.close()?;
    Ok(())
}

/// Protects: nobody is left to tell once the sender is retired, so nothing
/// keeps following its helpers; other agents' waits stay.
#[test]
fn a_retired_sender_leaves_no_wait_behind() -> Check {
    let mut w = World::new()?;
    let temporary = agent()?;
    let (owner, creator) = (w.f.owner.clone(), w.f.a.clone());
    w.owner(vec![EventBody::PrincipalRegistered {
        principal: Actor::Agent(temporary.clone()),
        kind: PrincipalKind::Agent,
        owner,
        created_by: Some(Actor::Agent(creator)),
        name: "Temporary".into(),
        role: String::new(),
        ephemeral: Some(EphemeralSpec {
            one_shot: false,
            ttl_seconds: 3600,
            idle_ttl: false,
            worktree: None,
        }),
        expected: Expected::Absent,
    }])?;
    let kept = w.helper()?;
    w.started(&kept, "kept")?;
    let mut gone = w.helper()?;
    gone.source.agent = temporary.clone();
    let session = capture::session()?;
    let prepared = capture::prepared(&w.f, &session, &temporary);
    w.owner(vec![prepared, capture::activated(&session)?])?;
    let saved = std::mem::replace(&mut w.session, session.clone());
    w.started(&gone, "gone")?;
    w.session = saved;
    w.owner(vec![EventBody::SessionEnded {
        session: session.clone(),
        expected: revision(2)?,
        reason: InputText::Inline("over".into()),
        final_turn: None,
        final_cursor: None,
    }])?;
    let waits = |w: &World, source: &RemoteAgentAddress| -> Boxed<bool> {
        let reader = present(SqliteFactory::open_reader(&w.f.options)?)?;
        let phase = reader.read_phase()?;
        let waits = phase.has_remote_mail_for(source)?;
        phase.close()?;
        Ok(waits)
    };
    assert!(waits(&w, &gone.source)?);
    w.owner(vec![EventBody::AgentRetired {
        agent: temporary,
        reason: RetirementReason::Expired,
        final_session: Some(session),
    }])?;
    assert!(!waits(&w, &gone.source)?);
    assert_eq!(w.waiting()?.len(), 1);
    let agent = gone.source.agent.clone();
    assert!(w.owner(vec![notice(&agent)?, over(&gone)]).is_err());
    w.d.close()?;
    Ok(())
}

/// Protects: the far machine tells running, ended with its notice and ended
/// without one apart, and passes on only the notice its own host wrote.
#[test]
fn an_ending_is_read_from_the_commit_that_retired_the_helper() -> Check {
    let mut w = World::new()?;
    let mut endings = Vec::new();
    for told in [true, false] {
        let helper = agent()?;
        let (owner, creator) = (w.f.owner.clone(), w.f.a.clone());
        w.owner(vec![EventBody::PrincipalRegistered {
            principal: Actor::Agent(helper.clone()),
            kind: PrincipalKind::Agent,
            owner: owner.clone(),
            created_by: Some(Actor::Agent(creator)),
            name: format!("Helper {told}"),
            role: String::new(),
            ephemeral: Some(EphemeralSpec {
                one_shot: false,
                ttl_seconds: 3600,
                idle_ttl: false,
                worktree: None,
            }),
            expected: Expected::Absent,
        }])?;
        let target = RemoteTarget {
            project: w.f.project.clone(),
            agent: helper.clone(),
        };
        let read = |w: &World| -> Boxed<Option<HelperEnding>> {
            let reader = present(SqliteFactory::open_reader(&w.f.options)?)?;
            let phase = reader.read_phase()?;
            let ending = phase.helper_ending(&target)?;
            phase.close()?;
            Ok(ending)
        };
        assert!(read(&w)?.is_none(), "not retired yet");
        let mut bodies = vec![EventBody::AgentRetired {
            agent: helper,
            reason: RetirementReason::Cancelled,
            final_session: None,
        }];
        if told {
            bodies.insert(0, notice(&w.f.a.clone())?);
        }
        w.owner(bodies)?;
        endings.push(read(&w)?.ok_or("retired")?);
    }
    assert!(
        endings
            .iter()
            .all(|ending| ending.reason == RetirementReason::Cancelled)
    );
    assert!(
        matches!(&endings[0].notice, Read::Present { value } if value.ends_with("it finished"))
    );
    assert!(matches!(&endings[1].notice, Read::Absent { .. }));
    w.d.close()?;
    Ok(())
}
