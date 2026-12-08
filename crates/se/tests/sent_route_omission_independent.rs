//! A sender listing its sent mail must omit the recipient's private saved
//! reply route per row, never fail the whole listing (issue 182).
//!
//! This build records no channel fact, so a saved route can only be history it
//! inherited. The fixture seeds the row the way a build that ran a phone
//! transport would have left it, then checks the route stays private.
#![cfg(any(target_os = "linux", windows))]

#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
use se_core::commit::Cx;
use se_core::ops::{MessageBox, MessageList, MessageView, message};
use se_store::*;
use se_types::MessageId;

type Check = Result<(), Box<dyn std::error::Error>>;

/// Canonical identifiers are stored as the raw UUIDv7 bytes of their suffix, so
/// a seeded row matches the keyed bytes the read path derives from the same ID.
fn stored(wire: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (_, suffix) = wire
        .split_once('_')
        .ok_or("a canonical identifier carries its kind prefix")?;
    let hex = suffix.replace('-', "").into_bytes();
    if hex.len() != 32 {
        return Err("a canonical identifier is one UUIDv7".into());
    }
    let mut bytes = Vec::with_capacity(16);
    for pair in hex.chunks(2) {
        bytes.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(bytes)
}

const CONNECTION: &str = "chn_11111111-1111-7111-8111-111111111111";
const CREDENTIAL: &str = "ccr_22222222-2222-7222-8222-222222222222";
const RECEIPT: &str = "chr_33333333-3333-7333-8333-333333333333";

/// Seed the one shape the route read answers: a paired binding that saved
/// `saved` as incoming mail for this project's owner.
fn seed_saved_route(f: &Fixture, saved: &MessageId) -> Check {
    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    let head: i64 = db.query_row("SELECT MAX(seq) FROM events", [], |row| row.get(0))?;
    let state = serde_json::json!({
        "connector": "telegram",
        "owner": f.owner.as_str(),
        "bot": { "id": "23", "username": "demo_bot", "display_name": "Demo" },
        "pairing": { "kind": "paired" },
        "revision": 3,
        "credential_removed": false,
    })
    .to_string();
    let disposition = serde_json::json!({
        "kind": "saved",
        "receipt": RECEIPT,
        "message": saved.as_str(),
    })
    .to_string();
    let project = stored(f.project.as_str())?;
    let owner = stored(f.owner.as_str())?;
    let mail = stored(saved.as_str())?;
    db.execute(
        "INSERT INTO channel_connections(id,project_id,owner_id,connector,bot_id,credential_id,credential_revision,revision,active,credential_removed,state_json,saved_count,last_seq) VALUES(?1,?2,?3,'telegram',?4,?5,1,3,1,0,?6,1,?7)",
        rusqlite::params![CONNECTION, project, owner, "23", CREDENTIAL, state, head],
    )?;
    db.execute(
        "INSERT INTO channel_updates(bot_id,update_id,cursor,connection_id,handled_seq,disposition,receipt_id,message_id,pending,status_due_at_us) VALUES(?1,'100',NULL,?2,?3,?4,?5,?6,1,NULL)",
        rusqlite::params!["23", CONNECTION, head, disposition, RECEIPT, mail],
    )?;
    Ok(())
}

/// Deliver the phone ask and its reply, then seed the route that binds the ask
/// to its paired binding.
fn deliver_and_seed(f: &Fixture) -> Result<(MessageId, MessageId), Box<dyn std::error::Error>> {
    let (mut writer, lease) = f.direct()?;
    // A real project registers its owner at project scope; the fixture does not.
    writer.append(
        f.batch(
            f.owner_project(),
            Some(request("owner-project")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Human(f.owner.clone()),
                kind: PrincipalKind::Human,
                owner: f.owner.clone(),
                created_by: None,
                name: "owner".into(),
                role: "owner".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    let phone = message()?;
    writer.append(
        f.send(
            Actor::Human(f.owner.clone()),
            Actor::Agent(f.a.clone()),
            phone.clone(),
            "Please do this and send a linked reply to my phone",
            "update-100",
        )?,
        &*lease,
    )?;
    let reply = message()?;
    writer.append(
        f.send(
            Actor::Agent(f.a.clone()),
            Actor::Human(f.owner.clone()),
            reply.clone(),
            "Replying to the phone ask.",
            "reply-key",
        )?,
        &*lease,
    )?;
    writer.close()?;
    drop(lease);
    seed_saved_route(f, &phone)?;
    Ok((phone, reply))
}

fn listing(mailbox: MessageBox) -> MessageList {
    MessageList {
        cli_list: false,
        view: MessageView::All,
        mailbox,
        from: None,
        kind: None,
        full: true,
        limit: 20,
        preview_chars: None,
        cursor: None,
        newest: false,
        owner_to: None,
    }
}

#[test]
fn sender_sent_listing_omits_the_recipient_phone_route() -> Check {
    let f = Fixture::new()?;
    let (phone, reply) = deliver_and_seed(&f)?;
    let admission = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone()));
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;

    // One snapshot at a time: the store budgets two finite read slots, and a
    // live request holds one for its lifetime.
    //
    // Sender lists its sent box: on base the recipient-private route read
    // fails the whole page; the fix omits the route on every row.
    {
        let mut sent_view = reader.snapshot(f.self_scope(&f.a))?;
        let sent = message::list(
            listing(MessageBox::Sent),
            &mut Cx {
                read: &mut sent_view,
                admission: &admission,
            },
        )?;
        let rows = sent.page.items();
        assert!(rows.iter().any(|row| row.id == reply), "reply row missing");
        for row in rows {
            assert!(
                row.channel_reply.is_none(),
                "sender view exposes the recipient-private route: {}",
                row.id
            );
        }
    }

    // The recipient still sees its own route in its inbox.
    {
        let mut inbox_view = reader.snapshot(f.self_scope(&f.a))?;
        let inbox = message::list(
            listing(MessageBox::Inbox),
            &mut Cx {
                read: &mut inbox_view,
                admission: &admission,
            },
        )?;
        let phone_row = inbox
            .page
            .items()
            .iter()
            .find(|row| row.id == phone)
            .ok_or("phone row missing from recipient inbox")?;
        let route = phone_row
            .channel_reply
            .as_ref()
            .ok_or("recipient lost its own channel route")?;
        // No phone transport runs, so the saved route is history, never live.
        assert!(!route.active);
        assert!(route.instruction.contains("does not reach that phone"));
        assert_eq!(route.reply_to, phone);
    }

    // A foreign agent still cannot read the route at the store port.
    {
        let mut foreign = reader.snapshot(f.self_scope(&f.b))?;
        let denied = foreign
            .channel_reply_route(&phone)
            .err()
            .ok_or("foreign agent read the recipient-private route")?;
        assert_eq!(denied.code, StoreErrorCode::ScopeMismatch);
    }

    // The native Owner still sees the route.
    {
        let mut owner_view = reader.snapshot(f.scoped(Visibility::Owner))?;
        let route = owner_view
            .channel_reply_route(&phone)?
            .ok_or("owner lost the channel route")?;
        assert!(route.active);
        assert_eq!(route.owner, f.owner);
    }
    Ok(())
}
