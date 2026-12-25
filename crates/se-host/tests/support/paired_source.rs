//! A source agent's live credential and its host's saved pairing with one far
//! machine named `box`, as a real pairing leaves them.
use super::support::{session, *};
use se_host::remote::{
    auth::VerifiedLocalOwner,
    bindings::{ProtectedBindings, SavedBinding},
    keys::ProtectedCredential,
    *,
};
use se_store::*;
use std::{path::PathBuf, sync::Arc};

pub const NEAR: RemoteHostId = RemoteHostId(se_types::Sha256::from_bytes([31; 32]));
pub const FAR: RemoteHostId = RemoteHostId(se_types::Sha256::from_bytes([32; 32]));
/// The source agent's bearer token.
pub const TOKEN: &str = "source-independent";

pub fn seed_source_credential(
    f: &Fixture,
    session: &se_types::SessionId,
    credential: RecordId,
    at: i64,
) -> Check {
    let (mut direct, lease) = direct(f)?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(fixture::request("source-credential")?),
            vec![
                session::prepared(f, session, &f.a),
                session::activated(session)?,
                EventBody::CredentialIssued {
                    credential,
                    session: session.clone(),
                    purpose: "http".into(),
                    secret_sha256: {
                        use sha2::{Digest, Sha256};
                        Sha256::digest(TOKEN.as_bytes()).into()
                    },
                    expires_at_us: at + 300_000_000,
                    activation_deadline_us: at + 60_000_000,
                    expected: Expected::Absent,
                },
                EventBody::CredentialActivated {
                    credential,
                    session: session.clone(),
                    expected: revision(1)?,
                    first_request: Some(session::record()?),
                },
            ],
        )?,
        &*lease,
    )?;
    direct.close()?;
    drop(lease);
    Ok(())
}

pub fn source_binding(
    f: &Fixture,
    at: i64,
) -> Result<(Arc<ProtectedBindings>, PathBuf, RemoteHostId), Box<dyn std::error::Error>> {
    let owner = VerifiedLocalOwner::from_native(
        &f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        &se_core::admission::HumanTerminal::OutsideAgentTree,
    )?;
    let files = Arc::new(se_host::state_files::Files::open(
        &f.options.state_directory,
    )?);
    let records = Arc::new(ProtectedBindings::new(
        files.clone(),
        f.options.state_directory.clone(),
    ));
    let grant = RemoteGrantId::from_parts(1_700_000_000_000, [33; 10])?;
    let path = records.key_path(&grant);
    let key = ProtectedCredential::initialize(&owner, files, path.clone())?;
    let (source_host, host_id) = (NEAR, FAR);
    let device = MachineSession {
        host: host_id,
        grant,
        device: RemoteDeviceId::from_parts(1_700_000_000_000, [34; 10])?,
        subject: RemoteSubject::Machine { host: source_host },
        scope: RemoteScope {
            targets: vec![RemoteTarget {
                project: f.project.clone(),
                agent: f.b.clone(),
            }],
            verbs: vec![RemoteVerb::List],
        },
        authority_revision: 1,
        expires_at: se_types::UnixMicros::new((at + 300_000_000) as u64)?,
    };
    records.save(
        &owner,
        SavedBinding {
            connected: true,
            forward: Some(ssh::ForwardConfig {
                destination: "example.org".into(),
                local: "127.0.0.1:443".parse()?,
                remote_port: 443,
                command: "se remote __authorize".into(),
                host: host_id,
            }),
            alias: "box".into(),
            route: "127.0.0.1:443".parse()?,
            paired: device.clone(),
            credential_sha256: CredentialDigest(key.credential_sha256()),
        },
        None,
    )?;
    Ok((records, path, source_host))
}
