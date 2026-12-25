//! Reading how a helper ended is admitted by the recorded launch alone.
use super::*;
use se_store::remote::LaunchAttribution;
use se_types::{Read, remote::RemoteHelperOutcome};

/// Needs no scope verb or launch consent, so a pairing whose launch consent was
/// withdrawn still hears how its helper ended. A session this caller did not
/// start is admitted with no launch, which the host answers as absent.
pub fn authorize_helper_outcome(
    grant: GrantRecord,
    input: &RemoteHelperOutcome,
    launched: Read<LaunchAttribution>,
    now: i64,
) -> Result<RemoteAdmission> {
    require_current(&grant, now)?;
    let launched = match launched {
        Read::Present { value } => Some(value),
        Read::Absent { .. } => None,
        Read::Unknown { what: reason } | Read::Unreadable { reason, .. } => {
            return Err(scope::unreadable("remote launch record", &reason));
        }
    };
    grant.scope.validate()?;
    Ok(RemoteAdmission {
        grant,
        verb: RemoteVerb::List,
        targets: vec![input.target.clone()],
        project: None,
        launched,
    })
}
