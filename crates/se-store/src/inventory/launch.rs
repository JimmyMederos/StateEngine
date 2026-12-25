//! A finite native Owner inventory; it is never exposed through agent grants.
use super::*;
use crate::remote::LaunchPermission;
use se_types::{Read, remote::*};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedLaunchProfile {
    pub provider: crate::Provider,
    pub permission: crate::PermissionProfile,
    pub name: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchCandidate {
    pub target: RemoteTarget,
    pub project_name: String,
    pub agent_name: String,
    pub profile: Read<SavedLaunchProfile>,
    pub permission: Read<LaunchPermission>,
    /// The saved profile under this machine's configuration, as its Owner
    /// reviews it; the host resolves it from `saved`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<se_types::remote::LaunchReview>,
    /// The exact saved profile and revision behind `profile`; never sent.
    #[serde(skip)]
    pub saved: Option<(crate::Revision, crate::Profile)>,
}

impl LaunchCandidate {
    /// Whether the Owner's consent is allowed and covers the current review.
    /// Consent to an earlier profile or configuration needs a fresh allow.
    pub fn consent_current(&self) -> bool {
        matches!(&self.permission, Read::Present { value }
            if value.allowed && value.reviewed.is_some() && value.reviewed == self.review)
    }
}

/// Compare launch permission cursors in their wire inventory order. Historical
/// identities sort by their scoped storage keys, like the destination query.
pub fn launch_cursor_key(target: &RemoteTarget) -> se_types::Result<([u8; 16], [u8; 16])> {
    use crate::identity::historical_key;

    let project = target
        .project
        .canonical_bytes()?
        .unwrap_or_else(|| historical_key("project", target.project.as_str(), &[0]));
    let agent = target.agent.canonical_bytes()?.unwrap_or_else(|| {
        let mut scope = [1; 17];
        scope[1..].copy_from_slice(&project);
        historical_key("agent", target.agent.as_str(), &scope)
    });
    Ok((project, agent))
}

impl ReadPhase {
    pub fn remote_launch_candidates(
        &self,
        grant: &RemoteGrantId,
        after: Option<&RemoteTarget>,
        limit: u16,
    ) -> StoreResult<(Vec<LaunchCandidate>, bool)> {
        ready(&self.info)?;
        if self.info.schema_version < 11 || !(1..=4).contains(&limit) {
            return Err(invalid("launch inventory schema or finite page size"));
        }
        grant_at(&self.db, grant)?.ok_or_else(denied)?;
        let after = after
            .map(|target| {
                let p = crate::identity::key(
                    &self.db,
                    "project",
                    target.project.as_str(),
                    &[0],
                    false,
                )?;
                let scope = crate::identity::scope_key(
                    &self.db,
                    &Scope::Project(target.project.clone()),
                    false,
                )?;
                let a =
                    crate::identity::key(&self.db, "agent", target.agent.as_str(), &scope, false)?;
                Ok::<_, Box<StoreError>>((p, a))
            })
            .transpose()?;
        let home = crate::chief::not_home_at(&self.db, "p.project_id")?;
        let mut query=self.db.prepare(&format!("SELECT a.project_id,a.principal_id FROM principals a JOIN projects p USING(project_id) WHERE a.principal_kind='agent' AND p.state='active'{home} AND (?1 IS NULL OR a.project_id>?1 OR (a.project_id=?1 AND a.principal_id>?2)) ORDER BY a.project_id,a.principal_id LIMIT ?3")).map_err(sql)?;
        let rows = query
            .query_map(
                rusqlite::params![
                    after.as_ref().map(|(p, _)| p),
                    after.as_ref().map(|(_, a)| a),
                    i64::from(limit) + 1
                ],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .map_err(sql)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sql)?;
        let more = rows.len() > usize::from(limit);
        let candidates = rows
            .into_iter()
            .take(usize::from(limit))
            .map(|(p, a)| {
                let project = crate::identity::project_from_key(&self.db, &p)?;
                let scope =
                    crate::identity::scope_key(&self.db, &Scope::Project(project.clone()), false)?;
                let wire = crate::identity::wire(&self.db, "agent", &a, &scope)?;
                let agent = crate::identity::decode_agent(&self.db, wire, &scope)?;
                let target = RemoteTarget { project, agent };
                let facts = self.client_target_facts(&target)?;
                let agent_name = match facts.principal.current.body {
                    EventBody::PrincipalRegistered { name, .. }
                    | EventBody::PrincipalRenamed { name, .. }
                    | EventBody::PrincipalRoleUpdated { name, .. } => name,
                    _ => return Err(invalid("launch inventory principal metadata is unreadable")),
                };
                let mut saved = None;
                let profile = match facts.profile {
                    Read::Present { value } => match value.current.body {
                        EventBody::ProfileSaved { profile, .. } => {
                            let shown = SavedLaunchProfile {
                                provider: profile.provider,
                                permission: profile.permission,
                                name: profile.named_profile.clone(),
                            };
                            saved = Some((value.revision, profile));
                            Read::Present { value: shown }
                        }
                        _ => {
                            return Err(invalid(
                                "launch inventory saved profile metadata is unreadable",
                            ));
                        }
                    },
                    Read::Absent { checked } => Read::Absent { checked },
                    Read::Unreadable {
                        source,
                        reason,
                        error,
                    } => Read::Unreadable {
                        source,
                        reason,
                        error,
                    },
                    Read::Unknown { what } => Read::Unknown { what },
                };
                Ok(LaunchCandidate {
                    permission: self.remote_launch_permission(grant, &target)?,
                    target,
                    project_name: facts.project_name,
                    agent_name,
                    profile,
                    review: None,
                    saved,
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;
        Ok((candidates, more))
    }
}
