//! Source fences do not revoke the shared machine grant.
use super::*;

impl Security {
    /// Make read-only sources visible before releasing their first successful reply.
    pub(crate) async fn remember_read_source(&self, attribution: RemoteAttribution) -> Result<()> {
        use se_store::remote::SecurityTransition;
        let Some(source) = attribution.source.clone() else {
            return Ok(());
        };
        let store = self.store.clone();
        let lookup = source.clone();
        let known = crate::run_foreground(
            self.blocking.as_ref(),
            crate::SESSION_BLOCKING_TIMEOUT,
            move || store.read(|phase| phase.remote_source_observed(&lookup)),
        )
        .await?;
        if known {
            return Ok(());
        }
        let intent =
            observation_intent(&source, &attribution.grant, attribution.authority_revision);
        let digest = Sha256::digest(intent.to_string().as_bytes());
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
        }
        let key = se_types::IdempotencyKey::new(format!("remote-source-observed-{hex}"))?;
        self.store
            .commit(
                se_store::Actor::Remote(attribution.principal.clone()),
                key,
                SecurityTransition::SourceObserved {
                    attribution: Box::new(attribution),
                },
                intent,
            )
            .await?;
        Ok(())
    }

    pub(super) fn source_fences(
        &self,
        source: Option<&RemoteSourceSession>,
    ) -> Result<Vec<Arc<GrantFence>>> {
        let mut source_fences = source
            .into_iter()
            .flat_map(RemoteSourceSession::policy_addresses)
            .map(|address| self.source_fence(&address))
            .collect::<Result<Vec<_>>>()?;
        // Admit the parent first to avoid allocating child fences for a
        // revoked parent. Writer enqueue always locks in stable address order.
        if source.is_some_and(|source| {
            source
                .parent
                .as_ref()
                .is_some_and(|parent| parent > &source.agent)
        }) {
            source_fences.reverse();
        }
        Ok(source_fences)
    }

    pub fn source_fence(&self, address: &RemoteAgentAddress) -> Result<Arc<GrantFence>> {
        let (policy, pending) = self.store.read(|phase| {
            Ok((
                phase.remote_source_permission(address)?,
                phase.remote_source_revocation(address)?,
            ))
        })?;
        let (revision, allowed) = match policy {
            se_types::Read::Present { value } => (value.revision.value.get(), value.allowed),
            se_types::Read::Absent { .. } => (0, true),
            se_types::Read::Unreadable { .. } | se_types::Read::Unknown { .. } => {
                return Err(refused(
                    "source address permission is unreadable; the destination Owner must run se remote permissions --local in a terminal on the destination",
                ));
            }
        };
        match pending {
            se_types::Read::Present { .. } => {
                self.source_fence_at(address, revision, false)?;
                return Err(refused(
                    "this source address has an unresolved revocation and is blocked; its Owner can finish the revoke or explicitly allow it with se remote permissions --local in a terminal on the destination",
                ));
            }
            se_types::Read::Absent { .. } => (),
            _ => {
                return Err(refused(
                    "source revocation state is unreadable; its Owner must run se remote permissions --local in a terminal on the destination and resolve its reported error before access resumes",
                ));
            }
        }
        let fence = self.source_fence_with_limit(address, revision, allowed, true)?;
        if !allowed {
            return Err(source_denied());
        }
        drop(fence.output().map_err(|_| source_denied())?);
        Ok(fence)
    }

    pub fn source_fence_at(
        &self,
        address: &RemoteAgentAddress,
        revision: u64,
        allowed: bool,
    ) -> Result<Arc<GrantFence>> {
        self.source_fence_with_limit(address, revision, allowed, false)
    }

    fn source_fence_with_limit(
        &self,
        address: &RemoteAgentAddress,
        revision: u64,
        allowed: bool,
        admission: bool,
    ) -> Result<Arc<GrantFence>> {
        let key = serde_json::to_string(address)
            .map_err(|_| refused("source address cannot be encoded"))?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| refused("source security state poisoned"))?;
        if state.all_fenced {
            return Err(refused("remote access is fenced"));
        }
        // Keep revision tombstones: removing an idle entry would let a policy
        // read begun before a revoke recreate an obsolete open fence. The
        // admission budget belongs to one authenticated machine; native Owner
        // changes must still fence an address when that budget is exhausted.
        let fences = state.source_fences.entry(address.host.0.hex()).or_default();
        if let Some(cached) = fences.get(&key) {
            if cached.revision > revision {
                return Err(refused(
                    "source permission changed during admission; run se remote permissions --local in a terminal on the destination, then retry using the current policy",
                ));
            }
            if cached.revision == revision {
                if !allowed {
                    cached.fence.revoke()?;
                }
                return Ok(cached.fence.clone());
            }
            cached.fence.revoke()?;
        } else if admission && fences.len() >= 4096 {
            return Err(refused(
                "this machine reached its 4096-source admission capacity; existing sources and other machines still work; the destination Owner can restart the host to admit another source",
            ));
        }
        let fence = Arc::new(GrantFence::new());
        if !allowed {
            fence.revoke()?;
        }
        fences.insert(
            key,
            SourceFence {
                revision,
                fence: fence.clone(),
            },
        );
        Ok(fence)
    }
}

fn source_denied() -> se_types::SeError {
    se_types::SeError::new(se_types::Detail::CapabilityInvalid(
        se_types::details::CapabilityInvalid {
            subject: "source agent address permission".into(),
            reason: "the destination Owner revoked this source address".into(),
            next_step: "Ask the destination Owner to allow this address with se remote permissions --local in a terminal on the destination; reconnecting the machine does not restore agent access.".into(),
        },
    ))
}

fn observation_intent(
    source: &RemoteSourceSession,
    grant: &RemoteGrantId,
    revision: u64,
) -> serde_json::Value {
    serde_json::json!({
        "addresses": source.policy_addresses().collect::<Vec<_>>(),
        "grant": grant,
        "revision": revision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_types::{AgentId, Generation, ProjectId, SessionId, Sha256};

    #[test]
    fn watch_source_record_stays_keyed_to_addresses_across_session_changes() -> Result<()> {
        let grant = RemoteGrantId::from_parts(1, [1; 10])?;
        let mut source = RemoteSourceSession {
            host: RemoteHostId(Sha256::from_bytes([2; 32])),
            project: ProjectId::from_parts(1, [3; 10])?,
            agent: AgentId::from_parts(1, [4; 10])?,
            parent: Some(AgentId::from_parts(1, [5; 10])?),
            session: SessionId::from_parts(1, [6; 10])?,
            generation: Generation::new(1)?,
        };
        let first = observation_intent(&source, &grant, 1);
        source.session = SessionId::from_parts(2, [6; 10])?;
        source.generation = Generation::new(2)?;
        assert_eq!(observation_intent(&source, &grant, 1), first);
        source.parent = None;
        assert_ne!(observation_intent(&source, &grant, 1), first);
        Ok(())
    }
}
