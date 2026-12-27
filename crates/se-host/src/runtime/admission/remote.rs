use super::*;
impl AdmissionContext {
    pub(in crate::runtime) fn remote_owner(
        &self,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
        presence: Option<&crate::client::presence::OwnerPresence>,
        requires_terminal: bool,
    ) -> Result<crate::remote::auth::VerifiedLocalOwner> {
        self.with_read_phase(|phase| {
            let (admission, terminal) = self.caller(
                phase,
                CallerProof {
                    peer,
                    connection,
                    override_authority,
                    grant,
                    presence,
                },
                OwnerInventoryMode::Strict,
            )?;
            if requires_terminal {
                crate::remote::auth::VerifiedLocalOwner::from_native(&admission, &terminal)
            } else {
                crate::remote::auth::VerifiedLocalOwner::from_machine(&admission)
            }
        })
    }
}
