//! Read-only remote Atlas queries over paired SSH.
//! Every query re-verifies the active grant, project scope, active repository
//! state, and coordination-home exclusion in a fresh SQLite read pin before
//! touching Atlas, and executes strictly read-only with project records excluded.
use super::*;
use se_store::{Actor, Admission, Scope};
use se_types::{Result, SeError, remote::*};

impl Service {
    pub(crate) async fn atlas(
        &self,
        request: auth::AuthorizedRemoteRequest,
    ) -> Result<RemoteAtlasResult> {
        let RemoteRequest::Atlas(input) = request.request() else {
            return Err(SeError::invalid(
                "remote Atlas",
                "an authorized read-only remote Atlas request",
            ));
        };
        let input = (**input).clone();
        if request.admission().verb() != &RemoteVerb::List
            || request.admission().project() != Some(&input.project)
        {
            return Err(se_core::scope::unreadable(
                "remote Atlas scope",
                "requested project is outside the machine session's scope; select an authorized project",
            ));
        }
        let grant = request.admission().grant().clone();
        let service = self.clone();
        self.blocking(move || execute(&service, &grant, input))
            .await
    }
}

fn execute(
    service: &Service,
    grant: &se_store::remote::GrantRecord,
    input: RemoteAtlas,
) -> Result<RemoteAtlasResult> {
    input.validate()?;
    let now = session::now()?;
    let roots = service.store.read(|phase| {
        phase.remote_atlas_project(&grant.grant, grant.authority_revision, &input.project, now)
    })?;
    if !service.router.execution.atlas.is_available() {
        return Err(se_core::scope::unreadable(
            "remote Atlas",
            "Atlas is not available on this destination host",
        ));
    }
    let atlas_read = se_core::ops::remote::remote_atlas_read(&input.query)?;
    let admission = Admission {
        actor: Actor::Remote(grant.principal.clone()),
        scope: Scope::Project(input.project.clone()),
        session: None,
        generation: service.router.execution.generation.get(),
    };
    let output = crate::atlas_queries::remote_owner_read(
        &service.router.execution.atlas,
        &atlas_read,
        &roots,
        &admission,
    )?;
    let body = se_core::ops::remote::remote_atlas_body(output)?;
    let result = RemoteAtlasResult {
        schema: RemoteAtlasResult::SCHEMA.into(),
        body,
    };
    let cap = remote_atlas_wire_cap() as usize;
    let encoded_len = match wire::encode(&result, wire::Phase::Authenticated) {
        Ok(encoded) => encoded.len(),
        Err(error) if error.code() == se_types::Code::InputTooLarge => {
            return Err(se_core::scope::unreadable_with(
                "remote Atlas response",
                &format!("encoded wire reply exceeds the {cap}-byte remote frame limit"),
                "narrow the query or lower byte_budget",
            ));
        }
        Err(error) => return Err(error),
    };
    if encoded_len > cap {
        return Err(se_core::scope::unreadable_with(
            "remote Atlas response",
            &format!(
                "encoded wire reply is {encoded_len} bytes; remote frame limit is {cap} bytes"
            ),
            "narrow the query or lower byte_budget",
        ));
    }
    Ok(result)
}
