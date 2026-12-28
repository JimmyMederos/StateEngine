//! Session and capability provisioning are authenticated, original-identity
//! operations. A disconnected write is reconciled by reading that same object.
use super::*;
use http::Method;
use se_harness::grapt_process::{Control, Images, sandbox};
use se_proc::{NetworkPolicy, WritePolicy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;

struct BuiltPolicy {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    hash: [u8; 32],
    protect_git: bool,
}

impl<H: HostPort> Coordinator<'_, H> {
    pub(crate) async fn configure_grapt(
        &self,
        service: &mut Service,
        request: &se_harness::HarnessRequest,
        images: &Arc<std::sync::Mutex<Images>>,
        deadline: &Deadline,
    ) -> Result<()> {
        let built = self.build_grapt_policy(service, request)?;
        self.publish_grapt_policy(service, &built, deadline).await?;
        if built.protect_git {
            self.verify_grapt_git_sandbox(service, request, images, deadline)
                .await?;
        }
        Ok(())
    }
    fn build_grapt_policy(
        &self,
        service: &Service,
        request: &se_harness::HarnessRequest,
    ) -> Result<BuiltPolicy> {
        let secret = |secret: &se_types::Secret| -> Result<String> {
            std::str::from_utf8(secret.expose())
                .map(str::to_owned)
                .map_err(|_| error("Grapt MCP configuration", "credential encoding differs"))
        };
        let roots = match &request.policy.writes {
            se_proc::WritePolicy::Workspace { roots, .. } => roots
                .iter()
                .map(|path| {
                    path.to_str().map(str::to_owned).ok_or_else(|| {
                        error("Grapt workspace policy", "this API requires UTF-8 paths")
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            _ => Vec::new(),
        };
        let mut permission = json!({});
        if matches!(request.policy.writes, WritePolicy::ReadOnly { .. }) {
            permission = json!({"edit":"deny", "shell":"deny", "execute":"deny", "external_directory":"deny"});
        }
        if request.policy.network == NetworkPolicy::Offline {
            permission["webfetch"] = json!("deny");
            permission["websearch"] = json!("deny");
        }
        let git_write = self
            .configuration
            .profiles
            .get(&request.profile.named_profile)
            .is_some_and(|profile| profile.git_write);
        let protect_git =
            matches!(request.policy.writes, WritePolicy::Workspace { .. }) && !git_write;
        let mut value = json!({
            "sandbox": {"enabled":!matches!(request.policy.writes, se_proc::WritePolicy::NamedUnrestricted { .. }), "network":request.policy.network == se_proc::NetworkPolicy::Allow, "writable_roots":roots},
            "permission":permission,
            "mcp":{"stateengine":{
                "type":"remote", "url":format!("http://127.0.0.1:{}/mcp", self.http_port),
                "headers":{"Authorization":format!("Bearer {}",secret(&request.mcp_bearer)?),"X-StateEngine-Session-Proof":secret(&request.launch_credential)?},
                // The bound document reader requires identity coordinates for
                // both transports; remote MCP does not inherit this map.
                "environment":{"STATEENGINE_PROJECT_ID":request.identity.project,"STATEENGINE_AGENT_ID":request.identity.agent,"SECODE_SESSION_ID":service.journal.vendor_session},
            }},
        });
        if protect_git {
            value["sandbox"]["git_metadata_read_only"] = json!(true);
        }
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&value).map_err(|e| error("Grapt policy encoding", e))?,
        );
        let hash = Sha256::digest(bytes.as_slice()).into();
        Ok(BuiltPolicy {
            bytes,
            hash,
            protect_git,
        })
    }
    async fn publish_grapt_policy(
        &self,
        service: &mut Service,
        built: &BuiltPolicy,
        deadline: &Deadline,
    ) -> Result<()> {
        let hash = built.hash;
        if service
            .journal
            .policy_sha256
            .is_some_and(|found| *found.as_bytes() != hash)
        {
            return Err(error(
                "Grapt policy retry",
                "the original policy differs; settle its original session before replacement",
            ));
        }
        service.journal.policy_sha256 = Some(se_types::Sha256::from_bytes(hash));
        service.persist(self.host, deadline).await?;
        let previous = service
            .journal
            .previous_policy_sha256
            .map(|hash| *hash.as_bytes());
        let profile = service.journal.profile.to_local()?;
        let bytes = built.bytes.clone();
        self.host
            .run_blocking(deadline, move || {
                let files = se_proc::NativeProfileFiles::open(&profile)
                    .map_err(|e| error("Grapt policy custody", e))?;
                let path = profile.join("host-policy.json");
                if let Some(observed) = files
                    .sha256(&path)
                    .map_err(|e| error("Grapt policy acquisition", e))?
                {
                    if observed != hash {
                        if previous != Some(observed) {
                            return Err(error(
                                "Grapt policy readback",
                                "protected policy changed; no overwrite",
                            ));
                        }
                        files
                            .replace(&path, observed, &bytes)
                            .map_err(|e| error("Grapt settled policy replacement", e))?;
                    }
                } else {
                    let mut staged = files
                        .create_staging(&profile)
                        .map_err(|e| error("Grapt policy staging", e))?;
                    // Publication flushes the staged data before moving its name.
                    staged
                        .file
                        .write_all(&bytes)
                        .map_err(|e| error("Grapt policy write", e))?;
                    drop(staged.file);
                    files
                        .publish_no_replace(&staged.path, &path)
                        .map_err(|e| error("Grapt policy publication", e))?;
                }
                let observed = files
                    .sha256(&path)
                    .map_err(|e| error("Grapt policy readback", e))?
                    .ok_or_else(|| {
                        error("Grapt policy readback", "policy absent after publication")
                    })?;
                if observed != hash {
                    return Err(error("Grapt policy readback", "published policy differs"));
                }
                Ok(())
            })
            .await?;
        service.journal.previous_policy_sha256 = None;
        service.persist(self.host, deadline).await
    }
    async fn verify_grapt_git_sandbox(
        &self,
        service: &Service,
        request: &se_harness::HarnessRequest,
        images: &Arc<std::sync::Mutex<Images>>,
        deadline: &Deadline,
    ) -> Result<()> {
        let server = self
            .grapt_server_invocation(images, "Grapt sandbox policy", deadline)
            .await?;
        let profile = service.journal.profile.to_local()?;
        let directory = request.cwd.to_local()?;
        let observed = self
            .launch_shutdown
            .readiness(sandbox::inspect(server, &profile, &directory, deadline))
            .await?;
        let mut expected = vec![directory, profile.with_extension("scratch")];
        if let WritePolicy::Workspace { roots, .. } = &request.policy.writes {
            expected.extend(roots.iter().cloned());
        }
        let expected = self
            .host
            .run_blocking(deadline, move || {
                let mut roots = expected
                    .into_iter()
                    .map(|path| {
                        se_proc::canonicalize_path(&path)
                            .map_err(|cause| error("Grapt saved writable root", cause))
                    })
                    .collect::<Result<Vec<_>>>()?;
                roots.sort();
                roots.dedup();
                Ok(roots)
            })
            .await?;
        sandbox::verify(
            &observed,
            &expected,
            request.policy.network == NetworkPolicy::Allow,
        )
    }
    pub(crate) async fn provision_grapt(
        &self,
        service: &mut Service,
        request: &se_harness::HarnessRequest,
        registration: &readiness::Registration,
        deadline: &Deadline,
    ) -> Result<String> {
        let control = service
            .control
            .clone()
            .ok_or_else(|| error("Grapt provisioning", "authenticated control absent"))?;
        let session = service.journal.vendor_session.clone();
        let saved = self
            .ensure_grapt_session(service, &control, request, &session, deadline)
            .await?;
        // Retain authenticated service custody before later provisioning can
        // fail. An unbound session does not publish client readiness or
        // authorize any initial input.
        let binding = control.binding(&session, deadline).await?;
        registration.require_same(&binding.service)?;
        prepare::record_grapt_identity(service, binding.service)?;
        service.persist(self.host, deadline).await?;
        let actual_model = verify_grapt_model(&saved, request.profile.model.as_deref())?;
        self.apply_grapt_session_policy(service, &control, request, &session, deadline)
            .await?;
        Ok(actual_model)
    }
    async fn ensure_grapt_session(
        &self,
        service: &mut Service,
        control: &Control,
        request: &se_harness::HarnessRequest,
        session: &str,
        deadline: &Deadline,
    ) -> Result<Value> {
        if !service.journal.session_create_attempted
            && matches!(request.resume, se_types::Read::Absent { .. })
        {
            service.journal.session_create_attempted = true;
            service.persist(self.host, deadline).await?;
            let directory = request.cwd.to_local()?;
            let directory = directory
                .to_str()
                .ok_or_else(|| error("Grapt workspace", "the native API requires a UTF-8 path"))?;
            let mut body = json!({"id":session,"location":{"directory":directory}});
            if let Some(model) = &request.profile.model {
                body["model"] = model_reference(model)?;
            }
            let write = control
                .request(Method::POST, &["api", "session"], Some(&body), deadline)
                .await;
            if let Err(original) = write {
                // An explicit session ID is already reserved. Read only that
                // identity; never substitute a new ID or another create call.
                control
                    .read(&["api", "session", session], deadline)
                    .await
                    .map_err(|read| read.with_cause(original))?;
            }
        }
        let saved = control.read(&["api", "session", session], deadline).await?;
        let saved = saved
            .get("data")
            .cloned()
            .ok_or_else(|| error("Grapt saved session", "response data absent"))?;
        let directory = request.cwd.to_local()?;
        let observed_directory = saved
            .pointer("/location/directory")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| error("Grapt saved workspace", "directory absent"))?;
        let same_directory = self
            .host
            .run_blocking(deadline, move || {
                let expected = directory
                    .canonicalize()
                    .map_err(|e| error("Grapt expected workspace", e))?;
                let observed = observed_directory
                    .canonicalize()
                    .map_err(|e| error("Grapt saved workspace", e))?;
                Ok(expected == observed)
            })
            .await?;
        if saved["id"] != session || !same_directory {
            return Err(error(
                "Grapt saved session",
                "original session or workspace differs; no initial input was offered",
            ));
        }
        Ok(saved)
    }
    async fn apply_grapt_session_policy(
        &self,
        service: &mut Service,
        control: &Control,
        request: &se_harness::HarnessRequest,
        session: &str,
        deadline: &Deadline,
    ) -> Result<()> {
        let preset = match request.policy.writes {
            WritePolicy::ReadOnly { .. } => "inspect",
            WritePolicy::NamedUnrestricted { .. } => "bypass",
            WritePolicy::Workspace { .. } => "maintainer",
        };
        let preset_body = json!({"preset":preset});
        control
            .request(
                Method::POST,
                &["api", "session", session, "preset"],
                Some(&preset_body),
                deadline,
            )
            .await?;
        let observed = control
            .read(&["api", "session", session, "preset"], deadline)
            .await?;
        if observed.pointer("/data/effective").and_then(Value::as_str) != Some(preset) {
            return Err(error(
                "Grapt effective permission preset",
                "saved effective preset differs",
            ));
        }
        let identity = json!({"scope":"project","project_id":request.identity.project,"agent_id":request.identity.agent});
        let entry = [
            "api",
            "session",
            session,
            "instructions",
            "entries",
            "stateengine-identity",
        ];
        control
            .request(
                Method::PUT,
                &entry,
                Some(&json!({"value":identity})),
                deadline,
            )
            .await?;
        let entries = control.read(&entry[..5], deadline).await?;
        if !entries["data"].as_array().is_some_and(|rows| {
            rows.iter()
                .any(|row| row["key"] == "stateengine-identity" && row["value"] == identity)
        }) {
            return Err(error(
                "Grapt context binding",
                "saved project/agent instruction differs",
            ));
        }
        let config = service.journal.profile.to_local()?.join("host-policy.json");
        control
            .put_session_capability(session, &request.launch_credential, &config, deadline)
            .await?;
        let binding = control.binding(session, deadline).await?;
        binding.require_ready()?;
        prepare::record_grapt_identity(service, binding.service)?;
        service.journal.capability_repair = None;
        service.live = Default::default();
        service.capability_failure = None;
        service.capability_check_at = None;
        service.persist(self.host, deadline).await
    }
}
fn verify_grapt_model(saved: &Value, requested: Option<&str>) -> Result<String> {
    let provider = saved.pointer("/model/providerID").and_then(Value::as_str);
    let model = saved.pointer("/model/id").and_then(Value::as_str);
    if let Some(requested) = requested {
        if saved.get("model") != Some(&model_reference(requested)?) {
            return Err(error(
                "Grapt saved model",
                "the saved model differs from the requested provider/model; no initial input was offered",
            ));
        }
    } else if provider.is_none() || model.is_none() {
        return Err(error(
            "Grapt saved model",
            "no configured provider/model is saved; connect an Grapt provider and select its private seed profile before launching",
        ));
    }
    let provider = provider.ok_or_else(|| error("Grapt actual model", "provider ID absent"))?;
    let model = model.ok_or_else(|| error("Grapt actual model", "model ID absent"))?;
    Ok(format!("{provider}/{model}"))
}
fn model_reference(model: &str) -> Result<Value> {
    let (provider, model) = model
        .split_once('/')
        .filter(|(provider, model)| !provider.is_empty() && !model.is_empty())
        .ok_or_else(|| {
            error(
                "Grapt model selection",
                "set a provider/model reference or use the provider profile's saved default",
            )
        })?;
    Ok(json!({"providerID":provider,"id":model}))
}
