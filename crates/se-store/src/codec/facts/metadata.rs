//! Encode event metadata while payload text stays in its typed column.
use super::*;
use EventBody::*;

macro_rules! facts {
    ($($field:ident),+) => {
        json!({ $((stringify!($field)): $field),+ })
    };
}

// These optional fields must stay absent on legacy records: writing null or
// a default instead would change their canonical fingerprints.
fn with_ephemeral(mut facts: Value, ephemeral: &Option<EphemeralSpec>) -> Value {
    if let Some(mut spec) = ephemeral.clone() {
        // Store these beside the policy so older readers can still read it.
        if let Some(worktree) = spec.worktree.take() {
            facts["ephemeral_worktree"] = json!(worktree);
        }
        if std::mem::take(&mut spec.idle_ttl) {
            facts["ephemeral_idle"] = json!(true);
        }
        facts["ephemeral"] = json!(spec);
    }
    facts
}

fn notification(mut facts: Value, quiet: bool) -> Value {
    if quiet {
        facts["quiet"] = Value::Bool(true);
    }
    facts
}

// A single exhaustive match keeps new variants visible at compile time.
// Typed columns and compatibility exceptions have explicit encoders below.
macro_rules! define_metadata {
    (
        $( $kind:literal => $variant:ident { $( $field:ident $(: $reader:ident)? ),+ } )*
        typed {
            $( $tag:literal => $typed:ident { $($key:ident),+ $(; $($payload:ident),+)? } )*
        }
    ) => {
        pub fn metadata<T>(body: &EventBody<T>) -> StoreResult<(&'static str, Value)> {
            Ok(match body {
                $( $variant { $($field),+ } => ($kind, facts!($($field),+)), )*
                $( $typed { $($key),+ $(, $($payload: _),+)? } => ($tag, facts!($($key),+)), )*

                ProcessTransition {
                    process, identity, expected, from, to, observation, outcome, containment,
                    recovery_reason,
                } => {
                    let mut fields = facts!(process, identity, expected, from, to, observation, outcome, containment);
                    if let Some(reason) = recovery_reason {
                        fields["recovery_reason"] = json!(reason);
                    }
                    ("process.transition", fields)
                }
                PrincipalRegistered {
                    principal, kind, owner, created_by, name, role, ephemeral, expected,
                } => {
                    let fields = facts!(principal, kind, owner, created_by, name, role, expected);
                    ("principal.registered", with_ephemeral(fields, ephemeral))
                }
                PrincipalRenamed { principal, name, role, expected } => {
                    let mut fields = facts!(principal, name, expected);
                    if let Some(role) = role {
                        fields["role"] = json!(role);
                    }
                    ("principal.renamed", fields)
                }
                SessionPrepared {
                    session, agent, provider, harness, surface, native_ref, consent, generation, expected,
                } => {
                    let mut fields = facts!(
                        session, agent, provider, surface, native_ref, consent, generation, expected
                    );
                    if let SessionHarness::Recorded(name) = harness {
                        fields["harness"] = json!(name);
                    }
                    ("session.prepared", fields)
                }
                CaptureSource { source, session, consent, native_ref, incarnation, expected } => (
                    "capture.source",
                    json!({
                        "capture_kind": "source", "source": source, "session": session,
                        "consent": consent, "native_ref": native_ref,
                        "incarnation": incarnation, "expected": expected,
                    }),
                ),
                CaptureProgress {
                    source, expected, incarnation, old_offset, new_offset, last_turn, replay_evidence,
                } => (
                    "capture.progress",
                    json!({
                        "capture_kind": "progress", "source": source, "expected": expected,
                        "incarnation": incarnation, "old_offset": old_offset, "new_offset": new_offset,
                        "last_turn": last_turn, "replay_evidence": replay_evidence,
                    }),
                ),
                MessageSent { message, recipient, kind, refs, reply_to, quiet, body: _ } => (
                    "message.sent",
                    notification(facts!(message, recipient, kind, refs, reply_to), *quiet),
                ),
                WorkMessageSent { message, work, kind, refs, reply_to, quiet, body: _ } => (
                    "message.work_sent",
                    notification(facts!(message, work, kind, refs, reply_to), *quiet),
                ),
                RuntimeOwnerEstablished {
                    epoch, generation, expected_owner_generation, expected, witnesses, recovered: None,
                } => (
                    "runtime.owner",
                    facts!(epoch, generation, expected_owner_generation, expected, witnesses),
                ),
                CursorRecorded { cursor } => (
                    "cursor.recorded",
                    json!({"cursor": super::cursor::metadata(cursor)?}),
                ),
                LegacyRetained {
                    import, family, format_version, legacy_id, mapped_id, source, bytes, retained_from,
                } => (
                    "legacy.retained",
                    json!({
                        "import": import, "family": family, "format_version": format_version,
                        "legacy_id": legacy_id, "mapped_id": mapped_id, "source": source,
                        "bytes_sha256": bytes.as_ref().map(|b| b.sha256), "retained_from": retained_from,
                    }),
                ),
                RuntimeOwnerEstablished { .. }
                | RuntimeHandoverRecorded { .. }
                | BackupRecorded { .. }
                | ErasureRequested { .. }
                | RecoveryRecorded { .. } => super::maintenance::metadata(body)?,
            })
        }
    };
}

crate::codec::event_kinds::aux_codec!(define_metadata);
