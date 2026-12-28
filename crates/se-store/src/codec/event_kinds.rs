//! The persisted kind and ordered JSON fields for events with a direct mapping.
//! A field annotation names its identity reader. Fields without one use the
//! normal serde decoder, including each contract type's validation.
macro_rules! aux_codec {
    ($emit:ident) => {
        $emit! {
            "channel.recorded" => ChannelRecorded { change }
            "remote.security" => RemoteSecurity { transition }
            "remote.launch_attributed" => RemoteLaunchAttributed { record }
            "remote.delegate_attributed" => RemoteDelegateAttributed { record }
            "remote.mailbox_recorded" => RemoteMailboxRecorded { change }
            "remote.message_attributed" => RemoteMessageAttributed { record }

            "project.captain_changed" => ProjectCaptainChanged {
                project: project, captain: optional_actor, expected
            }
            "captain.message_routed" => CaptainMessageRouted { message_event, captain: actor }
            "assignment.opened" => AssignmentOpened {
                project: project, assignment, assignee: agent, captain: optional_actor, floor_event, expected
            }
            "assignment.transitioned" => AssignmentTransitioned {
                assignment, action, captain: optional_actor, floor_event, expected
            }
            "project.registered" => ProjectRegistered {
                project: project, name, roots, owner, history_from: optional_project, expected
            }
            "project.updated" => ProjectUpdated { project: project, name, roots, expected }
            "project.moved" => ProjectMoved {
                project: project, name, from, to, head, branch, expected
            }
            "project.removed" => ProjectRemoved { project: project, expected, witnesses, preserved }

            "coordination.home_created" => CoordinationHomeCreated {
                home: project, name, owner, expected
            }
            "chief.designated" => ChiefDesignated { home: project, chief, expected }
            "project.attached" => ProjectAttached { project: project, home: project, expected }
            "project.attachment_revoked" => ProjectAttachmentRevoked {
                project: project, home: project, expected
            }
            "chief.directive_routed" => ChiefDirectiveRouted { message_event, chief, captain }

            "principal.role_updated" => PrincipalRoleUpdated {
                principal: actor, name, role, expected
            }
            "agent.retired" => AgentRetired {
                agent: agent, reason, final_session: optional_session
            }
            "agent.moved" => AgentMoved { agent: agent, to, through }
            "profile.saved" => ProfileSaved { agent: agent, profile, expected }
            "grant.recorded" => GrantRecorded { principal: actor, key: grant, active, expected }
            "credential.issued" => CredentialIssued {
                credential, session: session, purpose, secret_sha256, expires_at_us, activation_deadline_us, expected
            }
            "credential.activated" => CredentialActivated {
                credential, session: session, expected, first_request
            }
            "credential.rotated" => CredentialRotated {
                credential, session: session, secret_sha256, expires_at_us, restart, expected
            }

            "message.superseded" => MessageSuperseded { message, replacement, expected }
            "cursor.acknowledged" => CursorAcknowledged { cursor, expected, evidence }
            "effect.settled" => EffectSettled {
                effect, expected, outcome, evidence, failure, attempts
            }
            "integration.recorded" => IntegrationRecorded {
                integration, path, key, marker, prior_sha256, written_sha256, state, witness, expected
            }

            "import.started" => ImportStarted {
                import, source, source_sha256, format, policy_version
            }
            "import.progress" => ImportProgress { checkpoint, counts }
            "import.finished" => ImportFinished { import, expected, counts, complete, omissions }
            "import.unreadable" => ImportUnreadable { import, family, evidence, code }

            "capture.verified" => CaptureVerified { source, session, offset }
            "capture.failed" => CaptureFailed {
                source, session, from_offset, to_offset, code, cause, retry
            }
            "capture.suppressed" => CaptureSuppressed {
                source, session, expected, reason, from_offset, to_offset, count
            }

            "turn.erased" => TurnErased { target, erasure, original_bytes, by }
            "message.erased" => MessageErased { target, erasure, original_bytes, by }
            "erasure.completed" => ErasureCompleted {
                erasure, manifest_sha256, incarnation, witnesses
            }

            // These events have dedicated readers for typed columns or validation.
            // Names after a semicolon belong to the separate payload table.
            typed {
                "process.registered" => ProcessRegistered { identity, initial }
                "process.transition" => ProcessTransition {
                    process, identity, expected, from, to, observation, outcome, containment
                }
                "session.activated" => SessionActivated {
                    session, expected, incumbent, process, containment, witnesses
                }
                "session.ended" => SessionEnded { session, expected, final_turn, final_cursor; reason }
                "session.revoked" => SessionRevoked { session, expected; reason }
                "session.turn" => SessionTurn {
                    turn, agent, session, provider, vendor_ref, role, evidence; text
                }
                "session.turn_published" => SessionTurnPublished { turn; body }
                "credential.revoked" => CredentialRevoked { credential, expected; reason }
                "message.read" => MessageRead { message, recipient }
                "message.dismissed" => MessageDismissed { message, recipient }
                "message.delivered" => MessageDelivered { message, recipient, evidence }
                "working_state.set" => WorkingStateSet { agent, expected; text }
                "decision.proposed" => DecisionProposed { decision, key, prior, kind; statement, rationale }
                "decision.ratified" => DecisionRatified { decision, expected, approval }
                "decision.rejected" => DecisionRejected { decision, expected; reason }
                "decision.retracted" => DecisionRetracted { decision, expected; reason }
                "decision.superseded" => DecisionSuperseded {
                    prior, replacement, prior_expected, replacement_expected, approval
                }
                "effect.requested" => EffectRequested {
                    principal, effect, kind, intent, cause, request_key
                }
                "effect.offered" => EffectOffered { effect, principal, attempt, evidence }
                "alias.imported" => AliasImported { alias, principal, source, expected }
            }
        }
    };
}

pub(super) use aux_codec;
