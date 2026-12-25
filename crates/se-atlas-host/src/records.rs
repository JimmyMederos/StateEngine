//! Authoritative record rendering. Atlas's cached pointers never grant access.
mod captured;
mod excerpt;
pub mod feed;
mod published;
use se_core::{ops::receipt, scope, store_error::store_error};
use se_store::{
    Actor, Admission, EventBody, EventHeader, Scope, Snapshot, StoreErrorCode, StoredEvent,
    StoredText,
};
use se_types::{ProjectId, Read, Result, SeError, code::*};

pub struct RecordAccess<'a, R: Snapshot> {
    read: &'a mut R,
    admission: &'a Admission,
}
impl<'a, R: Snapshot> RecordAccess<'a, R> {
    pub fn new(read: &'a mut R, admission: &'a Admission) -> Self {
        Self { read, admission }
    }
    pub fn hit(
        &mut self,
        project: &ProjectId,
        viewer: &AtlasPrincipal,
        pointer: &RecordPointer,
        query: Option<&QueryText>,
    ) -> Result<Read<RecordHit>> {
        Ok(self
            .load(project, viewer, pointer)?
            .map(|record| RecordHit {
                pointer: pointer.clone(),
                actor: record.actor,
                occurred_unix_ms: record.at,
                line: excerpt::line(&record.body, query),
                body_truncated: record.body.len() > 65536,
                mentions: Vec::new(),
            }))
    }
    pub fn body(
        &mut self,
        project: &ProjectId,
        viewer: &AtlasPrincipal,
        pointer: &RecordPointer,
        query: Option<&QueryText>,
    ) -> Result<Read<HitBody>> {
        let value = match self.load(project, viewer, pointer)?.into_present() {
            Ok(value) => value,
            Err(other) => return Ok(other),
        };
        let (text, complete) = excerpt::body(&value.body, query);
        Ok(Read::Present {
            value: HitBody::new(
                BodyOrigin::AuthoritativeRecord(pointer.clone()),
                text,
                complete,
            )?,
        })
    }
    fn load(
        &mut self,
        project: &ProjectId,
        viewer: &AtlasPrincipal,
        pointer: &RecordPointer,
    ) -> Result<Read<Document>> {
        admitted_viewer(self.admission, viewer, project)?;
        let source = match self.source_event(pointer, project)?.into_present() {
            Ok(value) => value,
            Err(other) => return Ok(other),
        };
        if matches!(
            &source.body,
            EventBody::MessageSent {
                body: StoredText::Erased { .. },
                ..
            } | EventBody::WorkMessageSent {
                body: StoredText::Erased { .. },
                ..
            }
        ) {
            return Ok(Read::Absent {
                checked: "authoritative message text was erased".into(),
            });
        }
        let at = receipt::event_time(&source) / 1000;
        let captured = if pointer.kind == RecordKind::Edit {
            captured::successful(&source)?
        } else {
            captured::Captured::Skip
        };
        let published = if pointer.kind == RecordKind::Turn {
            published::document(&source)?
        } else {
            None
        };
        let body = match (source.body, pointer.kind) {
            (_, RecordKind::Decision) => return Ok(Read::Absent {
                checked: "decision ledger records are retired; original events remain readable through history".into(),
            }),
            (
                EventBody::MessageSent { message, body, .. }
                | EventBody::WorkMessageSent { message, body, .. },
                RecordKind::Message,
            ) if message.as_str() == pointer.key.as_str() => text(body)?,
            (
                EventBody::WorkingStateSet {
                    agent, text: body, ..
                },
                RecordKind::Working,
            ) if agent.as_str() == pointer.key.as_str() => {
                let current = match visible(self.read.working_state(agent.clone()))?.into_present() {
                    Ok(value) => value,
                    Err(other) => return Ok(other),
                };
                if current.current.header.event != pointer.source_event {
                    return Ok(stale());
                }
                text(body)?
            }
            (EventBody::SessionTurnPublished { .. }, RecordKind::Turn) => {
                if published::key(&source.header.event)? != pointer.key {
                    return Ok(stale());
                }
                let Some(published) = published else {
                    return Ok(Read::Absent {
                        checked: "published turn prose was erased or names no decision or paths"
                            .into(),
                    });
                };
                published.body
            }
            (EventBody::SessionTurn { .. }, RecordKind::Edit) => {
                return self.edit_document(project, pointer, captured, at);
            }
            // Chat/transcript text is never an edit record. Git commit bodies
            // are supplied by Atlas's separately labelled history adapter.
            _ => {
                return Ok(Read::Absent {
                    checked: "event is not the referenced code-linked record kind/key".into(),
                });
            }
        };
        self.record_document(&source.header, at, body)
    }
    fn source_event(
        &mut self,
        pointer: &RecordPointer,
        project: &ProjectId,
    ) -> Result<Read<StoredEvent>> {
        let source = match visible(self.read.event(pointer.source_event.clone()))? {
            Read::Present { value } => value,
            read => return Ok(read),
        };
        if source.header.scope != Scope::Project(project.clone())
            || source.header.event != pointer.source_event
        {
            return Err(scope::unreadable(
                "Atlas record authority",
                "source event differs from its project or ID",
            ));
        }
        Ok(Read::Present { value: source })
    }
    fn edit_document(
        &mut self,
        project: &ProjectId,
        pointer: &RecordPointer,
        captured: captured::Captured,
        at: i64,
    ) -> Result<Read<Document>> {
        let tool = match captured {
            captured::Captured::Match(tool) => tool,
            captured::Captured::Skip => return Ok(stale()),
            captured::Captured::Oversized(bytes) => {
                return Ok(Read::Unreadable {
                    source: "captured tool metadata".into(),
                    reason: format!("captured metadata exceeds 8192 bytes ({bytes} bytes)"),
                    error: None,
                });
            }
        };
        tool.validate_source(self.read, project)?;
        if tool.key()? != pointer.key {
            return Ok(stale());
        }
        Ok(Read::Present {
            value: Document {
                actor: Some(tool.actor()),
                at,
                body: tool.description(),
            },
        })
    }
    fn record_document(
        &mut self,
        header: &EventHeader,
        at: i64,
        body: String,
    ) -> Result<Read<Document>> {
        let principal = match &header.actor {
            Actor::Guest => return Err(scope::unreadable("Atlas record", "guest cannot author")),
            // The Chief of Staff is not a principal of the project it writes
            // in, so its records name it directly, like a remote sender.
            Actor::Chief(chief) => {
                return Ok(Read::Present {
                    value: Document {
                        actor: Some(AtlasActor {
                            principal: AtlasPrincipal::Agent(chief.agent.clone()),
                            name: "Chief of Staff".into(),
                        }),
                        at,
                        body,
                    },
                });
            }
            Actor::Agent(id) => AtlasPrincipal::Agent(id.clone()),
            Actor::Human(id) => AtlasPrincipal::Human(id.clone()),
            Actor::Remote(id) => {
                return Ok(Read::Present {
                    value: Document {
                        actor: Some(AtlasActor {
                            principal: AtlasPrincipal::Remote(id.clone()),
                            name: format!("Remote device {id}"),
                        }),
                        at,
                        body,
                    },
                });
            }
        };
        let actor = principal_name(self.read, header.actor.clone())?
            .map(|name| AtlasActor { principal, name });
        Ok(Read::Present {
            value: Document { actor, at, body },
        })
    }
}
/// The registered name of a principal this snapshot may see.
fn principal_name<R: Snapshot>(read: &mut R, actor: Actor) -> Result<Option<String>> {
    match visible(read.principal(actor))? {
        Read::Present { value } => match value.current.body {
            EventBody::PrincipalRegistered { name, .. }
            | EventBody::PrincipalRenamed { name, .. }
            | EventBody::PrincipalRoleUpdated { name, .. } => Ok(Some(name)),
            _ => Err(scope::unreadable(
                "Atlas record actor",
                "principal metadata has an unexpected event kind",
            )),
        },
        Read::Absent { .. } => Ok(None),
        Read::Unknown { what } => Err(scope::unreadable("Atlas record actor", &what)),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
    }
}
/// An agent's name as an attributed change keeps it, cut to what the index
/// stores. `None` leaves the agent's ID to speak for it.
pub(crate) fn author_name<R: Snapshot>(
    read: &mut R,
    agent: &se_types::AgentId,
) -> Result<Option<String>> {
    let mut name = principal_name(read, Actor::Agent(agent.clone()))?;
    if let Some(name) = &mut name {
        name.truncate(name.floor_char_boundary(MAX_AUTHOR_NAME));
    }
    Ok(name)
}
struct Document {
    actor: Option<AtlasActor>,
    at: i64,
    body: String,
}
fn text(value: StoredText) -> Result<String> {
    match value {
        StoredText::Present(value) => Ok(value),
        StoredText::Erased { .. } => Err(scope::unreadable(
            "Atlas record body",
            "authoritative text was erased; no cached body is available",
        )),
    }
}
fn visible<T>(value: se_store::StoreResult<Read<T>>) -> Result<Read<T>> {
    match value {
        Ok(read) => Ok(read),
        Err(error) if error.code == StoreErrorCode::ScopeMismatch => Ok(Read::Absent {
            checked: "record excluded by authoritative project/visibility policy".into(),
        }),
        Err(error) => Err(store_error(&error)),
    }
}
fn stale<T>() -> Read<T> {
    Read::Absent {
        checked: "cached pointer was superseded by the authoritative record revision".into(),
    }
}
fn admitted_viewer(
    admission: &Admission,
    viewer: &AtlasPrincipal,
    project: &ProjectId,
) -> Result<()> {
    let expected = match viewer {
        AtlasPrincipal::Agent(id) => Actor::Agent(id.clone()),
        AtlasPrincipal::Human(id) => Actor::Human(id.clone()),
        AtlasPrincipal::Guest => Actor::Guest,
        AtlasPrincipal::Remote(_) => {
            return Err(SeError::invalid(
                "Atlas record viewer",
                "an admitted local Owner or agent; remote grants cover list, watch and send only",
            ));
        }
    };
    if admission.scope != Scope::Project(project.clone()) || admission.actor != expected {
        return Err(SeError::invalid(
            "Atlas record viewer",
            "the same admitted project and principal",
        ));
    }
    Ok(())
}
