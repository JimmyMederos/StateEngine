use crate::contract::*;
use se_types::{AgentId, EventId, MessageId, Page, ProjectId, Read, SessionId};
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MailDirection {
    #[default]
    OldestFirst,
    NewestFirst,
}
#[derive(Clone, Debug)]
pub struct MessageQuery {
    pub recipient: Option<Actor>,
    pub sender: Option<Actor>,
    pub kind: Option<String>,
    pub unread_only: bool,
    pub full_body: bool,
    /// OldestFirst is the default; NewestFirst reads from the newest message
    /// and resumes below the cursor's oldest returned message.
    pub direction: MailDirection,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryFamily {
    Identity,
    Sessions,
    Messages,
    Decisions,
    Turns,
    Processes,
    WorkingState,
    Cursors,
    Effects,
    Import,
    Recovery,
}
#[derive(Clone, Copy, Debug, Default)]
pub enum TranscriptFilter {
    #[default]
    All,
    Chat,
    /// Conversation turns plus permission-refusal notices (plain `se history`).
    ChatAndRefusals,
    Metadata,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HistoryDirection {
    #[default]
    OldestFirst,
    NewestFirst,
}
#[derive(Clone, Debug)]
pub struct HistoryQuery {
    pub agent: Option<AgentId>,
    pub session: Option<SessionId>,
    /// Empty means every authorized kind; codec rejects unknown exact names.
    pub kinds: Vec<EventKind>,
    pub families: Vec<HistoryFamily>,
    pub transcript: TranscriptFilter,
    pub since: Option<StorePosition>,
    /// OldestFirst is the default; NewestFirst reads from the newest event
    /// toward `since` and resumes at the cursor's oldest returned event.
    pub direction: HistoryDirection,
}
#[derive(Clone, Debug)]
pub struct SearchQuery {
    pub text: String,
    pub history: HistoryQuery,
}
/// Internal storage record, not a frozen CLI/MCP wire DTO.
#[derive(Clone)]
pub struct MessageRecord {
    pub message: MessageId,
    pub event: EventId,
    pub revision: Revision,
    pub sent: StorePosition,
    pub sender: Actor,
    pub recipient: Actor,
    pub work: Option<se_types::WorkAddressing>,
    pub kind: String,
    pub body: StoredText,
    pub refs: Vec<EventId>,
    pub reply_to: Option<MessageId>,
    pub delivered: Option<StorePosition>,
    pub read: Option<StorePosition>,
    pub dismissed: Option<StorePosition>,
    pub superseded_by: Option<MessageId>,
    pub body_complete: bool,
    pub quiet: bool,
    pub notifications: Vec<NotificationRecord>,
}
/// Advisory wake observations; none imply accepted input or a read marker.
#[derive(Clone, Debug)]
pub struct NotificationRecord {
    pub recipient: Actor,
    pub state: String,
    pub event: Option<EventId>,
    pub recorded_at_us: Option<i64>,
    pub code: Option<String>,
}
#[derive(Clone, Debug)]
pub struct CredentialRecord {
    pub credential: RecordId,
    pub project: ProjectId,
    pub agent: AgentId,
    pub session: SessionId,
    pub purpose: String,
    pub expires_at_us: i64,
    pub activation_deadline_us: i64,
    pub state: CredentialState,
    pub session_active: bool,
    pub revision: Revision,
}
/// Owner-only head for a credential, including its last restart if rotated.
#[derive(Clone, Debug)]
pub struct CredentialHead {
    pub record: CredentialRecord,
    pub restart: Option<crate::contract::CredentialRestart>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialState {
    Prepared,
    Active,
    Revoked,
}
#[derive(Clone)]
pub struct SearchHit {
    pub event: EventId,
    pub revision: Revision,
    pub snippet: StoredText,
    pub body_complete: bool,
}

/// Text search omits intentionally erased candidates separately from unreadable
/// omissions in the page window. Erasure is not a failed read or a match.
#[derive(Clone)]
pub struct SearchPage {
    pub page: Page<SearchHit>,
    pub erased: u64,
}
impl SearchPage {
    pub fn items(&self) -> &[SearchHit] {
        self.page.items()
    }
    pub fn window(&self) -> &se_types::Window {
        self.page.window()
    }
    pub fn next(&self) -> Option<&se_types::Cursor> {
        self.page.next()
    }
}
/// Current-head record; body is reconstructed from the owning immutable event.
#[derive(Clone)]
pub struct ProjectionRecord {
    pub revision: Revision,
    pub original: Option<Box<StoredEvent>>,
    pub current: StoredEvent,
}
impl ProjectionRecord {
    /// Return the process identity carried by a native lifecycle event.
    pub fn process_identity(&self) -> Option<&ProcessIdentityRecord> {
        match &self.current.body {
            EventBody::ProcessRegistered { identity, .. }
            | EventBody::ProcessTransition { identity, .. } => Some(identity),
            _ => None,
        }
    }
}
/// A cursor as issued, its head revision, and the acknowledgment that marked
/// it read, if any. Issuance alone is never acknowledgment.
#[derive(Clone, Debug)]
pub struct CursorHead {
    pub record: CursorRecord,
    pub revision: Revision,
    pub acknowledged: Option<CursorAck>,
}
/// The `cursor.acknowledged` event and the consumer evidence it cited.
#[derive(Clone, Debug)]
pub struct CursorAck {
    pub event: EventId,
    pub evidence: EventId,
}
/// A control target's principal, profile, live (prepared/active) sessions and
/// unreleased processes, oldest first. A prepared session counts until it is
/// revoked, so launch failure must revoke its preparation.
/// Never continuity, mail or turns.
#[derive(Clone)]
pub struct ControlTarget {
    pub principal: ProjectionRecord,
    pub profile: Read<ProjectionRecord>,
    pub sessions: Vec<ProjectionRecord>,
    pub processes: Vec<ProjectionRecord>,
    /// Newest session in any state, ended or revoked included.
    pub latest_session: Read<ProjectionRecord>,
    /// Newest session a launch auto-resume may select. A revoked
    /// preparation that never activated (the launch failed before first
    /// use) never shadows an older resumable session.
    pub resume_session: Read<ProjectionRecord>,
    /// Newest process in any state, exited or ownership-released included.
    pub latest_process: Read<ProjectionRecord>,
    /// True once `AgentRetired` or `AgentMoved` has recorded
    /// `principals.retired_seq`.
    pub retired: bool,
}
/// Where the Owner moved a saved agent, recorded when it was closed here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentMove {
    /// The Owner's own label for the home the agent went to.
    pub to: String,
    pub event: EventId,
    pub recorded_at_us: i64,
}
/// Whether a move target is one readable line of at most 256 bytes.
pub fn valid_move_target(to: &str) -> bool {
    !to.trim().is_empty() && to.len() <= 256 && se_types::terminal::line(to) == to
}
/// Control facts and earlier project roots for provider launch planning.
pub struct LaunchControlTarget {
    pub control: ControlTarget,
    /// Every registered root this project moved away from, newest move first.
    /// A resumed provider transcript may still be under an earlier root.
    pub moved_from_roots: Vec<se_types::NativePath>,
}
/// One recorded event as `[delegation].allow_captain_owner_profiles` sees
/// it: who wrote it and what it says.
pub type Authored<'a> = (&'a Actor, &'a EventBody<StoredText>);
/// Whether `owner` registered a seat as permanent, naming no agent as its
/// creator, and saved its current profile, which is not an external seat.
/// The planner and the writer transaction both decide with this.
pub fn owner_authored_seat(owner: &Actor, registration: Authored<'_>, saved: Authored<'_>) -> bool {
    let registered = matches!(
        registration.1,
        EventBody::PrincipalRegistered { created_by, ephemeral: None, .. }
            if created_by.as_ref().is_none_or(|by| by == owner)
    );
    let local = matches!(
        saved.1,
        EventBody::ProfileSaved { profile, .. } if !profile.external
    );
    matches!(owner, Actor::Human(_))
        && registered
        && local
        && registration.0 == owner
        && saved.0 == owner
}
/// Active (unretired) ephemeral agent projection row for host cascade and TTL sweeps.
#[derive(Clone, Debug)]
pub struct EphemeralAgentRecord {
    pub agent: AgentId,
    pub created_by: Option<Actor>,
    pub one_shot: bool,
    pub ttl_seconds: Option<u32>,
    /// The lifetime counts idle time: a temporary external agent.
    pub idle_ttl: bool,
    /// When `ttl_seconds` started counting, in recorded store time: the
    /// registration, or the end of the last session for an idle lifetime.
    /// `None` while a live session holds an idle lifetime still.
    pub lifetime_from_us: Option<i64>,
    pub latest_session: Option<SessionId>,
}
/// Which of a project's agents a roster page selects. The page limit applies
/// after the selection, so a filtered page is short only at the end.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AgentSelection {
    /// Include retired temporary agents. Saved agents that were moved away
    /// stay listed either way.
    pub include_retired: bool,
    /// Only temporary agents.
    pub only_temporary: bool,
    /// Only agents with an active session, or a process whose exit is not
    /// recorded. An agent whose stop is unproved is kept, never hidden.
    pub only_active: bool,
}
/// Exact retained registration selector; active project lists remain separate.
#[derive(Clone, Debug)]
pub enum RemovedProjectQuery {
    Name(String),
    Root(se_types::NativePath),
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_types::HumanId;

    fn seat(
        owner: &HumanId,
        by: Option<Actor>,
        ttl: Option<u32>,
    ) -> se_types::Result<EventBody<StoredText>> {
        Ok(EventBody::PrincipalRegistered {
            principal: Actor::Agent(AgentId::from_parts(1, [3; 10])?),
            kind: PrincipalKind::Agent,
            owner: owner.clone(),
            created_by: by,
            name: "seat".into(),
            role: "seat".into(),
            ephemeral: ttl.map(|ttl_seconds| EphemeralSpec {
                one_shot: false,
                ttl_seconds,
                idle_ttl: false,
                worktree: None,
            }),
            expected: Expected::Absent,
        })
    }

    fn bypass(external: bool) -> se_types::Result<EventBody<StoredText>> {
        Ok(EventBody::ProfileSaved {
            agent: AgentId::from_parts(1, [3; 10])?,
            profile: Profile {
                provider: Provider::Claude,
                named_profile: "full".into(),
                permission: PermissionProfile::NamedFullBypass,
                provider_settings: Default::default(),
                harness: None,
                model: None,
                effort: None,
                external,
            },
            expected: Expected::Absent,
        })
    }

    #[test]
    fn only_owner_authored_permanent_local_seats_qualify() -> se_types::Result<()> {
        let human = HumanId::from_parts(1, [1; 10])?;
        let owner = Actor::Human(human.clone());
        let agent = Actor::Agent(AgentId::from_parts(1, [2; 10])?);
        let permanent = seat(&human, None, None)?;
        let self_named = seat(&human, Some(owner.clone()), None)?;
        let local = bypass(false)?;
        for registered in [&permanent, &self_named] {
            assert!(owner_authored_seat(
                &owner,
                (&owner, registered),
                (&owner, &local)
            ));
        }
        let agent_named = seat(&human, Some(agent.clone()), None)?;
        let temporary = seat(&human, None, Some(600))?;
        let external = bypass(true)?;
        for (by, registered, saved_by, saved) in [
            (&agent, &permanent, &owner, &local),
            (&owner, &agent_named, &owner, &local),
            (&owner, &temporary, &owner, &local),
            (&owner, &permanent, &agent, &local),
            (&owner, &permanent, &owner, &external),
            (&owner, &local, &owner, &permanent),
        ] {
            assert!(!owner_authored_seat(
                &owner,
                (by, registered),
                (saved_by, saved)
            ));
        }
        // An agent "owner" never qualifies, even for its own writes.
        assert!(!owner_authored_seat(
            &agent,
            (&agent, &permanent),
            (&agent, &local)
        ));
        Ok(())
    }
}
