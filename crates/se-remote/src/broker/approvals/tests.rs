//! What an agent list says about the approvals of the machine it came from.
use super::*;
use se_types::{
    AgentId, Provider,
    approval::{
        ApprovalGrant, ApprovalOption, ApprovalOptionKind, RedactedToolRequest, RequestOmission,
    },
};
use serde_json::{Value, json};

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

/// A far machine that names `capabilities` and answers with `listed`.
struct Far {
    capabilities: RemoteCapabilities,
    listed: Option<RemoteApprovalListBody>,
    /// How it must be asked: an agent list wants compact approvals.
    compact: bool,
}
impl RemoteClient for Far {
    fn capabilities(&self) -> RemoteFuture<'_, RemoteCapabilities> {
        Box::pin(async { Ok(self.capabilities) })
    }
    fn approvals(
        &self,
        _: RemoteCallContext,
        request: RemoteApprovalList,
    ) -> RemoteFuture<'_, RemoteApprovalListResult> {
        Box::pin(async move {
            assert_eq!(request.compact, self.compact);
            let body = self.listed.clone();
            Ok(RemoteApprovalListResult {
                schema: RemoteApprovalListResult::SCHEMA.into(),
                body: body.ok_or_else(|| refused("the scripted machine cannot answer"))?,
            })
        })
    }
    fn close(&self) -> RemoteFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn list(&self, _: RemoteCallContext, _: RemoteList) -> RemoteFuture<'_, RemoteListResult> {
        Box::pin(async { Err(refused("approvals only")) })
    }
    fn watch(
        &self,
        _: RemoteCallContext,
        _: RemoteWatch,
    ) -> RemoteFuture<'_, Box<dyn RemoteWatchStream>> {
        Box::pin(async { Err(refused("approvals only")) })
    }
    fn send(&self, _: RemoteCallContext, _: RemoteSend) -> RemoteFuture<'_, RemoteSendResult> {
        Box::pin(async { Err(refused("approvals only")) })
    }
}

fn target(n: u8) -> Result<RemoteTarget> {
    Ok(RemoteTarget {
        project: ProjectId::from_parts(1_700_000_000_000, [n; 10])?,
        agent: AgentId::from_parts(1_700_000_000_000, [n; 10])?,
    })
}
fn waiting_on(n: u8, id: &str) -> Result<PendingApprovalView> {
    let target = target(n)?;
    Ok(PendingApprovalView {
        approval_id: id.into(),
        project_id: target.project,
        agent_id: target.agent,
        agent_name: "worker".into(),
        provider: Provider::Acp,
        tool: "Bash".into(),
        summary: "command: \u{1b}[2Kmake".into(),
        summary_complete: true,
        request: None,
        request_complete: false,
        grant: Some(ApprovalGrant::ONE_CALL),
        requested_at: "2026-01-01T00:00:00Z".into(),
        requested_at_us: 1_767_225_600_000_000,
    })
}
async fn rows(far: &Far) -> Result<Vec<Read<RemoteAgentApprovals>>> {
    let row = |n| {
        Ok::<_, SeError>(RemoteAgentView {
            target: target(n)?,
            project_name: "project".into(),
            agent_name: "worker".into(),
            provider: Provider::Acp,
            status: Read::Absent {
                checked: "fixture".into(),
            },
            pending: Read::Present { value: 0 },
            pending_approvals: None,
        })
    };
    let mut rows = [row(1)?, row(2)?];
    attach(&mut rows, &waiting(far, &[]).await);
    Ok(rows
        .into_iter()
        .filter_map(|row| row.pending_approvals)
        .collect())
}

/// Protects: a row never says "nothing waits" when nobody could know.
#[tokio::test]
async fn rows_say_what_waits_or_that_it_is_not_known() -> Check {
    let named = RemoteCapabilities::parse(RemoteCapabilities::HEADER_VALUE);
    let listed = RemoteApprovalListBody {
        approvals: vec![waiting_on(1, "apr_0000000000000001")?],
        omitted_requests: 0,
        omitted_approvals: 3,
    };
    let current = Far {
        capabilities: named,
        listed: Some(listed.clone()),
        compact: true,
    };
    let [first, second] = &rows(&current).await?[..] else {
        return Err("two rows".into());
    };
    let (Read::Present { value: first }, Read::Present { value: second }) = (first, second) else {
        return Err(format!("not read: {first:?} {second:?}").into());
    };
    assert_eq!(first.waiting.len(), 1);
    assert!(!first.waiting[0].summary.contains('\u{1b}'));
    assert!(second.waiting.is_empty());
    assert!(
        !first.complete && !second.complete,
        "three more were left out"
    );

    let older = Far {
        capabilities: RemoteCapabilities::default(),
        listed: Some(listed.clone()),
        compact: true,
    };
    for row in rows(&older).await? {
        assert!(matches!(row, Read::Unknown { .. }), "{row:?}");
    }
    let mut foreign = listed;
    foreign.approvals[0].approval_id = "worker".into();
    for listed in [None, Some(foreign)] {
        let far = Far {
            capabilities: named,
            listed,
            compact: true,
        };
        for row in rows(&far).await? {
            assert!(matches!(row, Read::Unreadable { .. }), "{row:?}");
        }
    }
    Ok(())
}

/// `request` as the Owner gets it from a far machine that sent it like this.
async fn shown(request: RedactedToolRequest) -> std::result::Result<RedactedToolRequest, SeError> {
    let mut view = waiting_on(1, "apr_0000000000000001")?;
    view.request = Some(request);
    let far = Far {
        capabilities: RemoteCapabilities::default(),
        listed: Some(RemoteApprovalListBody {
            approvals: vec![view],
            omitted_requests: 0,
            omitted_approvals: 0,
        }),
        compact: false,
    };
    let mut listed = read(&far, RemoteApprovalList::default()).await?;
    let view = listed.approvals.pop();
    view.and_then(|view| view.request)
        .ok_or_else(|| refused("the request was lost"))
}

/// Whether any text or name in `value` could still act on a terminal, break its
/// line or hide a character.
fn acts(value: &Value) -> bool {
    let raw = |text: &str| {
        text.chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{ad}' | '\u{200d}' | '\u{202e}'))
    };
    match value {
        Value::String(text) => raw(text),
        Value::Array(items) => items.iter().any(acts),
        Value::Object(fields) => fields.iter().any(|(name, value)| raw(name) || acts(value)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Protects: no part of a far machine's request reaches the Owner's screen raw,
/// and a request that held such text says so.
#[tokio::test]
async fn every_part_of_a_far_request_is_escaped_and_admits_it() -> Check {
    fn offer(id: &str, name: &str) -> Vec<ApprovalOption> {
        vec![ApprovalOption {
            id: id.into(),
            name: name.into(),
            kind: ApprovalOptionKind::AllowOnce,
        }]
    }
    type Hide = fn(&mut RedactedToolRequest);
    let parts: [(&str, Hide); 17] = [
        ("title line break", |r| r.title = Some("a\nb".into())),
        ("title joiner", |r| r.title = Some("pay\u{ad}pal".into())),
        ("kind", |r| r.kind = Some("execute\n".into())),
        ("name", |r| r.name = Some("Ba\u{200d}sh".into())),
        ("cwd", |r| r.cwd = Some("/work\n/etc".into())),
        ("reason", |r| r.policy_reason = Some("\u{202e}why".into())),
        ("target", |r| {
            r.prioritized_targets = vec!["/\u{1b}[2K".into()]
        }),
        ("option id", |r| r.options = offer("yes\nno", "Allow")),
        ("option name", |r| r.options = offer("yes", "Al\u{ad}low")),
        ("input name", |r| r.raw_input = Some(json!({"a\nb": 1}))),
        ("input joiner", |r| {
            r.raw_input = Some(json!([{"a\u{ad}b": 1}]))
        }),
        ("content", |r| r.content = Some(json!(["\u{1b}[2J"]))),
        ("metadata name", |r| {
            r.metadata.insert("\u{1b}]0;owned\u{7}".into(), json!(1));
        }),
        ("metadata value", |r| {
            r.metadata.insert("note".into(), json!("\u{1b}[2J"));
        }),
        ("replaced path", |r| {
            r.redacted_paths = vec!["/title\u{202e}".into()]
        }),
        ("earlier update", |r| {
            r.from_earlier_update = vec!["/title\u{202e}".into()];
        }),
        ("left-out field", |r| {
            r.omitted.push(RequestOmission {
                field: "/raw_input/\u{202e}cod".into(),
                bytes: Some(1),
                reason: None,
            });
        }),
    ];
    let mut leaks = Vec::new();
    for (part, hide) in parts {
        let mut sent = RedactedToolRequest::default();
        hide(&mut sent);
        assert!(acts(&serde_json::to_value(&sent)?), "{part} hides nothing");
        let shown = shown(sent).await?;
        if acts(&serde_json::to_value(&shown)?) || !shown.terminal_escaped {
            leaks.push(part);
        }
    }
    assert!(leaks.is_empty(), "raw or not admitted: {leaks:?}");
    Ok(())
}

/// Protects: escaping loses nothing. Prose and values keep their lines, text
/// the far machine escaped itself stays as it is, and two names that come to
/// read the same are both still there.
#[tokio::test]
async fn escaping_a_far_request_loses_nothing() -> Check {
    let clean = RedactedToolRequest {
        title: Some("make \\u{1b}".into()),
        policy_reason: Some("Outside.\n\tAsk first.".into()),
        prioritized_targets: vec!["/etc/hosts".into()],
        raw_input: Some(json!({"command": "make\n\tall", "\\u{1b}": "\\u{1b}"})),
        metadata: [("note".into(), json!("one\ntwo"))].into(),
        redacted_paths: vec!["/raw_input/command".into()],
        ..RedactedToolRequest::default()
    };
    assert_eq!(shown(clean.clone()).await?, clean);

    let twins = json!({"\u{1b}": 1, "\\u{1b}": 2});
    let sent = RedactedToolRequest {
        raw_input: Some(twins.clone()),
        metadata: serde_json::from_value(twins)?,
        ..RedactedToolRequest::default()
    };
    let shown = shown(sent).await?;
    let both = json!({"\\u{1b}": 1, "\\u{1b}+": 2});
    assert_eq!(shown.raw_input.as_ref(), Some(&both));
    assert_eq!(serde_json::to_value(&shown.metadata)?, both);
    Ok(())
}
