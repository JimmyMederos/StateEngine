//! What an agent list says about the approvals of the machine it came from.
use super::*;
use se_types::{AgentId, Provider, approval::ApprovalGrant};

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

/// A far machine that names `capabilities` and answers with `listed`.
struct Far {
    capabilities: RemoteCapabilities,
    listed: Option<RemoteApprovalListBody>,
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
            assert!(request.compact, "an agent list asks for compact approvals");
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
        };
        for row in rows(&far).await? {
            assert!(matches!(row, Read::Unreadable { .. }), "{row:?}");
        }
    }
    Ok(())
}
