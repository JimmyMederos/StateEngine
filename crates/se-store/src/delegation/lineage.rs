//! A delegating agent's creator chain, read inside one write transaction or
//! snapshot: how many temporary levels sit between it and its root, whether
//! that root still authorizes delegation, how long the shortest-lived
//! temporary agent on the chain has left, and how many agents the whole tree
//! runs.
use super::{idle::is_helper, refused};
use crate::{codec, error::*, identity, *};
use rusqlite::{Connection, OptionalExtension, params};

/// The most temporary levels `[delegation].max_depth` may allow, and so the
/// furthest the store climbs or descends a creator chain.
pub const MAX_DELEGATION_DEPTH: u32 = 4;

/// The admitted caller's place in its delegation tree, read for a new
/// temporary child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegationLineage {
    /// Temporary agents from the caller up to its root, the caller included:
    /// 0 when the caller is the Owner or a saved agent.
    pub depth: u32,
    /// Whole seconds before the shortest-lived temporary agent on the chain
    /// expires; `None` when the chain holds no temporary agent.
    pub remaining_seconds: Option<u32>,
    /// Live agents anywhere in the root's tree that count against
    /// `[delegation].max_active_per_parent`.
    pub tree_active: u32,
}

/// A creator chain that ends at a root which authorizes delegation.
pub(crate) struct Chain {
    depth: u32,
    root: Vec<u8>,
    /// A saved agent root, whose running saved helpers also count.
    agent_root: bool,
    left_us: Option<i64>,
}

impl Chain {
    /// A saved agent as the root of its own tree.
    pub(crate) fn root(agent: Vec<u8>) -> Self {
        Self {
            depth: 0,
            root: agent,
            agent_root: true,
            left_us: None,
        }
    }

    /// The longest lifetime, in whole seconds, a new child below this chain
    /// may have: the configured TTL, lowered to the chain's remaining lifetime.
    pub(crate) fn ttl_limit(&self, configured: u32) -> u32 {
        self.left_us.map_or(configured, |left| {
            u32::try_from(left / 1_000_000)
                .unwrap_or(u32::MAX)
                .min(configured)
        })
    }

    /// Refuse when the root's whole tree already runs `cap` agents, so helpers
    /// at every level share one bound.
    pub(crate) fn enforce_cap(
        &self,
        c: &Connection,
        project: &[u8],
        exclude: Option<&[u8]>,
        cap: u32,
    ) -> StoreResult<()> {
        let active = self.active(c, project, exclude)?;
        if active >= cap {
            let mut error = refused(&format!(
                "this delegation tree already has {active} active agents across all its levels (limit {cap})"
            ));
            error.remedy.text =
                "Wait for a helper in this tree to finish, or cancel a temporary helper you control."
                    .into();
            return Err(error);
        }
        Ok(())
    }

    /// Unretired agents below the root that count against the cap: each
    /// temporary helper at any level and, under a saved agent root, the saved
    /// agents it created that hold a prepared or active session. The descent
    /// passes only through temporary helpers, so the helpers of another saved
    /// or temporary external agent stay in that agent's own tree.
    fn active(&self, c: &Connection, project: &[u8], exclude: Option<&[u8]>) -> StoreResult<u32> {
        let (up, below) = (is_helper("up"), is_helper("p"));
        c.query_row(
            &format!("WITH RECURSIVE tree(id, hops) AS (
               SELECT principal_id, 1 FROM principals WHERE project_id=?1 AND created_by=?2
               UNION
               SELECT p.principal_id, t.hops+1 FROM tree t
                 JOIN principals up ON up.project_id=?1 AND up.principal_id=t.id
                 JOIN principals p ON p.project_id=?1 AND p.created_by=t.id
                WHERE t.hops<?5 AND {up})
             SELECT COUNT(*) FROM principals p WHERE p.project_id=?1
               AND p.principal_id IN (SELECT id FROM tree)
               AND p.retired_seq IS NULL AND (?3 IS NULL OR p.principal_id<>?3)
               AND ({below} OR (?4 AND EXISTS(
                 SELECT 1 FROM sessions s WHERE s.project_id=p.project_id AND s.agent_id=p.principal_id
                  AND s.state IN ('prepared','active'))))"),
            params![project, self.root, exclude, self.agent_root, MAX_DELEGATION_DEPTH],
            |row| row.get(0),
        )
        .map_err(sql)
    }
}

/// The chain above `caller`, about to start a temporary child at `now`: it
/// must end at an authorizing root with fewer than `max_depth` temporary
/// agents on it, the caller included.
pub(crate) fn authorize(
    c: &Connection,
    project: &[u8],
    scope: &[u8],
    caller: &[u8],
    now: i64,
    max_depth: u32,
) -> StoreResult<Chain> {
    let chain = walk(c, (project, scope), caller, Some(now), max_depth)?;
    if chain.depth >= max_depth {
        return Err(too_deep(max_depth));
    }
    Ok(chain)
}

/// Climb from `start` through its temporary creators to the root that
/// authorizes them: the project Owner, or a saved, unretired agent holding its
/// current create grant, so revoking that grant stops its whole tree from
/// delegating. Each temporary agent on the way must be unretired and, when
/// `now` is given, unexpired. Refuses more than `limit` temporary agents, a
/// loop, and a creator this project has no record of.
pub(crate) fn walk(
    c: &Connection,
    (project, scope): (&[u8], &[u8]),
    start: &[u8],
    now: Option<i64>,
    limit: u32,
) -> StoreResult<Chain> {
    let (mut node, mut depth, mut left_us) = (start.to_vec(), 0_u32, None::<i64>);
    let mut seen = Vec::new();
    loop {
        if seen.contains(&node) {
            return Err(refused("the creator chain loops back on itself"));
        }
        let link = link(c, project, &node)?.ok_or_else(|| {
            refused("an agent in the creator chain is not registered in this project")
        })?;
        let (ttl, by, created) = match link {
            Link::Human { owner: true } => {
                return Ok(Chain {
                    depth,
                    root: node,
                    agent_root: false,
                    left_us,
                });
            }
            Link::Human { owner: false } => {
                return Err(refused(
                    "the creator chain ends at a human who is not the project Owner",
                ));
            }
            Link::Retired => {
                return Err(refused("an agent in the creator chain has been retired"));
            }
            Link::Saved => {
                require_grant(c, scope, &node)?;
                return Ok(Chain {
                    depth,
                    root: node,
                    agent_root: true,
                    left_us,
                });
            }
            Link::Temporary { ttl, by, created } => (ttl, by, created),
        };
        if let (Some(now), Some(seconds)) = (now, ttl) {
            let left = created
                .saturating_add(seconds.saturating_mul(1_000_000))
                .saturating_sub(now);
            if left <= 0 {
                let mut error = refused("a temporary agent in the creator chain has expired");
                error.remedy.text = "Return your result to the parent agent instead.".into();
                return Err(error);
            }
            left_us = Some(left_us.map_or(left, |held| held.min(left)));
        }
        depth = depth.saturating_add(1);
        if depth > limit {
            return Err(too_deep(limit));
        }
        let Some(by) = by else {
            return Err(refused(
                "a temporary agent in the creator chain has no recorded creator",
            ));
        };
        seen.push(std::mem::replace(&mut node, by));
    }
}

/// One principal on a creator chain, as its projection row records it.
enum Link {
    /// A human, who roots a tree only as this project's Owner.
    Human { owner: bool },
    /// A retired agent, which roots or carries nothing.
    Retired,
    /// A saved or temporary external agent, which roots a tree while it holds
    /// its create grant.
    Saved,
    /// A temporary helper: its lifetime, creator, and registration time in
    /// microseconds.
    Temporary {
        ttl: Option<i64>,
        by: Option<Vec<u8>>,
        created: i64,
    },
}

fn link(c: &Connection, project: &[u8], node: &[u8]) -> StoreResult<Option<Link>> {
    c.query_row(
        &format!(
            "SELECT p.principal_kind='human', p.owner_id=p.principal_id, p.retired_seq IS NOT NULL,
            p.ephemeral_ttl_seconds, {}, p.created_by, e.recorded_at_us
         FROM principals p JOIN events e ON e.seq=p.first_seq
         WHERE p.project_id=? AND p.principal_id=?",
            is_helper("p")
        ),
        params![project, node],
        |r| {
            Ok(match (r.get(0)?, r.get(2)?, r.get(4)?) {
                (true, _, _) => Link::Human { owner: r.get(1)? },
                (false, true, _) => Link::Retired,
                (false, false, false) => Link::Saved,
                (false, false, true) => Link::Temporary {
                    ttl: r.get(3)?,
                    by: r.get(5)?,
                    created: r.get(6)?,
                },
            })
        },
    )
    .optional()
    .map_err(sql)
}

/// The admitted caller's lineage for a new temporary child, as `authorize`
/// and the tree-wide count decide it in the write transaction.
pub(crate) fn read_lineage(
    c: &Connection,
    (project, scope): (&[u8], &[u8]),
    actor: &Actor,
    now: i64,
    max_depth: u32,
) -> StoreResult<DelegationLineage> {
    if !(1..=MAX_DELEGATION_DEPTH).contains(&max_depth) {
        return Err(refused("invalid delegation depth limit"));
    }
    let caller = crate::apply::actor_key(c, actor, scope, false)?;
    let chain = match actor {
        Actor::Agent(_) => authorize(c, project, scope, &caller, now, max_depth)?,
        Actor::Human(_) => walk(c, (project, scope), &caller, Some(now), max_depth)?,
        Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            return Err(refused(
                "only the project Owner or one of its local agents starts a temporary agent here",
            ));
        }
    };
    Ok(DelegationLineage {
        depth: chain.depth,
        remaining_seconds: chain
            .left_us
            .map(|left| u32::try_from(left / 1_000_000).unwrap_or(u32::MAX)),
        tree_active: chain.active(c, project, None)?,
    })
}

/// The saved root still holds its current create grant.
fn require_grant(c: &Connection, scope: &[u8], agent: &[u8]) -> StoreResult<()> {
    let Actor::Agent(id) = identity::actor(c, agent, scope)? else {
        return Err(refused("the root of this delegation tree is not an agent"));
    };
    let grant = codec::encode(&GrantKey::AgentCanCreate(id.clone()))?;
    let held: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM grants WHERE scope_key=? AND principal_id=? AND grant_key=? AND active=1)",
            params![scope, agent, grant],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if held {
        return Ok(());
    }
    let mut error = refused(
        "delegation requires a current create grant held by the saved agent at the root of this tree",
    );
    error.remedy.text = format!(
        "Ask the project Owner to run `se config set agent.{id}.can-create true`, or to start this work from their own terminal."
    );
    Err(error)
}

fn too_deep(max_depth: u32) -> Box<StoreError> {
    let mut error = refused(&format!(
        "this agent is {max_depth} or more temporary levels below its root (depth limit is {max_depth})"
    ));
    error.remedy.text = "Return your result to the parent agent instead of delegating further, or ask the project Owner to raise [delegation].max_depth (at most 4).".into();
    error
}
