use crate::sql::{error::*, *};
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use uuid::{Uuid, Variant, Version};
pub fn project(scope: &Scope) -> StoreResult<se_types::ProjectId> {
    match scope {
        Scope::Project(x) => Ok(x.clone()),
        Scope::Registry => Err(fail(
            StoreErrorCode::ScopeMismatch,
            "project scope required",
        )),
    }
}
pub fn canonical(wire: &str) -> Option<Vec<u8>> {
    let (prefix, suffix) = wire.split_once('_')?;
    if !matches!(
        prefix,
        "prj"
            | "ag"
            | "hu"
            | "ses"
            | "msg"
            | "dec"
            | "ev"
            | "lch"
            | "obs"
            | "store"
            | "life"
            | "rgr"
            | "rinv"
            | "rdev"
            | "rpr"
    ) {
        return None;
    }
    let id = Uuid::parse_str(suffix).ok()?;
    (id.get_version() == Some(Version::SortRand) && id.get_variant() == Variant::RFC4122)
        .then(|| id.as_bytes().to_vec())
}
pub fn key(
    db: &Connection,
    kind: &str,
    wire: &str,
    scope: &[u8],
    insert: bool,
) -> StoreResult<Vec<u8>> {
    if let Some(bytes) = canonical(wire) {
        return Ok(bytes);
    }
    let old: Option<Vec<u8>> = db
        .query_row(
            "SELECT storage_key FROM identities WHERE kind=? AND scope_key=? AND wire_id=?",
            crate::sql::sql_value::sql_params![kind, scope, wire],
            |r| crate::sql::sql_value::value(r, 0),
        )
        .optional()
        .map_err(sql)?;
    if let Some(bytes) = old {
        return Ok(bytes);
    }
    let bytes = historical_key(kind, wire, scope).to_vec();
    if insert {
        db.execute("INSERT INTO identities(storage_key,kind,wire_id,scope_key,encoding) VALUES(?,?,?,?,'legacy-shape')",crate::sql::sql_value::sql_params![bytes,kind,wire,scope]).map_err(sql)?;
    }
    Ok(bytes)
}
pub fn historical_key(kind: &str, wire: &str, scope: &[u8]) -> [u8; 16] {
    let mut hash = Sha256::new();
    for part in [kind.as_bytes(), &[0], scope, &[0], wire.as_bytes()] {
        hash.update(part);
    }
    let digest = hash.finalize();
    let mut bytes = std::array::from_fn(|index| digest[index]);
    bytes[6] = (bytes[6] & 15) | 0x80;
    bytes[8] = (bytes[8] & 63) | 0x80;
    bytes
}

pub fn scope_key(db: &Connection, scope: &Scope, insert: bool) -> StoreResult<Vec<u8>> {
    match scope {
        Scope::Registry => Ok(vec![0]),
        Scope::Project(p) => {
            let mut v = vec![1];
            v.extend(key(db, "project", p.as_str(), &[0], insert)?);
            Ok(v)
        }
    }
}
pub fn wire(db: &Connection, kind: &str, bytes: &[u8], scope: &[u8]) -> StoreResult<String> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| invalid("invalid stored UUID length"))?;
    let id = Uuid::from_bytes(bytes);
    if id.get_version() == Some(Version::SortRand) && id.get_variant() == Variant::RFC4122 {
        let prefix = match kind {
            "project" => "prj_",
            "agent" => "ag_",
            "human" => "hu_",
            "session" => "ses_",
            "message" => "msg_",
            "decision" => "dec_",
            "event" => "ev_",
            "store" => "store_",
            "lifecycle" => "life_",
            "remote" => "rpr_",
            _ => return Err(invalid("unknown identity kind")),
        };
        return Ok(format!("{prefix}{id}"));
    }
    db.query_row(
        "SELECT wire_id FROM identities WHERE storage_key=? AND kind=? AND scope_key=?",
        crate::sql::sql_value::sql_params![bytes.as_slice(), kind, scope],
        |r| crate::sql::sql_value::value(r, 0),
    )
    .map_err(sql)
}
pub fn actor(db: &Connection, bytes: &[u8], scope: &[u8]) -> StoreResult<Actor> {
    if scope.len() == 17 && scope[0] == 1 {
        let kind: Option<String> = db
            .prepare_cached(
                "SELECT principal_kind FROM principals WHERE project_id=? AND principal_id=?",
            )
            .map_err(sql)?
            .query_row(
                crate::sql::sql_value::sql_params![&scope[1..], bytes],
                |r| crate::sql::sql_value::value(r, 0),
            )
            .optional()
            .map_err(sql)?;
        if kind.as_deref() == Some("human") {
            return Ok(Actor::Human(
                wire(db, "human", bytes, &[0])?
                    .try_into()
                    .map_err(invalid)?,
            ));
        }
        if kind.as_deref() == Some("agent") {
            return Ok(Actor::Agent(decode_agent(
                db,
                wire(db, "agent", bytes, scope)?,
                scope,
            )?));
        }
    }
    if let Some(chief) = chief(db, bytes, scope)? {
        return Ok(Actor::Chief(Box::new(chief)));
    }
    let owner: bool = db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM owners WHERE human_id=?)")
        .map_err(sql)?
        .query_row([bytes], |r| crate::sql::sql_value::value(r, 0))
        .map_err(sql)?;
    if owner {
        return Ok(Actor::Human(
            wire(db, "human", bytes, &[0])?
                .try_into()
                .map_err(invalid)?,
        ));
    }
    if crate::sql::connection::info(db)?.schema_version >= 7 {
        let remote: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_grants WHERE principal_id=?)",
                [bytes],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let returned = if crate::sql::connection::info(db)?.schema_version >= 12 {
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_mail_contacts WHERE principal_id=?)",
                [bytes],
                |r| r.get::<_, bool>(0),
            )
            .map_err(sql)?
        } else {
            false
        };
        if remote || returned {
            return Ok(Actor::Remote(
                wire(db, "remote", bytes, &[0])?
                    .try_into()
                    .map_err(invalid)?,
            ));
        }
    }
    Ok(Actor::Agent(decode_agent(
        db,
        wire(db, "agent", bytes, scope)?,
        scope,
    )?))
}

/// The Chief of Staff, when `bytes` is an agent ever designated Chief of
/// Staff writing in a project other than its coordination home. A later
/// designation never changes who wrote an earlier event.
fn chief(db: &Connection, bytes: &[u8], scope: &[u8]) -> StoreResult<Option<crate::sql::ChiefRef>> {
    if crate::sql::connection::info(db)?.schema_version < 20 {
        return Ok(None);
    }
    let home: Option<Vec<u8>> = db
        .prepare_cached("SELECT home_id FROM coordination_chiefs WHERE chief_id=?")
        .map_err(sql)?
        .query_row([bytes], |r| crate::sql::sql_value::value(r, 0))
        .optional()
        .map_err(sql)?;
    let Some(home) = home else {
        return Ok(None);
    };
    if scope.get(1..) == Some(home.as_slice()) {
        return Ok(None);
    }
    let mut home_scope = vec![1];
    home_scope.extend_from_slice(&home);
    Ok(Some(crate::sql::ChiefRef {
        home: project_from_key(db, &home)?,
        agent: decode_agent(db, wire(db, "agent", bytes, &home_scope)?, &home_scope)?,
    }))
}

/// A contextual decoder for source-registered custom agent spellings. This
/// capability is never ambient serde and requires retained import provenance.
pub struct StoredLegacyRegistry<'a> {
    pub db: &'a Connection,
    pub scope: &'a [u8],
}
impl se_types::LegacyIdRegistry for StoredLegacyRegistry<'_> {
    fn contains(&self, kind: se_types::IdKind, text: &str) -> se_types::Result<bool> {
        if kind != se_types::IdKind::AgentId {
            return Ok(false);
        }
        self.db.query_row("SELECT EXISTS(SELECT 1 FROM identities i JOIN legacy_ids l ON l.typed_id=i.storage_key JOIN events e ON e.seq=l.imported_seq WHERE i.kind='agent' AND i.scope_key=? AND i.wire_id=? AND i.encoding='registered-exception' AND e.project_id=? AND e.door='import')",rusqlite::params![self.scope,text,self.scope.get(1..).unwrap_or(&[])],|r|r.get(0)).map_err(|e|se_types::SeError::invalid("source-scoped legacy agent",&e.to_string()))
    }
}
pub fn decode_agent(c: &Connection, text: String, scope: &[u8]) -> StoreResult<se_types::AgentId> {
    se_types::AgentId::from_legacy(text.clone())
        .or_else(|_| {
            se_types::AgentId::from_registered_legacy(text, &StoredLegacyRegistry { db: c, scope })
        })
        .map_err(invalid)
}
pub fn actor_value(c: &Connection, v: &serde_json::Value, scope: &[u8]) -> StoreResult<Actor> {
    if let Some(text) = v.get("Agent").and_then(serde_json::Value::as_str) {
        return Ok(Actor::Agent(decode_agent(c, text.into(), scope)?));
    }
    serde_json::from_value(v.clone()).map_err(invalid)
}

/// Only identities already admitted in the credential's exact storage scope
/// may supplement canonical IDs. This does not change uncontextualized serde.
struct RegisteredIds<'a> {
    db: &'a rusqlite::Connection,
    scope: &'a [u8],
}
impl se_types::LegacyIdRegistry for RegisteredIds<'_> {
    fn contains(&self, kind: se_types::IdKind, text: &str) -> se_types::Result<bool> {
        let (kind, scope) = match kind {
            se_types::IdKind::ProjectId => ("project", &[0][..]),
            se_types::IdKind::AgentId => ("agent", self.scope),
            se_types::IdKind::SessionId => ("session", self.scope),
            _ => return Ok(false),
        };
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM identities WHERE kind=? AND scope_key=? AND wire_id=?)",
                rusqlite::params![kind, scope, text],
                |row| row.get(0),
            )
            .map_err(|error| se_types::SeError::invalid("stored identity registry", &error.to_string()))
    }
}
pub fn registered_ids<'a>(
    db: &'a Connection,
    scope: &'a [u8],
) -> impl se_types::LegacyIdRegistry + 'a {
    RegisteredIds { db, scope }
}
/// Recover a project only through its exact registry storage key and spelling.
pub fn project_from_key(db: &Connection, key: &[u8]) -> StoreResult<se_types::ProjectId> {
    se_types::ProjectId::from_registered_legacy(
        wire(db, "project", key, &[0])?,
        &registered_ids(db, &[0]),
    )
    .map_err(invalid)
}

#[cfg(test)]
mod tests;
