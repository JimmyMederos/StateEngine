//! Bounded idle connections; transactions and authority never survive a phase.
use crate::{
    error::*,
    open::{SqliteReader, StoreFiles},
    read::SqliteSnapshot,
    *,
};
use rusqlite::Connection;
use std::{
    cell::Cell,
    path::Path,
    rc::Rc,
    sync::{Arc, Mutex, MutexGuard},
};

/// Native adapter custody of one database file, independent of its SQL header.
/// Validate both the retained file and its current name without following links.
/// Only the trusted host supplies this port; requests cannot supply a validator.
pub trait ReadConnectionIdentity: Send + Sync {
    fn validate(&self, path: &Path) -> StoreResult<()>;
}
type OpenIdentity = fn(&Path) -> StoreResult<Box<dyn ReadConnectionIdentity>>;

/// A host-owned cache of idle connections bounded by the reader's shared slots.
/// Each checkout starts a new transaction and validates its header. Callers must
/// reread generation and credentials on that transaction before admitting work.
/// Ordinary readers keep their physical-close behavior.
#[derive(Clone)]
pub struct ReadPhasePool(Arc<Pool>);
struct Pool {
    reader: SqliteReader,
    state: Mutex<State>,
}
struct State {
    closed: bool,
    // Close SQLite before releasing native file custody.
    idle: Vec<Connection>,
    identity: Option<Arc<dyn ReadConnectionIdentity>>,
}
/// Where an ended phase leaves its idle connection.
pub(crate) enum Recycle {
    /// Nowhere: it closes, unless a command keeps it. It reads these files.
    Close(StoreFiles),
    Pool(ReadPhasePool),
    Command(IdleConnection, StoreFiles),
}
impl SqliteReader {
    /// Construct a host-owned idle cache sharing this reader's capacity budget.
    /// Bind native database identity once here and retain it until close, even
    /// when no idle connections remain after a refused checkout.
    pub fn phase_pool(&self, open_identity: OpenIdentity) -> StoreResult<ReadPhasePool> {
        self.build_phase_pool(open_identity, None)
    }
    pub(crate) fn phase_pool_seeded(
        &self,
        open_identity: OpenIdentity,
        db: Connection,
    ) -> StoreResult<ReadPhasePool> {
        self.build_phase_pool(open_identity, Some(db))
    }
    fn build_phase_pool(
        &self,
        open_identity: OpenIdentity,
        seeded: Option<Connection>,
    ) -> StoreResult<ReadPhasePool> {
        self.validate_identity()?;
        let identity: Arc<dyn ReadConnectionIdentity> = Arc::from(open_identity(&self.path)?);
        self.validate_identity()?;
        let idle = match seeded {
            Some(db) => {
                identity.validate(&self.path)?;
                vec![db]
            }
            None => Vec::new(),
        };
        Ok(ReadPhasePool(Arc::new(Pool {
            reader: self.clone(),
            state: Mutex::new(State {
                closed: false,
                idle,
                identity: Some(identity),
            }),
        })))
    }
}
impl ReadPhasePool {
    fn state(&self) -> StoreResult<MutexGuard<'_, State>> {
        self.0.state.lock().map_err(|_| {
            fail(
                StoreErrorCode::Unreadable,
                "idle read connection custody lock is poisoned",
            )
        })
    }
    /// Native identity, fresh BEGIN and header validation occur on every checkout.
    /// A cold open is checked before and after SQLite opens the name; a retained
    /// connection does no named I/O, so its check after the snapshot suffices.
    /// The returned phase is synchronous and cannot cross an external await.
    pub fn read_phase(&self) -> StoreResult<ReadPhase> {
        let reader = &self.0.reader;
        let slot = reader.slots.acquire()?;
        let (idle, identity) = {
            let mut state = self.state()?;
            if state.closed {
                return Err(fail(
                    StoreErrorCode::NotReady,
                    "host read connection pool is closed",
                ));
            }
            let identity = state.identity.clone().ok_or_else(|| {
                fail(
                    StoreErrorCode::Unreadable,
                    "open read pool lost its database identity",
                )
            })?;
            (state.idle.pop(), identity)
        };
        let db = match idle {
            Some(db) => db,
            None => {
                // Never let SQLite open a name that no longer matches custody.
                identity.validate(&reader.path)?;
                let db = reader.connect()?;
                identity.validate(&reader.path)?;
                db
            }
        };
        // A moved or deleted database reports custody first, as a cold checkout does.
        let mut phase = reader
            .read_phase_on(slot, db, None)
            .map_err(|error| identity.validate(&reader.path).err().unwrap_or(error))?;
        // Every checkout proves custody after SQLite established its snapshot.
        identity.validate(&reader.path)?;
        phase.recycle = Some(Recycle::Pool(self.clone()));
        Ok(phase)
    }
    /// Seal checkout and close every idle handle before releasing host custody.
    /// Failed SQLite closes remain retained for a subsequent close attempt.
    /// The host first fences admission and joins all outstanding phase jobs.
    pub fn close(&self) -> StoreResult<()> {
        self.state()?.closed = true;
        loop {
            let db = {
                let mut state = self.state()?;
                match state.idle.pop() {
                    Some(db) => db,
                    None => {
                        state.identity = None;
                        return Ok(());
                    }
                }
            };
            self.close_connection(db)?;
        }
    }
    fn close_connection(&self, db: Connection) -> StoreResult<()> {
        match db.close() {
            Ok(()) => Ok(()),
            Err((db, error)) => {
                self.state()?.idle.push(db);
                Err(context(
                    sql(error),
                    &self.0.reader.path,
                    StoreIoStage::ReadSnapshot,
                ))
            }
        }
    }
}
impl Recycle {
    /// Leave a connection that would close in `idle` instead.
    fn keep_in(self, idle: &IdleConnection) -> Self {
        match self {
            Self::Close(files) => Self::Command(Rc::clone(idle), files),
            Self::Pool(_) | Self::Command(..) => self,
        }
    }
    /// The next checkout revalidates a retained connection after its snapshot.
    pub(crate) fn release(self, db: Connection, path: &Path) -> StoreResult<()> {
        let pool = match self {
            Self::Close(_) => return crate::connection::close_read(db, path),
            Self::Pool(pool) => pool,
            Self::Command(idle, files) => {
                return idle
                    .replace(Some((db, files)))
                    .map_or(Ok(()), |(other, _)| {
                        crate::connection::close_read(other, path)
                    });
            }
        };
        let mut state = pool.state()?;
        if !state.closed && state.idle.len() < pool.0.reader.slots.capacity() {
            state.idle.push(db);
            return Ok(());
        }
        drop(state);
        pool.close_connection(db)
    }
}

/// An idle connection with the files it reads.
type IdleConnection = Rc<Cell<Option<(Connection, StoreFiles)>>>;

/// Fresh snapshots on one reader's already open connection.
///
/// Only the connection and its compiled statements are kept. Closing a snapshot
/// ends its transaction and returns its reader slot; the next one begins a new
/// transaction and rereads the store header and the native file identity.
/// The database stays open in between: close this before waiting on a process.
pub struct ReadReuse<'a> {
    reader: &'a SqliteReader,
    idle: IdleConnection,
}

impl SqliteReader {
    /// Keep the connection of `snapshot` once it closes. One that another reader
    /// opened closes as it would have, and the next snapshot opens this store.
    pub fn reuse_after(&self, snapshot: &mut SqliteSnapshot) -> ReadReuse<'_> {
        let idle = IdleConnection::default();
        if snapshot._slot.belongs_to(&self.slots) {
            let recycle = snapshot.recycle.take();
            snapshot.recycle = recycle.map(|recycle| recycle.keep_in(&idle));
        }
        ReadReuse { reader: self, idle }
    }
}

impl ReadReuse<'_> {
    /// Begin a new read. A connection whose files are no longer the named ones
    /// is closed, and the ordinary open reports what it finds there.
    pub fn snapshot(&self, scope: ReadScope) -> StoreResult<SqliteSnapshot> {
        let kept = self.idle.take();
        let kept = kept.filter(|(db, files)| self.reader.reusable(db, files));
        let mut phase = match kept {
            Some((db, files)) => {
                let slot = self.reader.slots.acquire()?;
                self.reader.read_phase_on(slot, db, Some(files))?
            }
            None => self.reader.read_phase()?,
        };
        let recycle = phase.recycle.take();
        phase.recycle = recycle.map(|recycle| recycle.keep_in(&self.idle));
        phase.into_snapshot(scope)
    }

    /// Close the kept connection, reporting a failure to close it.
    pub fn close(self) -> StoreResult<()> {
        self.idle.take().map_or(Ok(()), |(db, _)| {
            crate::connection::close_read(db, self.reader.store_path())
        })
    }
}
