//! A temporary agent's own worktree is the root its Atlas questions mean: it
//! is indexed beside the project's checkout, survives catalogue scans, never
//! falls back to that checkout, and leaves nothing behind once settled. A
//! worktree someone made with Git is what questions from inside it mean, and
//! a folder of neither kind is told apart from the project.
#![cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]

#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
mod support;

use se_atlas_host::{
    atlas_owner::Service,
    atlas_queries::{self, Surface, compact, owner_read, remote_owner_read},
    atlas_runtime::{
        read_port::{AtlasOwnerPort, AtlasReadPort as _},
        record_fence::RecordFeedFence,
    },
    host::{AtlasHost, BoxedWork, HostFuture},
};
use se_core::ops::{AnyOutput, AtlasRead, decode_tool};
use se_repository::managed_worktree::{self, ManagedWorktree};
use se_store::*;
use se_types::{
    AgentId, Generation, NativePath, ProjectId,
    code::{IndexState, RootId},
};
use std::{
    any::Any,
    error::Error,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

type Case<T> = Result<T, Box<dyn Error>>;

fn git(repo: &Path, args: &[&str]) -> Case<String> {
    let done = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .output()?;
    if !done.status.success() {
        return Err(format!("git {args:?}: {}", String::from_utf8_lossy(&done.stderr)).into());
    }
    Ok(String::from_utf8(done.stdout)?.trim().to_owned())
}

/// One project checkout and one temporary agent with its own worktree of it.
struct Desk {
    f: Fixture,
    direct: SqliteDirect,
    lease: Arc<Lease>,
    worker: AgentId,
    worktree: ManagedWorktree,
    service: Arc<Service>,
    owner: AtlasOwnerPort,
    main: se_store::Root,
}

impl Desk {
    fn new() -> Case<Self> {
        let f = Fixture::new()?;
        let home = se_proc::canonicalize_path(&f.home)?;
        let repo = home.join("repo");
        std::fs::create_dir_all(repo.join("src"))?;
        git(&repo, &["init", "-q", "-b", "main"])?;
        std::fs::write(repo.join("src/base.rs"), "pub fn base() {}\n")?;
        git(&repo, &["add", "-A"])?;
        git(&repo, &["commit", "-q", "-m", "base"])?;
        let worktree = ManagedWorktree {
            path: home.join("worktrees").join("worker"),
            branch: "se/delegate/worker".into(),
            base: git(&repo, &["rev-parse", "HEAD"])?,
            root: repo.clone(),
        };
        let until = Instant::now() + Duration::from_secs(20);
        managed_worktree::create(&home, &worktree, until).map_err(|no| no.reason)?;
        let path = NativePath::from_local(repo)?;
        let main = se_store::Root {
            canonical_key: serde_json::to_vec(&path)?,
            path,
        };
        let (mut direct, lease) = f.direct()?;
        // Roots of an existing project change only through an owner import.
        let registry = f.admission(Scope::Registry, Actor::Human(f.owner.clone()));
        let mut roots = f.batch(
            registry,
            Some(request("roots")?),
            vec![EventBody::ProjectUpdated {
                project: f.project.clone(),
                name: "Project".into(),
                roots: vec![main.clone()],
                expected: revision(1)?,
            }],
        )?;
        for event in &mut roots.events {
            event.header.door = Door::Import;
        }
        direct.append(roots, &*lease)?;
        let worker = agent()?;
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request("worker")?),
                vec![EventBody::PrincipalRegistered {
                    principal: Actor::Agent(worker.clone()),
                    kind: PrincipalKind::Agent,
                    owner: f.owner.clone(),
                    created_by: Some(Actor::Agent(f.a.clone())),
                    name: "worker".into(),
                    role: "helper".into(),
                    ephemeral: Some(EphemeralSpec {
                        one_shot: true,
                        ttl_seconds: 600,
                        idle_ttl: false,
                        worktree: Some(DelegateWorktree {
                            path: NativePath::from_local(worktree.path.clone())?,
                            branch: worktree.branch.clone(),
                            base_sha: worktree.base.clone(),
                        }),
                    }),
                    expected: Expected::Absent,
                }],
            )?,
            &*lease,
        )?;
        let owner = AtlasOwnerPort::default();
        let state = &f.options.state_directory;
        let service = Service::new(state, f.owner.clone(), true, owner.records.clone())?;
        owner.install(service.clone())?;
        Ok(Self {
            f,
            direct,
            lease,
            worker,
            worktree,
            service,
            owner,
            main,
        })
    }

    fn ask(&self, agent: &AgentId, read: &AtlasRead) -> Case<AnyOutput> {
        Ok(self.answer(None, agent, read)?)
    }

    /// `read` as `agent` asks it, standing in `folder` when that is known.
    fn answer(
        &self,
        folder: Option<&Path>,
        agent: &AgentId,
        read: &AtlasRead,
    ) -> se_types::Result<AnyOutput> {
        let scope = self.f.self_scope(agent);
        let store = |error: Box<StoreError>| se_core::store_error::store_error(&error);
        let mut snapshot = self.direct.snapshot(scope.clone()).map_err(store)?;
        let folder = folder.map(|at| NativePath::from_local(at.to_owned()));
        let folder = folder.transpose()?;
        let admitted = &scope.admission;
        let found = owner_read(
            &self.owner,
            None,
            read,
            &mut snapshot,
            admitted,
            folder.as_ref(),
        );
        snapshot.close().map_err(store)?;
        found
    }

    /// What the host does before `query`, asked in `folder` with `left` to
    /// answer it, reads anything: its index gets a moment to open.
    fn moment(&self, project: &ProjectId, folder: &Path, query: &str, left: Duration) -> Check {
        let asked = decode_tool("stateengine_atlas", serde_json::json!({"query": query}))?;
        let scope = Scope::Project(project.clone());
        let folder = NativePath::from_local(folder.to_owned())?;
        let (owner, end) = (&self.owner, Instant::now() + left);
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?
            .block_on(atlas_queries::settle(
                owner,
                &asked,
                &scope,
                Some(&folder),
                end,
            ));
        Ok(())
    }

    /// The compact page `agent` reads once its root's index has settled.
    fn page(&self, agent: &AgentId, read: &AtlasRead) -> Case<String> {
        self.page_in(None, agent, read)
    }

    fn page_in(&self, folder: Option<&Path>, agent: &AgentId, read: &AtlasRead) -> Case<String> {
        support::wait_until(support::SETTLE_TIMEOUT, "a settled Atlas answer", || {
            let output = self.answer(folder, agent, read)?;
            let text = compact(&output, 8192, false, Surface::Cli)?.ok_or("compact text")?;
            Ok(text.contains("index: current").then_some(text))
        })
    }

    fn root_of(&self, agent: &AgentId) -> Case<RootId> {
        let json = serde_json::to_value(self.ask(agent, &find("base")?)?)?;
        Ok(serde_json::from_value(
            json.pointer("/index/root").ok_or("a root")?.clone(),
        )?)
    }

    fn home(&self) -> Case<PathBuf> {
        Ok(se_proc::canonicalize_path(&self.f.home)?)
    }

    /// A worktree of the project made with Git alone, beside its checkout.
    fn linked(&self, name: &str) -> Case<PathBuf> {
        let folder = self.home()?.join(name);
        let path = folder.to_str().ok_or("a UTF-8 path")?;
        git(
            &self.worktree.root,
            &["worktree", "add", "-q", "--detach", path],
        )?;
        Ok(folder)
    }

    /// The names of the index folders the project has on disk.
    fn index_folders(&self) -> Case<Vec<std::ffi::OsString>> {
        let home = self.f.options.state_directory.join("atlas-v5");
        let mut names = Vec::new();
        for entry in std::fs::read_dir(home.join(self.f.project.as_str()))? {
            names.push(entry?.file_name());
        }
        names.sort();
        Ok(names)
    }

    fn index_folder(&self, root: &RootId) -> PathBuf {
        let home = self.f.options.state_directory.join("atlas-v5");
        home.join(self.f.project.as_str()).join(root.as_str())
    }

    fn host(&self) -> Case<Arc<Host>> {
        Ok(Arc::new(Host {
            reader: Arc::new(present(SqliteFactory::open_reader(&self.f.options)?)?),
            fence: self.owner.records.clone(),
            generation: Generation::new(1)?,
        }))
    }

    /// Whether `root` holds every committed record and has nothing left to do.
    fn settled(&self, root: &RootId) -> bool {
        let records = &self.owner.records;
        let current = || {
            let summary = self.service.summary(&self.f.project, Some(root))?;
            let fed = records.is_root_current(&self.f.project, &summary, records.ticket()?)?;
            Ok::<_, se_types::SeError>(fed && summary.state == IndexState::Current)
        };
        current().unwrap_or(false)
    }

    fn release(&self) -> Case<()> {
        let until = Instant::now() + support::STOP_TIMEOUT;
        Ok(self
            .owner
            .release_worktree(&self.f.project, &self.worktree, until)?)
    }
}

fn find(query: &str) -> Case<AtlasRead> {
    let input = serde_json::json!({"query": query});
    Ok(AtlasRead::Find(serde_json::from_value(input)?))
}

fn question(text: &str) -> Case<AtlasRead> {
    let input = serde_json::json!({"query": text});
    Ok(AtlasRead::Ask(serde_json::from_value(input)?))
}

fn shown(output: &AnyOutput) -> Case<String> {
    Ok(compact(output, 8192, false, Surface::Cli)?.ok_or("compact text")?)
}

fn diff(base: &str) -> Case<AtlasRead> {
    let input = serde_json::json!({"diff": base});
    Ok(AtlasRead::Impact(serde_json::from_value(input)?))
}

/// The owner loop's view of the store, without a listener.
struct Host {
    reader: Arc<SqliteReader>,
    fence: Arc<RecordFeedFence>,
    generation: Generation,
}

impl AtlasHost for Host {
    fn generation(&self) -> Generation {
        self.generation
    }
    fn records(&self) -> &Arc<RecordFeedFence> {
        &self.fence
    }
    fn checked_read_phase(&self) -> se_types::Result<ReadPhase> {
        let phase = self.reader.read_phase();
        phase.map_err(|error| se_core::store_error::store_error(&error))
    }
    fn run_background_owned(
        &self,
        timeout: Duration,
        work: BoxedWork,
    ) -> HostFuture<'_, Box<dyn Any + Send>> {
        self.run_owned(timeout, work)
    }
    fn run_owned(&self, _: Duration, work: BoxedWork) -> HostFuture<'_, Box<dyn Any + Send>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(work).await.map_err(|error| {
                se_core::scope::unreadable("Atlas owner test job", &error.to_string())
            })?
        })
    }
}

#[test]
fn a_worktree_agent_reads_its_own_checkout_and_never_the_projects() -> Check {
    let desk = Desk::new()?;
    let main = desk.worktree.root.join("src/main_dirty.rs");
    std::fs::write(main, "pub fn only_in_main() {}\n")?;
    let edited = desk.worktree.path.join("src/worker_edit.rs");
    std::fs::write(edited, "pub fn only_in_worktree() {}\n")?;

    let page = desk.page(&desk.worker, &diff("HEAD")?)?;
    assert!(
        page.contains("1 changed file · src/worker_edit.rs"),
        "{page}"
    );
    assert!(!page.contains("main_dirty"), "{page}");
    let folder = desk.worktree.path.display().to_string();
    assert!(page.contains(&format!("worktree {folder}")), "{page}");
    let found = desk.page(&desk.worker, &find("only_in_worktree")?)?;
    assert!(found.contains("src/worker_edit.rs"), "{found}");
    let hidden = desk.page(&desk.worker, &find("only_in_main")?)?;
    assert!(!hidden.contains("main_dirty.rs"), "{hidden}");

    // The other agent works in the project's checkout, as before.
    let other = desk.page(&desk.f.a, &diff("HEAD")?)?;
    assert!(
        other.contains("1 changed file · src/main_dirty.rs"),
        "{other}"
    );
    assert!(!other.contains("worktree"), "{other}");

    // Once committed, HEAD is honest about its own zero and says what to ask.
    git(&desk.worktree.path, &["add", "-A"])?;
    git(&desk.worktree.path, &["commit", "-q", "-m", "work"])?;
    let base = &desk.worktree.base;
    let page = desk.page(&desk.worker, &diff("HEAD")?)?;
    assert!(
        page.contains("diff against HEAD: 0 changed files"),
        "{page}"
    );
    assert!(
        page.contains(&format!("--diff {} covers", &base[..12])),
        "{page}"
    );
    let page = desk.page(&desk.worker, &diff(base)?)?;
    assert!(
        page.contains("1 changed file · src/worker_edit.rs"),
        "{page}"
    );
    desk.release()
}

#[test]
fn a_question_from_a_git_worktree_is_about_that_worktree() -> Check {
    let desk = Desk::new()?;
    let repo = &desk.worktree.root;
    let plain = desk.linked("plain")?;
    std::fs::write(plain.join("src/base.rs"), "pub fn base() -> u8 { 7 }\n")?;
    std::fs::write(plain.join("src/new.rs"), "pub fn only_in_plain() {}\n")?;
    std::fs::write(plain.join(".env"), "only_in_plain=PRIVATE\n")?;

    // The host knows the project; the worktree is new to it. The first question
    // finds it, read live if the index is not there yet.
    let saved = std::slice::from_ref(&desk.main);
    desk.service.observe_project(&desk.f.project, saved)?;
    let left = support::SETTLE_TIMEOUT;
    desk.moment(&desk.f.project, &plain, "only_in_plain", left)?;
    let first = desk.answer(Some(&plain), &desk.f.a, &question("only_in_plain")?)?;
    assert!(shown(&first)?.contains("src/new.rs"), "{}", shown(&first)?);

    let named = format!("worktree {}", plain.display());
    for folder in [plain.clone(), plain.join("src")] {
        let page = desk.page_in(Some(&folder), &desk.f.a, &find("only_in_plain")?)?;
        assert!(
            page.contains("src/new.rs") && page.contains(&named),
            "{page}"
        );
        assert!(
            !page.contains(".env") && !page.contains("PRIVATE"),
            "{page}"
        );
        let page = desk.page_in(Some(&folder), &desk.f.a, &question("base")?)?;
        assert!(page.contains("-> u8 { 7 }"), "{page}");
    }
    // The same name is the project's own code from the project's folder.
    for folder in [repo.clone(), repo.join("src")] {
        let page = desk.page_in(Some(&folder), &desk.f.a, &question("base")?)?;
        assert!(page.contains("pub fn base() {}"), "{page}");
        let page = desk.page_in(Some(&folder), &desk.f.a, &find("only_in_plain")?)?;
        assert!(page.starts_with("no matches"), "{page}");
        assert!(!page.contains("worktree"), "{page}");
    }

    std::fs::write(plain.join("src/new.rs"), "pub fn edited_in_plain() {}\n")?;
    support::wait_until(support::SETTLE_TIMEOUT, "the edit", || {
        let page = desk.page_in(Some(&plain), &desk.f.a, &find("edited_in_plain")?)?;
        Ok(page.contains("src/new.rs").then_some(()))
    })?;

    // A named root is meant itself, and a temporary agent keeps its own.
    let mut named = find("edited_in_plain")?;
    if let AtlasRead::Find(input) = &mut named {
        input.options.root = Some(desk.root_of(&desk.f.a)?);
    }
    assert!(
        desk.page_in(Some(&plain), &desk.f.a, &named)?
            .starts_with("no matches")
    );
    let own = desk.page_in(Some(&plain), &desk.worker, &find("edited_in_plain")?)?;
    let folder = desk.worktree.path.display().to_string();
    assert!(own.contains(&format!("worktree {folder}")), "{own}");
    desk.release()
}

/// An index that does not open in time is answered for as it is, with half of
/// the question's own time left to say so.
#[test]
fn the_wait_for_an_index_leaves_time_to_answer() -> Check {
    let desk = Desk::new()?;
    let unseen = ProjectId::from_parts(9, [9; 10])?;
    let left = Duration::from_millis(400);
    let start = Instant::now();
    desk.moment(&unseen, &desk.home()?, "base", left)?;
    let waited = start.elapsed();
    assert!(waited >= left / 2 && waited < left, "{waited:?}");
    desk.release()
}

#[test]
fn a_folder_that_is_not_indexed_is_told_apart_from_the_project() -> Check {
    let desk = Desk::new()?;
    let home = desk.home()?;
    let (stranger, forged) = (home.join("stranger"), home.join("forged"));
    std::fs::create_dir_all(stranger.join("deep"))?;
    git(&stranger, &["init", "-q", "-b", "main"])?;
    std::fs::write(stranger.join("deep/a.rs"), "pub fn lonely() {}\n")?;
    // It says it is the worktree that the repository has somewhere else.
    std::fs::create_dir_all(&forged)?;
    std::fs::copy(desk.linked("plain")?.join(".git"), forged.join(".git"))?;

    for folder in [stranger.clone(), stranger.join("deep"), forged] {
        let first = format!(
            "[this answer is about {}; {} is not in this index",
            desk.worktree.root.display(),
            folder.display()
        );
        for (read, hit) in [
            (question("base")?, true),
            (find("base")?, true),
            (find("lonely")?, false),
        ] {
            let page = desk.page_in(Some(&folder), &desk.f.a, &read)?;
            assert!(page.starts_with(&first), "{page}");
            assert!(page.contains("use grep there]\n"), "{page}");
            let output = desk.answer(Some(&folder), &desk.f.a, &read)?;
            assert_eq!(output.atlas_exit(true), Some(2), "{page}");
            assert_eq!(output.atlas_exit(false), Some(if hit { 0 } else { 2 }));
        }
        // A refusal has no page: its next step says it.
        let read = AtlasRead::Inspect(serde_json::from_value(
            serde_json::json!({"target": "lonely"}),
        )?);
        let answered = desk.answer(Some(&folder), &desk.f.a, &read);
        let refused = answered.err().ok_or("an unknown name")?;
        let next = refused.body.remedy(&se_types::RenderCx::default())?.text;
        assert!(next.contains("is not in this index"), "{next}");
        assert!(next.ends_with(", so use grep there"), "{next}");
    }
    let indexes = home.join("state").join("atlas-v5");
    assert!(!indexes.exists() || std::fs::read_dir(indexes)?.count() <= 1);
    desk.release()
}

#[test]
fn a_search_that_found_nothing_says_what_it_did_not_read() -> Check {
    let desk = Desk::new()?;
    let line = "[ignored files and other folders were not searched]\n";
    for read in [find("zz_nowhere")?, question("zz_nowhere")?] {
        let page = desk.page(&desk.f.a, &read)?;
        assert!(page.ends_with(line), "{page}");
    }
    for read in [find("base")?, question("base")?] {
        let page = desk.page(&desk.f.a, &read)?;
        assert!(!page.contains("were not searched"), "{page}");
    }
    desk.release()
}

#[test]
fn a_removed_worktree_takes_its_index_along() -> Check {
    let desk = Desk::new()?;
    let plain = desk.linked("plain")?;
    std::fs::write(plain.join("src/new.rs"), "pub fn first_tree() {}\n")?;
    let ask = |name: &str| -> Case<String> {
        shown(&desk.answer(Some(&plain), &desk.f.a, &find(name)?)?)
    };
    let remove = || {
        git(
            &desk.worktree.root,
            &["worktree", "remove", "--force", "../plain"],
        )
    };
    beside_owner_loop(desk.service.clone(), desk.host()?, async {
        let roots = || desk.index_folders().unwrap_or_default();
        let both = [desk.root_of(&desk.worker)?, desk.root_of(&desk.f.a)?];
        settle(|| both.iter().all(|root| desk.settled(root))).await?;
        let before = roots();
        settle(|| ask("first_tree").is_ok_and(|page| page.contains("src/new.rs"))).await?;
        assert_eq!(roots().len(), before.len() + 1, "one index for it");

        // Another worktree takes its path before anyone looked.
        remove()?;
        desk.linked("plain")?;
        let page = ask("first_tree")?;
        assert!(
            page.contains("its earlier index is still closing"),
            "{page}"
        );
        settle(|| {
            ask("first_tree").is_ok_and(|page| page.contains("index: current · 1 files · worktree"))
        })
        .await?;
        assert!(ask("first_tree")?.starts_with("no matches"));

        // Gone for good. The owner looks once a minute, or when it is woken.
        remove()?;
        let project = Scope::Project(desk.f.project.clone());
        drop(desk.owner.records.before_scoped_write(&project)?);
        settle(|| roots() == before).await
    })?;
    desk.release()
}

#[test]
fn few_worktrees_are_open_at_once_and_those_in_use_stay() -> Check {
    let desk = Desk::new()?;
    let ask = |folder: &Path| -> Case<String> {
        shown(&desk.answer(Some(folder), &desk.f.a, &find("base")?)?)
    };
    let mut open = Vec::new();
    for number in 0..6 {
        open.push(desk.linked(&format!("plain{number}"))?);
    }
    for folder in &open {
        assert!(!ask(folder)?.contains("not in this index"));
    }
    let late = desk.linked("late")?;
    let page = ask(&late)?;
    assert!(
        page.contains("(6 other worktrees are in use), so use grep"),
        "{page}"
    );
    for folder in &open {
        assert!(!ask(folder)?.contains("not in this index"));
    }
    desk.release()
}

#[test]
fn a_scan_keeps_the_worktree_root_and_a_release_leaves_nothing() -> Check {
    let desk = Desk::new()?;
    let own = desk.root_of(&desk.worker)?;
    assert_ne!(own, desk.root_of(&desk.f.a)?);
    assert_eq!(own, desk.root_of(&desk.worker)?, "one stable root");
    let root = desk.service.engine(&desk.f.project, Some(&own))?;
    support::wait_current(&root, support::SETTLE_TIMEOUT)?;
    assert!(desk.index_folder(&own).join("atlas.v5.current").exists());

    // What the owner loop does on every catalogue scan, moved root included.
    let saved = std::slice::from_ref(&desk.main);
    desk.service.observe_project(&desk.f.project, saved)?;
    desk.service.observe_project(&desk.f.project, &[])?;
    let kept = desk.service.engine(&desk.f.project, Some(&own))?;
    assert!(
        Arc::ptr_eq(&root, &kept),
        "a scan replaced a live worktree's index"
    );
    // Without a saved root there is no default: never the worktree instead.
    assert!(desk.service.summary(&desk.f.project, None).is_err());

    desk.release()?;
    assert!(desk.service.engine(&desk.f.project, Some(&own)).is_err());
    assert!(!desk.index_folder(&own).exists());
    // Stopped for good: joining again returns at once.
    root.stop(Duration::ZERO)?;
    desk.release()
}

#[test]
fn a_missing_worktree_is_refused_and_never_answered_from_the_checkout() -> Check {
    let desk = Desk::new()?;
    desk.root_of(&desk.worker)?;
    desk.release()?;
    git(
        &desk.worktree.root,
        &[
            "worktree",
            "remove",
            "--force",
            &desk.worktree.path.display().to_string(),
        ],
    )?;
    let refused = match desk.ask(&desk.worker, &diff("HEAD")?) {
        Ok(_) => return Err("answered without the agent's worktree".into()),
        Err(refused) => refused.to_string(),
    };
    assert!(refused.contains("the folder is gone"), "{refused}");
    // A plain folder in its place is not this project's worktree either.
    std::fs::create_dir_all(&desk.worktree.path)?;
    assert!(desk.ask(&desk.worker, &find("base")?).is_err());
    desk.root_of(&desk.f.a)?;
    Ok(())
}

#[test]
fn a_remote_caller_cannot_name_a_worktree_root() -> Check {
    let desk = Desk::new()?;
    let (own, saved) = (desk.root_of(&desk.worker)?, desk.root_of(&desk.f.a)?);
    let admission = Admission {
        actor: Actor::Remote(se_types::remote::RemotePrincipalId::from_parts(1, [8; 10])?),
        ..desk.f.owner_project()
    };
    let ask = |root: &RootId| -> Case<AtlasRead> {
        let input = serde_json::json!({"query": "base", "root": root});
        Ok(AtlasRead::Find(serde_json::from_value(input)?))
    };
    let roots = std::slice::from_ref(&desk.main);
    assert!(remote_owner_read(&desk.owner, &ask(&saved)?, roots, &admission).is_ok());
    assert!(remote_owner_read(&desk.owner, &ask(&own)?, roots, &admission).is_err());
    desk.release()
}

#[test]
fn a_new_host_restores_live_worktrees_and_ends_retired_ones() -> Check {
    let mut desk = Desk::new()?;
    let own = desk.root_of(&desk.worker)?;
    let stray = RootId::from_parts(2, [9; 10])?;
    std::fs::create_dir_all(desk.index_folder(&stray))?;
    desk.release()?;

    beside_owner_loop(desk.service.clone(), desk.host()?, async {
        settle(|| desk.service.engine(&desk.f.project, Some(&own)).is_ok()).await?;
        settle(|| !desk.index_folder(&stray).exists()).await?;
        let write = desk
            .owner
            .records
            .before_scoped_write(&Scope::Project(desk.f.project.clone()))?;
        desk.direct.append(
            desk.f.batch(
                desk.f.owner_project(),
                Some(request("retire")?),
                vec![EventBody::AgentRetired {
                    agent: desk.worker.clone(),
                    reason: RetirementReason::Completed,
                    final_session: None,
                }],
            )?,
            &*desk.lease,
        )?;
        drop(write);
        settle(|| desk.service.engine(&desk.f.project, Some(&own)).is_err()).await?;
        settle(|| !desk.index_folder(&own).exists()).await
    })
}

#[test]
fn an_idle_owner_loop_finishes_a_release_that_ran_out_of_time() -> Check {
    let desk = Desk::new()?;
    beside_owner_loop(desk.service.clone(), desk.host()?, async {
        let (own, saved) = (desk.root_of(&desk.worker)?, desk.root_of(&desk.f.a)?);
        settle(|| desk.settled(&own) && desk.settled(&saved)).await?;
        // Let the pass that certified them end: the loop then has no timer.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let late = Instant::now();
        let released = desk
            .owner
            .release_worktree(&desk.f.project, &desk.worktree, late);
        assert!(released.is_err(), "the writer stopped in no time at all");
        settle(|| !desk.index_folder(&own).exists()).await?;
        // Off the closing list too, so the same worktree can be read again.
        settle(|| desk.root_of(&desk.worker).is_ok()).await
    })
}

/// Run `check` beside the owner loop, then stop both it and every writer.
fn beside_owner_loop(
    service: Arc<Service>,
    host: Arc<Host>,
    check: impl Future<Output = Check>,
) -> Check {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let (stop, stopped) = tokio::sync::watch::channel(None::<()>);
        let runner = tokio::spawn(service.clone().run(host.clone(), stopped));
        let checked = check.await;
        stop.send(Some(()))?;
        runner.await??;
        service.close(host.as_ref(), support::STOP_TIMEOUT).await?;
        checked
    })
}

async fn settle(ready: impl Fn() -> bool) -> Check {
    tokio::time::timeout(support::SETTLE_TIMEOUT, async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(Into::into)
}
