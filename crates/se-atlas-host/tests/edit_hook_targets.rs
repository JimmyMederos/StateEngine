//! What a provider tool call becomes for the Atlas hook: an edit names the
//! file it changes, a shell line names its search or read through leading
//! `cd` steps and trailing `|` filters, and anything unsure stays silent. An
//! edit target flows through `owner_augment` to emit one sanitized heads-up
//! line under 300 bytes with authorized reach and activity, or nothing.
#[cfg(feature = "listener")]
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
mod support;

use se_atlas_host::atlas_hooks::{classify, hook_configuration};
use se_core::ops::AtlasHookTarget;
use se_types::code::AtlasText as _;
use std::path::{Path, PathBuf};
use support::*;

fn cwd() -> PathBuf {
    std::env::temp_dir()
}

fn event(tool: &str, input: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input,
        "cwd": cwd().to_string_lossy(),
    })
}

fn shell(command: &str) -> Option<AtlasHookTarget> {
    classify(&event("Bash", serde_json::json!({ "command": command })))
}

fn symbol(target: Option<AtlasHookTarget>) -> Option<String> {
    match target? {
        AtlasHookTarget::Symbol(name) => Some(name.as_str().to_owned()),
        AtlasHookTarget::File(_) | AtlasHookTarget::Edit(_) => None,
    }
}

fn read(target: Option<AtlasHookTarget>) -> Option<PathBuf> {
    match target? {
        AtlasHookTarget::File(path) => path.to_local().ok(),
        AtlasHookTarget::Symbol(_) | AtlasHookTarget::Edit(_) => None,
    }
}

fn edit(target: Option<AtlasHookTarget>) -> Option<PathBuf> {
    match target? {
        AtlasHookTarget::Edit(path) => path.to_local().ok(),
        AtlasHookTarget::Symbol(_) | AtlasHookTarget::File(_) => None,
    }
}

const EDIT_TOOLS: [(&str, &str); 7] = [
    ("Edit", "file_path"),
    ("MultiEdit", "file_path"),
    ("Write", "file_path"),
    ("edit_file", "path"),
    ("write_file", "path"),
    ("mcp__filesystem__edit_file", "path"),
    ("mcp__filesystem__write_file", "path"),
];

#[test]
fn the_installed_matcher_names_every_classified_tool() -> TestResult {
    let config = hook_configuration(Path::new("/opt/se/se"), Path::new("/opt/se/home"))
        .ok_or("a quotable executable and home")?;
    let entries = config["PreToolUse"]
        .as_array()
        .ok_or("PreToolUse entries")?;
    assert_eq!(
        entries.len(),
        1,
        "one entry, so adoption keeps one logical hook"
    );
    let matcher = entries[0]["matcher"].as_str().ok_or("a matcher")?;
    assert_eq!(matcher, se_core::ops::atlas_hook::HOOK_MATCHER);
    let listed = matcher
        .strip_prefix("^(")
        .and_then(|m| m.strip_suffix(")$"));
    let tools: Vec<&str> = listed
        .ok_or("an anchored alternation")?
        .split('|')
        .collect();
    let read = ["Grep", "Read", "Bash", "exec_command", "read_file"];
    for tool in EDIT_TOOLS.map(|(tool, _)| tool).into_iter().chain(read) {
        assert!(tools.contains(&tool), "{tool}");
    }
    Ok(())
}

#[test]
fn every_edit_tool_names_the_file_it_changes() {
    let absolute = cwd().join("src").join("door.rs");
    let spelled = absolute.to_string_lossy().into_owned();
    for (tool, field) in EDIT_TOOLS {
        let target = classify(&event(tool, serde_json::json!({ field: spelled })));
        assert_eq!(edit(target), Some(absolute.clone()), "{tool}");
    }
    let relative = classify(&event(
        "Write",
        serde_json::json!({"file_path": "src/new.rs"}),
    ));
    assert_eq!(edit(relative), Some(cwd().join("src/new.rs")));
    for path in [
        "../outside.rs",
        "src/../../outside.rs",
        "src/door.rs/",
        "src/door.rs/.",
        "src/door.rs/./.",
    ] {
        let target = classify(&event("Edit", serde_json::json!({ "file_path": path })));
        assert!(target.is_none(), "{path}");
    }
    // A read stays a read: the edit heads-up never replaces the outline.
    let target = classify(&event("Read", serde_json::json!({ "file_path": spelled })));
    assert_eq!(read(target), Some(absolute));
    assert!(
        classify(&event(
            "NotebookEdit",
            serde_json::json!({"notebook_path": "a"})
        ))
        .is_none()
    );
}

#[test]
fn a_search_is_read_through_cd_steps_flag_values_and_pipes() {
    for command in [
        "cd sub && grep -rn --include '*.rs' Foo src | head -n 5",
        "cd sub && grep -rn --include='*.rs' -m 3 -A 2 Foo src | head -n 5",
        "cd sub; rg -g '*.rs' --glob \"!target\" -m 3 -B 1 -C 2 Foo src | head -n 5",
        "cd 'my dir' && cd sub && rg -n Foo src | wc -l",
        "rg --max-count 1 -t rust Foo | sort | head",
        "rg -e Foo -A 3 src",
        "grep -rn -e Foo -C2 src | head -20",
        "rg Foo src/main.rs src/lib.rs",
        "git grep Foo",
        "git grep -n Foo -- 'src/*.rs'",
        "git grep -nE 'Foo|Bar' HEAD~2 -- src",
        "git grep -- Foo",
        "git grep -F Foo | head",
        "git --no-pager -C sub grep -e Foo",
        "cd sub && git grep -w Foo src",
        "grep \"Foo\\|Bar\" src",
        "grep -rn 'Foo\\|Bar' src",
        "grep '\\(Foo\\|Bar\\)' src",
        "git grep 'Foo\\|Bar'",
        "rg 'struct Foo'",
        "rg '^pub struct Foo\\b' src",
        "grep -rn \"class Foo\" src",
        "rg 'enum Foo|enum Bar'",
    ] {
        assert_eq!(symbol(shell(command)).as_deref(), Some("Foo"), "{command}");
    }
}

#[test]
fn a_read_lands_where_its_cd_steps_and_workdir_lead() {
    let sub = cwd().join("sub");
    for (command, path) in [
        ("cat src/lib.rs", cwd().join("src/lib.rs")),
        ("cd sub && cat -n src/lib.rs", sub.join("src/lib.rs")),
        (
            "cd sub && sed -n '10,40p' src/lib.rs",
            sub.join("src/lib.rs"),
        ),
        ("cd sub; sed -n 5p src/lib.rs | nl", sub.join("src/lib.rs")),
        ("cd sub && head -n 50 src/lib.rs", sub.join("src/lib.rs")),
        ("head -50 src/lib.rs | tail -n 5", cwd().join("src/lib.rs")),
        ("tail -n +20 src/lib.rs", cwd().join("src/lib.rs")),
        (
            "nl -ba src/lib.rs | sed -n '1,20p'",
            cwd().join("src/lib.rs"),
        ),
        (
            "cat \"name with space.rs\"",
            cwd().join("name with space.rs"),
        ),
        // Quoted expansion characters are literal filenames, not shell expansions.
        ("cat 'src/{a,b}.rs'", cwd().join("src/{a,b}.rs")),
        ("cat \"src/*.rs\"", cwd().join("src/*.rs")),
    ] {
        assert_eq!(
            read(shell(command)).as_deref(),
            Some(path.as_path()),
            "{command}"
        );
    }
    // `exec_command` resolves relative reads against its supplied `workdir`.
    let exec_read = classify(&event(
        "exec_command",
        serde_json::json!({"cmd": "cat lib.rs", "workdir": "sub"}),
    ));
    assert_eq!(read(exec_read), Some(sub.join("lib.rs")));
    let exec_search_in = classify(&event(
        "exec_command",
        serde_json::json!({"cmd": "rg Foo", "workdir": "sub"}),
    ));
    assert_eq!(symbol(exec_search_in).as_deref(), Some("Foo"));
    // Outside or invalid `workdir` must refuse search and escaping reads.
    let outside = if cfg!(windows) {
        r"C:\outside"
    } else {
        "/outside"
    };
    assert!(
        classify(&event(
            "exec_command",
            serde_json::json!({"cmd": "rg Foo", "workdir": outside}),
        ))
        .is_none()
    );
    assert!(
        classify(&event(
            "exec_command",
            serde_json::json!({"cmd": "cat lib.rs", "workdir": "../outside"}),
        ))
        .is_none()
    );
    assert!(
        classify(&event(
            "exec_command",
            serde_json::json!({"cmd": "cat lib.rs", "workdir": 123}),
        ))
        .is_none()
    );
}

#[test]
fn an_unsure_shell_line_stays_silent() {
    for command in [
        // More than filters after the command could run anything.
        "rg alpha; launch-provider",
        "rg alpha && rm -rf src",
        "rg alpha || true",
        "rg alpha &",
        "rg alpha |",
        "rg alpha > out.txt",
        "rg alpha 2>/dev/null | head",
        "rg $(credential)",
        "rg \"$HOME\"",
        // A cd that leaves the tree, depends on home, or is not one plain step.
        "cd .. && cat src/lib.rs",
        "cd .. && rg Foo",
        "cd /outside && grep Foo",
        "cd sub/../.. && rg Foo",
        "cd ~ && cat src/lib.rs",
        "cd - && cat src/lib.rs",
        "cd && cat src/lib.rs",
        "cd a b && cat src/lib.rs",
        "cd src | cat lib.rs",
        "cd src/* && cat lib.rs",
        "cd sub && echo hello",
        // Search paths or options using unquoted expansions or leaving cwd.
        "rg Foo ../outside",
        "rg Foo /outside",
        "rg Foo {..,src}",
        "rg -g {a,b} Foo src",
        "head -n {1,2} src/lib.rs",
        // Ambiguous unquoted glob or brace expansions on file operands.
        "cat src/{a,b}.rs",
        "cat src/*.rs",
        "cat src/?.rs",
        "cat src/[ab].rs",
        "head -n 5 src/{a,b}.rs",
        // Options and programs this reader does not know.
        "rg -i alpha",
        "rg -l alpha",
        "grep -v alpha src",
        "ls src | head",
        "git log alpha",
        "git grep -i alpha",
        "git grep -l alpha",
        "git grep -O alpha",
        "git grep --open-files-in-pager=sh alpha",
        "git -c core.pager=sh grep alpha",
        "git --git-dir=/outside grep alpha",
        "git -C .. grep alpha",
        "git -C /outside grep alpha",
        "git grep alpha -- ../outside",
        "git grep alpha -- ':/'",
        "git grep alpha -- *.rs",
        "git grep \"$HOME\"",
        "git grep -e alpha --and -e beta",
        "cat a.rs b.rs",
        "cat -v a.rs",
        "head -f a.rs",
        "sed -i 's/a/b/' a.rs",
        "sed -n '/alpha/p' a.rs",
        "sed -n 1,5p",
        "nl -x a.rs",
        "cat ~/secrets",
        "cat -- -rf",
    ] {
        assert!(shell(command).is_none(), "{command}");
    }
}

#[cfg(feature = "listener")]
mod consumer_heads_up {
    use super::fixture;
    use super::support::*;
    use se_atlas_host::{
        atlas_hooks::owner_augment,
        atlas_runtime::{
            read_port::{AtlasOwnerPort, AtlasReadPort},
            record_fence::{RecordFeedScope, RecordFeedTicket},
        },
        service::{Root, RootSpec},
    };
    use se_core::ops::{AtlasAugment, AtlasHookTarget};
    use se_store::{
        Actor, DirectStore as _, ReadScope, ReadStore as _, Snapshot as _, SqliteFactory,
        SqliteReader, StoreFactory as _,
    };
    use se_types::{
        NativePath, ProjectId,
        code::{
            AtlasActor, AtlasPrincipal, AtlasText as _, AuthorHint, CapturedEdit, ChangeBaseline,
            CodeChange, CodeEdit, FeedRecord, IndexState, IndexSummary, MentionTarget, RecordFeed,
            RecordFeedChange, RecordKey, RecordKind, RecordPointer, RecordVisibility, RelativePath,
            RootId,
        },
    };
    use std::{
        error::Error,
        sync::Arc,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    struct SinglePort(Arc<Root>);
    impl AtlasReadPort for SinglePort {
        fn is_enabled(&self) -> bool {
            true
        }
        fn summary(&self, _p: &ProjectId, _r: Option<&RootId>) -> se_types::Result<IndexSummary> {
            self.0.summary()
        }
        fn engine(&self, _p: &ProjectId, _r: Option<&RootId>) -> se_types::Result<Arc<Root>> {
            Ok(self.0.clone())
        }
    }

    fn seed_records(f: &fixture::Fixture, root: &Root) -> TestResult {
        let now_ms = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let mut dm_audience = vec![
            AtlasPrincipal::Agent(f.a.clone()),
            AtlasPrincipal::Agent(f.b.clone()),
        ];
        dm_audience.sort();
        let changes = vec![
            RecordFeedChange::Upsert(FeedRecord {
                pointer: RecordPointer {
                    key: RecordKey::new("msg-alone")?,
                    kind: RecordKind::Message,
                    source_event: event_id(10)?,
                },
                project: f.project.clone(),
                actor: Some(AtlasActor {
                    principal: AtlasPrincipal::Agent(f.a.clone()),
                    name: "nell".into(),
                }),
                occurred_unix_ms: now_ms - 60_000,
                title: "Heads-up on alone".into(),
                body: "Please check src/alone.js before changing it.".into(),
                body_truncated: false,
                visibility: RecordVisibility::Restricted {
                    audience: Some(dm_audience),
                },
                mentions: vec![MentionTarget::File(RelativePath::new("src/alone.js")?)],
            }),
            RecordFeedChange::Upsert(FeedRecord {
                pointer: RecordPointer {
                    key: RecordKey::new("edit-door")?,
                    kind: RecordKind::Edit,
                    source_event: event_id(11)?,
                },
                project: f.project.clone(),
                actor: Some(AtlasActor {
                    principal: AtlasPrincipal::Agent(f.a.clone()),
                    name: "nell".into(),
                }),
                occurred_unix_ms: now_ms - 60_000,
                title: "Edited src/door.js".into(),
                body: "Edited src/door.js".into(),
                body_truncated: false,
                visibility: RecordVisibility::Restricted {
                    audience: Some(vec![AtlasPrincipal::Agent(f.a.clone())]),
                },
                mentions: vec![MentionTarget::File(RelativePath::new("src/door.js")?)],
            }),
        ];
        let receipt = root.apply_feed(
            RecordFeed {
                project: f.project.clone(),
                after: None,
                through: event_id(11)?,
                changes,
                complete: true,
            },
            SETTLE_TIMEOUT,
        )?;
        assert_eq!(receipt.changed, 2);
        Ok(())
    }

    struct Harness {
        f: fixture::Fixture,
        _repo: TempDir,
        _state: TempDir,
        spec: RootSpec,
        root: Arc<Root>,
        owner: AtlasOwnerPort,
        ticket: Option<RecordFeedTicket>,
        reader: SqliteReader,
    }

    impl Harness {
        fn start() -> Result<Self, Box<dyn std::error::Error>> {
            let f = fixture::Fixture::new()?;
            let (direct, lease) = f.direct()?;
            direct.close()?;
            drop(lease);
            let repo = TempDir::new("edit-hook-consumer-repo")?;
            repo.write("src/door.js", "export function scan() {}\n")?;
            repo.write(
                "src/user.js",
                "import { scan } from './door.js';\nscan();\n",
            )?;
            repo.write("src/other.js", "import './door.js';\n")?;
            repo.write(
                "test/door.test.js",
                "import { scan } from '../src/door.js';\nscan();\n",
            )?;
            repo.write("src/alone.js", "export const alone = 1;\n")?;
            let state = TempDir::new("edit-hook-consumer-state")?;
            let spec = RootSpec {
                worktree: None,
                project: f.project.clone(),
                root: root_id(5)?,
                source: std::fs::canonicalize(repo.path())?,
                directory: state.path().to_path_buf(),
            };
            let root = Root::start(spec.clone())?;
            let summary = wait_current(&root, SETTLE_TIMEOUT)?;
            let epoch = summary.epoch.ok_or("settled root epoch")?;
            seed_records(&f, &root)?;
            let owner = AtlasOwnerPort::default();
            owner.install(Arc::new(SinglePort(root.clone())))?;
            let ticket = owner.records.ticket()?;
            if let Some(t) = ticket {
                owner.records.mark_current(
                    RecordFeedScope {
                        project: f.project.clone(),
                        root: spec.root.clone(),
                        epoch,
                    },
                    t,
                )?;
            }
            let reader = present(SqliteFactory::open_reader(&f.options)?)?;
            Ok(Self {
                f,
                _repo: repo,
                _state: state,
                spec,
                root,
                owner,
                ticket,
                reader,
            })
        }

        fn augment(
            &self,
            scope: ReadScope,
            rel: &str,
        ) -> Result<Option<String>, Box<dyn std::error::Error>> {
            let augment = AtlasAugment {
                target: AtlasHookTarget::Edit(NativePath::from_local(std::path::PathBuf::from(
                    format!(
                        "{}{}{}",
                        self.spec.source.to_string_lossy(),
                        std::path::MAIN_SEPARATOR_STR,
                        rel.replace('/', std::path::MAIN_SEPARATOR_STR),
                    ),
                ))?),
                root: None,
                deadline: Some(Instant::now() + Duration::from_secs(30)),
            };
            let mut snap = self.reader.snapshot(scope.clone())?;
            let out = owner_augment(
                &self.owner,
                self.ticket,
                &augment,
                &mut snap,
                &scope.admission,
            )?;
            snap.close()?;
            if out.stdout.is_empty() {
                return Ok(None);
            }
            let json: serde_json::Value = serde_json::from_str(&out.stdout)?;
            Ok(json["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .map(str::to_owned))
        }
    }

    #[test]
    fn owner_augment_emits_authorized_edit_heads_up_and_guards_targets() -> TestResult {
        let h = Harness::start()?;
        let owner_scope = se_core::admission::read_scope(&h.f.owner_project());
        let door_owner = h
            .augment(owner_scope.clone(), "src/door.js")?
            .ok_or("owner heads-up")?;
        assert!(
            door_owner.contains("recent activity by nell "),
            "{door_owner}"
        );
        assert!(!door_owner.contains("linked message"), "{door_owner}");
        assert!(
            door_owner
                .contains("3 importers (e.g. src/other.js, src/user.js); tests: test/door.test.js"),
            "{door_owner}"
        );

        let alone_b = h
            .augment(h.f.self_scope(&h.f.b), "src/alone.js")?
            .ok_or("recipient heads-up")?;
        assert!(alone_b.contains("recent activity by nell "), "{alone_b}");
        assert!(alone_b.contains("1 linked message"), "{alone_b}");

        let alone_a = h
            .augment(h.f.self_scope(&h.f.a), "src/alone.js")?
            .ok_or("sender heads-up")?;
        assert!(!alone_a.contains("recent activity"), "{alone_a}");
        assert!(alone_a.contains("1 linked message"), "{alone_a}");

        let outsider = agent_id(99)?;
        let outsider_scope = se_core::admission::read_scope(&h.f.admission(
            se_store::Scope::Project(h.f.project.clone()),
            Actor::Agent(outsider),
        ));
        assert_eq!(h.augment(outsider_scope, "src/alone.js")?, None);
        assert_eq!(h.augment(owner_scope.clone(), "src/door.js ")?, None);
        assert_eq!(h.augment(owner_scope.clone(), "src/door.js/")?, None);
        assert_eq!(h.augment(owner_scope.clone(), "src/door.js/.")?, None);
        assert_eq!(h.augment(owner_scope.clone(), "src/door.js/./.")?, None);
        assert_eq!(h.augment(owner_scope.clone(), "src/new.js")?, None);

        #[cfg(unix)]
        {
            let door_path = h.spec.source.join("src/door.js");
            std::fs::remove_file(&door_path)?;
            std::os::unix::fs::symlink(h.spec.source.join("src/other.js"), &door_path)?;
            assert_eq!(h.augment(owner_scope, "src/door.js")?, None);
        }

        h.root.stop(STOP_TIMEOUT)?;
        Ok(())
    }

    /// The author of the newest change to `rel`, once one past `after` lands.
    fn newest_author(h: &Harness, rel: &str, after: u64) -> Result<AuthorHint, Box<dyn Error>> {
        wait_until(SETTLE_TIMEOUT, "the change to settle", || {
            if h.root.summary()?.state != IndexState::Current {
                return Ok(None);
            }
            Ok(edits(h, rel)?
                .into_iter()
                .rfind(|edit| edit.id.generation.0 > after)
                .map(|edit| edit.author))
        })
    }

    fn edits(h: &Harness, rel: &str) -> Result<Vec<CodeEdit>, Box<dyn Error>> {
        let viewer = AtlasPrincipal::Agent(h.f.b.clone());
        let since = ChangeBaseline::RelativeMillis(600_000);
        let found = collect_all_changes(&h.root, since, &viewer, 50)?;
        Ok(found
            .items
            .into_iter()
            .filter_map(|change| match change {
                CodeChange::Edit(edit) if edit.pointer.path.as_str() == rel => Some(*edit),
                CodeChange::Edit(_) | CodeChange::Bulk(_) => None,
            })
            .collect())
    }

    fn generation(h: &Harness) -> Result<u64, Box<dyn Error>> {
        Ok(h.root.summary()?.generation.map_or(0, |at| at.0))
    }

    /// Protects: an edit hook names the author only of a change that lands
    /// alone; a manual change, a refused edit and rival edits name nobody.
    #[test]
    fn an_announced_edit_names_its_agent_once_the_file_changes() -> TestResult {
        let h = Harness::start()?;
        let (a, b) = (h.f.self_scope(&h.f.a), h.f.self_scope(&h.f.b));
        let write = |rel: &str, text: &str| std::fs::write(h.spec.source.join(rel), text);

        let start = generation(&h)?;
        h.augment(a.clone(), "src/door.js")?;
        write("src/door.js", "export function scan() { return 1; }\n")?;
        let author = newest_author(&h, "src/door.js", start)?;
        let Some((agent, name)) = author.agent() else {
            return Err(format!("the hooked edit has no author: {author:?}").into());
        };
        assert_eq!(*agent, h.f.a);
        assert!(matches!(author, AuthorHint::Witnessed { .. }), "{author:?}");
        let told = h.augment(b.clone(), "src/door.js")?.ok_or("heads-up")?;
        assert!(
            told.contains(&format!("recent: {name} edited 0m ago")),
            "{told}"
        );
        assert!(told.len() < 300, "{told}");
        let own = h.augment(a.clone(), "src/door.js")?.unwrap_or_default();
        assert!(!own.contains("edited"), "{own}");

        let start = generation(&h)?;
        write("src/alone.js", "export const alone = 2;\n")?;
        assert_eq!(
            newest_author(&h, "src/alone.js", start)?,
            AuthorHint::Unknown
        );

        // Announced and never written: no change, and no author for another file.
        h.augment(a.clone(), "src/user.js")?;
        let start = generation(&h)?;
        write("src/alone.js", "export const alone = 3;\n")?;
        assert_eq!(
            newest_author(&h, "src/alone.js", start)?,
            AuthorHint::Unknown
        );
        assert!(edits(&h, "src/user.js")?.is_empty());

        let start = generation(&h)?;
        h.augment(a, "src/other.js")?;
        h.augment(b, "src/other.js")?;
        write("src/other.js", "import './door.js';\nlet both = 1;\n")?;
        assert_eq!(
            newest_author(&h, "src/other.js", start)?,
            AuthorHint::Unknown
        );
        h.root.stop(STOP_TIMEOUT)?;
        Ok(())
    }

    /// Protects: a captured edit claims the one change made when it completed,
    /// however late it is captured, and never another change to that file.
    #[test]
    fn a_captured_edit_claims_only_the_change_at_its_completion() -> TestResult {
        let h = Harness::start()?;
        let start = generation(&h)?;
        std::fs::write(
            h.spec.source.join("src/door.js"),
            "export const scan = 1;\n",
        )?;
        assert_eq!(
            newest_author(&h, "src/door.js", start)?,
            AuthorHint::Unknown
        );
        let at = edits(&h, "src/door.js")?
            .last()
            .and_then(|edit| edit.observed_unix_ms)
            .ok_or("an observed time")?;
        let feed = |after: u64, completed_unix_ms: i64| {
            let edit = CapturedEdit {
                project: h.f.project.clone(),
                agent: h.f.a.clone(),
                name: Some("Ada\u{202e}".into()),
                evidence: event_id(after + 1)?,
                completed_unix_ms,
                paths: vec![RelativePath::new("src/door.js")?],
            };
            h.root.apply_feed(
                RecordFeed {
                    project: h.f.project.clone(),
                    after: Some(event_id(after)?),
                    through: event_id(after + 1)?,
                    changes: vec![RecordFeedChange::Edited(edit)],
                    complete: true,
                },
                SETTLE_TIMEOUT,
            )
        };
        feed(11, at - 3_600_000)?;
        assert_eq!(
            newest_author(&h, "src/door.js", start)?,
            AuthorHint::Unknown
        );
        feed(12, at - 100)?;
        let author = newest_author(&h, "src/door.js", start)?;
        assert!(
            matches!(&author, AuthorHint::Captured { agent, evidence, .. }
                if *agent == h.f.a && *evidence == event_id(13)?),
            "{author:?}"
        );
        // The name reaches a model as prose, so it cannot reorder the line.
        let told = h
            .augment(h.f.self_scope(&h.f.b), "src/door.js")?
            .ok_or("heads-up")?;
        assert!(told.contains("recent: Ada"), "{told}");
        assert!(!told.contains('\u{202e}'), "{told}");
        h.root.stop(STOP_TIMEOUT)?;
        Ok(())
    }

    #[test]
    fn owner_augment_displays_floor_plus_on_truncated_nine_hop_reexport_chain() -> TestResult {
        let h = Harness::start()?;
        let src = h.spec.source.join("src");
        std::fs::write(
            src.join("leaf.ts"),
            "export function leaf() { return 1; }\n",
        )?;
        for i in 1..=9 {
            let prev = if i == 1 {
                "./leaf".to_owned()
            } else {
                format!("./b{}", i - 1)
            };
            std::fs::write(
                src.join(format!("b{i}.ts")),
                format!("export {{ leaf }} from '{prev}';\n"),
            )?;
        }
        std::fs::write(
            src.join("consumer9.ts"),
            "import { leaf } from './b9';\nexport const consumer_nine_marker = leaf();\n",
        )?;
        let owner_scope = se_core::admission::read_scope(&h.f.owner_project());
        let heads_up = wait_until(SETTLE_TIMEOUT, "truncated 9-hop edit heads-up", || {
            let Some(line) = h.augment(owner_scope.clone(), "src/leaf.ts")? else {
                return Ok(None);
            };
            Ok(line.contains("+ importers").then_some(line))
        })?;
        assert!(
            heads_up.contains("+ importers"),
            "expected floor count (+ importers) on truncated 9-hop chain, got: {heads_up}"
        );
        h.root.stop(STOP_TIMEOUT)?;
        Ok(())
    }
}
